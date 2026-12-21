//! Preparing a state directory for a [`Node`](crate::Node), for
//! applications that embed the node and so cannot ask the `meshmsg` command
//! line to do it.
//!
//! A node starts only on a directory that holds an identity and a topic.
//! [`init`] creates both, [`join`] takes the topic from an invite token, and
//! [`inspect`] tells an application whether one of them has already
//! happened. [`invite`] reads the token to hand to the next peer, and
//! [`alias`], [`set_alias`], [`clear_alias`] and [`reset_alias_to_hostname`]
//! manage the name the node advertises.
//!
//! `meshmsg init`, `join`, `invite`, `alias` and `doctor` are these
//! functions plus argument parsing and printing.
//!
//! Nothing here needs a running node or a tokio runtime. The functions do
//! blocking file I/O, including the syncs that make a commit durable, so an
//! async caller should run them on a blocking thread. Those that change
//! state take the state lock, which a running node holds, and fail with
//! [`SetupErrorKind::StateInUse`] while it is held; those that only read
//! ([`inspect`], [`invite`], [`alias`]) work beside a running node. A node
//! reads its alias when it starts, so an alias change needs the node
//! stopped and applies from its next start.

use crate::{
    alias::{AliasConfig, ValidAlias},
    config::{
        is_not_initialized, state_dir_exists, ReplacedIdentity, State, StateAlreadyExists,
        StateInUse,
    },
    ids::peer_id,
    invite::{configured_details, Invite},
    persistent::{PersistentError, PersistentErrorKind},
};
use iroh::PublicKey;
use meshmsg_protocol::{PeerId, TopicId};
use std::{
    fmt,
    path::{Path, PathBuf},
};

/// How to create a fresh topic and identity with [`init`].
///
/// Construct with [`InitOptions::new`], which makes the same choices as
/// `meshmsg init` without flags, then adjust the public fields.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InitOptions {
    /// The state directory. It is created, owner-only, if it does not exist.
    pub state_dir: PathBuf,
    /// Replace state that is already there, as `--force` does. The previous
    /// identity and topic are abandoned: the node gets a new peer ID.
    pub force: bool,
    /// Capture the short OS hostname and advertise it as the node's alias.
    /// When false, as with `--no-default-alias`, the hostname is not read
    /// and the node advertises no alias until [`set_alias`] gives it one.
    ///
    /// An Android application should turn this off and call [`set_alias`]
    /// with a name of its own: the hostname of an Android device does not
    /// identify it.
    pub hostname_alias: bool,
}

impl InitOptions {
    /// Options for `state_dir` that keep existing state and advertise the
    /// hostname.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            force: false,
            hostname_alias: true,
        }
    }
}

/// How to adopt an invite with [`join`].
///
/// Construct with [`JoinOptions::new`], which makes the same choices as
/// `meshmsg join` without flags, then adjust the public fields.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JoinOptions {
    /// The state directory. It is created, owner-only, if it does not exist.
    pub state_dir: PathBuf,
    /// The invite token, exactly as [`StoredInvite::token`] or
    /// `meshmsg invite` produced it. It is stored verbatim. Anyone holding
    /// it can join the topic, so `Debug` output leaves it out. That only
    /// keeps the token itself from being logged by accident and is not a
    /// security boundary: `Debug` on other types prints the topic and
    /// peer IDs, which together may let a reader join just as well.
    pub token: String,
    /// Publish this node's endpoint into its stored invite once it is
    /// online, as `--advertise-self` does, so that the invite it hands on
    /// lists it as a bootstrap peer. An invite holds a limited number of
    /// bootstrap peers; see [`SetupErrorKind::InviteFull`].
    pub advertise_self: bool,
    /// Replace state that is already there, as `--force` does. The previous
    /// identity and topic are abandoned: the node gets a new peer ID.
    pub force: bool,
    /// Capture the short OS hostname and advertise it as the node's alias;
    /// see [`InitOptions::hostname_alias`].
    pub hostname_alias: bool,
}

impl JoinOptions {
    /// Options for joining from `token` into `state_dir` that keep existing
    /// state, do not advertise this node as a bootstrap peer, and advertise
    /// the hostname.
    pub fn new(state_dir: impl Into<PathBuf>, token: impl Into<String>) -> Self {
        Self {
            state_dir: state_dir.into(),
            token: token.into(),
            advertise_self: false,
            force: false,
            hostname_alias: true,
        }
    }
}

impl fmt::Debug for JoinOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinOptions")
            .field("state_dir", &self.state_dir)
            .field("advertise_self", &self.advertise_self)
            .field("force", &self.force)
            .field("hostname_alias", &self.hostname_alias)
            .finish_non_exhaustive()
    }
}

/// What a state directory holds: the node's identity and topic, how it
/// finds the topic's other peers, and the alias it advertises.
///
/// [`init`] and [`join`] return it for the state they created and
/// [`inspect`] for the state it found. A node started on the directory
/// reports the same `peer` and `topic` in its
/// [`Status`](crate::protocol::Status) and events.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StateSummary {
    /// The node's identity, by which peers address it.
    pub peer: PeerId,
    /// The topic the node joins.
    pub topic: TopicId,
    /// Whether the node publishes its endpoint into the stored invite when
    /// it comes online. Always true after [`init`].
    pub advertises_self: bool,
    /// Whether an invite is stored; see [`invite`].
    pub has_invite: bool,
    /// How many bootstrap peers the stored invite lists.
    pub bootstrap_peer_count: usize,
    /// Whether the stored invite lists this node as a bootstrap peer.
    pub self_advertised: bool,
    /// The alias selection.
    pub alias: AliasSettings,
}

impl StateSummary {
    fn new(
        identity: PublicKey,
        state: &State,
        invite: Option<&Invite>,
        alias: &AliasConfig,
    ) -> Self {
        let (has_invite, bootstrap_peer_count, self_advertised) =
            configured_details(invite, identity);
        Self {
            peer: peer_id(identity),
            topic: state.topic,
            advertises_self: state.advertise_self,
            has_invite,
            bootstrap_peer_count,
            self_advertised,
            alias: AliasSettings::of(alias),
        }
    }
}

/// The alias a node advertises to its topic, and where it comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AliasSettings {
    /// Whether the node advertises an alias at all.
    pub enabled: bool,
    /// The short OS hostname captured by [`init`], [`join`] or
    /// [`reset_alias_to_hostname`]. [`clear_alias`] keeps it.
    pub hostname: Option<String>,
    /// The alias chosen with [`set_alias`]. It takes precedence over the
    /// hostname.
    pub custom: Option<String>,
}

impl AliasSettings {
    fn of(config: &AliasConfig) -> Self {
        Self {
            enabled: config.enabled(),
            hostname: config.hostname().map(str::to_owned),
            custom: config.custom().map(str::to_owned),
        }
    }

    /// The alias the node advertises: the custom alias, otherwise the
    /// captured hostname, and nothing while advertising is disabled.
    pub fn effective(&self) -> Option<&str> {
        if !self.enabled {
            return None;
        }
        self.custom.as_deref().or(self.hostname.as_deref())
    }
}

/// The invite stored in a state directory, as [`invite`] returns it.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredInvite {
    /// The token to give to a peer that should join, exactly as stored.
    /// Anyone holding it can join the topic, so `Debug` output leaves it
    /// out. As with [`JoinOptions::token`], that is not a security
    /// boundary: treat logs that hold topic and peer IDs as sensitive.
    pub token: String,
    /// Whether this node publishes its endpoint into the invite when it
    /// comes online.
    pub advertises_self: bool,
    /// How many bootstrap peers the invite lists.
    pub bootstrap_peer_count: usize,
    /// Whether the invite lists this node as a bootstrap peer.
    pub self_advertised: bool,
}

impl fmt::Debug for StoredInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredInvite")
            .field("advertises_self", &self.advertises_self)
            .field("bootstrap_peer_count", &self.bootstrap_peer_count)
            .field("self_advertised", &self.self_advertised)
            .finish_non_exhaustive()
    }
}

/// What [`inspect`] found in a state directory.
#[derive(Debug)]
#[non_exhaustive]
pub enum StateStatus {
    /// Nothing has been committed: the directory or its `config.json` does
    /// not exist. [`init`] and [`join`] do not need `force` here.
    Uninitialized,
    /// A node can start as far as the stored state decides it. The
    /// directory is one that [`Node::start`](crate::Node::start) and every
    /// write accept (on Unix a real directory, not a link to one, owned by
    /// this user), and the state in it passes the checks `meshmsg doctor`
    /// makes, which are the ones `Node::start` makes of the identity,
    /// topic, invite and alias. What only starting shows is not covered:
    /// whether the state lock can be taken, which is to say whether a node
    /// is already running, and whether the attachment store opens.
    Ready(StateSummary),
    /// Something is there that [`inspect`] could not find ready. `reason`
    /// says, coarsely, what kind of trouble it is, and `error` what exactly.
    ///
    /// Replacing the state, which [`init`] and [`join`] do with `force`,
    /// is not a repair: it abandons the node's identity for good, and for
    /// most of what ends up here it is the wrong thing to do or does not
    /// even work. An application should never replace `Broken` state
    /// without its user having decided to, knowing that.
    #[non_exhaustive]
    Broken {
        /// What kind of trouble it is.
        reason: BrokenReason,
        /// The failed check, with the text `meshmsg doctor` prints for it
        /// where `doctor` makes the same check.
        error: anyhow::Error,
    },
}

/// What kind of trouble [`StateStatus::Broken`] state is in, as far as
/// [`inspect`] can tell: enough to choose what to tell the user, not a
/// diagnosis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BrokenReason {
    /// The state has a schema or format version this meshmsg does not
    /// know: it was written by a newer one, which shares the directory or
    /// ran on it before. The state is presumably sound and a newer version
    /// of the application will read it. Replacing it destroys an identity
    /// that is in use.
    UnsupportedVersion,
    /// The state could not be read: an I/O or permission error, or a path
    /// meshmsg refuses to use, such as a state directory that is a link,
    /// a file, or another user's. This says nothing about the state, which
    /// may be intact. The cause may pass by itself or need fixing outside
    /// the application; replacing the state would mostly fail the same
    /// way.
    Inaccessible,
    /// The state was read and is not sound: a file is truncated, corrupt
    /// or missing, or the files do not belong together. Another process's
    /// [`init`] or [`join`] also looks like this for the moment between
    /// its commit of config.json and its commit of alias.json: a first one
    /// as a missing alias.json, a forced one as an alias.json that belongs
    /// to the identity it is replacing. So inspect again before concluding
    /// anything. Everything [`inspect`] cannot attribute to another reason
    /// is here too, which may include state from a newer meshmsg that
    /// changed without a version saying so.
    Invalid,
}

impl BrokenReason {
    /// The reason for a failed check of state that was found.
    fn of(error: &anyhow::Error) -> Self {
        match error
            .downcast_ref::<PersistentError>()
            .map(PersistentError::kind)
        {
            Some(PersistentErrorKind::UnsupportedVersion) => Self::UnsupportedVersion,
            Some(PersistentErrorKind::Io) => Self::Inaccessible,
            _ => Self::Invalid,
        }
    }
}

/// The situations a setup operation can end in that an application is
/// expected to handle, as opposed to report. See [`SetupError::kind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SetupErrorKind {
    /// [`init`] or [`join`] found committed state and `force` was not set.
    /// Nothing was changed. Setting `force` replaces that state and
    /// abandons its identity, whether the state is sound or
    /// [`StateStatus::Broken`]; see there before offering it.
    AlreadyInitialized,
    /// The state lock is held, so the state cannot be changed. Its holder
    /// is a running node, in this process or a `meshmsg daemon`, or, for
    /// the moment it takes, another setup call or `meshmsg` command that
    /// is changing the state. Nothing was changed. If a node is running on
    /// the directory, stop it first; otherwise retrying is enough.
    StateInUse,
    /// The directory holds no state: [`init`] or [`join`] has to run first.
    /// Every function that reads or changes existing state reports this.
    /// Those that change state take the state lock before they look, and
    /// may have created the directory for it. A path that cannot be a
    /// state directory at all, which [`inspect`] reports as
    /// [`StateStatus::Broken`], is not this but [`SetupErrorKind::Other`].
    NotInitialized,
    /// The token given to [`join`] is not an invite this version can read.
    /// Nothing was changed.
    InvalidInvite,
    /// [`join`] was asked to advertise this node, but the invite already
    /// lists as many bootstrap peers as an invite can hold. Nothing was
    /// changed; joining without `advertise_self` works.
    InviteFull,
    /// [`join`] was asked to replace committed state with an invite that
    /// lists no bootstrap peer but this node's current identity, as the
    /// node's own invite does when it is the topic's only bootstrap peer.
    /// Joining would replace that identity with a new one and leave the
    /// node no peer to connect to. Nothing was changed. The node does not
    /// need to join its own topic again: starting it is enough, as long as
    /// its identity's secret key file is intact, which the error's text
    /// says.
    OwnInvite,
    /// The alias given to [`set_alias`] is not a valid alias: 1 to 63 ASCII
    /// letters, digits and hyphens, starting and ending with a letter or
    /// digit. Nothing was changed.
    InvalidAlias,
    /// The OS hostname could not be read or is not a valid alias, so it
    /// cannot be captured as the default alias. Nothing was changed;
    /// [`init`] and [`join`] work with `hostname_alias` off, and
    /// [`set_alias`] can then name the node.
    HostnameUnusable,
    /// Any other failure, such as an I/O error or corrupt state. Only the
    /// error's text says what went wrong.
    Other,
}

/// Why a setup operation failed.
///
/// [`kind`](Self::kind) tells the expected situations apart. The error
/// itself displays as the underlying failure and has that failure's
/// sources, so it converts into an `anyhow::Error` with `?`, and formatted
/// with `{:#}`, before or after that conversion, it is the text the
/// `meshmsg` command prints after `error: `.
#[derive(Debug)]
pub struct SetupError {
    kind: SetupErrorKind,
    error: anyhow::Error,
}

impl SetupError {
    fn new(kind: SetupErrorKind, error: anyhow::Error) -> Self {
        Self { kind, error }
    }

    /// An error from loading or committing state.
    fn from_state(error: anyhow::Error) -> Self {
        let kind = if error.is::<StateAlreadyExists>() {
            SetupErrorKind::AlreadyInitialized
        } else if error.is::<OwnInvite>() {
            SetupErrorKind::OwnInvite
        } else if error.is::<StateInUse>() {
            SetupErrorKind::StateInUse
        } else if is_not_initialized(&error) {
            SetupErrorKind::NotInitialized
        } else {
            SetupErrorKind::Other
        };
        Self::new(kind, error)
    }

    /// An error from reading the state in `dir` without the state lock.
    ///
    /// A write never looks for state under a path it does not accept as
    /// the state directory. A read does, and finds no config.json under a
    /// path that is a file or a link leading nowhere. That is a path
    /// [`inspect`] calls broken, not a directory waiting for [`init`].
    fn from_read(dir: &Path, error: anyhow::Error) -> Self {
        let mut error = Self::from_state(error);
        if error.kind == SetupErrorKind::NotInitialized && state_dir_exists(dir).is_err() {
            error.kind = SetupErrorKind::Other;
        }
        error
    }

    /// Which situation this is.
    pub fn kind(&self) -> SetupErrorKind {
        self.kind
    }
}

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // With the caller's flags: the head alone for `{}`, which is what
        // anyhow asks of an error it wraps, and the whole chain for `{:#}`.
        fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for SetupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.error.source()
    }
}

/// Creates a fresh topic and a new identity in `options.state_dir`, as
/// `meshmsg init` does, and returns what it committed.
///
/// The state has no invite yet: the first node to come online on it writes
/// one. Fails with [`SetupErrorKind::AlreadyInitialized`],
/// [`SetupErrorKind::StateInUse`] or [`SetupErrorKind::HostnameUnusable`]
/// in the situations those describe.
pub fn init(options: InitOptions) -> Result<StateSummary, SetupError> {
    let InitOptions {
        state_dir,
        force,
        hostname_alias,
    } = options;
    let mut alias = default_alias(hostname_alias)?;
    let state = State::new_topic();
    let identity = state
        .save_new_with_alias(&state_dir, force, &mut alias)
        .map_err(SetupError::from_state)?;
    Ok(StateSummary::new(identity, &state, None, &alias))
}

/// Stores the topic and bootstrap peers of `options.token` with a new
/// identity in `options.state_dir`, as `meshmsg join` does, and returns
/// what it committed.
///
/// Nothing is contacted: whether the bootstrap peers are reachable shows
/// when a node starts. Fails with [`SetupErrorKind::InvalidInvite`],
/// [`SetupErrorKind::InviteFull`], [`SetupErrorKind::AlreadyInitialized`],
/// [`SetupErrorKind::OwnInvite`], [`SetupErrorKind::StateInUse`] or
/// [`SetupErrorKind::HostnameUnusable`] in the situations those describe.
pub fn join(options: JoinOptions) -> Result<StateSummary, SetupError> {
    let JoinOptions {
        state_dir,
        token,
        advertise_self,
        force,
        hostname_alias,
    } = options;
    let invite: Invite = token
        .parse()
        .map_err(|error| SetupError::new(SetupErrorKind::InvalidInvite, error))?;
    let mut alias = default_alias(hostname_alias)?;
    // A newly generated identity cannot already be in this invite. Check
    // before the commit creates an identity generation or replaces state.
    if advertise_self {
        invite
            .ensure_room_for_new_bootstrap_peer()
            .map_err(|error| SetupError::new(SetupErrorKind::InviteFull, error))?;
    }
    let state = State::from_invite(token, &invite, advertise_self);
    // Replacing the identity is what `force` asks for, so only that
    // identity is judged, under the state lock and before anything is written.
    let identity = state
        .save_replacing_with_alias(&state_dir, force, &mut alias, |replaced| {
            let ReplacedIdentity {
                public_key,
                key_usable,
            } = replaced;
            if invite
                .bootstrap_peers
                .iter()
                .all(|peer| peer.id == public_key)
            {
                return Err(OwnInvite { key_usable }.into());
            }
            Ok(())
        })
        .map_err(SetupError::from_state)?;
    Ok(StateSummary::new(identity, &state, Some(&invite), &alias))
}

/// The invite given to a forced [`join`] lists only the identity it would
/// replace.
#[derive(Debug)]
struct OwnInvite {
    /// Whether that identity's secret key file is there and matches, so that
    /// the node can simply be started.
    key_usable: bool,
}

impl fmt::Display for OwnInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the invite only lists this node's own current identity as a bootstrap peer; \
             joining would replace that identity and leave no peer to connect to. \
             Nothing was changed: "
        )?;
        if self.key_usable {
            write!(
                f,
                "run `meshmsg daemon` instead, as an existing node does not need to \
                 re-join its own topic"
            )
        } else {
            write!(
                f,
                "that identity's secret key file is missing or does not match config.json \
                 (`meshmsg doctor` says which), so restore it from a backup to start this \
                 node again, or join with an invite that lists another peer"
            )
        }
    }
}

impl std::error::Error for OwnInvite {}

/// Captures the alias selection for new state before anything is replaced.
fn default_alias(hostname_alias: bool) -> Result<AliasConfig, SetupError> {
    AliasConfig::prepare(hostname_alias)
        .map_err(|error| SetupError::new(SetupErrorKind::HostnameUnusable, error))
}

/// Reads the invite stored in `state_dir`, as `meshmsg invite` does.
///
/// `Ok(None)` means the state is sound but has no invite yet: it was
/// created by [`init`] and no node has come online on it. Starting a node
/// writes the invite. State created by [`join`] always has one. A directory
/// without state is the error [`SetupErrorKind::NotInitialized`].
///
/// This takes no lock and can be called while a node runs.
pub fn invite(state_dir: impl AsRef<Path>) -> Result<Option<StoredInvite>, SetupError> {
    let dir = state_dir.as_ref();
    let (state, secret) =
        State::load_for_doctor(dir).map_err(|error| SetupError::from_read(dir, error))?;
    let invite = state.validate().map_err(SetupError::from_state)?;
    let Some((token, invite)) = state.invite.zip(invite) else {
        return Ok(None);
    };
    let (_, bootstrap_peer_count, self_advertised) =
        configured_details(Some(&invite), secret.public());
    Ok(Some(StoredInvite {
        token,
        advertises_self: state.advertise_self,
        bootstrap_peer_count,
        self_advertised,
    }))
}

/// Reads the alias selection of `state_dir`, as `meshmsg alias show` does.
/// Fails with [`SetupErrorKind::NotInitialized`] if there is no state.
///
/// This takes no lock and can be called while a node runs.
pub fn alias(state_dir: impl AsRef<Path>) -> Result<AliasSettings, SetupError> {
    let dir = state_dir.as_ref();
    load_summary(dir)
        .map(|summary| summary.alias)
        .map_err(|error| SetupError::from_read(dir, error))
}

/// Makes `alias`, lowercased, the alias the node advertises, and enables
/// advertising it, as `meshmsg alias set` does.
///
/// Fails with [`SetupErrorKind::InvalidAlias`],
/// [`SetupErrorKind::StateInUse`] or [`SetupErrorKind::NotInitialized`] in
/// the situations those describe.
pub fn set_alias(state_dir: impl AsRef<Path>, alias: &str) -> Result<AliasSettings, SetupError> {
    let alias = ValidAlias::parse(alias)
        .map_err(|error| SetupError::new(SetupErrorKind::InvalidAlias, error))?;
    changed_alias(AliasConfig::set(state_dir.as_ref(), alias))
}

/// Removes the custom alias and stops the node advertising any alias, as
/// `meshmsg alias clear` does. Peers can still address the node by its peer
/// ID.
///
/// Fails with [`SetupErrorKind::StateInUse`] or
/// [`SetupErrorKind::NotInitialized`] in the situations those describe.
pub fn clear_alias(state_dir: impl AsRef<Path>) -> Result<AliasSettings, SetupError> {
    changed_alias(AliasConfig::clear(state_dir.as_ref()))
}

/// Captures the current short OS hostname, removes the custom alias and
/// advertises the hostname, as `meshmsg alias reset-hostname` does.
///
/// Fails with [`SetupErrorKind::HostnameUnusable`],
/// [`SetupErrorKind::StateInUse`] or [`SetupErrorKind::NotInitialized`] in
/// the situations those describe.
pub fn reset_alias_to_hostname(state_dir: impl AsRef<Path>) -> Result<AliasSettings, SetupError> {
    let hostname = ValidAlias::from_hostname()
        .map_err(|error| SetupError::new(SetupErrorKind::HostnameUnusable, error))?;
    changed_alias(AliasConfig::reset_hostname(state_dir.as_ref(), hostname))
}

fn changed_alias(changed: anyhow::Result<AliasConfig>) -> Result<AliasSettings, SetupError> {
    changed
        .map(|config| AliasSettings::of(&config))
        .map_err(SetupError::from_state)
}

/// Reports whether `state_dir` still needs [`init`] or [`join`], is ready
/// for [`Node::start`](crate::Node::start), or holds state that is broken.
///
/// This only reads: it creates nothing, takes no lock, and can be called
/// while a node runs. It is `meshmsg doctor` preceded by the conditions
/// that writes put on the directory, which `doctor`, reading through a
/// link to a state directory, does not apply.
pub fn inspect(state_dir: impl AsRef<Path>) -> StateStatus {
    let dir = state_dir.as_ref();
    // What every write and `Node::start` require of the directory itself.
    match state_dir_exists(dir) {
        Ok(true) => {}
        Ok(false) => return StateStatus::Uninitialized,
        Err(error) => {
            return StateStatus::Broken {
                reason: BrokenReason::Inaccessible,
                error,
            }
        }
    }
    let checked = State::load(dir).and_then(|state| summarize(dir, state));
    match checked {
        Ok(summary) => StateStatus::Ready(summary),
        // Only a genuinely absent directory entry reads as missing: a
        // dangling link does not.
        Err(error) if is_not_initialized(&error) => StateStatus::Uninitialized,
        Err(error) => StateStatus::Broken {
            reason: BrokenReason::of(&error),
            error,
        },
    }
}

/// The checks of `meshmsg doctor`, and the facts it reports.
pub(crate) fn load_summary(dir: &Path) -> anyhow::Result<StateSummary> {
    summarize(dir, State::load(dir)?)
}

fn summarize(dir: &Path, state: State) -> anyhow::Result<StateSummary> {
    let secret = state.load_identity(dir)?;
    let invite = state.validate_for_identity(secret.public())?;
    let alias = AliasConfig::load_for_identity(dir, secret.public())?;
    Ok(StateSummary::new(
        secret.public(),
        &state,
        invite.as_ref(),
        &alias,
    ))
}

#[cfg(test)]
mod tests {
    //! These prepare state directories the way an embedding application
    //! does, with this module's public functions, and run nodes on them
    //! through [`Node`]'s public API. The only other things they reach for
    //! are fixtures: `start_offline`, which lets a node start without
    //! internet access, `with_hostname`, which stands in for the machine's
    //! hostname, an invite that is full, and files damaged on disk.

    use super::*;
    use crate::{
        alias::with_hostname,
        node::start_offline,
        protocol::{Event, Request, Response, Status},
        Node, NodeOptions,
    };
    use std::{fs, time::Duration};

    const DEADLINE: Duration = Duration::from_secs(30);

    /// A state directory path that does not exist yet.
    fn unused_dir() -> PathBuf {
        std::env::temp_dir().join(format!("meshmsg-setup-test-{}", rand::random::<u64>()))
    }

    /// `init` options that do not depend on this machine's hostname.
    fn init_options(dir: &Path) -> InitOptions {
        let mut options = InitOptions::new(dir);
        options.hostname_alias = false;
        options
    }

    /// `join` options that do not depend on this machine's hostname.
    fn join_options(dir: &Path, token: &str) -> JoinOptions {
        let mut options = JoinOptions::new(dir, token);
        options.hostname_alias = false;
        options
    }

    fn ready(dir: &Path) -> StateSummary {
        match inspect(dir) {
            StateStatus::Ready(summary) => summary,
            other => panic!("expected ready state, got {other:?}"),
        }
    }

    /// Why `dir` is broken: the reason and the failed check's full text.
    fn broken(dir: &Path) -> (BrokenReason, String) {
        match inspect(dir) {
            StateStatus::Broken { reason, error } => (reason, format!("{error:#}")),
            other => panic!("expected broken state, got {other:?}"),
        }
    }

    async fn status(node: &Node) -> Status {
        match node.request(Request::Status).await.unwrap() {
            Response::Status(status) => status,
            other => panic!("expected a status response, got {other:?}"),
        }
    }

    async fn stop(node: Node) {
        tokio::time::timeout(DEADLINE, node.stop())
            .await
            .expect("the node stops within the deadline")
            .unwrap();
    }

    /// An invite that lists as many bootstrap peers as an invite can hold.
    fn full_invite_token() -> String {
        Invite {
            topic: iroh_gossip::TopicId::from_bytes([9; 32]),
            bootstrap_peers: (0..crate::invite::MAX_BOOTSTRAP_PEERS)
                .map(|_| iroh::EndpointAddr::new(iroh::SecretKey::generate().public()))
                .collect(),
        }
        .to_string()
    }

    #[tokio::test]
    async fn a_node_starts_on_initialized_state_as_the_peer_and_topic_setup_reported() {
        let dir = unused_dir();
        assert!(matches!(inspect(&dir), StateStatus::Uninitialized));
        assert!(!dir.exists(), "inspecting creates nothing");

        let created = init(init_options(&dir)).unwrap();
        assert!(created.advertises_self);
        assert!(!created.has_invite && !created.self_advertised);
        assert_eq!(created.bootstrap_peer_count, 0);
        assert_eq!(ready(&dir), created);
        // No node has come online yet, so there is no invite to hand out.
        assert_eq!(invite(&dir).unwrap(), None);

        // What an Android application does: nothing was captured from the
        // OS, and the application names the node itself.
        assert_eq!(
            (created.alias.enabled, created.alias.hostname.as_deref()),
            (false, None)
        );
        assert_eq!(created.alias.effective(), None);
        let named = set_alias(&dir, "My-Phone").unwrap();
        assert!(named.enabled);
        assert_eq!(named.custom.as_deref(), Some("my-phone"));
        assert_eq!(
            (named.hostname.as_deref(), named.effective()),
            (None, Some("my-phone"))
        );
        assert_eq!(alias(&dir).unwrap(), named);

        let node = start_offline(NodeOptions::new(&dir)).await.unwrap();
        let running = status(&node).await;
        assert_eq!((running.peer, running.topic), (created.peer, created.topic));
        assert_eq!(
            running.alias.as_ref().map(|alias| alias.as_str()),
            Some("my-phone")
        );
        let mut subscription = node.subscribe().await.unwrap();
        match tokio::time::timeout(DEADLINE, subscription.next())
            .await
            .unwrap()
        {
            Some(Event::Connected(connected)) => assert_eq!(connected.peer, created.peer),
            other => panic!("expected connected first, got {other:?}"),
        }

        // Starting wrote the invite, and it lists this node. Reading the
        // state needs no lock, so it works beside the running node.
        let stored = invite(&dir)
            .unwrap()
            .expect("a started node stored its invite");
        assert!(stored.advertises_self && stored.self_advertised);
        assert_eq!(stored.bootstrap_peer_count, 1);
        let found = ready(&dir);
        assert_eq!((found.peer, found.topic), (created.peer, created.topic));
        assert!(found.has_invite && found.self_advertised);
        assert_eq!((found.bootstrap_peer_count, &found.alias), (1, &named));
        assert_eq!(alias(&dir).unwrap(), named);

        // Changing the state needs the lock the node holds: every change
        // is refused, and none takes place.
        let mut replace = init_options(&dir);
        replace.force = true;
        let mut rejoin = join_options(&dir, &stored.token);
        rejoin.force = true;
        for refused in [
            set_alias(&dir, "renamed").unwrap_err(),
            clear_alias(&dir).unwrap_err(),
            init(init_options(&dir)).unwrap_err(),
            init(replace).unwrap_err(),
            join(rejoin).unwrap_err(),
        ] {
            assert_eq!(refused.kind(), SetupErrorKind::StateInUse, "{refused:#}");
        }
        assert_eq!(ready(&dir), found);
        stop(node).await;

        // A stopped node's alias can change, and its next start uses it.
        let cleared = clear_alias(&dir).unwrap();
        assert_eq!((cleared.enabled, cleared.effective()), (false, None));
        let node = start_offline(NodeOptions::new(&dir)).await.unwrap();
        let running = status(&node).await;
        assert_eq!((running.peer, running.topic), (created.peer, created.topic));
        assert_eq!((&running.alias, running.alias_enabled), (&None, false));
        stop(node).await;
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_second_directory_joins_the_topic_from_the_first_ones_invite() {
        let first = unused_dir();
        let created = init(init_options(&first)).unwrap();
        let node = start_offline(NodeOptions::new(&first)).await.unwrap();
        let token = invite(&first)
            .unwrap()
            .expect("a started node stored its invite")
            .token;

        let second = unused_dir();
        let joined = join(join_options(&second, &token)).unwrap();
        assert_eq!(joined.topic, created.topic);
        assert_ne!(joined.peer, created.peer);
        assert!(joined.has_invite);
        assert!(!joined.advertises_self && !joined.self_advertised);
        assert_eq!(joined.bootstrap_peer_count, 1);
        assert_eq!(ready(&second), joined);
        // The token is kept as it was issued, ready to be handed on.
        let stored = invite(&second).unwrap().unwrap();
        assert_eq!(stored.token, token);
        assert!(!stored.advertises_self && !stored.self_advertised);
        assert_eq!(stored.bootstrap_peer_count, 1);

        // Joining again keeps the identity unless replacing is asked for.
        let again = join(join_options(&second, &token)).unwrap_err();
        assert_eq!(again.kind(), SetupErrorKind::AlreadyInitialized);
        assert_eq!(ready(&second), joined);
        let mut options = join_options(&second, &token);
        options.force = true;
        options.advertise_self = true;
        let rejoined = join(options).unwrap();
        assert_eq!(rejoined.topic, created.topic);
        assert_ne!(rejoined.peer, joined.peer);
        assert!(rejoined.advertises_self && !rejoined.self_advertised);
        assert_eq!(ready(&second), rejoined);

        stop(node).await;
        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
    }

    /// The files of `dir` that hold its identity, topic and alias, by name.
    fn state_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| {
                name == "config.json"
                    || name == "alias.json"
                    || (name.starts_with(".secret-") && name.ends_with(".key"))
            })
            .map(|name| {
                let contents = fs::read(dir.join(&name)).unwrap();
                (name, contents)
            })
            .collect();
        files.sort();
        files
    }

    #[tokio::test]
    async fn joining_with_the_nodes_own_invite_is_refused_before_anything_is_replaced() {
        let dir = unused_dir();
        init(init_options(&dir)).unwrap();
        let node = start_offline(NodeOptions::new(&dir)).await.unwrap();
        let own = invite(&dir)
            .unwrap()
            .expect("a started node stored its invite");
        stop(node).await;
        assert!(own.self_advertised && own.bootstrap_peer_count == 1);
        let found = ready(&dir);
        let files = state_files(&dir);
        assert_eq!(files.len(), 3, "{files:?}");
        let entries = fs::read_dir(&dir).unwrap().count();

        for advertise_self in [false, true] {
            let mut rejoin = join_options(&dir, &own.token);
            rejoin.force = true;
            rejoin.advertise_self = advertise_self;
            let refused = join(rejoin).unwrap_err();
            assert_eq!(refused.kind(), SetupErrorKind::OwnInvite, "{refused:#}");
            let text = format!("{:#}", anyhow::Error::new(refused));
            for said in [
                "only lists this node's own current identity",
                "replace that identity and leave no peer to connect to",
                "run `meshmsg daemon`",
            ] {
                assert!(text.contains(said), "{text}");
            }
            assert_eq!(state_files(&dir), files);
            // Nothing else appeared either, such as a new identity generation.
            assert_eq!(fs::read_dir(&dir).unwrap().count(), entries);
            assert_eq!(ready(&dir), found);
        }
        // With its key file gone the node cannot simply be started, and the
        // refusal says what to do instead.
        let (key_name, key) = files
            .iter()
            .find(|(name, _)| name.ends_with(".key"))
            .cloned()
            .unwrap();
        fs::remove_file(dir.join(&key_name)).unwrap();
        let mut rejoin = join_options(&dir, &own.token);
        rejoin.force = true;
        let refused = join(rejoin).unwrap_err();
        assert_eq!(refused.kind(), SetupErrorKind::OwnInvite, "{refused:#}");
        let text = format!("{refused:#}");
        assert!(
            text.contains("secret key file is missing or does not match")
                && text.contains("restore it from a backup")
                && !text.contains("run `meshmsg daemon`"),
            "{text}"
        );
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), entries - 1, "{names:?}");
        fs::write(dir.join(&key_name), key).unwrap();
        assert_eq!(state_files(&dir), files);

        // Without `force` the refusal is the one it has always been.
        // (It has always left the identity generation it made behind.)
        let unforced = join(join_options(&dir, &own.token)).unwrap_err();
        assert_eq!(unforced.kind(), SetupErrorKind::AlreadyInitialized);

        // The node starts again as it was.
        let node = start_offline(NodeOptions::new(&dir)).await.unwrap();
        assert_eq!(status(&node).await.peer, found.peer);
        stop(node).await;

        // An invite that lists another peer beside this node leaves that
        // peer to dial, and a directory without this identity has nothing
        // to protect: both join as before.
        let mut shared: Invite = own.token.parse().unwrap();
        shared.bootstrap_peers.push(iroh::EndpointAddr::new(
            iroh::SecretKey::generate().public(),
        ));
        let mut options = join_options(&dir, &shared.to_string());
        options.force = true;
        let replaced = join(options).unwrap();
        assert_ne!(replaced.peer, found.peer);
        assert_eq!(replaced.bootstrap_peer_count, 2);
        let fresh = unused_dir();
        let joined = join(join_options(&fresh, &own.token)).unwrap();
        assert_eq!(
            (joined.topic, joined.bootstrap_peer_count),
            (found.topic, 1)
        );
        fs::remove_dir_all(dir).unwrap();
        fs::remove_dir_all(fresh).unwrap();
    }

    #[test]
    fn existing_state_is_kept_unless_replacing_it_is_asked_for() {
        let dir = unused_dir();
        let created = init(init_options(&dir)).unwrap();
        let config = fs::read(dir.join("config.json")).unwrap();
        let token = full_invite_token();

        let initialized_twice = init(init_options(&dir)).unwrap_err();
        let joined_over = join(join_options(&dir, &token)).unwrap_err();
        for refused in [initialized_twice, joined_over] {
            assert_eq!(refused.kind(), SetupErrorKind::AlreadyInitialized);
            assert_eq!(
                format!("{:#}", anyhow::Error::new(refused)),
                "state already exists (use --force to replace it)"
            );
        }
        assert_eq!(fs::read(dir.join("config.json")).unwrap(), config);
        assert_eq!(ready(&dir), created);

        let mut options = init_options(&dir);
        options.force = true;
        let replaced = init(options).unwrap();
        assert_ne!(replaced.peer, created.peer);
        assert_ne!(replaced.topic, created.topic);
        assert_eq!(ready(&dir), replaced);

        let mut options = join_options(&dir, &token);
        options.force = true;
        let joined = join(options).unwrap();
        assert_ne!(joined.peer, replaced.peer);
        assert!(joined.has_invite && !joined.advertises_self);
        assert_eq!(
            joined.bootstrap_peer_count,
            crate::invite::MAX_BOOTSTRAP_PEERS
        );
        assert_eq!(ready(&dir), joined);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_unusable_invite_is_rejected_before_any_state_is_touched() {
        let dir = unused_dir();
        for token in ["", "not an invite", "aaaa"] {
            let malformed = join(join_options(&dir, token)).unwrap_err();
            assert_eq!(malformed.kind(), SetupErrorKind::InvalidInvite, "{token:?}");
        }
        // An invite with no bootstrap peer at all names no one to dial.
        let empty = Invite {
            topic: iroh_gossip::TopicId::from_bytes([9; 32]),
            bootstrap_peers: Vec::new(),
        }
        .to_string();
        let unusable = join(join_options(&dir, &empty)).unwrap_err();
        assert_eq!(unusable.kind(), SetupErrorKind::InvalidInvite);
        assert_eq!(
            format!("{unusable:#}"),
            "invite contains no bootstrap peers"
        );
        // A full invite is a sound invite that cannot take one more peer.
        let token = full_invite_token();
        let mut advertising = join_options(&dir, &token);
        advertising.advertise_self = true;
        let full = join(advertising.clone()).unwrap_err();
        assert_eq!(full.kind(), SetupErrorKind::InviteFull, "{full:#}");
        assert!(!dir.exists());

        // Nor does either failure replace state when replacing was asked for.
        let created = init(init_options(&dir)).unwrap();
        let config = fs::read(dir.join("config.json")).unwrap();
        let files = fs::read_dir(&dir).unwrap().count();
        let mut malformed = join_options(&dir, "not an invite");
        malformed.force = true;
        advertising.force = true;
        assert_eq!(
            join(malformed).unwrap_err().kind(),
            SetupErrorKind::InvalidInvite
        );
        assert_eq!(
            join(advertising).unwrap_err().kind(),
            SetupErrorKind::InviteFull
        );
        assert_eq!(fs::read(dir.join("config.json")).unwrap(), config);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), files);
        assert_eq!(ready(&dir), created);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn alias_changes_are_persistent_and_reject_invalid_names() {
        let dir = unused_dir();
        init(init_options(&dir)).unwrap();

        let set = set_alias(&dir, "Node-1").unwrap();
        assert_eq!((set.enabled, set.effective()), (true, Some("node-1")));
        assert_eq!(alias(&dir).unwrap(), set);
        for invalid in [
            "",
            "-node",
            "node-",
            "node_1",
            "node.local",
            "é",
            &"a".repeat(64),
        ] {
            let refused = set_alias(&dir, invalid).unwrap_err();
            assert_eq!(refused.kind(), SetupErrorKind::InvalidAlias, "{invalid:?}");
        }
        assert_eq!(alias(&dir).unwrap(), set);
        assert_eq!(ready(&dir).alias, set);

        let cleared = clear_alias(&dir).unwrap();
        assert_eq!((cleared.enabled, cleared.custom.as_deref()), (false, None));
        assert_eq!(cleared.effective(), None);
        assert_eq!(alias(&dir).unwrap(), cleared);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reading_or_changing_state_that_was_never_created_is_told_apart() {
        let dir = unused_dir();
        let not_initialized = |kind: SetupErrorKind| {
            assert_eq!(kind, SetupErrorKind::NotInitialized);
        };
        // Whether the directory is absent, empty, or was created for the lock.
        for _ in 0..2 {
            not_initialized(invite(&dir).unwrap_err().kind());
            not_initialized(alias(&dir).unwrap_err().kind());
            assert!(matches!(inspect(&dir), StateStatus::Uninitialized));
            not_initialized(set_alias(&dir, "node-1").unwrap_err().kind());
            not_initialized(clear_alias(&dir).unwrap_err().kind());
            let reset = with_hostname("test-host", || reset_alias_to_hostname(&dir));
            not_initialized(reset.unwrap_err().kind());
        }
        // The text is the one the command line has always printed.
        let missing = anyhow::Error::new(alias(&dir).unwrap_err());
        assert!(
            format!("{missing:#}").starts_with("config.json is missing: "),
            "{missing:#}"
        );

        // State that lost a part is not state that was never created.
        init(init_options(&dir)).unwrap();
        fs::remove_file(dir.join("alias.json")).unwrap();
        assert_eq!(alias(&dir).unwrap_err().kind(), SetupErrorKind::Other);
        assert_eq!(clear_alias(&dir).unwrap_err().kind(), SetupErrorKind::Other);
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|extension| extension == "key") {
                fs::remove_file(path).unwrap();
            }
        }
        assert_eq!(invite(&dir).unwrap_err().kind(), SetupErrorKind::Other);
        assert_eq!(clear_alias(&dir).unwrap_err().kind(), SetupErrorKind::Other);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_default_alias_is_the_short_hostname_captured_at_the_time() {
        with_hostname("Test-Host.example.org", || {
            let dir = unused_dir();
            let created = init(InitOptions::new(&dir)).unwrap();
            assert!(created.alias.enabled);
            assert_eq!(created.alias.hostname.as_deref(), Some("test-host"));
            assert_eq!(created.alias.custom, None);
            assert_eq!(created.alias.effective(), Some("test-host"));
            assert_eq!(alias(&dir).unwrap(), created.alias);

            let second = unused_dir();
            let joined = join(JoinOptions::new(&second, full_invite_token())).unwrap();
            assert_eq!(joined.alias, created.alias);
            assert_eq!(alias(&second).unwrap(), created.alias);

            // A custom alias and clearing both keep what was captured.
            let custom = set_alias(&dir, "custom").unwrap();
            assert_eq!(custom.hostname.as_deref(), Some("test-host"));
            assert_eq!(custom.effective(), Some("custom"));
            let cleared = clear_alias(&dir).unwrap();
            assert_eq!(cleared.hostname.as_deref(), Some("test-host"));
            assert_eq!((cleared.enabled, cleared.effective()), (false, None));
            // Resetting reads the hostname again.
            let reset = with_hostname("renamed", || reset_alias_to_hostname(&dir).unwrap());
            assert!(reset.enabled);
            assert_eq!(reset.hostname.as_deref(), Some("renamed"));
            assert_eq!(
                (reset.custom.as_deref(), reset.effective()),
                (None, Some("renamed"))
            );
            assert_eq!(alias(&dir).unwrap(), reset);
            // That name was only for that call.
            let again = reset_alias_to_hostname(&dir).unwrap();
            assert_eq!(again.hostname.as_deref(), Some("test-host"));
            fs::remove_dir_all(dir).unwrap();
            fs::remove_dir_all(second).unwrap();
        });
    }

    /// What an Android application does. The hostname is not read at all:
    /// one that would be refused changes nothing.
    #[test]
    fn state_is_created_without_a_hostname_alias_when_none_is_asked_for() {
        for hostname in ["test-host", "not_a_valid_alias"] {
            with_hostname(hostname, || {
                let dir = unused_dir();
                let created = init(init_options(&dir)).unwrap();
                let second = unused_dir();
                let joined = join(join_options(&second, &full_invite_token())).unwrap();
                for (dir, alias_settings) in [(&dir, created.alias), (&second, joined.alias)] {
                    assert!(!alias_settings.enabled);
                    assert_eq!(
                        (&alias_settings.hostname, &alias_settings.custom),
                        (&None, &None)
                    );
                    assert_eq!(alias_settings.effective(), None);
                    assert_eq!(alias(dir).unwrap(), alias_settings);
                    assert_eq!(ready(dir).alias, alias_settings);
                    // The application then names the node itself.
                    let named = set_alias(dir, "My-Phone").unwrap();
                    assert_eq!(named.hostname, None);
                    assert_eq!(named.effective(), Some("my-phone"));
                    fs::remove_dir_all(dir).unwrap();
                }
            });
        }
    }

    #[test]
    fn an_unusable_hostname_is_refused_before_anything_is_committed_or_replaced() {
        with_hostname("not_a_valid_alias", || {
            let dir = unused_dir();
            let token = full_invite_token();
            let hostname_unusable = |result: Result<StateSummary, SetupError>| {
                let refused = result.unwrap_err();
                assert_eq!(
                    refused.kind(),
                    SetupErrorKind::HostnameUnusable,
                    "{refused:#}"
                );
            };
            hostname_unusable(init(InitOptions::new(&dir)));
            hostname_unusable(join(JoinOptions::new(&dir, token.as_str())));
            assert!(!dir.exists());
            // The token is judged first, and the hostname before the invite's capacity.
            let malformed = join(JoinOptions::new(&dir, "not an invite")).unwrap_err();
            assert_eq!(malformed.kind(), SetupErrorKind::InvalidInvite);
            let mut advertising = JoinOptions::new(&dir, token.as_str());
            advertising.advertise_self = true;
            hostname_unusable(join(advertising));
            assert!(!dir.exists());

            // Replacing existing state is refused before it is replaced.
            let created = init(init_options(&dir)).unwrap();
            let named = set_alias(&dir, "named").unwrap();
            let config = fs::read(dir.join("config.json")).unwrap();
            let files = fs::read_dir(&dir).unwrap().count();
            let mut replace = InitOptions::new(&dir);
            replace.force = true;
            hostname_unusable(init(replace));
            let mut rejoin = JoinOptions::new(&dir, token.as_str());
            rejoin.force = true;
            hostname_unusable(join(rejoin));
            let reset = reset_alias_to_hostname(&dir).unwrap_err();
            assert_eq!(reset.kind(), SetupErrorKind::HostnameUnusable);
            assert_eq!(fs::read(dir.join("config.json")).unwrap(), config);
            assert_eq!(fs::read_dir(&dir).unwrap().count(), files);
            let kept = ready(&dir);
            assert_eq!((kept.peer, kept.topic), (created.peer, created.topic));
            assert_eq!(kept.alias, named);
            fs::remove_dir_all(dir).unwrap();
        });
    }

    /// `meshmsg invite` prints the token of state that `meshmsg doctor`
    /// rejects for no longer being able to advertise into it, and so does
    /// [`invite`]: the token is still the way into the topic.
    #[test]
    fn the_invite_is_readable_from_state_that_cannot_advertise_into_it() {
        let dir = unused_dir();
        let token = full_invite_token();
        join(join_options(&dir, &token)).unwrap();
        // Fixture: advertising turned on by hand, against a full invite
        // that does not list this node.
        let config = fs::read_to_string(dir.join("config.json")).unwrap();
        assert!(config.contains("\"advertise_self\": false"));
        let config = config.replace("\"advertise_self\": false", "\"advertise_self\": true");
        fs::write(dir.join("config.json"), config).unwrap();

        let (reason, check) = broken(&dir);
        assert_eq!(reason, BrokenReason::Invalid);
        assert!(check.contains("cannot advertise self"), "{check}");
        assert_eq!(alias(&dir).unwrap_err().kind(), SetupErrorKind::Other);
        let stored = invite(&dir)
            .unwrap()
            .expect("the joined state has an invite");
        assert_eq!(stored.token, token);
        assert!(stored.advertises_self && !stored.self_advertised);
        assert_eq!(
            stored.bootstrap_peer_count,
            crate::invite::MAX_BOOTSTRAP_PEERS
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn inspect_tells_missing_state_from_state_no_node_can_start_on() {
        let dir = unused_dir();
        fs::create_dir(&dir).unwrap();
        assert!(matches!(inspect(&dir), StateStatus::Uninitialized));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);

        // The alias selection is part of the state a node needs.
        init(init_options(&dir)).unwrap();
        fs::remove_file(dir.join("alias.json")).unwrap();
        assert!(broken(&dir).1.contains("alias.json is missing"));
        assert!(start_offline(NodeOptions::new(&dir)).await.is_err());

        // Broken state is still state: only an explicit replacement removes it.
        fs::write(dir.join("config.json"), b"{\"schema_version\":1").unwrap();
        assert!(broken(&dir).1.contains("could not parse config.json"));
        assert!(start_offline(NodeOptions::new(&dir)).await.is_err());
        let kept = init(init_options(&dir)).unwrap_err();
        assert_eq!(kept.kind(), SetupErrorKind::AlreadyInitialized);
        let mut options = init_options(&dir);
        options.force = true;
        let replaced = init(options).unwrap();
        assert_eq!(ready(&dir), replaced);

        // A name that is taken is not an absent one, even if it leads nowhere.
        #[cfg(unix)]
        {
            fs::remove_file(dir.join("config.json")).unwrap();
            std::os::unix::fs::symlink(dir.join("nowhere"), dir.join("config.json")).unwrap();
            assert!(broken(&dir).1.contains("could not read config.json"));
            let kept = init(init_options(&dir)).unwrap_err();
            assert_eq!(kept.kind(), SetupErrorKind::AlreadyInitialized);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// `inspect` answers for what can be done with the path it is given, so
    /// it applies the conditions that writes and a starting node put on the
    /// directory itself.
    #[tokio::test]
    async fn a_path_no_write_or_node_accepts_is_not_ready() {
        let real = unused_dir();
        let created = init(init_options(&real)).unwrap();

        // A regular file where the directory should be.
        let file = unused_dir();
        fs::write(&file, b"").unwrap();
        let not_a_directory = (
            BrokenReason::Inaccessible,
            "state path is not a directory".to_owned(),
        );
        assert_eq!(broken(&file), not_a_directory);
        // Nothing can be read under it, but it is not waiting for `init`.
        assert_eq!(alias(&file).unwrap_err().kind(), SetupErrorKind::Other);
        assert_eq!(invite(&file).unwrap_err().kind(), SetupErrorKind::Other);
        assert!(init(init_options(&file)).is_err());
        assert!(start_offline(NodeOptions::new(&file)).await.is_err());
        fs::remove_file(file).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, MetadataExt};
            // A link to sound state: reads go through it, as `meshmsg
            // doctor` does, but no write and no node will use it.
            let link = unused_dir();
            symlink(&real, &link).unwrap();
            assert_eq!(alias(&link).unwrap(), created.alias);
            let written = set_alias(&link, "node-1").unwrap_err();
            assert_eq!(format!("{written:#}"), "state path is not a directory");
            let started = start_offline(NodeOptions::new(&link)).await.unwrap_err();
            assert_eq!(format!("{started:#}"), "state path is not a directory");
            assert_eq!(broken(&link), not_a_directory);
            fs::remove_file(link).unwrap();

            // A link to nothing is an entry, not an absent directory.
            let dangling = unused_dir();
            symlink(unused_dir(), &dangling).unwrap();
            assert_eq!(broken(&dangling), not_a_directory);
            assert_eq!(alias(&dangling).unwrap_err().kind(), SetupErrorKind::Other);
            assert_eq!(invite(&dangling).unwrap_err().kind(), SetupErrorKind::Other);
            assert!(init(init_options(&dangling)).is_err());
            fs::remove_file(dangling).unwrap();

            // Someone else's directory, unless these tests run as its owner.
            if fs::metadata("/").unwrap().uid() != fs::metadata(&real).unwrap().uid() {
                assert_eq!(
                    broken(Path::new("/")),
                    (
                        BrokenReason::Inaccessible,
                        "state directory is not owned by the current user".to_owned()
                    )
                );
            }
        }
        assert_eq!(ready(&real), created);
        fs::remove_dir_all(real).unwrap();
    }

    /// Sound state from `join`, then `damage` done to its files.
    fn damaged(damage: impl FnOnce(&Path)) -> (BrokenReason, String) {
        let dir = unused_dir();
        join(join_options(&dir, &full_invite_token())).unwrap();
        damage(&dir);
        let found = broken(&dir);
        // Whatever is wrong, it is state: nothing replaces it unasked.
        let kept = init(init_options(&dir)).unwrap_err();
        assert_eq!(kept.kind(), SetupErrorKind::AlreadyInitialized);
        assert_eq!(broken(&dir), found);
        fs::remove_dir_all(dir).unwrap();
        found
    }

    /// Replaces the one occurrence of `from` in a state file.
    fn edit(dir: &Path, file: &str, from: &str, to: &str) {
        let path = dir.join(file);
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches(from).count(), 1, "{from:?} in {text}");
        fs::write(path, text.replace(from, to)).unwrap();
    }

    fn stored_token(dir: &Path) -> String {
        invite(dir).unwrap().unwrap().token
    }

    #[test]
    fn broken_state_from_a_newer_version_is_told_from_damaged_state() {
        // Each of the four versions a newer meshmsg could have raised.
        let newer = [
            damaged(|dir| {
                edit(
                    dir,
                    "config.json",
                    "\"schema_version\": 1",
                    "\"schema_version\": 2",
                )
            }),
            damaged(|dir| edit(dir, "config.json", "\"version\": 1", "\"version\": 2")),
            damaged(|dir| edit(dir, "alias.json", "\"version\": 1", "\"version\": 2")),
            damaged(|dir| {
                // The stored invite, with the version byte after its
                // twelve-byte format tag raised.
                let token = stored_token(dir);
                let mut wire = data_encoding::BASE32_NOPAD
                    .decode(token.to_ascii_uppercase().as_bytes())
                    .unwrap();
                wire[12] += 1;
                let newer = data_encoding::BASE32_NOPAD
                    .encode(&wire)
                    .to_ascii_lowercase();
                edit(dir, "config.json", &token, &newer);
            }),
        ];
        let checks = [
            "unsupported config.json schema version 2",
            "unsupported identity binding version 2",
            "unsupported alias configuration schema version 2",
            "invalid invite in state: unsupported invite version 2",
        ];
        for ((reason, check), expected) in newer.into_iter().zip(checks) {
            assert_eq!(
                (reason, check.as_str()),
                (BrokenReason::UnsupportedVersion, expected)
            );
        }

        // Files that are damaged, missing, or do not belong together.
        let invalid = [
            damaged(|dir| fs::write(dir.join("config.json"), b"{\"schema_version\":1").unwrap()),
            damaged(|dir| fs::write(dir.join("alias.json"), b"").unwrap()),
            damaged(|dir| fs::remove_file(dir.join("alias.json")).unwrap()),
            damaged(|dir| {
                let token = stored_token(dir);
                edit(dir, "config.json", &token, "aaaa");
            }),
            damaged(|dir| {
                for entry in fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.extension().is_some_and(|extension| extension == "key") {
                        fs::remove_file(path).unwrap();
                    }
                }
            }),
            // A forced replacement by another process, seen between its
            // commit of config.json and its commit of alias.json.
            damaged(|dir| {
                let alias_before = fs::read(dir.join("alias.json")).unwrap();
                let mut replace = init_options(dir);
                replace.force = true;
                init(replace).unwrap();
                fs::write(dir.join("alias.json"), alias_before).unwrap();
            }),
        ];
        for (reason, check) in &invalid {
            assert_eq!(*reason, BrokenReason::Invalid, "{check}");
        }
        // What the two kinds of commit by another process look like while
        // config.json is committed and alias.json is not yet.
        assert!(invalid[2].1.starts_with("alias.json is missing"));
        assert_eq!(
            invalid[5].1,
            "alias configuration does not match the selected identity"
        );

        // A state file that cannot be read says nothing about the state.
        #[cfg(unix)]
        {
            let (reason, check) = damaged(|dir| {
                let config = dir.join("config.json");
                fs::rename(&config, dir.join("config.json.real")).unwrap();
                std::os::unix::fs::symlink(dir.join("config.json.real"), config).unwrap();
            });
            assert_eq!(reason, BrokenReason::Inaccessible, "{check}");
        }
    }

    /// Where a link to a directory is accepted, one that leads nowhere is
    /// still an entry in the way, not an absent directory.
    #[cfg(windows)]
    #[test]
    fn a_directory_link_that_leads_nowhere_is_broken_not_uninitialized() {
        use std::os::windows::fs::symlink_dir;
        let dangling = unused_dir();
        symlink_dir(unused_dir(), &dangling).unwrap();
        let (reason, check) = broken(&dangling);
        assert_eq!(reason, BrokenReason::Inaccessible, "{check}");
        // The write path agrees: no directory can be created over the link.
        let refused = init(init_options(&dangling)).unwrap_err();
        assert_eq!(refused.kind(), SetupErrorKind::Other, "{refused:#}");
        // And so do the reads: this is not a directory waiting for `init`.
        assert_eq!(alias(&dangling).unwrap_err().kind(), SetupErrorKind::Other);
        assert_eq!(invite(&dangling).unwrap_err().kind(), SetupErrorKind::Other);
        let _ = fs::remove_dir(&dangling);
    }

    #[test]
    fn a_setup_error_prints_like_the_failure_it_classifies() {
        let failure = || anyhow::Error::new(StateInUse).context("commit the new identity");
        let expected = format!("{:#}", failure());
        assert_eq!(
            expected,
            "commit the new identity: state is in use by a running meshmsg daemon"
        );

        // The kind is found under any context, and the text keeps all of it.
        let error = SetupError::from_state(failure());
        assert_eq!(error.kind(), SetupErrorKind::StateInUse);
        assert_eq!(error.to_string(), "commit the new identity");
        assert_eq!(format!("{error:#}"), expected);
        assert_eq!(format!("{:#}", anyhow::Error::new(error)), expected);

        let error = SetupError::from_state(anyhow::Error::new(StateAlreadyExists));
        assert_eq!(error.kind(), SetupErrorKind::AlreadyInitialized);
        let error = SetupError::from_state(anyhow::anyhow!("disk full"));
        assert_eq!(error.kind(), SetupErrorKind::Other);
    }

    #[test]
    fn debug_output_leaves_the_invite_token_out() {
        let token = full_invite_token();
        let options = format!("{:?}", JoinOptions::new("state", token.as_str()));
        assert!(
            options.contains("state_dir") && !options.contains(&token),
            "{options}"
        );
        let stored = StoredInvite {
            token: token.clone(),
            advertises_self: true,
            bootstrap_peer_count: 1,
            self_advertised: true,
        };
        let stored = format!("{stored:?}");
        assert!(
            stored.contains("bootstrap_peer_count") && !stored.contains(&token),
            "{stored}"
        );
    }

    #[test]
    fn results_and_errors_cross_threads_and_convert_into_anyhow() {
        fn value<T: Clone + Send + Sync + 'static>() {}
        fn error<T: std::error::Error + Send + Sync + 'static>() {}
        fn sendable<T: Send + Sync + 'static>() {}
        value::<InitOptions>();
        value::<JoinOptions>();
        value::<StateSummary>();
        value::<AliasSettings>();
        value::<StoredInvite>();
        value::<SetupErrorKind>();
        error::<SetupError>();
        sendable::<StateStatus>();
        // Type-checked only, never run.
        let _ = |dir: &Path| -> anyhow::Result<PeerId> { Ok(init(InitOptions::new(dir))?.peer) };
    }
}
