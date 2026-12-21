use super::{
    api::NodeOptions,
    bootstrap::{start as start_networking, RunningNode},
    commands::DaemonCommand,
    common::{OPERATION_CACHE_CAPACITY, OPERATION_CACHE_TTL},
    operation_cache::OperationCache,
    supervisor::{BackgroundTasks, JoinedTask},
    Subscription,
};

use crate::{
    alias::AliasConfig,
    attachment::{
        protocol::{offer_event as attachment_offer_event, validate_offer_binding},
        runtime::*,
    },
    clock::unix_timestamp_ms,
    config::{State, StateLock},
    direct,
    gossip::EventHandler as GossipEventHandler,
    ids::peer_id,
    invite::Invite,
    ipc::{
        bind_local_endpoint,
        server::{
            subscription_startup_events, LocalClientSession, Server as IpcServer,
            EVENT_CAPACITY as IPC_EVENT_CAPACITY,
        },
        LocalEndpointGuard, LocalListener,
    },
    presence::{self, Directory, PresenceSourceLimiter},
};
use anyhow::{Context, Result};
use futures_util::TryStreamExt;
use iroh_gossip::{Event, TopicId};
use std::{
    future::Future,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{broadcast, mpsc, watch, Semaphore};

const NEIGHBOR_PRESENCE_ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(10);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(45);
const ENDPOINT_ONLINE_TIMEOUT: Duration = Duration::from_secs(30);
/// Re-issue the gossip join after connectivity loss. `join_peers` only queues a
/// connection attempt, so repeating it also covers attempts made while the
/// network interface is still unavailable.
const REJOIN_INTERVAL: Duration = Duration::from_secs(5);
/// Every live peer re-announces presence each `ANNOUNCE_INTERVAL`. If the
/// broadcast topic has neighbors but no presence record has arrived for this
/// long, the separate presence swarm is treated as partitioned from the mesh.
const PRESENCE_STALE_AFTER: Duration = Duration::from_secs(90);
/// Minimum spacing between presence repair joins while the swarm stays silent.
const PRESENCE_REPAIR_INTERVAL: Duration = Duration::from_secs(90);
/// A bootstrap peer whose signed presence has not reached this daemon for
/// this long is treated as cut off from it, and dialed again. Every live peer
/// announces each `ANNOUNCE_INTERVAL` (30 s) to the whole presence swarm: one
/// lost announcement leaves a 60 s gap, and 5 s more allow for delivery.
///
/// A bootstrap peer that restarts comes back with nobody to dial when its own
/// invite lists only itself, and the peers it served stay joined to each
/// other, so they never run the not-joined rejoin. Gossip forgets a peer whose
/// connection closed, so nothing else would dial it again.
const BOOTSTRAP_SILENT_AFTER: Duration = Duration::from_secs(65);
/// The shortest and longest wait between two re-dials of a bootstrap peer
/// that stays silent. In between, the wait is a quarter of the silence so
/// far: a peer that is gone for good, or alive but never heard, is dialed
/// 5 times in its first 4 minutes of silence, 18 in its first hour, and then
/// every 10 minutes, and a peer back from an outage of length T is dialed
/// within T / 4 (at most 10 minutes) plus jitter.
const BOOTSTRAP_REDIAL_MIN: Duration = Duration::from_secs(30);
const BOOTSTRAP_REDIAL_MAX: Duration = Duration::from_secs(10 * 60);
/// Each scheduled re-dial is delayed by a random part of this, so that the
/// peers of a restarted bootstrap peer, which all heard it last at the same
/// moment, do not dial it in the same second.
const BOOTSTRAP_REDIAL_JITTER: Duration = Duration::from_secs(10);
/// A bootstrap peer heard again after this much silence was most likely cut
/// off, and its directory lacks this daemon: announce at once rather than at
/// the next interval. Shorter than `BOOTSTRAP_SILENT_AFTER`, so that every
/// peer that missed it announces, not only the one whose re-dial reached it.
const BOOTSTRAP_REAPPEARED_AFTER: Duration = Duration::from_secs(60);
/// How many of the most recently heard directory peers a daemon that is not
/// joined to a topic also tries, beside its bootstrap peers and its
/// neighbors on the other topic.
const DIRECTORY_JOIN_SAMPLE: usize = 4;
const ATTACHMENT_RETENTION_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);
const ATTACHMENT_SPACE_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// Tracks liveness of the presence gossip swarm independently of its own
/// neighbor bookkeeping, which can report stale neighbors indefinitely after
/// suspend/resume or network changes while the broadcast swarm recovers.
struct PresenceHealth {
    last_received: tokio::time::Instant,
    last_repair: Option<tokio::time::Instant>,
}

impl PresenceHealth {
    fn new(now: tokio::time::Instant) -> Self {
        Self {
            last_received: now,
            last_repair: None,
        }
    }

    fn received(&mut self, now: tokio::time::Instant) {
        self.last_received = now;
        self.last_repair = None;
    }

    /// Returns true (and records the attempt) when a repair join is due.
    fn take_repair(&mut self, broadcast_joined: bool, now: tokio::time::Instant) -> bool {
        let stale = now.duration_since(self.last_received) >= PRESENCE_STALE_AFTER;
        let spaced = self
            .last_repair
            .is_none_or(|last| now.duration_since(last) >= PRESENCE_REPAIR_INTERVAL);
        let due = broadcast_joined && stale && spaced;
        if due {
            self.last_repair = Some(now);
        }
        due
    }
}

/// One of the two Gossip swarms a daemon belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Swarm {
    Broadcast,
    Presence,
}

/// Decides when to dial a bootstrap peer again while this daemon is joined.
///
/// Presence evidence, not Gossip neighbor membership, is the trigger. In a
/// swarm larger than a Gossip active view (five peers), most nodes are not a
/// neighbor of a given bootstrap peer, yet hear its presence through the
/// swarm. A join sent to such a live peer makes it take the joiner as a
/// neighbor in place of another, so re-dialing every non-neighbor would
/// rewire the overlay on every interval.
///
/// Evidence is any validly signed presence record of the peer that orders
/// after the last one seen, admitted or not: a peer whose records this
/// daemon refuses for their timestamps (a wrong clock on either side) is
/// alive and in the swarm all the same. A peer that gives no evidence at all
/// (gone for good, or unable to announce) is re-dialed with a growing wait,
/// so that it costs a bounded number of joins. Becoming a Gossip neighbor is
/// deliberately not evidence: a live peer that cannot announce would answer
/// every re-dial, and resetting the wait on that would re-dial it forever.
///
/// Gossip ignores a join to a peer in its active view, and after a peer was
/// killed the view can hold it for a minute or more until the dead connection
/// times out. A re-dial made while this daemon's own neighbor list held the
/// peer is therefore repeated as soon as the peer leaves that list, once per
/// silence: a live peer that cannot announce also leaves neighbor lists, as
/// the overlay rewires, and must not earn a re-dial each time.
struct BootstrapRedial {
    /// The invite's bootstrap peers other than this node, at most
    /// `MAX_BOOTSTRAP_PEERS`, in invite order.
    peers: Vec<(iroh::PublicKey, BootstrapContact)>,
    /// Returns a random duration below its argument; fixed in tests.
    jitter: fn(Duration) -> Duration,
}

struct BootstrapContact {
    /// When evidence of the peer last arrived. Startup counts: it has just
    /// joined every bootstrap peer.
    heard: tokio::time::Instant,
    /// The latest signed record seen from the peer.
    latest: Option<presence::PresenceOrder>,
    /// When the next re-dial is due.
    due: tokio::time::Instant,
    /// Swarms whose last re-dial Gossip likely ignored, for the peer was in
    /// this daemon's neighbor list there.
    absorbed: [bool; 2],
    /// Whether this silence already had its repeated re-dial.
    repeated: bool,
}

fn random_jitter(max: Duration) -> Duration {
    max.mul_f64(rand::random::<f64>())
}

impl BootstrapRedial {
    fn new(
        bootstrap: &[iroh::PublicKey],
        now: tokio::time::Instant,
        jitter: fn(Duration) -> Duration,
    ) -> Self {
        let peers = bootstrap
            .iter()
            .map(|peer| {
                let contact = BootstrapContact {
                    heard: now,
                    latest: None,
                    due: now + BOOTSTRAP_SILENT_AFTER + jitter(BOOTSTRAP_REDIAL_JITTER),
                    absorbed: [false; 2],
                    repeated: false,
                };
                (*peer, contact)
            })
            .collect();
        Self { peers, jitter }
    }

    fn contact(&mut self, peer: iroh::PublicKey) -> Option<&mut BootstrapContact> {
        self.peers
            .iter_mut()
            .find(|(key, _)| *key == peer)
            .map(|(_, contact)| contact)
    }

    /// Records a validly signed presence record of `peer` with `order`.
    /// Returns whether it is new evidence that ends a silence of
    /// `BOOTSTRAP_REAPPEARED_AFTER`, so that this daemon should announce now.
    fn heard(
        &mut self,
        peer: iroh::PublicKey,
        order: presence::PresenceOrder,
        now: tokio::time::Instant,
    ) -> bool {
        let jitter = self.jitter;
        let Some(contact) = self.contact(peer) else {
            return false;
        };
        // A replayed or reordered record proves nothing new.
        if contact.latest.is_some_and(|latest| order <= latest) {
            return false;
        }
        contact.latest = Some(order);
        let reappeared = now.saturating_duration_since(contact.heard) >= BOOTSTRAP_REAPPEARED_AFTER;
        contact.heard = now;
        contact.due = now + BOOTSTRAP_SILENT_AFTER + jitter(BOOTSTRAP_REDIAL_JITTER);
        contact.absorbed = [false; 2];
        contact.repeated = false;
        reappeared
    }

    /// Returns the bootstrap peers due a re-dial at `now`, and schedules
    /// their next one.
    fn take_due(&mut self, now: tokio::time::Instant) -> Vec<iroh::PublicKey> {
        let jitter = self.jitter;
        let mut due = Vec::new();
        for (peer, contact) in &mut self.peers {
            if now < contact.due {
                continue;
            }
            let silence = now.saturating_duration_since(contact.heard);
            let wait = (silence / 4).clamp(BOOTSTRAP_REDIAL_MIN, BOOTSTRAP_REDIAL_MAX);
            contact.due = now + wait + jitter(BOOTSTRAP_REDIAL_JITTER);
            contact.absorbed = [false; 2];
            due.push(*peer);
        }
        due
    }

    /// Notes that the re-dial of `peer` just made in `swarm` went to a peer
    /// in this daemon's neighbor list there, which Gossip ignores.
    fn absorbed(&mut self, peer: iroh::PublicKey, swarm: Swarm) {
        if let Some(contact) = self.contact(peer) {
            if !contact.repeated {
                contact.absorbed[swarm as usize] = true;
            }
        }
    }

    /// `peer` left this daemon's neighbor list in `swarm`. If that list
    /// absorbed its last re-dial, and this silence had no repeat yet, the
    /// re-dial is due again now.
    fn neighbor_down(&mut self, peer: iroh::PublicKey, swarm: Swarm, now: tokio::time::Instant) {
        if let Some(contact) = self.contact(peer) {
            if std::mem::take(&mut contact.absorbed[swarm as usize]) {
                contact.absorbed = [false; 2];
                contact.repeated = true;
                contact.due = contact.due.min(now);
            }
        }
    }
}

/// Whom a daemon that is not joined to one swarm asks to join it: its
/// bootstrap peers, its neighbors in the other swarm, which are live members
/// of the same topic, and a few recently heard directory peers. A restarted
/// bootstrap node has no bootstrap peer but itself, so the other two are
/// all it has. A Join that reaches a peer is answered even where that peer's
/// stale view still holds the joiner, so this repairs the joiner whatever
/// state its peers are in.
fn join_candidates(
    bootstrap: &[iroh::PublicKey],
    other_swarm_neighbors: impl IntoIterator<Item = iroh::PublicKey>,
    recent: impl IntoIterator<Item = iroh::PublicKey>,
    me: iroh::PublicKey,
) -> Vec<iroh::PublicKey> {
    let mut candidates = bootstrap.to_vec();
    for peer in other_swarm_neighbors.into_iter().chain(recent) {
        if !candidates.contains(&peer) {
            candidates.push(peer);
        }
    }
    candidates.retain(|peer| *peer != me);
    candidates
}

/// The long-lived state of a running daemon. Only the daemon loop task
/// touches it, so nothing here needs a lock.
pub(super) struct Daemon {
    pub(super) dir: PathBuf,
    pub(super) node: RunningNode,
    pub(super) topic: TopicId,
    pub(super) peer: meshmsg_protocol::PeerId,
    pub(super) state: State,
    pub(super) alias_config: AliasConfig,
    pub(super) has_invite: bool,
    pub(super) bootstrap_peer_count: usize,
    pub(super) self_advertised: bool,
    pub(super) max_attachment_bytes: u64,
    pub(super) attachment_retention_secs: u64,
    pub(super) attachment_storage: AttachmentStorage,
    pub(super) transfer_limit: Arc<Semaphore>,
    pub(super) offer_list_limit: Arc<Semaphore>,
    pub(super) direct_sender: direct::DirectSender,
    pub(super) operation_cache: OperationCache,
    pub(super) tasks: BackgroundTasks,
    pub(super) directory: Directory,
    pub(super) event_tx: broadcast::Sender<meshmsg_protocol::Event>,
    presence_sources: PresenceSourceLimiter,
    presence_health: PresenceHealth,
    bootstrap_redial: BootstrapRedial,
    gossip_events: GossipEventHandler,
    /// Daemon-lifetime state: consumed before starting the sole reconnect
    /// announcement so neither send failure nor later churn can retry it.
    neighbor_announcement_pending: bool,
    neighbor_presence_tasks: tokio::task::JoinSet<()>,
}

impl Daemon {
    /// `invite` is the parsed invite of `state`, and `node` runs its topic.
    pub(super) async fn new(
        dir: &Path,
        node: RunningNode,
        state: State,
        alias_config: AliasConfig,
        invite: Option<&Invite>,
        options: &NodeOptions,
    ) -> Result<Self> {
        let topic = state.topic_id();
        let (has_invite, bootstrap_peer_count, self_advertised) =
            crate::invite::configured_details(invite, node.endpoint.id());
        let blob_root = dir.join("blobs-v1").join(node.secret.public().to_string());
        let attachment_storage = AttachmentStorage::open(
            node.blob_store.clone(),
            blob_root,
            dir,
            options.max_attachment_storage_bytes,
            options.min_attachment_free_bytes,
            options.attachment_retention_secs,
        )
        .await
        .context("initialize attachment lifecycle state")?;
        let mut directory = Directory::new(node.presence_lookup.clone());
        for address in &node.bootstrap_addrs {
            if directory.pin(address.clone()).is_ok() {
                // Invite validation already bounds bootstrap addresses; invalid direct
                // addresses simply remain unavailable for private messaging.
            }
        }
        if presence::validate_endpoint_addr(&node.endpoint.addr(), node.endpoint.id()).is_ok() {
            directory.pin(node.endpoint.addr())?;
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            topic,
            peer: peer_id(node.endpoint.id()),
            state,
            alias_config,
            has_invite,
            bootstrap_peer_count,
            self_advertised,
            max_attachment_bytes: options.max_attachment_bytes,
            attachment_retention_secs: options.attachment_retention_secs,
            attachment_storage,
            transfer_limit: Arc::new(Semaphore::new(2)),
            offer_list_limit: Arc::new(Semaphore::new(1)),
            direct_sender: direct::DirectSender::new(
                node.endpoint.clone(),
                node.secret.clone(),
                topic,
            ),
            // Deliberately daemon-lifetime scoped: the cache is bounded, memory-only, and
            // cleared by restart, so callers never infer durable command history.
            operation_cache: OperationCache::new(OPERATION_CACHE_CAPACITY, OPERATION_CACHE_TTL),
            tasks: BackgroundTasks::default(),
            directory,
            event_tx: broadcast::channel(IPC_EVENT_CAPACITY).0,
            presence_sources: PresenceSourceLimiter::default(),
            presence_health: PresenceHealth::new(tokio::time::Instant::now()),
            bootstrap_redial: BootstrapRedial::new(
                &node.bootstrap_peers,
                tokio::time::Instant::now(),
                random_jitter,
            ),
            gossip_events: GossipEventHandler::default(),
            neighbor_announcement_pending: true,
            neighbor_presence_tasks: tokio::task::JoinSet::new(),
            node,
        })
    }

    /// Expiration is authoritative in the daemon: every caller publishes
    /// pending expiries before it reads or changes the directory.
    pub(super) fn expire_peers(&mut self) {
        for transition in self.directory.cleanup() {
            let _ = self.event_tx.send(transition);
        }
    }

    /// A new subscriber's starting state: `Connected`, the peer snapshot it
    /// is consistent with, and the live events published after it.
    pub(super) fn subscription(&mut self) -> Result<Subscription> {
        // Emit expiries before capturing the new subscriber's snapshot so
        // queued events are strictly later than that snapshot.
        self.expire_peers();
        let generated_at_ms = unix_timestamp_ms()?;
        let connectivity = presence::local_connectivity(&self.node.endpoint, &self.node.receiver);
        let (connected, startup_peers) = subscription_startup_events(
            connectivity,
            &self.directory,
            self.peer,
            self.alias_config.effective(),
            generated_at_ms,
        )?;
        Ok(Subscription::new(
            connected,
            Some(startup_peers),
            self.event_tx.subscribe(),
        ))
    }

    /// Per-client state for a newly admitted local connection.
    fn client_session(
        &mut self,
        commands: mpsc::Sender<DaemonCommand>,
    ) -> Result<LocalClientSession> {
        Ok(LocalClientSession {
            commands,
            subscription: self.subscription()?,
        })
    }

    fn on_broadcast_event(&mut self, value: Event) -> Result<()> {
        if let Event::NeighborDown(peer) = &value {
            self.bootstrap_redial.neighbor_down(
                *peer,
                Swarm::Broadcast,
                tokio::time::Instant::now(),
            );
        }
        let now_ms = unix_timestamp_ms()?;
        let events = self
            .gossip_events
            .handle(value, self.topic, now_ms, |envelope| {
                let offer = validate_offer_binding(
                    envelope.from,
                    envelope.message_id,
                    envelope.timestamp_ms,
                    envelope.body,
                )?;
                Ok(attachment_offer_event(
                    envelope.from,
                    envelope.timestamp_ms,
                    envelope.encoded,
                    offer,
                ))
            });
        for event in events {
            let _ = self.event_tx.send(event);
        }
        Ok(())
    }

    /// Returns whether to announce presence now rather than at the next
    /// interval.
    fn on_presence_event(&mut self, event: Event) -> bool {
        match event {
            Event::Received(message) => {
                // Rate-limit the authenticated transport hop, not the signed
                // presence identity, which an invite holder can rotate cheaply.
                if self.presence_sources.allow(message.delivered_from) {
                    // Never let receive-time cleanup swallow an expiry. The
                    // explicit cleanup transition is emitted first.
                    self.expire_peers();
                    let now = tokio::time::Instant::now();
                    match self.directory.receive(&message.content, self.topic) {
                        Ok(admitted) => {
                            self.presence_health.received(now);
                            if let Some(transition) = admitted.transition {
                                let _ = self.event_tx.send(transition);
                            }
                            return self.bootstrap_redial.heard(
                                admitted.signer,
                                admitted.order,
                                now,
                            );
                        }
                        // Refused, but perhaps only for its timestamps. A
                        // correctly signed record still shows that the
                        // presence swarm delivers, so a wrong clock on
                        // either side does not set off presence repairs.
                        Err(_) => {
                            if let Some((signer, order)) =
                                presence::signed_order(&message.content, self.topic)
                            {
                                self.presence_health.received(now);
                                return self.bootstrap_redial.heard(signer, order, now);
                            }
                        }
                    }
                }
            }
            Event::NeighborDown(source) => {
                self.presence_sources.remove(source);
                self.bootstrap_redial.neighbor_down(
                    source,
                    Swarm::Presence,
                    tokio::time::Instant::now(),
                );
            }
            Event::NeighborUp(_) => self.on_presence_neighbor_up(),
            // Lagged and event kinds added by later iroh-gossip releases need
            // no presence handling.
            _ => {}
        }
        false
    }

    /// Announces presence to the first presence neighbor of this daemon's
    /// lifetime; later neighbors rely on the periodic announcement.
    fn on_presence_neighbor_up(&mut self) {
        if !std::mem::take(&mut self.neighbor_announcement_pending) {
            return;
        }
        // Exactly one bounded task can be created in this daemon lifetime.
        let sender = self.node.presence_sender.clone();
        let secret = self.node.secret.clone();
        let topic = self.topic;
        let alias = self.alias_config.effective().map(str::to_owned);
        let endpoint = self.node.endpoint.addr();
        self.neighbor_presence_tasks.spawn(async move {
            let _ = tokio::time::timeout(
                NEIGHBOR_PRESENCE_ANNOUNCE_TIMEOUT,
                presence::announce(&sender, &secret, topic, alias.as_deref(), endpoint),
            )
            .await;
        });
    }

    async fn announce_presence(&self) {
        presence::announce(
            &self.node.presence_sender,
            &self.node.secret,
            self.topic,
            self.alias_config.effective(),
            self.node.endpoint.addr(),
        )
        .await;
    }

    fn refresh_attachment_space(&mut self) {
        let storage = self.attachment_storage.clone();
        self.tasks
            .try_spawn_space_refresh(async move { storage.refresh_free_space().await });
    }

    fn run_attachment_retention(&mut self) {
        let storage = self.attachment_storage.clone();
        self.tasks
            .spawn_retention(async move { storage.automatic_retention_pass().await });
    }

    /// Keeps this daemon joined to both swarms.
    ///
    /// A swarm this daemon is not joined to is joined every tick through
    /// [`join_candidates`]. While it is joined, the bootstrap peers that
    /// [`BootstrapRedial`] finds due are dialed again in it.
    async fn rejoin(&mut self) -> Result<()> {
        let now = tokio::time::Instant::now();
        let recent = self.directory.recent_peers(DIRECTORY_JOIN_SAMPLE);
        let due = self.bootstrap_redial.take_due(now);
        for peer in &due {
            if self.node.receiver.neighbors().any(|known| known == *peer) {
                self.bootstrap_redial.absorbed(*peer, Swarm::Broadcast);
            }
            if self
                .node
                .presence_receiver
                .neighbors()
                .any(|known| known == *peer)
            {
                self.bootstrap_redial.absorbed(*peer, Swarm::Presence);
            }
        }
        let node = &self.node;
        let me = node.endpoint.id();
        if !node.receiver.is_joined() {
            let candidates = join_candidates(
                &node.bootstrap_peers,
                node.presence_receiver.neighbors(),
                recent.iter().copied(),
                me,
            );
            if !candidates.is_empty() {
                node.sender
                    .join_peers(candidates)
                    .await
                    .context("retry gossip peers after connectivity loss")?;
            }
        } else if !due.is_empty() {
            node.sender
                .join_peers(due.clone())
                .await
                .context("re-dial silent gossip bootstrap peers")?;
        }
        // The presence swarm is separate from the broadcast swarm, so it
        // can stay partitioned (or hold stale neighbors) while broadcast
        // traffic still flows.
        let presence_lost = !node.presence_receiver.is_joined();
        if presence_lost
            || self
                .presence_health
                .take_repair(node.receiver.is_joined(), now)
        {
            let candidates = join_candidates(
                &node.bootstrap_peers,
                node.receiver.neighbors(),
                recent.iter().copied(),
                me,
            );
            if !candidates.is_empty() {
                node.presence_sender
                    .join_peers(candidates)
                    .await
                    .context("retry presence peers after connectivity loss")?;
            }
        } else if !due.is_empty() {
            node.presence_sender
                .join_peers(due)
                .await
                .context("re-dial silent presence bootstrap peers")?;
        }
        Ok(())
    }

    pub(super) fn complete_task(&mut self, joined: JoinedTask) {
        self.tasks
            .complete(joined, &mut self.operation_cache, &self.event_tx);
    }
}

/// What the daemon loop owns once startup has completed.
///
/// Fields drop in declaration order, which is the order the daemon has
/// always released them in: the command channel, the local IPC endpoint
/// (socket file before listener), the daemon, and the state lock last. That
/// holds even if the loop task is dropped before its first poll; once `run`
/// has started, its locals keep the same order.
pub(super) struct Started {
    command_rx: mpsc::Receiver<DaemonCommand>,
    command_tx: mpsc::Sender<DaemonCommand>,
    /// Present, with `listener`, when the node serves the local IPC endpoint.
    endpoint_guard: Option<LocalEndpointGuard>,
    listener: Option<LocalListener>,
    daemon: Daemon,
    state_lock: StateLock,
}

impl Started {
    pub(super) fn commands(&self) -> mpsc::Sender<DaemonCommand> {
        self.command_tx.clone()
    }
}

/// Waits for the endpoint to come online. Tests that run without internet
/// access skip the wait inside [`OFFLINE_STARTUP`], the way
/// `Daemon::start_for_test` never waits for it.
async fn endpoint_online(endpoint: &iroh::Endpoint) {
    #[cfg(test)]
    if OFFLINE_STARTUP.try_with(|_| ()).is_ok() {
        return;
    }
    endpoint.online().await;
}

#[cfg(test)]
tokio::task_local! {
    pub(super) static OFFLINE_STARTUP: ();
}

/// Daemon startup, up to the point where the node is reachable. Returns
/// `Ok(None)` if `cancel` completes first, after closing any networking that
/// was already started. `on_ready` runs once IPC (if served) is exposed.
pub(super) async fn start(
    options: &NodeOptions,
    cancel: impl Future,
    on_ready: impl FnOnce(meshmsg_protocol::PeerId),
) -> Result<Option<Started>> {
    options.validate()?;
    let dir = options.state_dir.as_path();
    tokio::pin!(cancel);
    // Claim local ownership before reading the identity, starting networking, or mutating state.
    let state_lock = StateLock::acquire(dir)?;
    // Loading under the lock validates the state for this identity and yields
    // the one parsed copy of its invite.
    let (mut state, secret, mut invite) = State::load_locked(dir, &state_lock)?;
    let topic = state.topic_id();
    let alias_config = AliasConfig::load_for_identity(dir, secret.public())?;
    let startup = tokio::select! {
        result = tokio::time::timeout(STARTUP_TIMEOUT, start_networking(topic, invite.as_ref(), secret, dir)) => result,
        _ = &mut cancel => return Ok(None),
    };
    let node = match startup {
        Ok(Ok(node)) => node,
        Ok(Err(error)) => {
            return Err(error)
                .context("start gossip topic; verify the invite and bootstrap-peer reachability");
        }
        Err(_) => {
            anyhow::bail!(
                "startup timed out after {}s while joining the gossip topic; verify that at least one configured bootstrap peer is reachable",
                STARTUP_TIMEOUT.as_secs()
            );
        }
    };
    let online = tokio::select! {
        result = tokio::time::timeout(ENDPOINT_ONLINE_TIMEOUT, endpoint_online(&node.endpoint)) => result,
        _ = &mut cancel => {
            node.router.shutdown().await?;
            return Ok(None);
        }
    };
    if online.is_err() {
        node.router.shutdown().await?;
        anyhow::bail!(
            "endpoint did not become online within {}s; check internet, DNS, firewall, and relay access",
            ENDPOINT_ONLINE_TIMEOUT.as_secs()
        );
    }

    if state.advertise_self {
        let advertised = invite.get_or_insert(Invite {
            topic,
            bootstrap_peers: Vec::new(),
        });
        advertised.upsert_bootstrap_peer(node.endpoint.addr())?;
        state.invite = Some(advertised.to_string());
        state.save(dir, &state_lock)?;
    }

    let daemon = Daemon::new(dir, node, state, alias_config, invite.as_ref(), options).await?;
    // Expose IPC only after networking is ready, so clients never connect to a
    // socket whose daemon is still blocked during bootstrap.
    let (listener, endpoint_guard) = if options.serve_local_ipc {
        let (listener, endpoint_guard) = bind_local_endpoint(dir, &state_lock).await?;
        (Some(listener), Some(endpoint_guard))
    } else {
        (None, None)
    };
    on_ready(daemon.peer);

    let (command_tx, command_rx) = mpsc::channel(32);
    Ok(Some(Started {
        command_rx,
        command_tx,
        endpoint_guard,
        listener,
        daemon,
        state_lock,
    }))
}

/// Runs the daemon loop until it is stopped, then shuts down. A change of
/// `stop`, or its sender being dropped, stops it like a shutdown signal.
pub(super) async fn run(started: Started, mut stop: watch::Receiver<bool>) -> Result<()> {
    // Locals drop in reverse declaration order (the last binding of a tuple
    // pattern first), so declaring them in reverse field order keeps the
    // release order `Started` documents for every return from this function.
    let _state_lock = started.state_lock;
    let mut daemon = started.daemon;
    let (mut listener, _endpoint_guard) = (started.listener, started.endpoint_guard);
    let (command_tx, mut command_rx) = (started.command_tx, started.command_rx);

    let mut ipc_server = IpcServer::new();
    let mut presence = tokio::time::interval(presence::ANNOUNCE_INTERVAL);
    presence.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut presence_cleanup = tokio::time::interval(presence::CLEANUP_INTERVAL);
    presence_cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut rejoin = tokio::time::interval(REJOIN_INTERVAL);
    rejoin.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut retention_check = tokio::time::interval(ATTACHMENT_RETENTION_CHECK_INTERVAL);
    retention_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Do not run a retention pass immediately at startup.
    retention_check.tick().await;
    let mut attachment_space_refresh = tokio::time::interval(ATTACHMENT_SPACE_REFRESH_INTERVAL);
    attachment_space_refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    attachment_space_refresh.tick().await;

    loop {
        tokio::select! {
            // Without a local IPC endpoint this branch never completes.
            accepted = async {
                match listener.as_mut() {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                let stream = accepted?;
                // Admission is the first operation after the platform listener's
                // accept/authentication. The session state—cleanup, time lookup,
                // snapshot construction, and subscription—is prepared only while
                // this client owns a connection permit.
                let _admitted = ipc_server
                    .admit(stream, || daemon.client_session(command_tx.clone()))
                    .await?;
            }
            command = command_rx.recv() => match command {
                Some(DaemonCommand::Execute { request, reply }) => {
                    daemon.execute(request, reply).await?;
                }
                // An in-process subscriber gets the same starting state as an
                // admitted IPC client, and a failure to build it is as fatal.
                Some(DaemonCommand::Subscribe { reply }) => {
                    let _ = reply.send(daemon.subscription()?);
                }
                Some(DaemonCommand::Stop) | None => break,
            },
            incoming = daemon.node.receiver.try_next() => match incoming? {
                Some(event) => daemon.on_broadcast_event(event)?,
                None => break,
            },
            incoming = daemon.node.presence_receiver.try_next() => match incoming? {
                Some(event) => if daemon.on_presence_event(event) {
                    presence.reset_immediately();
                },
                None => break,
            },
            incoming = daemon.node.direct_incoming.recv() => {
                if let Some(event) = incoming {
                    let _ = daemon.event_tx.send(event);
                }
            },
            _ = presence.tick() => daemon.announce_presence().await,
            _ = presence_cleanup.tick() => {
                daemon.expire_peers();
                daemon.presence_sources.cleanup();
            },
            _ = attachment_space_refresh.tick() => daemon.refresh_attachment_space(),
            _ = retention_check.tick(), if daemon.attachment_retention_secs != 0 => {
                daemon.run_attachment_retention();
            }
            _ = rejoin.tick() => daemon.rejoin().await?,
            _ = ipc_server.join_next(), if ipc_server.has_sessions() => {},
            joined = daemon.tasks.join_next(), if !daemon.tasks.is_empty() => {
                if let Some(joined) = joined {
                    daemon.complete_task(joined);
                }
            },
            _ = stop.changed() => break,
        }
    }

    // Stop admission and command submission first. Closing the event channel
    // lets subscriptions finish naturally; cancelling work releases any pending
    // command replies. Give handlers a short drain window before force-aborting.
    ipc_server.close_admission();
    command_rx.close();
    daemon.transfer_limit.close();
    daemon.attachment_storage.gate.close();
    daemon.offer_list_limit.close();
    daemon.direct_sender.close();
    daemon
        .tasks
        .abort_and_drain(&mut daemon.operation_cache, &daemon.event_tx)
        .await;
    // Keep the event sender alive until supervised cancellation has completed
    // operation waiters. Subscriptions can then close naturally while command
    // handlers retain their existing bounded response-drain grace.
    drop(daemon.event_tx);
    daemon.neighbor_presence_tasks.abort_all();
    while daemon.neighbor_presence_tasks.join_next().await.is_some() {}
    ipc_server.shutdown().await;
    daemon.node.router.shutdown().await?;
    Ok(())
}

#[cfg(test)]
impl Daemon {
    /// A daemon on a fresh single-node topic in its own temporary state directory.
    pub(super) async fn start_for_test() -> Self {
        let dir =
            std::env::temp_dir().join(format!("meshmsg-daemon-test-{}", rand::random::<u64>()));
        let mut alias = AliasConfig::prepare(false).unwrap();
        State::new_topic()
            .save_new_with_alias(&dir, false, &mut alias)
            .unwrap();
        let (state, secret) = State::load_for_doctor(&dir).unwrap();
        let alias_config = AliasConfig::load_for_identity(&dir, secret.public()).unwrap();
        let node = start_networking(state.topic_id(), None, secret, &dir)
            .await
            .unwrap();
        let mut options = NodeOptions::new(&dir);
        options.max_attachment_bytes = 1024;
        options.max_attachment_storage_bytes = 1024;
        options.min_attachment_free_bytes = 0;
        options.attachment_retention_secs = 0;
        Self::new(&dir, node, state, alias_config, None, &options)
            .await
            .unwrap()
    }

    pub(super) async fn stop_for_test(self) {
        self.node.router.shutdown().await.unwrap();
        let dir = self.dir.clone();
        drop(self);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_the_first_presence_neighbor_starts_one_announcement_per_daemon_lifetime() {
        let mut daemon = Daemon::start_for_test().await;
        assert!(daemon.neighbor_presence_tasks.is_empty());
        for _ in 0..1_000 {
            daemon.on_presence_neighbor_up();
        }
        assert_eq!(daemon.neighbor_presence_tasks.len(), 1);

        // However that announcement ended, later churn never retries it.
        while daemon.neighbor_presence_tasks.join_next().await.is_some() {}
        for _ in 0..1_000 {
            daemon.on_presence_neighbor_up();
        }
        assert!(daemon.neighbor_presence_tasks.is_empty());
        daemon.stop_for_test().await;
    }

    #[test]
    fn presence_repair_requires_live_broadcast_and_silent_presence() {
        let start = tokio::time::Instant::now();
        let mut health = PresenceHealth::new(start);
        assert!(!health.take_repair(true, start + Duration::from_secs(89)));
        let stale = start + PRESENCE_STALE_AFTER;
        assert!(!health.take_repair(false, stale));
        assert!(health.take_repair(true, stale));
        // Repairs are spaced while presence stays silent.
        assert!(!health.take_repair(true, stale + Duration::from_secs(5)));
        assert!(health.take_repair(true, stale + PRESENCE_REPAIR_INTERVAL));
        // Any accepted record resets staleness and spacing.
        let fresh = stale + PRESENCE_REPAIR_INTERVAL + Duration::from_secs(1);
        health.received(fresh);
        assert!(!health.take_repair(true, fresh + Duration::from_secs(60)));
        assert!(health.take_repair(true, fresh + PRESENCE_STALE_AFTER));
    }

    fn no_jitter(_: Duration) -> Duration {
        Duration::ZERO
    }

    /// The ticks in `from..=to` (every 5 seconds) at which `redial` finds
    /// `peer` due, with `heard` announcing every 30 seconds throughout.
    fn due_ticks(
        redial: &mut BootstrapRedial,
        start: tokio::time::Instant,
        peer: iroh::PublicKey,
        heard: Option<iroh::PublicKey>,
        from: u64,
        to: u64,
    ) -> Vec<u64> {
        let mut ticks = Vec::new();
        for seconds in (from..=to).step_by(5) {
            let now = start + Duration::from_secs(seconds);
            if let Some(heard) = heard.filter(|_| seconds % 30 == 0) {
                assert!(!redial.heard(heard, (seconds, [0; 16]), now));
            }
            let due = redial.take_due(now);
            assert!(heard.is_none_or(|heard| !due.contains(&heard)));
            if due.contains(&peer) {
                ticks.push(seconds);
            }
        }
        ticks
    }

    #[test]
    fn silent_bootstrap_peers_are_redialed_ever_more_rarely_and_heard_ones_never() {
        let start = tokio::time::Instant::now();
        let silent = iroh::SecretKey::generate().public();
        let heard = iroh::SecretKey::generate().public();
        let mut redial = BootstrapRedial::new(&[silent, heard], start, no_jitter);
        // Startup has just joined every bootstrap peer. Then the wait is a
        // quarter of the silence, from 30 seconds up to 10 minutes.
        let ticks = due_ticks(&mut redial, start, silent, Some(heard), 5, 4 * 3600);
        assert_eq!(&ticks[..6], [65, 95, 125, 160, 200, 250]);
        let in_first = |seconds| ticks.iter().filter(|tick| **tick <= seconds).count();
        assert_eq!(in_first(240), 5);
        assert_eq!(in_first(3600), 18);
        let gaps: Vec<_> = ticks.windows(2).map(|pair| pair[1] - pair[0]).collect();
        assert!(gaps.windows(2).all(|pair| pair[0] <= pair[1]), "{gaps:?}");
        assert_eq!(*gaps.last().unwrap(), 600);
        assert_eq!(ticks.len(), 36);
    }

    #[test]
    fn evidence_of_a_peer_resets_its_redials_and_old_records_do_not() {
        let start = tokio::time::Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let peer = iroh::SecretKey::generate().public();
        let mut redial = BootstrapRedial::new(&[peer], start, no_jitter);
        assert_eq!(redial.take_due(at(3_600)), vec![peer]);
        // Back after an hour: announce at once, and wait out a fresh silence.
        assert!(redial.heard(peer, (10, [1; 16]), at(3_601)));
        assert!(redial.take_due(at(3_665)).is_empty());
        assert_eq!(redial.take_due(at(3_666)), vec![peer]);
        // A replay of that record, or an older one, is no evidence.
        assert!(!redial.heard(peer, (10, [1; 16]), at(3_700)));
        assert!(!redial.heard(peer, (9, [9; 16]), at(3_700)));
        assert_eq!(redial.take_due(at(3_700)), vec![peer]);
        // A later record does count. One within a minute of the last asks
        // for no announcement; one after a longer gap does.
        assert!(redial.heard(peer, (10, [2; 16]), at(3_701)));
        assert!(!redial.heard(peer, (11, [0; 16]), at(3_760)));
        assert!(redial.heard(peer, (12, [0; 16]), at(3_820)));
        // Only bootstrap peers are tracked.
        let stranger = iroh::SecretKey::generate().public();
        assert!(!redial.heard(stranger, (1, [0; 16]), at(9_000)));
        assert_eq!(redial.peers.len(), 1);
        assert!(BootstrapRedial::new(&[], start, no_jitter)
            .take_due(at(9_000))
            .is_empty());
    }

    #[test]
    fn a_redial_absorbed_by_a_stale_neighbor_is_repeated_when_it_leaves() {
        let start = tokio::time::Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let peer = iroh::SecretKey::generate().public();
        let mut redial = BootstrapRedial::new(&[peer], start, no_jitter);
        assert_eq!(redial.take_due(at(65)), vec![peer]);
        redial.absorbed(peer, Swarm::Broadcast);
        // Leaving the other swarm's list, or before any absorbed re-dial,
        // changes nothing.
        redial.neighbor_down(peer, Swarm::Presence, at(70));
        assert!(redial.take_due(at(75)).is_empty());
        redial.neighbor_down(peer, Swarm::Broadcast, at(80));
        assert_eq!(redial.take_due(at(80)), vec![peer]);
        // Once only: the repeat was not absorbed.
        redial.neighbor_down(peer, Swarm::Broadcast, at(85));
        assert!(redial.take_due(at(85)).is_empty());
        assert_eq!(redial.take_due(at(110)), vec![peer]);
        // Nor is any later re-dial of this silence, as a live peer that
        // cannot announce keeps leaving neighbor lists while the overlay
        // rewires.
        redial.absorbed(peer, Swarm::Broadcast);
        redial.neighbor_down(peer, Swarm::Broadcast, at(115));
        assert!(redial.take_due(at(115)).is_empty());
        assert_eq!(redial.take_due(at(140)), vec![peer]);
        // Hearing the peer starts a new silence, with a repeat of its own,
        // and clears an absorbed re-dial.
        assert!(redial.heard(peer, (1, [0; 16]), at(141)));
        assert_eq!(redial.take_due(at(206)), vec![peer]);
        redial.absorbed(peer, Swarm::Presence);
        assert!(redial.heard(peer, (2, [0; 16]), at(207)));
        redial.neighbor_down(peer, Swarm::Presence, at(208));
        assert!(redial.take_due(at(208)).is_empty());
        assert_eq!(redial.take_due(at(272)), vec![peer]);
        redial.absorbed(peer, Swarm::Presence);
        redial.neighbor_down(peer, Swarm::Presence, at(280));
        assert_eq!(redial.take_due(at(280)), vec![peer]);
    }

    #[test]
    fn redials_are_spread_by_jitter_below_its_bound() {
        let start = tokio::time::Instant::now();
        let peer = iroh::SecretKey::generate().public();
        let mut redial = BootstrapRedial::new(&[peer], start, |max| max);
        let ticks = due_ticks(&mut redial, start, peer, None, 5, 300);
        assert_eq!(ticks, [75, 115, 155, 205, 270]);
        for _ in 0..1_000 {
            let jitter = random_jitter(BOOTSTRAP_REDIAL_JITTER);
            assert!(jitter < BOOTSTRAP_REDIAL_JITTER, "{jitter:?}");
        }
    }

    #[test]
    fn join_candidates_merge_bootstrap_other_swarm_and_recent_peers() {
        let me = iroh::SecretKey::generate().public();
        let a = iroh::SecretKey::generate().public();
        let b = iroh::SecretKey::generate().public();
        let c = iroh::SecretKey::generate().public();
        assert_eq!(
            join_candidates(&[a, me], [a, b, me], [c, b], me),
            vec![a, b, c]
        );
        // A restarted bootstrap node lists only itself, and still has its
        // neighbors in the other swarm and its directory to ask.
        assert_eq!(join_candidates(&[me], [b], [c], me), vec![b, c]);
        assert!(join_candidates(&[me], [], [], me).is_empty());
    }
}
