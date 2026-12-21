//! The embeddable node: a public handle on the daemon loop that runs in
//! this process, for applications that host the node themselves instead of
//! talking to `meshmsg daemon` over the local socket.
//!
//! `meshmsg daemon` is itself built on this API (see `crate::daemon`); the
//! only things it adds are process signal handling, startup cancellation on
//! a signal, and the `daemon running as` line.

use super::{
    commands::DaemonCommand,
    common::{
        DEFAULT_ATTACHMENT_RETENTION_SECS, DEFAULT_MAX_ATTACHMENT_STORAGE_BYTES,
        DEFAULT_MIN_FREE_SPACE_BYTES,
    },
    runtime, Subscription,
};
use crate::{
    config::{is_not_initialized, StateInUse},
    ipc::server::{execute_request, LocalIpcTimeouts},
};
use anyhow::Result;
use futures_util::FutureExt;
use meshmsg_protocol::{PeerId, Request, RequestFrame, RequestId, Response};
use std::{
    any::Any,
    future::Future,
    panic::AssertUnwindSafe,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::sync::{mpsc, oneshot, watch};

/// How to start a [`Node`].
///
/// Construct with [`NodeOptions::new`], which applies the same defaults as
/// `meshmsg daemon`, then adjust the public fields.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeOptions {
    /// The meshmsg state directory, already initialized by `meshmsg init` or
    /// `meshmsg join`. The node holds its exclusive state lock while running.
    pub state_dir: PathBuf,
    /// Maximum size of a shared or downloaded attachment, in bytes. Nonzero.
    pub max_attachment_bytes: u64,
    /// Maximum total bytes retained by unique pinned attachment blobs. Nonzero.
    pub max_attachment_storage_bytes: u64,
    /// Free bytes that must remain on the attachment store filesystem.
    pub min_attachment_free_bytes: u64,
    /// Automatically prune pins this old, in seconds; zero disables it.
    pub attachment_retention_secs: u64,
    /// Also serve the local IPC endpoint that the `meshmsg` CLI commands use,
    /// exactly as `meshmsg daemon` does. When false no socket or pipe is
    /// created and the node is reachable only through its [`Node`] handles.
    pub serve_local_ipc: bool,
}

impl NodeOptions {
    /// Options for `state_dir` with the `meshmsg daemon` defaults and no
    /// local IPC endpoint.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            max_attachment_bytes: crate::attachment::DEFAULT_MAX_ATTACHMENT_BYTES,
            max_attachment_storage_bytes: DEFAULT_MAX_ATTACHMENT_STORAGE_BYTES,
            min_attachment_free_bytes: DEFAULT_MIN_FREE_SPACE_BYTES,
            attachment_retention_secs: DEFAULT_ATTACHMENT_RETENTION_SECS,
            serve_local_ipc: false,
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.max_attachment_bytes > 0,
            "maximum attachment size must be greater than zero"
        );
        anyhow::ensure!(
            self.max_attachment_storage_bytes > 0,
            "maximum attachment storage must be greater than zero"
        );
        Ok(())
    }
}

/// The reasons [`Node::start`] fails that an application is expected to
/// handle itself rather than report.
///
/// `Node::start` fails with an `anyhow::Error`. [`StartFailure::of`] finds
/// these reasons in it without reading its text, which stays what
/// `meshmsg daemon` prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StartFailure {
    /// The state lock is held. A node is already running on the state
    /// directory, in this process or as a `meshmsg daemon`, or, for the
    /// moment it takes, a [`setup`](crate::setup) call or `meshmsg`
    /// command is changing the state.
    StateInUse,
    /// The state directory holds no state:
    /// [`setup::init`](crate::setup::init) or
    /// [`setup::join`](crate::setup::join) has to run first. The failed
    /// start may have created the directory for its lock.
    NotInitialized,
}

impl StartFailure {
    /// Which of these reasons `error` is, if any. `error` is what
    /// [`Node::start`] returned, with or without context added to it since.
    /// `None` means a failure that only its text describes.
    pub fn of(error: &anyhow::Error) -> Option<Self> {
        if error.is::<StateInUse>() {
            Some(Self::StateInUse)
        } else if is_not_initialized(error) {
            Some(Self::NotInitialized)
        } else {
            None
        }
    }
}

/// A handle on a running node.
///
/// Handles are cheap to clone and can be used from any tokio task. The node
/// runs on its own task until [`Node::stop`] is called, a local IPC client
/// stops it, or its loop fails.
///
/// # Stopping and restarting
///
/// Call [`Node::stop`] and await it before starting a node on the same state
/// directory again: it returns only once the shutdown has completed and the
/// state lock and local IPC endpoint have been released.
///
/// Dropping every handle without calling `stop` also shuts the node down
/// gracefully, the same way, but in the background with nothing waiting for
/// it. Until that shutdown finishes, typically a second or two, the state
/// lock is still held, so [`Node::start`] on the same directory fails with
/// "state is in use by a running meshmsg daemon". Dropping is meant for
/// abandoning a node, for example when the application exits; open
/// [`Subscription`]s end when that shutdown closes the event stream. If the
/// tokio runtime itself shuts down first, the shutdown may not complete,
/// and the node's resources are then dropped without a graceful close.
#[derive(Clone)]
pub struct Node {
    shared: Arc<Shared>,
}

struct Shared {
    commands: mpsc::Sender<DaemonCommand>,
    /// Observed by the daemon loop like a shutdown signal. Dropping the last
    /// handle drops this sender, which the loop also treats as a stop.
    stop: watch::Sender<bool>,
    /// The loop's final result, published once by the node task after the
    /// loop has returned and released everything it owned. Every waiter
    /// watches its own clone, so no waiter depends on another being polled.
    outcome: watch::Receiver<Option<Outcome>>,
    /// A panic of the loop, stored before the outcome is published so that
    /// `meshmsg daemon` can resume it.
    panic: Arc<PanicSlot>,
}

type Outcome = std::result::Result<(), SharedError>;
type PanicSlot = Mutex<Option<Box<dyn Any + Send>>>;

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node").finish_non_exhaustive()
    }
}

impl Node {
    /// Performs the `meshmsg daemon` startup for `options` and runs the node
    /// on a spawned task: takes the state lock, loads the identity, joins the
    /// topic, waits for the endpoint to come online and, when
    /// `serve_local_ipc` is set, binds the local IPC endpoint.
    ///
    /// No process signal handlers are installed. Dropping the returned future
    /// abandons startup; networking started so far is dropped, not closed.
    ///
    /// [`StartFailure::of`] tells whether a failure is the state being in
    /// use or not initialized, the two an application handles itself.
    pub async fn start(options: NodeOptions) -> Result<Node> {
        let node = Self::start_with(options, std::future::pending::<()>(), |_| {}).await?;
        Ok(node.expect("startup without a cancellation source runs to completion"))
    }

    /// [`Node::start`] for `meshmsg daemon`: startup ends with `Ok(None)` as
    /// soon as `cancel` completes, closing networking that was already
    /// started, and `on_ready` runs once the node is reachable, before its
    /// loop starts.
    pub(crate) async fn start_with(
        options: NodeOptions,
        cancel: impl Future,
        on_ready: impl FnOnce(PeerId),
    ) -> Result<Option<Node>> {
        let Some(started) = runtime::start(&options, cancel, on_ready).await? else {
            return Ok(None);
        };
        let commands = started.commands();
        let (stop, stop_rx) = watch::channel(false);
        let (publish, outcome) = watch::channel(None);
        let panic = Arc::new(PanicSlot::new(None));
        let panic_slot = panic.clone();
        // The task is detached: its outcome reaches waiters through `publish`.
        // If the runtime drops it unfinished, `publish` closes unset.
        tokio::spawn(async move {
            let finished = AssertUnwindSafe(runtime::run(started, stop_rx))
                .catch_unwind()
                .await;
            let outcome = match finished {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(SharedError::new(error)),
                Err(panic) => {
                    *panic_slot.lock().expect("panic slot") = Some(panic);
                    Err(SharedError::new(anyhow::anyhow!(
                        "meshmsg node task panicked"
                    )))
                }
            };
            publish.send_replace(Some(outcome));
        });
        Ok(Some(Node {
            shared: Arc::new(Shared {
                commands,
                stop,
                outcome,
                panic,
            }),
        }))
    }

    /// Executes one request and returns the node's response, under the same
    /// per-request deadlines a local IPC client gets.
    ///
    /// Anything the node answers, including a typed [`Response::Error`], is
    /// `Ok`. `Err` means the request never reached the node: it failed the
    /// protocol's request validation (the check every IPC request frame
    /// passes), or it is [`Request::Subscribe`] or [`Request::Stop`], which
    /// are served by [`Node::subscribe`] and [`Node::stop`].
    pub async fn request(&self, request: Request) -> Result<Response> {
        match request {
            Request::Subscribe => {
                anyhow::bail!("subscribe with Node::subscribe, not Node::request")
            }
            Request::Stop => anyhow::bail!("stop with Node::stop, not Node::request"),
            request => {
                let request = RequestFrame::try_new(RequestId::new_random(), request)
                    .map_err(|reason| anyhow::anyhow!("invalid node request: {reason}"))?
                    .request;
                Ok(
                    execute_request(&self.shared.commands, request, LocalIpcTimeouts::default())
                        .await,
                )
            }
        }
    }

    /// Subscribes to the node's events: first `Connected`, then a
    /// `PeersSnapshot`, then live events, exactly as a local IPC subscriber
    /// receives them.
    pub async fn subscribe(&self) -> Result<Subscription> {
        let (reply, subscription) = oneshot::channel();
        self.shared
            .commands
            .send(DaemonCommand::Subscribe { reply })
            .await
            .map_err(|_| not_running())?;
        subscription.await.map_err(|_| not_running())
    }

    /// Stops the node with the same shutdown as the local IPC `stop`
    /// request, and waits for it to complete: the state lock and the local
    /// IPC endpoint are released when this returns. Returns the node's final
    /// result, which is the loop's error if it had already failed.
    pub async fn stop(&self) -> Result<()> {
        self.shared.stop.send_replace(true);
        self.wait().await
    }

    /// Waits until the node has ended, by [`Node::stop`], a local IPC client,
    /// or a failure of its loop, and returns its final result. Any number of
    /// handles and calls can wait concurrently, each gets the same result,
    /// and dropping or never re-polling one does not delay the others.
    pub async fn wait(&self) -> Result<()> {
        let mut outcome = self.shared.outcome.clone();
        let outcome = match outcome.wait_for(Option::is_some).await {
            Ok(published) => published.clone().expect("waited for a published outcome"),
            Err(_) => Err(SharedError::new(anyhow::anyhow!(
                "meshmsg node task was cancelled"
            ))),
        };
        outcome.map_err(anyhow::Error::new)
    }

    /// Resumes a panic of the node task on the caller, as `meshmsg daemon`
    /// did when its loop ran on the main task. Call after [`Node::wait`].
    pub(crate) fn resume_panic(&self) {
        let panic = self.shared.panic.lock().expect("panic slot").take();
        if let Some(panic) = panic {
            std::panic::resume_unwind(panic);
        }
    }
}

fn not_running() -> anyhow::Error {
    anyhow::anyhow!("meshmsg node is not running")
}

/// The loop's error, shared by every waiter. It displays as the original
/// error and exposes the original chain as its sources, so `{:#}` prints the
/// same text `meshmsg daemon` always printed.
#[derive(Clone)]
struct SharedError(Arc<anyhow::Error>);

impl SharedError {
    fn new(error: anyhow::Error) -> Self {
        Self(Arc::new(error))
    }
}

impl std::fmt::Display for SharedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The head only: anyhow appends the sources for `{:#}`.
        write!(f, "{}", self.0)
    }
}

impl std::fmt::Debug for SharedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&*self.0, f)
    }
}

impl std::error::Error for SharedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

#[cfg(test)]
mod tests {
    //! These drive a node only through its public API. Like the other node
    //! tests they run a real endpoint on a fresh single-node topic, and they
    //! skip only the wait for relay connectivity, so no internet is needed.

    use super::*;
    use crate::{alias::AliasConfig, config::State, config::StateLock, node::start_offline};
    use meshmsg_protocol::{BroadcastBody, ErrorCode, Event, OperationId, Outcome};
    use std::{path::Path, time::Duration};

    const DEADLINE: Duration = Duration::from_secs(30);

    /// A freshly initialized single-node state directory.
    fn fresh_state() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("meshmsg-node-api-test-{}", rand::random::<u64>()));
        let mut alias = AliasConfig::prepare(false).unwrap();
        State::new_topic()
            .save_new_with_alias(&dir, false, &mut alias)
            .unwrap();
        dir
    }

    async fn next_event(subscription: &mut Subscription) -> Option<Event> {
        tokio::time::timeout(DEADLINE, subscription.next())
            .await
            .expect("subscription event within the deadline")
    }

    async fn assert_no_local_ipc(dir: &Path) {
        #[cfg(unix)]
        assert!(!dir.join("daemon.sock").exists());
        assert!(crate::ipc::connect_daemon(dir).await.is_err());
    }

    #[tokio::test]
    async fn node_runs_through_the_public_api_without_local_ipc() {
        let dir = fresh_state();
        let node = start_offline(NodeOptions::new(&dir)).await.unwrap();

        // No local IPC endpoint exists, but the node owns the state.
        assert_no_local_ipc(&dir).await;
        let contended = start_offline(NodeOptions::new(&dir)).await.unwrap_err();
        assert!(
            contended.to_string().contains("state is in use"),
            "{contended:#}"
        );
        assert_eq!(StartFailure::of(&contended), Some(StartFailure::StateInUse));

        let Response::Status(status) = node.request(Request::Status).await.unwrap() else {
            panic!("expected a status response")
        };
        assert!(status.validate().is_ok());

        let mut subscription = node.subscribe().await.unwrap();
        match next_event(&mut subscription).await {
            Some(Event::Connected(connected)) => assert_eq!(connected.peer, status.peer),
            other => panic!("expected connected first, got {other:?}"),
        }
        match next_event(&mut subscription).await {
            Some(Event::PeersSnapshot(snapshot)) => {
                assert_eq!(snapshot.self_peer.public_key, status.peer);
                assert!(snapshot.peers.is_empty());
            }
            other => panic!("expected the peer snapshot second, got {other:?}"),
        }

        let operation_id = OperationId::new_random();
        let body = BroadcastBody::new("hello from an embedded node").unwrap();
        let send = Request::Send {
            operation_id,
            body: body.clone(),
        };
        let response = node.request(send.clone()).await.unwrap();
        assert!(send.validate_response(&response).is_ok());
        let Response::Queued(queued) = response else {
            panic!("expected queued, got {response:?}")
        };
        assert_eq!(
            (queued.operation_id, &queued.from, &queued.body),
            (operation_id, &status.peer, &body)
        );
        // The subscriber sees the operation's announcement, and an exact
        // retry replays the cached response.
        assert_eq!(
            next_event(&mut subscription).await,
            Some(Event::Queued(queued.clone()))
        );
        assert_eq!(node.request(send).await.unwrap(), Response::Queued(queued));

        // Requests the node does not execute never reach it.
        for request in [
            Request::Subscribe,
            Request::Stop,
            Request::Share {
                operation_id: OperationId::new_random(),
                path: "relative/path".into(),
            },
        ] {
            assert!(node.request(request).await.is_err());
        }

        let other = node.clone();
        tokio::time::timeout(DEADLINE, node.stop())
            .await
            .unwrap()
            .unwrap();
        // `stop()` returns only once shutdown has completed: the state is
        // free for a new node at once, without waiting on anything else.
        drop(StateLock::acquire(&dir).expect("stop() released the state lock"));
        // Every handle observes the same end.
        other.wait().await.unwrap();
        node.stop().await.unwrap();
        assert_eq!(next_event(&mut subscription).await, None);
        match node.request(Request::Status).await.unwrap() {
            Response::Error(error) => assert_eq!(
                (error.code, error.outcome),
                (ErrorCode::DaemonStopping, Outcome::Unknown)
            ),
            other => panic!("expected daemon_stopping, got {other:?}"),
        }
        assert!(node.subscribe().await.is_err());
        drop(StateLock::acquire(&dir).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_waiter_that_is_never_polled_again_does_not_block_stop_or_other_waiters() {
        use futures_util::FutureExt;

        let dir = fresh_state();
        let node = start_offline(NodeOptions::new(&dir)).await.unwrap();
        // A GUI keeps `wait()` pinned in a `select!` and stops from another
        // branch, so this waiter has been polled once and then sits idle.
        let mut idle = Box::pin(node.wait());
        assert!((&mut idle).now_or_never().is_none());

        let stopper = node.clone();
        tokio::time::timeout(Duration::from_secs(10), stopper.stop())
            .await
            .expect("stop() completes while another waiter is idle")
            .unwrap();
        drop(StateLock::acquire(&dir).expect("stop() released the state lock"));
        tokio::time::timeout(Duration::from_secs(10), node.clone().wait())
            .await
            .expect("a later waiter completes while another waiter is idle")
            .unwrap();
        // The idle waiter lost nothing and sees the same result.
        idle.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn served_local_ipc_reaches_the_same_node_and_can_stop_it() {
        let dir = fresh_state();
        let mut options = NodeOptions::new(&dir);
        options.serve_local_ipc = true;
        let node = start_offline(options).await.unwrap();

        let ipc = crate::ipc::send_request(&dir, &Request::Status)
            .await
            .unwrap();
        let in_process = node.request(Request::Status).await.unwrap();
        match (ipc.response, in_process) {
            (Response::Status(ipc), Response::Status(in_process)) => {
                assert_eq!(ipc.peer, in_process.peer)
            }
            other => panic!("expected two status responses, got {other:?}"),
        }

        // A local client stopping the node ends it on its own.
        let stopping = crate::ipc::send_request(&dir, &Request::Stop)
            .await
            .unwrap();
        assert_eq!(stopping.response, Response::Stopping {});
        tokio::time::timeout(DEADLINE, node.wait())
            .await
            .unwrap()
            .unwrap();
        assert_no_local_ipc(&dir).await;
        drop(StateLock::acquire(&dir).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn dropping_every_handle_shuts_the_node_down() {
        let dir = fresh_state();
        let node = start_offline(NodeOptions::new(&dir)).await.unwrap();
        let mut subscription = node.subscribe().await.unwrap();
        drop(node.clone());
        drop(node);
        // The shutdown closes the event channel, then releases the state.
        tokio::time::timeout(DEADLINE, async {
            while subscription.next().await.is_some() {}
            while StateLock::acquire(&dir).is_err() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn cancelled_startup_ends_without_a_node_and_releases_the_state() {
        let dir = fresh_state();
        let mut options = NodeOptions::new(&dir);
        options.serve_local_ipc = true;
        // Already complete, so it wins over every startup step that waits.
        let started = Node::start_with(options, async {}, |_| panic!("startup was cancelled"))
            .await
            .unwrap();
        assert!(started.is_none());
        assert_no_local_ipc(&dir).await;
        drop(StateLock::acquire(&dir).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_start_on_missing_or_locked_state_is_recognized_without_its_text() {
        let dir = std::env::temp_dir().join(format!(
            "meshmsg-node-api-missing-{}",
            rand::random::<u64>()
        ));
        // With and without a local endpoint, and whether the directory is
        // absent or was created by the attempt before.
        for serve_local_ipc in [false, true] {
            let mut options = NodeOptions::new(&dir);
            options.serve_local_ipc = serve_local_ipc;
            let missing = start_offline(options).await.unwrap_err();
            assert_eq!(
                StartFailure::of(&missing),
                Some(StartFailure::NotInitialized)
            );
            // The text is what `meshmsg daemon` has always printed.
            assert!(
                format!("{missing:#}").starts_with("config.json is missing: "),
                "{missing:#}"
            );
            // An application's own context does not hide the reason.
            let reported = missing.context("start the embedded node");
            assert_eq!(
                StartFailure::of(&reported),
                Some(StartFailure::NotInitialized)
            );
        }

        // Anything holding the state lock, not only a node.
        let mut alias = AliasConfig::prepare(false).unwrap();
        State::new_topic()
            .save_new_with_alias(&dir, true, &mut alias)
            .unwrap();
        let lock = StateLock::acquire(&dir).unwrap();
        let locked = start_offline(NodeOptions::new(&dir)).await.unwrap_err();
        assert_eq!(StartFailure::of(&locked), Some(StartFailure::StateInUse));
        assert_eq!(
            format!("{locked:#}"),
            "state is in use by a running meshmsg daemon"
        );
        let reported = locked.context("start the embedded node");
        assert_eq!(StartFailure::of(&reported), Some(StartFailure::StateInUse));
        drop(lock);

        // State that lost a part is neither: only its text says what is wrong.
        std::fs::remove_file(dir.join("alias.json")).unwrap();
        let broken = start_offline(NodeOptions::new(&dir)).await.unwrap_err();
        assert_eq!(StartFailure::of(&broken), None, "{broken:#}");
        let mut options = NodeOptions::new(&dir);
        options.max_attachment_bytes = 0;
        let invalid = Node::start(options).await.unwrap_err();
        assert_eq!(StartFailure::of(&invalid), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn invalid_limits_are_rejected_before_the_state_is_touched() {
        let dir = std::env::temp_dir().join(format!(
            "meshmsg-node-api-missing-{}",
            rand::random::<u64>()
        ));
        let mut options = NodeOptions::new(&dir);
        options.max_attachment_bytes = 0;
        let error = Node::start(options).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "maximum attachment size must be greater than zero"
        );
        assert!(!dir.exists());
    }

    #[test]
    fn a_shared_loop_error_prints_like_the_original() {
        let original = anyhow::anyhow!("bind daemon socket").context("start the node");
        let expected = format!("{original:#}");
        let shared = anyhow::Error::new(SharedError::new(original));
        assert_eq!(format!("{shared:#}"), expected);
        assert_eq!(shared.to_string(), "start the node");
    }

    #[test]
    fn handles_and_their_futures_are_usable_from_any_task() {
        fn handle<T: Clone + Send + Sync + 'static>() {}
        fn spawnable<T: Send + 'static>(_: T) {}
        handle::<Node>();
        spawnable::<Option<Subscription>>(None);
        spawnable(Node::start(NodeOptions::new("unused")));
        // Type-checked only, never run.
        let _ = |node: Node| {
            spawnable(async move {
                node.request(Request::Status).await?;
                let _subscription = node.subscribe().await?;
                node.wait().await?;
                node.stop().await
            })
        };
    }
}
