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
use crate::ipc::server::{execute_request, LocalIpcTimeouts};
use anyhow::Result;
use meshmsg_protocol::{PeerId, Request, RequestFrame, RequestId, Response};
use std::{
    any::Any,
    future::Future,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};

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

/// A handle on a running node.
///
/// Handles are cheap to clone and can be used from any tokio task. The node
/// runs on its own task until [`Node::stop`] is called, a local IPC client
/// stops it, its loop fails, or every handle has been dropped (which starts
/// the same graceful shutdown as [`Node::stop`] without waiting for it).
#[derive(Clone)]
pub struct Node {
    shared: Arc<Shared>,
}

struct Shared {
    commands: mpsc::Sender<DaemonCommand>,
    /// Observed by the daemon loop like a shutdown signal. Dropping the last
    /// handle drops this sender, which the loop also treats as a stop.
    stop: watch::Sender<bool>,
    /// The loop task until its first waiter has joined it.
    task: tokio::sync::Mutex<Option<JoinHandle<Result<()>>>>,
    /// The loop's final result, shared by every waiter.
    outcome: OnceLock<std::result::Result<(), SharedError>>,
    /// A panic of the loop task, kept so `meshmsg daemon` can resume it.
    panic: Mutex<Option<Box<dyn Any + Send>>>,
}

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
        let task = tokio::spawn(runtime::run(started, stop_rx));
        Ok(Some(Node {
            shared: Arc::new(Shared {
                commands,
                stop,
                task: tokio::sync::Mutex::new(Some(task)),
                outcome: OnceLock::new(),
                panic: Mutex::new(None),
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
    /// handles can wait; each gets the same result.
    pub async fn wait(&self) -> Result<()> {
        self.shared
            .ended()
            .await
            .clone()
            .map_err(anyhow::Error::new)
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

impl Shared {
    /// Cancel-safe: a waiter dropped while joining leaves the task for the next.
    async fn ended(&self) -> &std::result::Result<(), SharedError> {
        if let Some(outcome) = self.outcome.get() {
            return outcome;
        }
        let mut task = self.task.lock().await;
        if let Some(handle) = task.as_mut() {
            let outcome = match handle.await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(SharedError::new(error)),
                Err(error) if error.is_panic() => {
                    *self.panic.lock().expect("panic slot") = Some(error.into_panic());
                    Err(SharedError::new(anyhow::anyhow!(
                        "meshmsg node task panicked"
                    )))
                }
                Err(_) => Err(SharedError::new(anyhow::anyhow!(
                    "meshmsg node task was cancelled"
                ))),
            };
            let _ = self.outcome.set(outcome);
            *task = None;
        }
        self.outcome
            .get()
            .expect("the outcome is recorded when the task is joined")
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
