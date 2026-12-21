mod api;
mod bootstrap;
mod commands;
mod common;
mod operation_cache;
mod runtime;
mod subscription;
mod supervisor;

pub use api::{Node, NodeOptions, StartFailure};
pub(crate) use commands::DaemonCommand;
pub(crate) use common::{
    DEFAULT_ATTACHMENT_RETENTION_SECS, DEFAULT_MAX_ATTACHMENT_STORAGE_BYTES,
    DEFAULT_MIN_FREE_SPACE_BYTES,
};
pub use subscription::Subscription;

/// [`Node::start`] without the wait for relay connectivity, so that tests
/// anywhere in the crate can run a node with no internet access.
#[cfg(test)]
pub(crate) async fn start_offline(options: NodeOptions) -> anyhow::Result<Node> {
    runtime::OFFLINE_STARTUP
        .scope((), Node::start(options))
        .await
}
