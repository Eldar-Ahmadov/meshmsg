//! `meshmsg daemon`: the command-line host of the embeddable [`Node`].
//!
//! Everything that belongs to the process rather than to the node lives
//! here: console/service-manager signal handling, cancelling startup on a
//! signal, and the `daemon running as` line. The node itself, including
//! the local IPC endpoint the other CLI commands use, is [`Node`].

use crate::{
    cli::DaemonOptions,
    node::{Node, NodeOptions},
};
#[cfg(unix)]
use anyhow::Context;
use anyhow::Result;
use std::path::Path;
use tokio::sync::mpsc;

fn shutdown_signals() -> Result<mpsc::Receiver<()>> {
    let (sender, receiver) = mpsc::channel(1);
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .context("install SIGTERM handler")?;
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                .context("install SIGINT handler")?;
        tokio::spawn(async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
            let _ = sender.send(()).await;
        });
    }
    #[cfg(windows)]
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = sender.send(()).await;
        }
    });
    Ok(receiver)
}

fn node_options(dir: &Path, options: DaemonOptions) -> NodeOptions {
    let DaemonOptions {
        max_attachment_bytes,
        max_attachment_storage_bytes,
        min_attachment_free_bytes,
        attachment_retention_secs,
    } = options;
    let mut node = NodeOptions::new(dir);
    node.max_attachment_bytes = max_attachment_bytes;
    node.max_attachment_storage_bytes = max_attachment_storage_bytes;
    node.min_attachment_free_bytes = min_attachment_free_bytes;
    node.attachment_retention_secs = attachment_retention_secs;
    node.serve_local_ipc = true;
    node
}

pub(crate) async fn run_daemon(dir: &Path, options: DaemonOptions) -> Result<()> {
    let options = node_options(dir, options);
    // Reject invalid limits before anything else, as before signal handling.
    options.validate()?;
    // Install service-manager/console signal handling before startup becomes visible.
    let mut shutdown = shutdown_signals()?;
    // A signal during startup ends it cleanly, closing networking already started.
    let Some(node) = Node::start_with(options, shutdown.recv(), |peer| {
        eprintln!("daemon running as {peer}");
    })
    .await?
    else {
        return Ok(());
    };
    // A signal stops the node with the same shutdown as `meshmsg stop`.
    let result = tokio::select! {
        result = node.wait() => result,
        _ = shutdown.recv() => node.stop().await,
    };
    node.resume_panic();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn node_defaults_are_the_daemon_command_defaults() {
        let cli = crate::cli::Cli::try_parse_from(["meshmsg", "daemon"]).unwrap();
        let crate::cli::Command::Daemon { options } = cli.command else {
            panic!("expected the daemon command")
        };
        let mut defaults = NodeOptions::new("state");
        defaults.serve_local_ipc = true;
        assert_eq!(node_options(Path::new("state"), options), defaults);
    }
}
