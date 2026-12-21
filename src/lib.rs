//! meshmsg: small peer-to-peer messaging and file sharing built on iroh.
//!
//! Besides the `meshmsg` command line ([`entry`]), the library exposes the
//! node itself for applications that embed it in-process: initialize a
//! state directory or join it to a topic with [`setup`], start a [`Node`]
//! on it with [`NodeOptions`] (a failed start is classified by
//! [`StartFailure`]), send it [`protocol::Request`]s, and read its
//! [`protocol::Event`]s from a [`Subscription`]. The request, response and
//! event types are the local IPC protocol's, re-exported as [`protocol`].

mod agent_skill;
mod alias;
mod attachment;
mod cli;
mod client_commands;
mod clock;
mod config;
mod contracts;
mod daemon;
mod direct;
mod direct_replay;
mod gossip;
mod ids;
mod invite;
mod ipc;
mod message;
mod no_replace;
mod node;
mod output;
mod persistent;
mod presence;
pub mod setup;

pub use meshmsg_protocol as protocol;
pub use node::{Node, NodeOptions, StartFailure, Subscription};

use anyhow::{Context, Result};
use clap::Parser;
use cli::{AliasCommand, Cli, Command, OffersCommand, SkillCommand};
use std::process::ExitCode;

fn json_mode_requested(arguments: impl IntoIterator<Item = std::ffi::OsString>) -> bool {
    arguments
        .into_iter()
        .skip(1)
        .take_while(|argument| argument != "--")
        .any(|argument| argument == "--json")
}

fn daemon_mode(cli: &Cli) -> bool {
    matches!(&cli.command, Command::Daemon { .. })
}

fn report_failure(error: anyhow::Error, json: bool, daemon: bool) -> ExitCode {
    if json && !daemon {
        // Typed failures carry their authoritative protocol error. Anything
        // else is an unclassified local failure: nothing was submitted to the
        // daemon, so the outcome is known not to have started.
        let failure = error
            .downcast_ref::<contracts::ContractFailure>()
            .cloned()
            .unwrap_or_else(|| {
                contracts::ContractFailure::local(
                    meshmsg_protocol::ErrorCode::CommandFailed,
                    meshmsg_protocol::Outcome::NotStarted,
                )
            });
        println!(
            "{}",
            serde_json::to_string(&failure.into_frame()).expect("protocol error serialization")
        );
    } else {
        eprintln!("error: {error:#}");
    }
    ExitCode::FAILURE
}

pub async fn entry(arguments: Vec<std::ffi::OsString>) -> ExitCode {
    let requested_json = json_mode_requested(arguments.iter().cloned());
    let cli = match Cli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            print!("{error}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            return report_failure(anyhow::anyhow!(error.to_string()), requested_json, false)
        }
    };
    let json = cli.json;
    let daemon = daemon_mode(&cli);
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => report_failure(error, json, daemon),
    }
}

async fn run(cli: Cli) -> Result<()> {
    let dir = cli.state_dir();
    match cli.command {
        Command::Init { force, no_alias } => {
            let mut options = setup::InitOptions::new(&dir);
            options.force = force;
            options.hostname_alias = !no_alias;
            let state = setup::init(options)?;
            print_new_state(cli.json, "initialized", &dir, &state);
        }
        Command::Join {
            input,
            advertise_self,
            force,
            no_alias,
        } => {
            let mut options = setup::JoinOptions::new(&dir, input.into_token()?);
            options.advertise_self = advertise_self;
            options.force = force;
            options.hostname_alias = !no_alias;
            let state = setup::join(options)?;
            print_new_state(cli.json, "joined", &dir, &state);
        }
        Command::Alias { command } => {
            let alias = match command {
                AliasCommand::Show => setup::alias(&dir)?,
                AliasCommand::Set { alias } => setup::set_alias(&dir, &alias)?,
                AliasCommand::Clear => setup::clear_alias(&dir)?,
                AliasCommand::ResetHostname => setup::reset_alias_to_hostname(&dir)?,
            };
            let value = serde_json::json!({
                "type":"alias", "enabled":alias.enabled,
                "hostname":alias.hostname, "custom":alias.custom,
                "alias":alias.effective()
            });
            if cli.json {
                cli::print_result(true, "", value);
            } else if let Some(alias) = alias.effective() {
                println!("{alias}");
            } else {
                println!("alias disabled");
            }
        }
        Command::Daemon { options } => daemon::run_daemon(&dir, options).await?,
        Command::Invite => {
            let invite = setup::invite(&dir)?
                .context("invite is not available yet; run `meshmsg daemon` first")?;
            if cli.json {
                cli::print_result(
                    true,
                    "",
                    serde_json::json!({
                        "type":"invite", "token":invite.token,
                        "advertises_self":invite.advertises_self, "has_invite":true,
                        "bootstrap_peer_count":invite.bootstrap_peer_count,
                        "self_advertised":invite.self_advertised
                    }),
                );
            } else {
                println!("{}", invite.token);
            }
        }
        Command::Stop => client_commands::stop(&dir, cli.json).await?,
        Command::Send {
            operation_id,
            to,
            input,
        } => {
            // Allocate or preserve the retry identity before local body
            // validation, but do not contact the daemon or admit its cache.
            let operation_id =
                operation_id.unwrap_or_else(meshmsg_protocol::OperationId::new_random);
            let private = to.is_some();
            let maximum = if private {
                meshmsg_protocol::MAX_PRIVATE_BODY_BYTES
            } else {
                meshmsg_protocol::MAX_BROADCAST_BODY_BYTES
            };
            let message = input
                .into_message(maximum)
                .and_then(|body| {
                    if private {
                        meshmsg_protocol::PrivateBody::validate(&body)?;
                    } else {
                        meshmsg_protocol::BroadcastBody::validate(&body)?;
                    }
                    Ok(body)
                })
                .map_err(|error| message::invalid_local_message(&operation_id, error))?;
            client_commands::send_once(&dir, operation_id, to.as_deref(), &message, cli.json)
                .await?
        }
        Command::SendStream { to } => {
            client_commands::send_stream(&dir, to.as_deref(), cli.json).await?
        }
        Command::Share { operation_id, path } => {
            client_commands::share(&dir, operation_id, &path, cli.json).await?
        }
        #[cfg(debug_assertions)]
        Command::TestSignAttachmentFixture {
            operation_id,
            name,
            size,
            kind,
        } => {
            anyhow::ensure!(
                std::env::var_os("MESHMSG_TEST_FIXTURE_SIGNER").as_deref()
                    == Some(std::ffi::OsStr::new("1")),
                "test fixture signer is disabled"
            );
            println!(
                "{}",
                attachment::protocol::signed_attachment_fixture(
                    &dir,
                    &operation_id,
                    &kind,
                    &name,
                    size
                )?
            );
        }
        Command::Offers { command } => match command {
            None => client_commands::offers(&dir, cli.json).await?,
            Some(OffersCommand::Remove {
                operation_id,
                offer_id,
                direction,
                provider,
            }) => {
                client_commands::offers_remove(
                    &dir,
                    operation_id,
                    offer_id,
                    direction,
                    provider.as_deref(),
                    cli.json,
                )
                .await?
            }
            Some(OffersCommand::Prune {
                operation_id,
                older_than_secs,
                direction,
                dry_run,
                max_delete,
            }) => {
                client_commands::offers_prune(
                    &dir,
                    operation_id,
                    older_than_secs,
                    direction,
                    dry_run,
                    max_delete,
                    cli.json,
                )
                .await?
            }
        },
        Command::Peers => client_commands::peers(&dir, cli.json).await?,
        Command::Download {
            operation_id,
            input,
            output,
        } => {
            let offer = input.into_offer()?;
            client_commands::download(&dir, operation_id, &offer, &output, cli.json).await?
        }
        Command::Listen => client_commands::listen(&dir, cli.json).await?,
        Command::Chat => client_commands::chat(&dir, cli.json).await?,
        Command::Status => client_commands::status(&dir, cli.json).await?,
        Command::Doctor => client_commands::doctor(&dir, cli.json).await?,
        Command::Skill { command } => match command {
            SkillCommand::Install { agent, force } => {
                let installed = agent_skill::install(agent, force)?;
                let path = installed.path.to_string_lossy();
                let status = if installed.changed {
                    "installed"
                } else {
                    "unchanged"
                };
                cli::print_result(
                    cli.json,
                    &format!("{status} meshmsg skill at {path}"),
                    serde_json::json!({
                        "type":"skill_installed", "name":"meshmsg",
                        "agent":agent.as_str(), "path":path, "changed":installed.changed
                    }),
                );
            }
        },
    }
    Ok(())
}

/// The result of `meshmsg init` (`kind` "initialized") or `meshmsg join`
/// ("joined"): the word alone, or as JSON the state that was committed.
fn print_new_state(json: bool, kind: &str, dir: &std::path::Path, state: &setup::StateSummary) {
    cli::print_result(
        json,
        kind,
        serde_json::json!({
            "type":kind, "state_dir":dir, "peer":state.peer, "topic":state.topic,
            "advertises_self":state.advertises_self, "has_invite":state.has_invite,
            "bootstrap_peer_count":state.bootstrap_peer_count,
            "self_advertised":state.self_advertised,
            "alias":state.alias.effective(), "alias_enabled":state.alias.enabled
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contextual_contract_failure_remains_authoritative() {
        let expected = contracts::ContractFailure::new(
            Some("11111111111111111111111111111111".parse().unwrap()),
            meshmsg_protocol::ProtocolError::new(
                None,
                meshmsg_protocol::ErrorCode::DaemonDisconnected,
                meshmsg_protocol::Outcome::Partial,
            ),
        );
        let error = anyhow::anyhow!("private transport diagnostic").context(expected.clone());
        assert_eq!(
            error.downcast_ref::<contracts::ContractFailure>(),
            Some(&expected)
        );
    }

    #[test]
    fn daemon_mode_comes_only_from_the_parsed_subcommand() {
        let status =
            Cli::try_parse_from(["meshmsg", "--state-dir", "daemon", "--json", "status"]).unwrap();
        assert!(!daemon_mode(&status));

        let daemon = Cli::try_parse_from(["meshmsg", "--state-dir", "state", "daemon"]).unwrap();
        assert!(daemon_mode(&daemon));
    }

    #[test]
    fn json_error_mode_ignores_literals_after_positional_terminator() {
        let args = |values: &[&str]| {
            values
                .iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>()
        };
        assert!(json_mode_requested(args(&[
            "meshmsg", "send", "--json", "hello"
        ])));
        assert!(json_mode_requested(args(&["meshmsg", "--json", "status"])));
        assert!(!json_mode_requested(args(&[
            "meshmsg", "send", "--", "--json"
        ])));
        assert!(!json_mode_requested(args(&[
            "meshmsg", "send", "--", "text", "--json"
        ])));
    }
}
