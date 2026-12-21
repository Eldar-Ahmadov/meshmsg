//! meshmsg: small peer-to-peer messaging and file sharing built on iroh.
//!
//! Besides the `meshmsg` command line ([`entry`]), the library exposes the
//! node itself for applications that embed it in-process: start a [`Node`]
//! on an initialized state directory with [`NodeOptions`], send it
//! [`protocol::Request`]s, and read its [`protocol::Event`]s from a
//! [`Subscription`]. The request, response and event types are the local
//! IPC protocol's, re-exported as [`protocol`].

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

pub use meshmsg_protocol as protocol;
pub use node::{Node, NodeOptions, Subscription};

use alias::AliasConfig;
use anyhow::{Context, Result};
use clap::Parser;
use cli::{AliasCommand, Cli, Command, OffersCommand, SkillCommand};
use config::State;
use invite::Invite;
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
            let mut alias = AliasConfig::prepare(!no_alias)?;
            let state = State::new_topic();
            let peer = ids::peer_id(state.save_new_with_alias(&dir, force, &mut alias)?);
            cli::print_result(
                cli.json,
                "initialized",
                serde_json::json!({
                    "type":"initialized", "state_dir":dir, "peer":peer,
                    "topic":state.topic, "advertises_self":true, "has_invite":false,
                    "bootstrap_peer_count":0, "self_advertised":false,
                    "alias":alias.effective(), "alias_enabled":alias.enabled()
                }),
            );
        }
        Command::Join {
            input,
            advertise_self,
            force,
            no_alias,
        } => {
            let token = input.into_token()?;
            let invite: Invite = token.parse()?;
            let mut alias = AliasConfig::prepare(!no_alias)?;
            let (state, peer, bootstrap_peer_count) =
                save_joined_state(&dir, token, &invite, advertise_self, force, &mut alias)?;
            cli::print_result(
                cli.json,
                "joined",
                serde_json::json!({
                    "type":"joined", "state_dir":dir, "peer":peer, "topic":state.topic,
                    "advertises_self":advertise_self, "has_invite":true,
                    "bootstrap_peer_count":bootstrap_peer_count, "self_advertised":false,
                    "alias":alias.effective(), "alias_enabled":alias.enabled()
                }),
            );
        }
        Command::Alias { command } => {
            let config = match command {
                AliasCommand::Show => {
                    let (state, secret) = State::load_for_doctor(&dir)?;
                    state.validate_for_identity(secret.public())?;
                    AliasConfig::load_for_identity(&dir, secret.public())?
                }
                AliasCommand::Set { alias } => AliasConfig::set(&dir, &alias)?,
                AliasCommand::Clear => AliasConfig::clear(&dir)?,
                AliasCommand::ResetHostname => AliasConfig::reset_hostname(&dir)?,
            };
            let value = serde_json::json!({
                "type":"alias", "enabled":config.enabled(),
                "hostname":config.hostname(), "custom":config.custom(),
                "alias":config.effective()
            });
            if cli.json {
                cli::print_result(true, "", value);
            } else if let Some(alias) = config.effective() {
                println!("{alias}");
            } else {
                println!("alias disabled");
            }
        }
        Command::Daemon { options } => daemon::run_daemon(&dir, options).await?,
        Command::Invite => {
            let (state, secret) = State::load_for_doctor(&dir)?;
            let invite = state.validate()?;
            let (token, invite) = state
                .invite
                .zip(invite)
                .context("invite is not available yet; run `meshmsg daemon` first")?;
            let self_advertised = invite
                .bootstrap_peers
                .iter()
                .any(|peer| peer.id == secret.public());
            if cli.json {
                cli::print_result(
                    true,
                    "",
                    serde_json::json!({
                        "type":"invite", "token":token,
                        "advertises_self":state.advertise_self, "has_invite":true,
                        "bootstrap_peer_count":invite.bootstrap_peers.len(),
                        "self_advertised":self_advertised
                    }),
                );
            } else {
                println!("{token}");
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

fn save_joined_state(
    dir: &std::path::Path,
    token: String,
    invite: &Invite,
    advertise_self: bool,
    force: bool,
    alias: &mut AliasConfig,
) -> Result<(State, meshmsg_protocol::PeerId, usize)> {
    // A newly generated identity cannot already be in this invite. Check before
    // save_new creates an identity generation or replaces committed state.
    if advertise_self {
        invite.ensure_room_for_new_bootstrap_peer()?;
    }
    let bootstrap_peer_count = invite.bootstrap_peers.len();
    let state = State::from_invite(token, invite, advertise_self);
    let peer = ids::peer_id(state.save_new_with_alias(dir, force, alias)?);
    Ok((state, peer, bootstrap_peer_count))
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
    use crate::invite::MAX_BOOTSTRAP_PEERS;
    use iroh::{EndpointAddr, SecretKey};
    use iroh_gossip::TopicId;

    #[test]
    fn advertising_join_preflights_capacity_before_replacing_state() {
        let dir = std::env::temp_dir().join(format!(
            "meshmsg-join-preflight-test-{}",
            rand::random::<u64>()
        ));
        State::new_topic().save_new(&dir, false).unwrap();
        let config_before = std::fs::read(dir.join("config.json")).unwrap();
        let files_before = std::fs::read_dir(&dir).unwrap().count();
        let invite = Invite {
            topic: TopicId::from_bytes([9; 32]),
            bootstrap_peers: (0..MAX_BOOTSTRAP_PEERS)
                .map(|_| EndpointAddr::new(SecretKey::generate().public()))
                .collect(),
        };

        let mut alias = AliasConfig::prepare(false).unwrap();
        let error = save_joined_state(&dir, invite.to_string(), &invite, true, true, &mut alias)
            .unwrap_err();

        assert!(error.to_string().contains("maximum"));
        assert_eq!(
            std::fs::read(dir.join("config.json")).unwrap(),
            config_before
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), files_before);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
