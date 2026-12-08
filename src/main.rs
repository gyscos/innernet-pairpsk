//! Post-quantum, rotating WireGuard PSKs for an innernet network.
//!
//! The mailbox runs next to innernet-server; each peer runs an agent. Agents exchange ML-KEM
//! messages through the mailbox, over their links to the server: with each other for the PSKs of
//! their pairs, and with the mailbox to rotate their own link's PSK. The server only sees public
//! data, and a pair never needs a direct path for its exchange.

mod agent;
mod client;
mod control;
mod interface;
mod kem;
mod link;
mod link_apply;
mod link_server;
mod mailbox;
mod process;
mod protocol;
mod runner;
mod store;

use anyhow::{Context, Error};
use clap::{Parser, Subcommand};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};
use wireguard_control::{Backend, InterfaceName};

const DEFAULT_RUN_DIR: &str = "/run/innernet-pairpsk";

#[derive(Parser)]
#[command(version, about)]
struct Opts {
    /// The WireGuard backend, also passed to the innernet programs.
    #[arg(long, global = true, default_value_t = Backend::default())]
    backend: Backend,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Relay messages between agents, and rotate server links if `--interface` is given. Listen
    /// on the innernet server's own innernet IP.
    Mailbox {
        /// Address to listen on, e.g. 10.42.0.1:51821.
        #[arg(long)]
        listen: SocketAddr,

        /// Seconds an undelivered message is kept.
        #[arg(long, default_value_t = 600)]
        ttl_s: u64,

        /// The innernet server's interface: enables link rotation.
        #[arg(long)]
        interface: Option<InterfaceName>,

        /// The command running `link-apply` as root, split on spaces, e.g.
        /// "sudo -n /usr/local/bin/innernet-pairpsk link-apply". Default: this program.
        #[arg(long)]
        link_apply_command: Option<String>,
    },

    /// Apply a server-link rotation (run by the mailbox, as root): derive the link's next PSK
    /// from the exchange's shared secret and its current PSK, check the client's confirmation,
    /// and hand the PSK to `innernet-server set-link-psk`. Exits with 3 if it refuses.
    LinkApply {
        interface: InterfaceName,

        /// The peer's innernet IP.
        peer: IpAddr,

        /// The exchange's id.
        id: u64,
    },

    /// Keep this peer's PSKs up to date: with the other peers of an innernet interface, and on
    /// its link to the server.
    Agent {
        interface: InterfaceName,

        /// The mailbox's address, on the innernet server's innernet IP.
        #[arg(long)]
        mailbox: SocketAddr,

        /// Seconds between checks of the mailbox and the interface.
        #[arg(long, default_value_t = 5)]
        poll_s: u64,

        /// Seconds a pair keeps a PSK before a new exchange.
        #[arg(long, default_value_t = 300)]
        rotation_s: u64,

        /// Seconds to wait for an answer before offering again.
        #[arg(long, default_value_t = 30)]
        answer_timeout_s: u64,

        /// Seconds the server link keeps a PSK before a new exchange; 0 disables link rotation.
        #[arg(long, default_value_t = 3600)]
        link_rotation_s: u64,

        /// Where the server link's candidate PSKs are kept.
        #[arg(long, default_value = "/var/lib/innernet-pairpsk")]
        state_dir: PathBuf,

        /// The innernet client program.
        #[arg(long, default_value = "innernet")]
        innernet: String,

        /// Where the control socket goes, for `rotate`.
        #[arg(long, default_value = DEFAULT_RUN_DIR)]
        run_dir: PathBuf,
    },

    /// Ask the running agent to rotate now, through the usual exchanges: the server link and
    /// every pair, or only those given. Waits for each and exits 0 if every target rotated.
    ///
    /// The link counts as rotated once both ends have the new PSK. A pair counts as rotated once
    /// this end has it: if this end is the initiator, the other end already has it too;
    /// otherwise the other end sets it at its next poll. The current session carries on with the
    /// old PSK until the next handshake, within about 2 minutes.
    Rotate {
        interface: InterfaceName,

        /// Rotate the server link.
        #[arg(long)]
        link: bool,

        /// Rotate the pair with this peer (innernet IP); repeatable.
        #[arg(long)]
        peer: Vec<IpAddr>,

        /// Seconds to wait for each rotation.
        #[arg(long, default_value_t = 60)]
        timeout_s: u64,

        /// Where the agent's control socket is.
        #[arg(long, default_value = DEFAULT_RUN_DIR)]
        run_dir: PathBuf,
    },
}

fn main() -> Result<(), Error> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let Opts { backend, command } = Opts::parse();
    match command {
        Command::Mailbox {
            listen,
            ttl_s,
            interface,
            link_apply_command,
        } => {
            let applier = match interface {
                Some(interface) => Some(link_server::Applier {
                    command: apply_command(link_apply_command)?,
                    interface,
                    backend,
                }),
                None => None,
            };
            mailbox::serve(listen, Duration::from_secs(ttl_s), applier)
        }
        Command::LinkApply {
            interface,
            peer,
            id,
        } => match link_apply::run(&interface, backend, peer, id)? {
            link_apply::Outcome::Applied => Ok(()),
            link_apply::Outcome::Refused => std::process::exit(link_apply::EXIT_REFUSED),
        },
        Command::Agent {
            interface,
            mailbox,
            poll_s,
            rotation_s,
            answer_timeout_s,
            link_rotation_s,
            state_dir,
            innernet,
            run_dir,
        } => runner::run(runner::Config {
            interface,
            backend,
            mailbox,
            poll: Duration::from_secs(poll_s),
            run_dir,
            pairs: agent::Settings {
                rotation: Duration::from_secs(rotation_s),
                answer_timeout: Duration::from_secs(answer_timeout_s),
            },
            link: (link_rotation_s > 0).then(|| runner::LinkConfig {
                settings: link::Settings::new(Duration::from_secs(link_rotation_s)),
                state_dir,
                innernet,
            }),
        }),
        Command::Rotate {
            interface,
            link,
            peer,
            timeout_s,
            run_dir,
        } => rotate(&run_dir, &interface, link, peer, timeout_s),
    }
}

/// Runs `rotate`, printing each reply; fails unless every target rotated.
fn rotate(
    run_dir: &std::path::Path,
    interface: &InterfaceName,
    link: bool,
    peers: Vec<IpAddr>,
    timeout_s: u64,
) -> Result<(), Error> {
    let targets = if !link && peers.is_empty() {
        control::Targets::All
    } else {
        let link = link.then_some(control::Target::Link);
        control::Targets::Only(
            link.into_iter()
                .chain(peers.into_iter().map(control::Target::Peer))
                .collect(),
        )
    };
    let request = control::Request { targets, timeout_s };
    let mut replies = 0;
    let mut failures = 0;
    for reply in control::request(run_dir, interface, &request)? {
        let reply = reply?;
        replies += 1;
        match reply.outcome {
            control::Outcome::Rotated => println!("{}: rotated", reply.target),
            control::Outcome::Failed(reason) => {
                failures += 1;
                println!("{}: failed: {reason}", reply.target);
            }
        }
    }
    anyhow::ensure!(replies > 0, "nothing to rotate");
    anyhow::ensure!(failures == 0, "{failures} of {replies} rotations failed");
    Ok(())
}

/// `command` split on spaces, or this program's `link-apply`.
fn apply_command(command: Option<String>) -> Result<Vec<String>, Error> {
    if let Some(command) = command {
        return Ok(command.split_whitespace().map(str::to_owned).collect());
    }
    let program = std::env::current_exe().context("locating this program")?;
    Ok(vec![program.display().to_string(), "link-apply".into()])
}
