//! The agent's loop: each round, it reads the interface and the mailbox, runs the pair and link
//! decisions, and carries out their actions.

use crate::{
    agent::{self, Agent},
    client::{LinkReply, MailboxClient},
    control::{self, Call, Outcome, Target, Targets, Waiters},
    interface::{self, ServerLink},
    kem,
    link::{self, Link, Now, Rotation, Step},
    process,
    protocol::{LinkAnswer, derive_link_psk, link_confirmation},
    store::LinkStore,
};
use anyhow::{Context, Error, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use getrandom::SysRng;
use rand_core::UnwrapErr;
use std::{
    net::SocketAddr,
    os::unix::net::UnixStream,
    path::PathBuf,
    process::Command,
    rc::Rc,
    sync::mpsc::{Receiver, RecvTimeoutError},
    time::{Duration, Instant, SystemTime},
};
use wireguard_control::{Backend, Device, InterfaceName, Key};

pub struct Config {
    pub interface: InterfaceName,
    pub backend: Backend,
    /// The mailbox's address, on the innernet server's innernet IP.
    pub mailbox: SocketAddr,
    pub poll: Duration,
    /// Where the control socket goes.
    pub run_dir: PathBuf,
    pub pairs: agent::Settings,
    /// `None` disables link rotation.
    pub link: Option<LinkConfig>,
}

pub struct LinkConfig {
    pub settings: link::Settings,
    /// Where the link's candidate PSKs are kept.
    pub state_dir: PathBuf,
    /// The innernet client program, run as `<innernet> --backend <b> set-link-psk <interface>`.
    pub innernet: String,
}

struct LinkRotation {
    link: Link,
    store: LinkStore,
    /// The candidates as last stored.
    stored: Vec<Key>,
    innernet: String,
}

/// Runs the agent until the process stops.
pub fn run(config: Config) -> Result<(), Error> {
    let device = Device::get(&config.interface, config.backend).context("reading the interface")?;
    let public_key = device
        .public_key
        .context("the interface has no public key")?;
    let mut link_rotation = match &config.link {
        Some(link_config) => {
            let store = LinkStore::new(&link_config.state_dir, &config.interface);
            let stored = store.load()?;
            Some(LinkRotation {
                link: Link::new(stored.clone(), link_config.settings, now()),
                store,
                stored,
                innernet: link_config.innernet.clone(),
            })
        }
        None => None,
    };
    let mut agent = Agent::new(public_key, config.pairs);
    let client = MailboxClient::new(config.mailbox);
    let calls = control::listen(&config.run_dir, &config.interface)?;
    let mut waiters = Waiters::default();
    log::info!(
        "agent for {} using mailbox {}",
        config.interface.as_str_lossy(),
        config.mailbox
    );
    let mut new_calls = Vec::new();
    loop {
        let mut link_callers = Vec::new();
        let is_link_enabled = link_rotation.is_some();
        for call in new_calls.drain(..) {
            admit(
                call,
                &mut agent,
                &mut waiters,
                &mut link_callers,
                is_link_enabled,
                &config,
            );
        }
        if let Err(e) = run_pairs(&mut agent, &mut waiters, &client, &config) {
            log::warn!("pairs: {e:#}");
        }
        if let Some(rotation) = &mut link_rotation {
            let mode = if link_callers.is_empty() {
                Rotation::WhenDue
            } else {
                Rotation::Now
            };
            let outcome = match run_link(rotation, &client, &config, mode) {
                Ok(LinkRound::Rotated) => Outcome::Rotated,
                Ok(LinkRound::Waited | LinkRound::TriedCandidate) => {
                    Outcome::Failed("the link is down".into())
                }
                Ok(LinkRound::Unsettled) => Outcome::Failed(
                    "no handshake has confirmed the link's PSK yet; retry within 2 minutes".into(),
                ),
                Err(e) => {
                    log::warn!("server link: {e:#}");
                    Outcome::Failed(format!("{e:#}"))
                }
            };
            for caller in link_callers {
                control::answer(&caller, Target::Link, outcome.clone());
            }
        }
        waiters.expire(Instant::now());
        new_calls = wait_for_calls(&calls, config.poll)?;
    }
}

/// The calls received within `poll`, or none: the next round starts as soon as one arrives.
fn wait_for_calls(calls: &Receiver<Call>, poll: Duration) -> Result<Vec<Call>, Error> {
    match calls.recv_timeout(poll) {
        Ok(call) => Ok([call].into_iter().chain(calls.try_iter()).collect()),
        Err(RecvTimeoutError::Timeout) => Ok(Vec::new()),
        Err(RecvTimeoutError::Disconnected) => bail!("the control socket stopped"),
    }
}

/// Starts what `call` asks for: pair exchanges, whose waiters are answered when the new PSK is
/// set, and the link's rotation this round, whose callers go into `link_callers`. Targets that
/// can't be started are answered at once.
fn admit(
    call: Call,
    agent: &mut Agent,
    waiters: &mut Waiters,
    link_callers: &mut Vec<Rc<UnixStream>>,
    is_link_enabled: bool,
    config: &Config,
) {
    let stream = Rc::new(call.stream);
    let peers = Device::get(&config.interface, config.backend)
        .map(|device| interface::pair_peers(&device, config.mailbox.ip(), SystemTime::now()))
        .map_err(|e| format!("reading the interface: {e}"));
    let targets = match call.request.targets {
        Targets::All => is_link_enabled
            .then_some(Target::Link)
            .into_iter()
            .chain(peers.iter().flatten().map(|peer| Target::Peer(peer.ip)))
            .collect(),
        Targets::Only(targets) => targets,
    };
    for target in targets {
        match target {
            Target::Link if is_link_enabled => link_callers.push(Rc::clone(&stream)),
            Target::Link => {
                let outcome = Outcome::Failed("link rotation is disabled".into());
                control::answer(&stream, target, outcome);
            }
            Target::Peer(ip) => {
                let peer = peers
                    .as_ref()
                    .map(|peers| peers.iter().find(|peer| peer.ip == ip));
                match peer {
                    Ok(Some(peer)) => {
                        agent.request_exchange(&peer.public_key);
                        waiters.add(ip, Rc::clone(&stream), call.deadline);
                    }
                    Ok(None) => {
                        let outcome = Outcome::Failed("no such peer on the interface".into());
                        control::answer(&stream, target, outcome);
                    }
                    Err(e) => control::answer(&stream, target, Outcome::Failed(e.clone())),
                }
            }
        }
    }
}

fn now() -> Now {
    Now {
        wall: SystemTime::now(),
        monotonic: Instant::now(),
    }
}

fn run_pairs(
    agent: &mut Agent,
    waiters: &mut Waiters,
    client: &MailboxClient,
    config: &Config,
) -> Result<(), Error> {
    let device = Device::get(&config.interface, config.backend).context("reading the interface")?;
    let peers = interface::pair_peers(&device, config.mailbox.ip(), SystemTime::now());
    let inbox = client.receive().context("receiving")?;
    for action in agent.step(Instant::now(), &peers, inbox, &mut UnwrapErr(SysRng)) {
        match action {
            agent::Action::Send { to, message } => {
                if let Err(e) = client.send(to, &message) {
                    log::warn!("sending to {to}: {e:#}");
                }
            }
            agent::Action::SendThenSetPsk { peer, message, psk } => {
                // If the answer did arrive, the initiator sets the PSK: a new exchange fixes
                // the mismatch.
                if let Err(e) = client.send(peer.ip, &message) {
                    log::warn!("sending to {}: {e:#}", peer.ip);
                    agent.request_exchange(&peer.public_key);
                    continue;
                }
                set_pair_psk(agent, waiters, config, &device, &peer, psk);
            }
            agent::Action::SetPsk { peer, psk } => {
                set_pair_psk(agent, waiters, config, &device, &peer, psk)
            }
        }
    }
    Ok(())
}

/// Sets the pair's new PSK; if that fails, the pair gets a new exchange (its waiters keep
/// waiting).
fn set_pair_psk(
    agent: &mut Agent,
    waiters: &mut Waiters,
    config: &Config,
    device: &Device,
    peer: &agent::Peer,
    psk: Key,
) {
    match interface::set_psk(
        &config.interface,
        config.backend,
        device,
        &peer.public_key,
        psk,
    ) {
        Ok(()) => {
            log::info!("{}: new PSK set", peer.ip);
            waiters.answer(peer.ip, &Outcome::Rotated);
        }
        Err(e) => {
            log::warn!("{}: setting the PSK: {e}", peer.ip);
            agent.request_exchange(&peer.public_key);
        }
    }
}

/// What a round did with the server link.
enum LinkRound {
    /// The link works on its front candidate, and no rotation is due; or it is dead and the
    /// next candidate isn't due yet.
    Waited,
    /// The link's PSK isn't confirmed by a handshake yet: it changed outside the agent, or the
    /// agent just started.
    Unsettled,
    TriedCandidate,
    Rotated,
}

fn run_link(
    rotation: &mut LinkRotation,
    client: &MailboxClient,
    config: &Config,
    mode: Rotation,
) -> Result<LinkRound, Error> {
    let device = Device::get(&config.interface, config.backend).context("reading the interface")?;
    let server = interface::server_link(&device, config.mailbox.ip());
    let link_psk = server.as_ref().and_then(|server| server.psk.as_ref());
    let last_handshake = server.as_ref().and_then(|server| server.last_handshake);
    let now = now();
    let result = match rotation.link.step(link_psk, last_handshake, now, mode) {
        Step::Wait if rotation.link.is_settled(link_psk) => Ok(LinkRound::Waited),
        Step::Wait => Ok(LinkRound::Unsettled),
        Step::Try(candidate) => {
            log::warn!("the server link is down: trying another candidate PSK");
            rotation.link.record_change(now.wall);
            set_link_psk(&rotation.innernet, config, &candidate).map(|()| LinkRound::TriedCandidate)
        }
        Step::Rotate => {
            let (Some(server), Some(public_key)) = (&server, &device.public_key) else {
                bail!("rotation due on a link without a server peer");
            };
            rotate(rotation, client, config, public_key, server).map(|()| LinkRound::Rotated)
        }
    };
    if let Err(e) = rotation.save_if_changed() {
        log::warn!("saving the candidate PSKs: {e:#}");
    }
    result
}

/// Runs one link exchange; the server applies the new PSK before replying.
fn rotate(
    rotation: &mut LinkRotation,
    client: &MailboxClient,
    config: &Config,
    public_key: &Key,
    server: &ServerLink,
) -> Result<(), Error> {
    let current = server.psk.as_ref().context("the server link has no PSK")?;
    let offer = client.link_offer().context("getting an offer")?;
    let answered = kem::answer(&offer, &mut UnwrapErr(SysRng))?;
    let next = derive_link_psk(
        &answered.secret,
        current,
        public_key,
        &server.public_key,
        offer.id,
    );
    rotation.link.start_rotation(next.clone());
    // The server may apply it from here on: it must be a candidate even after a crash.
    rotation.save_if_changed()?;
    let answer = LinkAnswer {
        answer: answered.answer,
        confirmation: STANDARD.encode(link_confirmation(&next, offer.id)),
    };
    let reply = client.link_answer(&answer);
    if reply
        .as_ref()
        .is_ok_and(|reply| *reply == LinkReply::Refused)
    {
        rotation.link.rotation_refused(&next);
        bail!("the server refused the rotation");
    }
    rotation.link.record_change(SystemTime::now());
    reply.context("answering the offer; the server may have the new PSK")?;
    set_link_psk(&rotation.innernet, config, &next)?;
    log::info!("server link PSK rotated");
    Ok(())
}

/// Saves and applies `psk` as the server-link PSK with `innernet set-link-psk`.
fn set_link_psk(innernet: &str, config: &Config, psk: &Key) -> Result<(), Error> {
    let status = process::run_with_stdin(
        Command::new(innernet).args([
            "--backend",
            &config.backend.to_string(),
            "set-link-psk",
            &config.interface.to_string(),
        ]),
        &psk.to_base64(),
    )?;
    ensure!(status.success(), "innernet set-link-psk failed: {status}");
    Ok(())
}

impl LinkRotation {
    fn save_if_changed(&mut self) -> Result<(), Error> {
        if self.link.keys() == self.stored {
            return Ok(());
        }
        self.store.save(self.link.keys())?;
        self.stored = self.link.keys().to_vec();
        Ok(())
    }
}
