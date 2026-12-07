//! The agent's decisions, free of I/O: given the interface's pair peers and the received
//! messages, what to send and which PSKs to set.
//!
//! In each pair, the peer with the smaller public key is the initiator. It sends a fresh ML-KEM
//! encapsulation key; the responder encapsulates a secret to it, answers, and sets the derived
//! PSK; the initiator sets it on receiving the answer. Lost messages and lost PSKs (e.g. an
//! interface brought down and up) heal by themselves: the initiator offers again after a timeout
//! or a request, and the responder requests an exchange while it has no PSK.

use crate::{
    kem::{self, OpenOffer},
    protocol::{Envelope, Message, derive_psk},
};
use anyhow::{Error, bail};
use rand_core::CryptoRng;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    time::{Duration, Instant},
};
use wireguard_control::Key;

/// A peer of the interface other than the server.
#[derive(Clone, Debug)]
pub struct Peer {
    pub public_key: Key,
    /// The peer's innernet IP, which the mailbox uses as its address.
    pub ip: IpAddr,
    /// The pair has no PSK, or its PSK stopped working.
    pub needs_psk: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// How long a pair keeps a PSK before the initiator starts a new exchange.
    pub rotation: Duration,
    /// How long the initiator waits for an answer, and the responder between requests.
    pub answer_timeout: Duration,
}

#[derive(Debug)]
pub enum Action {
    Send {
        to: IpAddr,
        message: Message,
    },
    /// Send `message` to `peer`, then set `psk` only if sending worked: the initiator can't
    /// derive the PSK without the answer.
    SendThenSetPsk {
        peer: Peer,
        message: Message,
        psk: Key,
    },
    SetPsk {
        peer: Peer,
        psk: Key,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Initiator,
    Responder,
}

#[derive(Default)]
struct Pair {
    /// Initiator: the offer awaiting its answer.
    pending: Option<OpenOffer>,
    /// When this agent last derived the pair's PSK.
    rotated: Option<Instant>,
    /// The pair needs a new PSK before its rotation is due.
    needs_exchange: bool,
    /// Responder: when this agent last sent a request.
    requested: Option<Instant>,
}

pub struct Agent {
    public_key: Key,
    settings: Settings,
    pairs: HashMap<Key, Pair>,
}

impl Agent {
    /// `public_key`: this agent's WireGuard public key.
    pub fn new(public_key: Key, settings: Settings) -> Self {
        Self {
            public_key,
            settings,
            pairs: HashMap::new(),
        }
    }

    /// The actions for this round, in order.
    pub fn step(
        &mut self,
        now: Instant,
        peers: &[Peer],
        inbox: Vec<Envelope>,
        rng: &mut impl CryptoRng,
    ) -> Vec<Action> {
        self.pairs
            .retain(|key, _| peers.iter().any(|peer| peer.public_key == *key));
        let mut actions = Vec::new();
        // Peers whose PSK this round sets: `peers` predates it, so they must not look keyless.
        let mut keyed = HashSet::new();
        for envelope in inbox {
            let Some(peer) = peers.iter().find(|peer| peer.ip == envelope.from) else {
                log::debug!("ignoring a message from unknown peer {}", envelope.from);
                continue;
            };
            match self.receive(now, peer, envelope.message, rng) {
                Ok(Some(action)) => {
                    keyed.insert(peer.public_key.clone());
                    actions.push(action);
                }
                Ok(None) => {}
                Err(e) => log::warn!("{}: {e:#}", peer.ip),
            }
        }
        for peer in peers.iter().filter(|p| !keyed.contains(&p.public_key)) {
            actions.extend(self.start_exchange(now, peer, rng));
        }
        actions
    }

    /// Marks the pair with `peer` as needing a new exchange: the initiator offers, the responder
    /// asks for one. Used when an action failed, or when asked to rotate.
    pub fn request_exchange(&mut self, peer: &Key) {
        self.pairs.entry(peer.clone()).or_default().needs_exchange = true;
    }

    fn role(&self, peer: &Peer) -> Role {
        if self.public_key.0 < peer.public_key.0 {
            Role::Initiator
        } else {
            Role::Responder
        }
    }

    fn receive(
        &mut self,
        now: Instant,
        peer: &Peer,
        message: Message,
        rng: &mut impl CryptoRng,
    ) -> Result<Option<Action>, Error> {
        let role = self.role(peer);
        let (initiator, responder) = match role {
            Role::Initiator => (&self.public_key, &peer.public_key),
            Role::Responder => (&peer.public_key, &self.public_key),
        };
        let pair = self.pairs.entry(peer.public_key.clone()).or_default();
        match (role, message) {
            (Role::Responder, Message::Offer(offer)) => {
                let answered = kem::answer(&offer, rng)?;
                pair.rotated = Some(now);
                pair.needs_exchange = false;
                pair.requested = None;
                Ok(Some(Action::SendThenSetPsk {
                    peer: peer.clone(),
                    message: Message::Answer(answered.answer),
                    psk: derive_psk(&answered.secret, initiator, responder, offer.id),
                }))
            }
            (Role::Initiator, Message::Answer(answer)) => {
                let Some(pending) = pair.pending.as_ref().filter(|p| p.id == answer.id) else {
                    log::debug!("{}: ignoring the answer to an older offer", peer.ip);
                    return Ok(None);
                };
                let secret = pending.open(&answer)?;
                pair.pending = None;
                pair.rotated = Some(now);
                pair.needs_exchange = false;
                Ok(Some(Action::SetPsk {
                    peer: peer.clone(),
                    psk: derive_psk(&secret, initiator, responder, answer.id),
                }))
            }
            (Role::Initiator, Message::Request) => {
                pair.needs_exchange = true;
                Ok(None)
            }
            (role, message) => bail!("unexpected message for the {role:?}: {message:?}"),
        }
    }

    /// Initiator: an offer if the pair is due for a PSK and no recent offer is pending.
    /// Responder: a request if the pair has no usable PSK and no recent request was sent.
    fn start_exchange(
        &mut self,
        now: Instant,
        peer: &Peer,
        rng: &mut impl CryptoRng,
    ) -> Option<Action> {
        let role = self.role(peer);
        let settings = self.settings;
        let pair = self.pairs.entry(peer.public_key.clone()).or_default();
        let is_recent = |time: Instant| now.duration_since(time) < settings.answer_timeout;
        let needs_psk = pair.needs_exchange || peer.needs_psk;
        match role {
            Role::Initiator => {
                if pair.pending.as_ref().is_some_and(|p| is_recent(p.created)) {
                    return None;
                }
                let is_due = needs_psk
                    || pair
                        .rotated
                        .is_none_or(|time| now.duration_since(time) >= settings.rotation);
                // A pending offer that got no answer in time is made again even if not due.
                if !is_due && pair.pending.is_none() {
                    return None;
                }
                let (offer, open) = kem::offer(rng, now);
                pair.pending = Some(open);
                Some(Action::Send {
                    to: peer.ip,
                    message: Message::Offer(offer),
                })
            }
            Role::Responder => {
                if !needs_psk || pair.requested.is_some_and(is_recent) {
                    return None;
                }
                pair.requested = Some(now);
                Some(Action::Send {
                    to: peer.ip,
                    message: Message::Request,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mailbox::Mailbox;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    const SETTINGS: Settings = Settings {
        rotation: Duration::from_secs(300),
        answer_timeout: Duration::from_secs(30),
    };
    const POLL: Duration = Duration::from_secs(5);
    const MAILBOX_TTL: Duration = Duration::from_secs(600);

    /// One side of a pair: its agent and the PSK set on its interface for the other side.
    struct Side {
        agent: Agent,
        ip: IpAddr,
        public_key: Key,
        psk: Option<Key>,
        psk_sets: usize,
        /// The pair had handshakes, but none for a while.
        is_dead: bool,
    }

    impl Side {
        fn set_psk(&mut self, psk: Key) {
            self.psk = Some(psk);
            self.psk_sets += 1;
            self.is_dead = false;
        }
    }

    /// Two agents talking through a mailbox, with a fake clock.
    struct Simulation {
        sides: [Side; 2],
        mailbox: Mailbox,
        now: Instant,
        rng: ChaCha20Rng,
    }

    impl Simulation {
        fn new() -> Self {
            let side = |last: u8| Side {
                agent: Agent::new(Key([last; 32]), SETTINGS),
                ip: IpAddr::from([10, 42, 0, last]),
                public_key: Key([last; 32]),
                psk: None,
                psk_sets: 0,
                is_dead: false,
            };
            Self {
                sides: [side(2), side(3)],
                mailbox: Mailbox::new(MAILBOX_TTL),
                now: Instant::now(),
                rng: ChaCha20Rng::seed_from_u64(1),
            }
        }

        /// One poll of each side, then the clock moves on by [`POLL`].
        fn round(&mut self) {
            for index in 0..2 {
                self.poll(index);
            }
            self.now += POLL;
        }

        /// One poll of side `index`.
        fn poll(&mut self, index: usize) {
            let other = &self.sides[1 - index];
            let peer = Peer {
                public_key: other.public_key.clone(),
                ip: other.ip,
                needs_psk: self.sides[index].psk.is_none() || self.sides[index].is_dead,
            };
            let side = &mut self.sides[index];
            let inbox = self.mailbox.take(side.ip, self.now);
            let actions = side.agent.step(self.now, &[peer], inbox, &mut self.rng);
            for action in actions {
                match action {
                    Action::Send { to, message } => {
                        self.mailbox.post(side.ip, to, message, self.now).unwrap()
                    }
                    Action::SendThenSetPsk { peer, message, psk } => {
                        self.mailbox
                            .post(side.ip, peer.ip, message, self.now)
                            .unwrap();
                        side.set_psk(psk);
                    }
                    Action::SetPsk { psk, .. } => side.set_psk(psk),
                }
            }
        }

        fn run(&mut self, duration: Duration) {
            let end = self.now + duration;
            while self.now < end {
                self.round();
            }
        }

        fn psks(&self) -> [Option<Key>; 2] {
            [self.sides[0].psk.clone(), self.sides[1].psk.clone()]
        }

        fn assert_agreed(&self) -> Key {
            let [a, b] = self.psks();
            assert!(a.is_some(), "no PSK");
            assert_eq!(a, b);
            a.unwrap()
        }
    }

    #[test]
    fn test_new_pair_agrees_in_one_exchange() {
        let mut simulation = Simulation::new();
        simulation.run(POLL * 5);
        simulation.assert_agreed();
        let sets = simulation.sides.each_ref().map(|side| side.psk_sets);
        assert_eq!(sets, [1, 1]);
    }

    #[test]
    fn test_rotation() {
        let mut simulation = Simulation::new();
        simulation.run(POLL * 3);
        let first = simulation.assert_agreed();
        // The responder sets the new PSK one poll before the initiator.
        simulation.run(SETTINGS.rotation + POLL * 2);
        let second = simulation.assert_agreed();
        assert_ne!(first, second);
    }

    #[test]
    fn test_responder_lost_psk_requests_exchange() {
        let mut simulation = Simulation::new();
        simulation.run(POLL * 3);
        let first = simulation.assert_agreed();
        simulation.sides[1].psk = None;
        simulation.run(POLL * 4);
        assert_ne!(simulation.assert_agreed(), first);
    }

    #[test]
    fn test_initiator_lost_psk_offers_again() {
        let mut simulation = Simulation::new();
        simulation.run(POLL * 3);
        let first = simulation.assert_agreed();
        simulation.sides[0].psk = None;
        simulation.run(POLL * 3);
        assert_ne!(simulation.assert_agreed(), first);
    }

    #[test]
    fn test_dead_pair_gets_a_new_psk() {
        let mut simulation = Simulation::new();
        simulation.run(POLL * 3);
        let first = simulation.assert_agreed();
        // The responder missed a rotation: the PSKs differ, and handshakes stopped.
        simulation.sides[1].psk = Some(Key([9; 32]));
        for side in &mut simulation.sides {
            side.is_dead = true;
        }
        simulation.run(POLL * 3);
        assert_ne!(simulation.assert_agreed(), first);
    }

    #[test]
    fn test_requested_exchange_from_either_side() {
        let mut simulation = Simulation::new();
        simulation.run(POLL * 3);
        let mut previous = simulation.assert_agreed();
        for side in [0, 1, 1] {
            let other = simulation.sides[1 - side].public_key.clone();
            simulation.sides[side].agent.request_exchange(&other);
            simulation.run(POLL * 3);
            let psk = simulation.assert_agreed();
            assert_ne!(psk, previous, "after a request from side {side}");
            previous = psk;
        }
    }

    #[test]
    fn test_responder_request_right_after_its_answer() {
        let mut simulation = Simulation::new();
        simulation.run(POLL * 3);
        let initiator_key = simulation.sides[0].public_key.clone();
        let responder_key = simulation.sides[1].public_key.clone();
        // The initiator offers; the responder answers, then asks again before the initiator
        // polls: its request replaces its undelivered answer in the mailbox.
        simulation.sides[0].agent.request_exchange(&responder_key);
        simulation.round();
        simulation.sides[1].agent.request_exchange(&initiator_key);
        simulation.poll(1);
        simulation.round();
        let [initiator, responder] = simulation.psks();
        assert_ne!(initiator, responder, "the initiator got no answer");
        // It offers again once its offer times out.
        simulation.run(SETTINGS.answer_timeout + POLL * 3);
        simulation.assert_agreed();
    }

    #[test]
    fn test_lost_answer_heals_after_timeout() {
        let mut simulation = Simulation::new();
        // The initiator offers, the responder answers and sets its PSK; the answer is lost.
        simulation.round();
        simulation.mailbox = Mailbox::new(MAILBOX_TTL);
        let [initiator, responder] = simulation.psks();
        assert!(initiator.is_none() && responder.is_some());
        simulation.run(SETTINGS.answer_timeout + POLL * 2);
        simulation.assert_agreed();
    }

    #[test]
    fn test_failed_action_triggers_exchange() {
        let mut simulation = Simulation::new();
        simulation.run(POLL * 3);
        let first = simulation.assert_agreed();
        let initiator_key = simulation.sides[0].public_key.clone();
        simulation.sides[1].agent.request_exchange(&initiator_key);
        simulation.run(POLL * 3);
        assert_ne!(simulation.assert_agreed(), first);
    }

    #[test]
    fn test_unexpected_offer_is_ignored() {
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let mut agent = Agent::new(Key([2; 32]), SETTINGS);
        let peer = Peer {
            public_key: Key([3; 32]),
            ip: IpAddr::from([10, 42, 0, 3]),
            needs_psk: false,
        };
        let offer = Envelope {
            from: peer.ip,
            message: Message::Offer(crate::protocol::Offer {
                id: 1,
                encapsulation_key: String::new(),
            }),
        };
        // The agent is the initiator: it ignores the offer and makes its own.
        let actions = agent.step(Instant::now(), &[peer], vec![offer], &mut rng);
        assert!(matches!(
            actions.as_slice(),
            [Action::Send {
                message: Message::Offer(_),
                ..
            }]
        ));
    }
}
