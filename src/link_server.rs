//! The mailbox's side of link rotation. The mailbox (unprivileged) offers fresh encapsulation
//! keys and opens the answers; it hands each shared secret to the `link-apply` helper (root, see
//! [`crate::link_apply`]), which derives and applies the new PSK. So the mailbox never learns a
//! link PSK.

use crate::{
    kem::{self, OpenOffer},
    link_apply::{self, EXIT_REFUSED},
    process,
    protocol::{LinkAnswer, Offer},
};
use anyhow::{Context, Error, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use rand_core::CryptoRng;
use std::{
    collections::HashMap,
    net::IpAddr,
    process::Command,
    time::{Duration, Instant},
};
use wireguard_control::{Backend, InterfaceName};

pub const OFFER_PATH: &str = "/v1/link/offer";
pub const ANSWER_PATH: &str = "/v1/link/answer";
/// How long an offer can be answered: the agent answers right away.
const OFFER_TTL: Duration = Duration::from_secs(30);

/// The open offer of each peer, by innernet IP: at most one, in memory, for [`OFFER_TTL`].
#[derive(Default)]
pub struct Offers {
    open: HashMap<IpAddr, OpenOffer>,
}

impl Offers {
    /// A fresh offer for `peer`, replacing its open one.
    pub fn offer(&mut self, peer: IpAddr, now: Instant, rng: &mut impl CryptoRng) -> Offer {
        self.open
            .retain(|_, open| now.duration_since(open.created) < OFFER_TTL);
        let (offer, open) = kem::offer(rng, now);
        self.open.insert(peer, open);
        offer
    }

    /// What the helper needs to apply `answer`, which must answer `peer`'s open offer; closes
    /// the offer.
    pub fn accept(
        &mut self,
        peer: IpAddr,
        answer: &LinkAnswer,
        now: Instant,
    ) -> Result<link_apply::Input, Error> {
        let open = self
            .open
            .remove(&peer)
            .filter(|open| now.duration_since(open.created) < OFFER_TTL)
            .ok_or_else(|| anyhow!("no open offer {}", answer.answer.id))?;
        let secret = open.open(&answer.answer)?;
        let confirmation = STANDARD
            .decode(&answer.confirmation)?
            .try_into()
            .ok()
            .context("invalid confirmation")?;
        Ok(link_apply::Input {
            secret,
            confirmation,
        })
    }
}

/// How the mailbox runs the `link-apply` helper.
pub struct Applier {
    /// The helper's command line, e.g. `sudo -n innernet-pairpsk link-apply`.
    pub command: Vec<String>,
    pub interface: InterfaceName,
    pub backend: Backend,
}

impl Applier {
    /// Runs the helper for `peer`'s exchange `id`.
    pub fn apply(
        &self,
        peer: IpAddr,
        id: u64,
        input: &link_apply::Input,
    ) -> Result<link_apply::Outcome, Error> {
        let (program, args) = self.command.split_first().context("empty apply command")?;
        let status = process::run_with_stdin(
            Command::new(program).args(args).args([
                "--backend",
                &self.backend.to_string(),
                &self.interface.to_string(),
                &peer.to_string(),
                &id.to_string(),
            ]),
            &input.to_line(),
        )?;
        match status.code() {
            Some(0) => Ok(link_apply::Outcome::Applied),
            Some(EXIT_REFUSED) => Ok(link_apply::Outcome::Refused),
            _ => bail!("link-apply failed: {status}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Answer;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 42, 0, 2));

    const CONFIRMATION: [u8; 32] = [9; 32];

    fn link_answer(answer: Answer) -> LinkAnswer {
        LinkAnswer {
            answer,
            confirmation: STANDARD.encode(CONFIRMATION),
        }
    }

    fn answer(offer: &Offer, rng: &mut ChaCha20Rng) -> LinkAnswer {
        link_answer(kem::answer(offer, rng).unwrap().answer)
    }

    #[test]
    fn test_answer_yields_the_clients_secret_once() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let now = Instant::now();
        let mut offers = Offers::default();
        let offer = offers.offer(PEER, now, &mut rng);
        let answered = kem::answer(&offer, &mut rng).unwrap();
        let answer = link_answer(answered.answer);
        let input = offers.accept(PEER, &answer, now).unwrap();
        assert_eq!(input.secret, answered.secret);
        assert_eq!(input.confirmation, CONFIRMATION);
        assert!(offers.accept(PEER, &answer, now).is_err());
    }

    #[test]
    fn test_answer_must_match_peer_id_and_ttl() {
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let now = Instant::now();
        let mut offers = Offers::default();
        let other = IpAddr::from([10, 42, 0, 3]);

        let offer = offers.offer(PEER, now, &mut rng);
        let answer_1 = answer(&offer, &mut rng);
        assert!(offers.accept(other, &answer_1, now).is_err());

        let offer = offers.offer(PEER, now, &mut rng);
        let mut stale = answer(&offer, &mut rng);
        stale.answer = Answer {
            id: offer.id + 1,
            ..stale.answer
        };
        assert!(offers.accept(PEER, &stale, now).is_err());

        let offer = offers.offer(PEER, now, &mut rng);
        let answer_3 = answer(&offer, &mut rng);
        assert!(offers.accept(PEER, &answer_3, now + OFFER_TTL).is_err());
    }
}
