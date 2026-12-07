//! ML-KEM-768 exchanges: making an offer, answering it, opening the answer.

use crate::protocol::{Answer, ExchangeId, Offer};
use anyhow::{Error, anyhow, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ml_kem::{
    Decapsulate, Encapsulate, Kem, KeyExport, MlKem768, TryKeyInit,
    ml_kem_768::{DecapsulationKey, EncapsulationKey},
};
use rand_core::CryptoRng;
use std::time::Instant;

pub type SharedSecret = [u8; 32];

/// An offer awaiting its answer: what is needed to open it.
pub struct OpenOffer {
    pub id: ExchangeId,
    pub created: Instant,
    decapsulation_key: DecapsulationKey,
}

/// A fresh offer, and its open side to keep.
pub fn offer(rng: &mut impl CryptoRng, now: Instant) -> (Offer, OpenOffer) {
    let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair_from_rng(rng);
    let id = rng.next_u64();
    let offer = Offer {
        id,
        encapsulation_key: STANDARD.encode(encapsulation_key.to_bytes()),
    };
    let open = OpenOffer {
        id,
        created: now,
        decapsulation_key,
    };
    (offer, open)
}

pub struct Answered {
    pub answer: Answer,
    pub secret: SharedSecret,
}

/// Encapsulates a fresh shared secret to `offer`'s key.
pub fn answer(offer: &Offer, rng: &mut impl CryptoRng) -> Result<Answered, Error> {
    let encapsulation_key =
        EncapsulationKey::new_from_slice(&STANDARD.decode(&offer.encapsulation_key)?)
            .map_err(|_| anyhow!("invalid encapsulation key"))?;
    let (ciphertext, secret) = encapsulation_key.encapsulate_with_rng(rng);
    Ok(Answered {
        answer: Answer {
            id: offer.id,
            ciphertext: STANDARD.encode(ciphertext),
        },
        secret: secret.into(),
    })
}

impl OpenOffer {
    /// The shared secret of `answer`, which must answer this offer.
    pub fn open(&self, answer: &Answer) -> Result<SharedSecret, Error> {
        ensure!(answer.id == self.id, "answer to another offer");
        let secret = self
            .decapsulation_key
            .decapsulate_slice(&STANDARD.decode(&answer.ciphertext)?)
            .map_err(|_| anyhow!("invalid ciphertext"))?;
        Ok(secret.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    #[test]
    fn test_exchange_shares_a_secret() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let (offer, open) = offer(&mut rng, Instant::now());
        let answered = answer(&offer, &mut rng).unwrap();
        assert_eq!(open.open(&answered.answer).unwrap(), answered.secret);
        let other = Answer {
            id: offer.id + 1,
            ..answered.answer
        };
        assert!(open.open(&other).is_err());
    }
}
