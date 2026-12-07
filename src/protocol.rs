//! What the agents and the mailbox exchange, and the derivation of PSKs from exchanges.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::net::IpAddr;
use wireguard_control::Key;

/// Identifies one key exchange; chosen at random by the side making the offer.
pub type ExchangeId = u64;

const PAIR_LABEL: &[u8] = b"innernet-pairpsk pair v1";
const LINK_LABEL: &[u8] = b"innernet-pairpsk link v1";
const LINK_CONFIRMATION_LABEL: &[u8] = b"innernet-pairpsk link confirmation v1";

/// A fresh ML-KEM-768 encapsulation key (base64).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub id: ExchangeId,
    pub encapsulation_key: String,
}

/// A shared secret encapsulated to the key of offer `id` (base64 ciphertext).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub id: ExchangeId,
    pub ciphertext: String,
}

/// What one agent sends another through the mailbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Message {
    /// Initiator → responder.
    Offer(Offer),
    /// Responder → initiator.
    Answer(Answer),
    /// Responder → initiator: the responder has no usable PSK for the pair; start an exchange.
    Request,
}

/// A message as delivered: `from` is the sender's innernet IP, as seen by the mailbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub from: IpAddr,
    pub message: Message,
}

/// Client → mailbox, answering a link offer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkAnswer {
    #[serde(flatten)]
    pub answer: Answer,
    /// [`link_confirmation`] of the PSK the client derived (base64): the server applies its own
    /// only if it matches, i.e. if both ends chained from the same current PSK.
    pub confirmation: String,
}

/// The pair's WireGuard PSK for exchange `id`, bound to both peers' public keys and their roles.
pub fn derive_psk(shared_secret: &[u8], initiator: &Key, responder: &Key, id: ExchangeId) -> Key {
    Key(hkdf(
        None,
        shared_secret,
        &info(PAIR_LABEL, initiator, responder, id),
    ))
}

/// The next PSK of a client's link to the server for exchange `id`. Chained: it stays secret if
/// either `current` (the link's PSK in use) or the exchange's `shared_secret` does.
pub fn derive_link_psk(
    shared_secret: &[u8],
    current: &Key,
    client: &Key,
    server: &Key,
    id: ExchangeId,
) -> Key {
    let info = info(LINK_LABEL, client, server, id);
    Key(hkdf(Some(&current.0), shared_secret, &info))
}

/// A value proving knowledge of the link PSK `psk` of exchange `id` without revealing it.
pub fn link_confirmation(psk: &Key, id: ExchangeId) -> [u8; 32] {
    hkdf(
        None,
        &psk.0,
        &[LINK_CONFIRMATION_LABEL, &id.to_be_bytes()].concat(),
    )
}

fn info(label: &[u8], first: &Key, second: &Key, id: ExchangeId) -> Vec<u8> {
    [label, &first.0, &second.0, &id.to_be_bytes()].concat()
}

fn hkdf(salt: Option<&[u8]>, input: &[u8], info: &[u8]) -> [u8; 32] {
    let mut output = [0; 32];
    Hkdf::<Sha256>::new(salt, input)
        .expand(info, &mut output)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [7; 32];
    const KEY_A: Key = Key([1; 32]);
    const KEY_B: Key = Key([2; 32]);

    #[test]
    fn test_derive_psk_binds_inputs() {
        let psk = derive_psk(&SECRET, &KEY_A, &KEY_B, 1);
        assert_eq!(psk, derive_psk(&SECRET, &KEY_A, &KEY_B, 1));
        assert_ne!(psk, derive_psk(&SECRET, &KEY_A, &KEY_B, 2));
        assert_ne!(psk, derive_psk(&SECRET, &KEY_B, &KEY_A, 1));
        assert_ne!(psk, derive_psk(&[8; 32], &KEY_A, &KEY_B, 1));
        assert_ne!(psk, Key::zero());
    }

    #[test]
    fn test_derive_link_psk_chains_current_key() {
        let psk = derive_link_psk(&SECRET, &KEY_A, &KEY_A, &KEY_B, 1);
        assert_eq!(psk, derive_link_psk(&SECRET, &KEY_A, &KEY_A, &KEY_B, 1));
        assert_ne!(psk, derive_link_psk(&SECRET, &KEY_B, &KEY_A, &KEY_B, 1));
        assert_ne!(psk, derive_link_psk(&SECRET, &KEY_A, &KEY_B, &KEY_A, 1));
        assert_ne!(psk, derive_psk(&SECRET, &KEY_A, &KEY_B, 1));
    }

    #[test]
    fn test_link_confirmation_binds_key_and_id() {
        let confirmation = link_confirmation(&KEY_A, 1);
        assert_eq!(confirmation, link_confirmation(&KEY_A, 1));
        assert_ne!(confirmation, link_confirmation(&KEY_B, 1));
        assert_ne!(confirmation, link_confirmation(&KEY_A, 2));
        assert_ne!(confirmation, KEY_A.0);
    }

    #[test]
    fn test_json() {
        let offer = Message::Offer(Offer {
            id: 3,
            encapsulation_key: "AAAA".into(),
        });
        let json = serde_json::to_string(&offer).unwrap();
        assert_eq!(
            json,
            r#"{"type":"offer","id":3,"encapsulation_key":"AAAA"}"#
        );
        assert_eq!(serde_json::from_str::<Message>(&json).unwrap(), offer);
        assert_eq!(
            serde_json::to_string(&Message::Request).unwrap(),
            r#"{"type":"request"}"#
        );
        let answer = LinkAnswer {
            answer: Answer {
                id: 4,
                ciphertext: "BBBB".into(),
            },
            confirmation: "CCCC".into(),
        };
        let json = serde_json::to_string(&answer).unwrap();
        assert_eq!(
            json,
            r#"{"id":4,"ciphertext":"BBBB","confirmation":"CCCC"}"#
        );
        assert_eq!(serde_json::from_str::<LinkAnswer>(&json).unwrap(), answer);
    }
}
