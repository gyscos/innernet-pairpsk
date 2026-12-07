//! The `link-apply` helper, which the mailbox runs as root for each link rotation. It reads the
//! exchange's shared secret and the client's confirmation from stdin, derives the link's next
//! PSK from the secret and the link's current PSK on the server's interface, and hands it to
//! `innernet-server set-link-psk` if the confirmation shows the client derived the same one.
//!
//! The mailbox chooses the peer and the exchange id; everything else is fixed here or by the
//! sudo rule (interface, backend), so a compromised mailbox can only rotate links, never run
//! other programs or learn a link PSK.

use crate::{
    interface,
    kem::SharedSecret,
    process,
    protocol::{ExchangeId, derive_link_psk, link_confirmation},
};
use anyhow::{Context, Error, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    io::{self, Read},
    net::IpAddr,
    process::Command,
};
use wireguard_control::{Backend, Device, InterfaceName};

/// The innernet-server program, an absolute path fixed at build time.
const INNERNET_SERVER: &str = match option_env!("INNERNET_SERVER") {
    Some(path) => path,
    None => "/usr/bin/innernet-server",
};
/// The helper's exit code when it refuses a rotation.
pub const EXIT_REFUSED: i32 = 3;
/// Two base64 values of 32 bytes, with a separator and a newline.
const MAX_INPUT_BYTES: u64 = 128;

/// What the mailbox passes on stdin.
pub struct Input {
    pub secret: SharedSecret,
    /// From the client's [`crate::protocol::LinkAnswer`].
    pub confirmation: [u8; 32],
}

impl Input {
    /// One line: both values in base64, separated by a space.
    pub fn to_line(&self) -> String {
        format!(
            "{} {}",
            STANDARD.encode(self.secret),
            STANDARD.encode(self.confirmation)
        )
    }

    fn parse(line: &str) -> Result<Self, Error> {
        let (secret, confirmation) = line.trim().split_once(' ').context("invalid input")?;
        let decode = |value: &str| -> Result<[u8; 32], Error> {
            let bytes = STANDARD.decode(value)?;
            bytes.try_into().ok().context("invalid input length")
        };
        Ok(Self {
            secret: decode(secret)?,
            confirmation: decode(confirmation)?,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    /// The link has no PSK to chain from, or the client derived another PSK (the two ends
    /// chained from different current PSKs). The helper logs which.
    Refused,
}

/// Applies `peer`'s link rotation `id`, reading the [`Input`] from stdin.
pub fn run(
    interface: &InterfaceName,
    backend: Backend,
    peer: IpAddr,
    id: ExchangeId,
) -> Result<Outcome, Error> {
    let mut line = String::new();
    io::stdin()
        .take(MAX_INPUT_BYTES)
        .read_to_string(&mut line)?;
    let input = Input::parse(&line)?;

    let device = Device::get(interface, backend).context("reading the interface")?;
    let server_key = device
        .public_key
        .clone()
        .context("the interface has no public key")?;
    let info =
        interface::peer_by_ip(&device, peer).with_context(|| format!("no peer with IP {peer}"))?;
    let Some(current) = interface::peer_psk(info) else {
        log::warn!("{peer}: refused: the link has no PSK to chain from");
        return Ok(Outcome::Refused);
    };
    let next = derive_link_psk(
        &input.secret,
        &current,
        &info.config.public_key,
        &server_key,
        id,
    );
    if link_confirmation(&next, id) != input.confirmation {
        log::warn!("{peer}: refused: the client chained from another PSK");
        return Ok(Outcome::Refused);
    }

    let status = process::run_with_stdin(
        Command::new(INNERNET_SERVER).args([
            "--backend",
            &backend.to_string(),
            "set-link-psk",
            &interface.to_string(),
            &peer.to_string(),
        ]),
        &next.to_base64(),
    )?;
    ensure!(
        status.success(),
        "innernet-server set-link-psk failed: {status}"
    );
    log::info!("{peer}: link PSK rotated");
    Ok(Outcome::Applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_input_round_trip() {
        let input = Input {
            secret: [1; 32],
            confirmation: [2; 32],
        };
        let parsed = Input::parse(&format!("{}\n", input.to_line())).unwrap();
        assert_eq!(parsed.secret, input.secret);
        assert_eq!(parsed.confirmation, input.confirmation);
        assert!((input.to_line().len() as u64) < MAX_INPUT_BYTES);
        assert!(Input::parse("AAAA AAAA").is_err());
        assert!(Input::parse(&STANDARD.encode([1; 32])).is_err());
    }
}
