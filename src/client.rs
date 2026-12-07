//! The agent's side of the mailbox HTTP API (see [`crate::mailbox::serve`]).

use crate::{
    link_server::{ANSWER_PATH, OFFER_PATH},
    mailbox::MESSAGES_PATH,
    protocol::{Envelope, LinkAnswer, Message, Offer},
};
use anyhow::Error;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(10);
/// The server applies the new link PSK before answering, which can wait on its database.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

pub struct MailboxClient {
    base_url: String,
    agent: ureq::Agent,
}

/// What the server did with a link answer.
#[derive(Debug, PartialEq, Eq)]
pub enum LinkReply {
    Applied,
    /// The server didn't and won't apply it: e.g. the two ends chained from different PSKs, or
    /// the offer expired.
    Refused,
}

impl MailboxClient {
    pub fn new(mailbox: SocketAddr) -> Self {
        Self {
            base_url: format!("http://{mailbox}"),
            agent: ureq::AgentBuilder::new().timeout(TIMEOUT).build(),
        }
    }

    pub fn send(&self, to: IpAddr, message: &Message) -> Result<(), Error> {
        self.agent
            .put(&format!("{}{MESSAGES_PATH}/{to}", self.base_url))
            .send_json(message)?;
        Ok(())
    }

    /// Takes this peer's messages: the mailbox forgets them once returned.
    pub fn receive(&self) -> Result<Vec<Envelope>, Error> {
        let url = format!("{}{MESSAGES_PATH}", self.base_url);
        Ok(self.agent.get(&url).call()?.into_json()?)
    }

    pub fn link_offer(&self) -> Result<Offer, Error> {
        let url = format!("{}{OFFER_PATH}", self.base_url);
        Ok(self.agent.get(&url).call()?.into_json()?)
    }

    /// Sends `answer`; the mailbox replies once the server has applied the new link PSK or
    /// refused it. An error leaves it unknown whether the server applied it.
    pub fn link_answer(&self, answer: &LinkAnswer) -> Result<LinkReply, Error> {
        let url = format!("{}{ANSWER_PATH}", self.base_url);
        match self
            .agent
            .put(&url)
            .timeout(ANSWER_TIMEOUT)
            .send_json(answer)
        {
            Ok(_) => Ok(LinkReply::Applied),
            Err(ureq::Error::Status(400..500, _)) => Ok(LinkReply::Refused),
            Err(e) => Err(e.into()),
        }
    }
}
