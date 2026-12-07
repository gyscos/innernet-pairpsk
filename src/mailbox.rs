//! The mailbox: runs next to innernet-server, listening on the server's innernet IP, and relays
//! messages between agents over their links to the server. It knows a sender by its source
//! address: WireGuard only accepts a peer's innernet IP from that peer's tunnel.
//!
//! It holds messages in memory only, at most one per (sender, recipient), and drops them once
//! delivered or after a TTL. All it relays is public: encapsulation keys and ciphertexts.
//!
//! It also serves the server's side of link rotation (see [`crate::link_server`]).

use crate::{
    link_apply::Outcome,
    link_server::{ANSWER_PATH, Applier, OFFER_PATH, Offers},
    protocol::{Envelope, LinkAnswer, Message},
};
use anyhow::{Context, Error};
use getrandom::SysRng;
use rand_core::UnwrapErr;
use std::{
    collections::HashMap,
    io::{Cursor, Read},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};
use tiny_http::{Method, Request, Response, Server};

/// An ML-KEM-768 encapsulation key is 1184 bytes, ~1.6 KB in base64.
const MAX_BODY_BYTES: u64 = 8 * 1024;
pub const MESSAGES_PATH: &str = "/v1/messages";
/// Bounds the memory one sender can take: one message per other peer of the network.
const MAX_UNDELIVERED_PER_SENDER: usize = 1024;
/// An agent makes one request at a time.
const MAX_REQUESTS_PER_PEER: usize = 4;
/// The link answer's status when the helper refused the rotation.
const STATUS_REFUSED: u16 = 409;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Route {
    from: IpAddr,
    to: IpAddr,
}

struct Stored {
    message: Message,
    posted: Instant,
}

pub struct Mailbox {
    messages: HashMap<Route, Stored>,
    ttl: Duration,
}

impl Mailbox {
    pub fn new(ttl: Duration) -> Self {
        Self {
            messages: HashMap::new(),
            ttl,
        }
    }

    /// Stores `message` for `to`, replacing any undelivered one from `from` to `to`. Fails if
    /// `from` already has [`MAX_UNDELIVERED_PER_SENDER`] unexpired messages for others.
    pub fn post(
        &mut self,
        from: IpAddr,
        to: IpAddr,
        message: Message,
        now: Instant,
    ) -> Result<(), Error> {
        let route = Route { from, to };
        let undelivered = self
            .messages
            .iter()
            .filter(|(r, stored)| {
                r.from == from && **r != route && now.duration_since(stored.posted) < self.ttl
            })
            .count();
        anyhow::ensure!(
            undelivered < MAX_UNDELIVERED_PER_SENDER,
            "too many undelivered messages"
        );
        self.messages.insert(
            route,
            Stored {
                message,
                posted: now,
            },
        );
        Ok(())
    }

    /// Removes and returns the unexpired messages for `to`; also drops every expired message.
    pub fn take(&mut self, to: IpAddr, now: Instant) -> Vec<Envelope> {
        let ttl = self.ttl;
        self.messages
            .retain(|_, stored| now.duration_since(stored.posted) < ttl);
        let routes: Vec<Route> = self
            .messages
            .keys()
            .filter(|r| r.to == to)
            .copied()
            .collect();
        routes
            .into_iter()
            .filter_map(|route| self.messages.remove(&route).map(|s| (route, s)))
            .map(|(route, stored)| Envelope {
                from: route.from,
                message: stored.message,
            })
            .collect()
    }
}

/// Serves the mailbox on `listen` until the process stops; link rotation only with an `applier`.
/// Each request is handled on its own thread, at most [`MAX_REQUESTS_PER_PEER`] at once per
/// peer, so a peer sending its body slowly only holds up itself.
///
/// - `PUT /v1/messages/<recipient IP>` with a JSON [`Message`]: 204.
/// - `GET /v1/messages`: the caller's messages, as a JSON list of [`Envelope`]s.
/// - `GET /v1/link/offer`: a [`crate::protocol::Offer`] for the caller's link.
/// - `PUT /v1/link/answer` with a JSON [`LinkAnswer`]: 204 once the new link PSK is applied, 409
///   if the helper refused it, 4xx if it wasn't applied for another reason.
pub fn serve(listen: SocketAddr, ttl: Duration, applier: Option<Applier>) -> Result<(), Error> {
    let server = Server::http(listen).map_err(|e| anyhow::anyhow!("listening on {listen}: {e}"))?;
    log::info!("mailbox listening on {listen}");
    let state = Arc::new(State {
        mailbox: Mutex::new(Mailbox::new(ttl)),
        offers: Mutex::new(Offers::default()),
        applier: applier.map(Mutex::new),
        requests: Mutex::new(HashMap::new()),
    });
    for request in server.incoming_requests() {
        let Some(from) = request.remote_addr().map(SocketAddr::ip) else {
            continue;
        };
        if !state.start_request(from) {
            respond(
                from,
                request,
                Response::from_string("busy\n").with_status_code(503),
            );
            continue;
        }
        let state = Arc::clone(&state);
        thread::spawn(move || {
            serve_request(&state, from, request);
            state.end_request(from);
        });
    }
    Ok(())
}

struct State {
    mailbox: Mutex<Mailbox>,
    offers: Mutex<Offers>,
    /// Also serializes the helper runs.
    applier: Option<Mutex<Applier>>,
    /// Requests being handled, by peer.
    requests: Mutex<HashMap<IpAddr, usize>>,
}

impl State {
    /// Counts a new request from `peer`, unless it has too many already.
    fn start_request(&self, peer: IpAddr) -> bool {
        let mut requests = lock(&self.requests);
        let count = requests.entry(peer).or_default();
        if *count >= MAX_REQUESTS_PER_PEER {
            return false;
        }
        *count += 1;
        true
    }

    fn end_request(&self, peer: IpAddr) {
        let mut requests = lock(&self.requests);
        if let Some(count) = requests.get_mut(&peer) {
            *count -= 1;
            if *count == 0 {
                requests.remove(&peer);
            }
        }
    }
}

/// Locks `mutex`, even if a thread panicked while holding it: each critical section leaves its
/// data consistent.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn serve_request(state: &State, from: IpAddr, mut request: Request) {
    let response = handle(state, from, &mut request).unwrap_or_else(|e| {
        log::warn!("{from}: {e:#}");
        Response::from_string(format!("{e}\n")).with_status_code(400)
    });
    respond(from, request, response);
}

fn respond(from: IpAddr, request: Request, response: Response<Cursor<Vec<u8>>>) {
    if let Err(e) = request.respond(response) {
        log::warn!("{from}: responding: {e}");
    }
}

fn handle(
    state: &State,
    from: IpAddr,
    request: &mut Request,
) -> Result<Response<Cursor<Vec<u8>>>, Error> {
    let url = request.url().to_owned();
    if let Some(applier) = &state.applier {
        match (request.method(), url.as_str()) {
            (Method::Get, OFFER_PATH) => {
                let offer = lock(&state.offers).offer(from, Instant::now(), &mut UnwrapErr(SysRng));
                return Ok(Response::from_data(serde_json::to_vec(&offer)?));
            }
            (Method::Put, ANSWER_PATH) => {
                let answer: LinkAnswer =
                    serde_json::from_slice(&read_body(request)?).context("invalid answer")?;
                let input = lock(&state.offers).accept(from, &answer, Instant::now())?;
                let outcome = lock(applier).apply(from, answer.answer.id, &input);
                return Ok(match outcome {
                    Ok(Outcome::Applied) => Response::from_data(Vec::new()).with_status_code(204),
                    Ok(Outcome::Refused) => {
                        Response::from_string("refused\n").with_status_code(STATUS_REFUSED)
                    }
                    Err(e) => {
                        log::warn!("{from}: {e:#}");
                        Response::from_string("not applied\n").with_status_code(500)
                    }
                });
            }
            _ => {}
        }
    }
    match (request.method(), url.strip_prefix(MESSAGES_PATH)) {
        (Method::Get, Some("")) => {
            let envelopes = lock(&state.mailbox).take(from, Instant::now());
            Ok(Response::from_data(serde_json::to_vec(&envelopes)?))
        }
        (Method::Put, Some(recipient)) => {
            let to: IpAddr = recipient
                .strip_prefix('/')
                .unwrap_or_default()
                .parse()
                .context("invalid recipient")?;
            let message: Message =
                serde_json::from_slice(&read_body(request)?).context("invalid message")?;
            log::debug!("{from} → {to}: {}", kind(&message));
            lock(&state.mailbox).post(from, to, message, Instant::now())?;
            Ok(Response::from_data(Vec::new()).with_status_code(204))
        }
        _ => Ok(Response::from_string("not found\n").with_status_code(404)),
    }
}

fn read_body(request: &mut Request) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    request
        .as_reader()
        .take(MAX_BODY_BYTES + 1)
        .read_to_end(&mut body)?;
    anyhow::ensure!(body.len() as u64 <= MAX_BODY_BYTES, "body too large");
    Ok(body)
}

fn kind(message: &Message) -> &'static str {
    match message {
        Message::Offer(_) => "offer",
        Message::Answer(_) => "answer",
        Message::Request => "request",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Answer;

    const TTL: Duration = Duration::from_secs(600);

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 42, 0, last])
    }

    fn answer(id: u64) -> Message {
        Message::Answer(Answer {
            id,
            ciphertext: String::new(),
        })
    }

    #[test]
    fn test_take_delivers_once_and_only_to_recipient() {
        let now = Instant::now();
        let mut mailbox = Mailbox::new(TTL);
        mailbox.post(ip(2), ip(3), Message::Request, now).unwrap();
        assert_eq!(mailbox.take(ip(2), now), vec![]);
        let delivered = mailbox.take(ip(3), now);
        assert_eq!(
            delivered,
            vec![Envelope {
                from: ip(2),
                message: Message::Request
            }]
        );
        assert_eq!(mailbox.take(ip(3), now), vec![]);
    }

    #[test]
    fn test_post_replaces_undelivered_message() {
        let now = Instant::now();
        let mut mailbox = Mailbox::new(TTL);
        mailbox.post(ip(2), ip(3), answer(1), now).unwrap();
        mailbox.post(ip(2), ip(3), answer(2), now).unwrap();
        mailbox.post(ip(4), ip(3), answer(3), now).unwrap();
        let mut ids: Vec<u64> = mailbox
            .take(ip(3), now)
            .into_iter()
            .map(|envelope| match envelope.message {
                Message::Answer(answer) => answer.id,
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        ids.sort();
        assert_eq!(ids, vec![2, 3]);
    }

    #[test]
    fn test_expired_messages_are_dropped() {
        let now = Instant::now();
        let mut mailbox = Mailbox::new(TTL);
        mailbox.post(ip(2), ip(3), Message::Request, now).unwrap();
        assert_eq!(mailbox.take(ip(3), now + TTL), vec![]);
    }

    #[test]
    fn test_sender_cap() {
        let now = Instant::now();
        let mut mailbox = Mailbox::new(TTL);
        for index in 0..MAX_UNDELIVERED_PER_SENDER {
            let to = IpAddr::from([10, 43, (index / 256) as u8, (index % 256) as u8]);
            mailbox.post(ip(2), to, Message::Request, now).unwrap();
        }
        assert!(mailbox.post(ip(2), ip(3), Message::Request, now).is_err());
        // Replacing an undelivered message, or another sender, is still fine.
        let first = IpAddr::from([10, 43, 0, 0]);
        mailbox.post(ip(2), first, Message::Request, now).unwrap();
        mailbox.post(ip(4), ip(3), Message::Request, now).unwrap();
    }
}
