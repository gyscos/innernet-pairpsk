//! The agent's control socket: `innernet-pairpsk rotate` asks the running agent to rotate its
//! link or pairs now, and gets one reply per target.
//!
//! Wire format, one JSON object per line: the command sends a [`Request`], the agent answers
//! each target with a [`Reply`] as it finishes, then closes the connection.

use anyhow::{Context, Error, bail};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::{self, DirBuilder, Permissions},
    io::{self, BufRead, BufReader, Read, Write},
    net::IpAddr,
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    rc::Rc,
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};
use wireguard_control::InterfaceName;

/// How long the agent waits for a request line.
const READ_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_REQUEST_BYTES: u64 = 4096;
/// Longest wait a request can ask for.
const MAX_TIMEOUT: Duration = Duration::from_secs(600);
/// Most pair rotations waited on at once.
const MAX_WAITERS: usize = 64;
/// How much longer than its timeout the command waits for the agent, which answers between
/// rounds.
const REPLY_MARGIN: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Target {
    /// This peer's link to the server.
    Link,
    /// The pair with this peer, by innernet IP.
    Peer(IpAddr),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Targets {
    /// The link, if rotation is enabled, and every pair.
    All,
    Only(Vec<Target>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub targets: Targets,
    pub timeout_s: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// Link: both ends have a new PSK. Pair: this end set a new PSK; if this end is the
    /// initiator, the other end already has it too, otherwise it sets it at its next poll. Either
    /// way, the current session carries on with the old PSK until the next handshake, within
    /// about 2 minutes.
    Rotated,
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub target: Target,
    pub outcome: Outcome,
}

/// A request received by the agent, with the connection to answer it on.
pub struct Call {
    pub request: Request,
    pub stream: UnixStream,
    pub deadline: Instant,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Target::Link => write!(f, "server link"),
            Target::Peer(ip) => write!(f, "pair with {ip}"),
        }
    }
}

fn socket_path(run_dir: &Path, interface: &InterfaceName) -> PathBuf {
    run_dir.join(format!("{}.sock", interface.as_str_lossy()))
}

/// Starts listening on the interface's socket in `run_dir` (root only); calls arrive on the
/// returned channel. Fails if another agent already listens there.
pub fn listen(run_dir: &Path, interface: &InterfaceName) -> Result<Receiver<Call>, Error> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(run_dir)?;
    let path = socket_path(run_dir, interface);
    if UnixStream::connect(&path).is_ok() {
        bail!("another agent is running on {}", path.display());
    }
    match fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let listener = UnixListener::bind(&path).with_context(|| path.display().to_string())?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let call = stream.map_err(Error::from).and_then(receive);
            match call {
                Ok(Some(call)) => {
                    if sender.send(call).is_err() {
                        return;
                    }
                }
                Ok(None) => {}
                Err(e) => log::warn!("control socket: {e:#}"),
            }
        }
    });
    Ok(receiver)
}

/// Reads a call from `stream`; `None` for an empty one (e.g. a probe for a running agent).
fn receive(stream: UnixStream) -> Result<Option<Call>, Error> {
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    let mut line = String::new();
    BufReader::new((&stream).take(MAX_REQUEST_BYTES)).read_line(&mut line)?;
    if line.trim().is_empty() {
        return Ok(None);
    }
    let request: Request = serde_json::from_str(&line).context("invalid request")?;
    let timeout = Duration::from_secs(request.timeout_s).min(MAX_TIMEOUT);
    Ok(Some(Call {
        request,
        stream,
        deadline: Instant::now() + timeout,
    }))
}

/// Writes `reply` on `stream`; a caller that left is only logged.
pub fn answer(stream: &UnixStream, target: Target, outcome: Outcome) {
    let reply = Reply { target, outcome };
    let mut line = serde_json::to_vec(&reply).expect("replies serialize");
    line.push(b'\n');
    if let Err(e) = (&*stream).write_all(&line) {
        log::debug!("control socket: the caller left: {e}");
    }
}

/// Sends `request` to the agent of `interface`; yields its replies as they come.
pub fn request(
    run_dir: &Path,
    interface: &InterfaceName,
    request: &Request,
) -> Result<impl Iterator<Item = Result<Reply, Error>>, Error> {
    let path = socket_path(run_dir, interface);
    let mut stream = UnixStream::connect(&path)
        .with_context(|| format!("connecting to the agent at {}", path.display()))?;
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    stream.set_read_timeout(Some(
        Duration::from_secs(request.timeout_s).min(MAX_TIMEOUT) + REPLY_MARGIN,
    ))?;
    Ok(BufReader::new(stream).lines().map(|line| {
        let line = line.context("reading the agent's reply")?;
        serde_json::from_str(&line).context("invalid reply")
    }))
}

/// Pair rotations waited on by callers. A caller's connection closes once its last waiter is
/// answered.
#[derive(Default)]
pub struct Waiters {
    waiting: Vec<Waiter>,
}

struct Waiter {
    peer: IpAddr,
    stream: Rc<UnixStream>,
    deadline: Instant,
}

impl Waiters {
    /// Waits for a new PSK with `peer` until `deadline`; answers at once if too many wait.
    pub fn add(&mut self, peer: IpAddr, stream: Rc<UnixStream>, deadline: Instant) {
        if self.waiting.len() >= MAX_WAITERS {
            let outcome = Outcome::Failed("too many rotations waited on".into());
            answer(&stream, Target::Peer(peer), outcome);
            return;
        }
        self.waiting.push(Waiter {
            peer,
            stream,
            deadline,
        });
    }

    /// Answers everyone waiting on `peer`.
    pub fn answer(&mut self, peer: IpAddr, outcome: &Outcome) {
        self.waiting.retain(|waiter| {
            if waiter.peer != peer {
                return true;
            }
            answer(&waiter.stream, Target::Peer(peer), outcome.clone());
            false
        });
    }

    /// Answers the waiters whose deadline passed.
    pub fn expire(&mut self, now: Instant) {
        self.waiting.retain(|waiter| {
            if now < waiter.deadline {
                return true;
            }
            let outcome = Outcome::Failed("timed out; the exchange stays requested".into());
            answer(&waiter.stream, Target::Peer(waiter.peer), outcome);
            false
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 42, 0, 5));

    fn replies(stream: UnixStream) -> Vec<Reply> {
        BufReader::new(stream)
            .lines()
            .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn test_json() {
        let request = Request {
            targets: Targets::Only(vec![Target::Link, Target::Peer(PEER)]),
            timeout_s: 60,
        };
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            r#"{"targets":{"only":["link",{"peer":"10.42.0.5"}]},"timeout_s":60}"#
        );
        let all = r#"{"targets":"all","timeout_s":5}"#;
        assert_eq!(
            serde_json::from_str::<Request>(all).unwrap().targets,
            Targets::All
        );
        let reply = Reply {
            target: Target::Peer(PEER),
            outcome: Outcome::Failed("no".into()),
        };
        assert_eq!(
            serde_json::to_string(&reply).unwrap(),
            r#"{"target":{"peer":"10.42.0.5"},"outcome":{"failed":"no"}}"#
        );
    }

    #[test]
    fn test_socket_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let run_dir = dir.path().join("run");
        let interface: InterfaceName = "wgtest".parse().unwrap();
        let calls = listen(&run_dir, &interface).unwrap();
        assert!(listen(&run_dir, &interface).is_err(), "a second agent");
        let mode = fs::metadata(socket_path(&run_dir, &interface))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        let request = Request {
            targets: Targets::All,
            timeout_s: 5,
        };
        let agent = thread::spawn(move || {
            // The probe from the second `listen` is ignored: the first call is the request.
            let call = calls.recv().unwrap();
            assert_eq!(call.request.targets, Targets::All);
            answer(&call.stream, Target::Link, Outcome::Rotated);
        });
        let replies: Vec<Reply> = super::request(&run_dir, &interface, &request)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        agent.join().unwrap();
        assert_eq!(
            replies,
            [Reply {
                target: Target::Link,
                outcome: Outcome::Rotated
            }]
        );
    }

    #[test]
    fn test_stale_socket_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let interface: InterfaceName = "wgtest".parse().unwrap();
        drop(UnixListener::bind(socket_path(dir.path(), &interface)).unwrap());
        assert!(listen(dir.path(), &interface).is_ok());
    }

    #[test]
    fn test_waiters_answer_expire_and_close() {
        let (agent_end, caller_end) = UnixStream::pair().unwrap();
        let stream = Rc::new(agent_end);
        let now = Instant::now();
        let other = IpAddr::from([10, 42, 0, 6]);
        let mut waiters = Waiters::default();
        waiters.add(PEER, Rc::clone(&stream), now + Duration::from_secs(60));
        waiters.add(other, stream, now + Duration::from_secs(10));
        waiters.answer(PEER, &Outcome::Rotated);
        waiters.expire(now + Duration::from_secs(10));
        // Both answered: the last reference is gone, so the caller sees the end.
        let replies = replies(caller_end);
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0].outcome, Outcome::Rotated);
        assert_eq!(replies[1].target, Target::Peer(other));
        assert!(matches!(replies[1].outcome, Outcome::Failed(_)));
    }

    #[test]
    fn test_waiters_cap() {
        let (agent_end, caller_end) = UnixStream::pair().unwrap();
        let stream = Rc::new(agent_end);
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut waiters = Waiters::default();
        for _ in 0..=MAX_WAITERS {
            waiters.add(PEER, Rc::clone(&stream), deadline);
        }
        drop(stream);
        drop(waiters);
        let replies = replies(caller_end);
        assert_eq!(replies.len(), 1);
        assert!(matches!(replies[0].outcome, Outcome::Failed(_)));
    }
}
