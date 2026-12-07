//! The agent's decisions about its own link to the server, free of I/O.
//!
//! The agent keeps a few candidate PSKs for the link, most likely first: the last one confirmed,
//! or the new one of a rotation not yet confirmed. A handshake after the agent last changed the
//! link confirms the PSK on it and moves it to the front; other candidates stay, so a rotation
//! the server applies late is still among them. When the link stays dead, the agent tries the
//! other candidates in turn, each for a short while, then rests on the front one and waits
//! longer before the next pass: a plain outage costs a few config writes per pass, and whatever
//! happened to a rotation (lost response, crash, a server that only kept an older key), one of
//! the candidates is the server's.

use std::{
    collections::VecDeque,
    time::{Duration, Instant, SystemTime},
};
use wireguard_control::Key;

/// Most candidates kept.
const MAX_KEYS: usize = 3;
/// Without a handshake for this long, a link counts as dead: WireGuard rekeys every 120 s on a
/// link in use, and innernet keeps it in use with a 25 s keepalive.
pub const DEAD_AFTER: Duration = Duration::from_secs(190);
/// How long to wait for a handshake after setting a candidate, and before the first one.
const RETRY_AFTER: Duration = Duration::from_secs(30);
/// Longest rest on the front candidate between two passes.
const MAX_REST: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// How long the link keeps a PSK before a new exchange.
    pub rotation: Duration,
    pub dead_after: Duration,
    pub retry_after: Duration,
    pub max_rest: Duration,
}

impl Settings {
    pub fn new(rotation: Duration) -> Self {
        Self {
            rotation,
            dead_after: DEAD_AFTER,
            retry_after: RETRY_AFTER,
            max_rest: MAX_REST,
        }
    }
}

/// The current time on both clocks: handshake times are wall-clock, while waits use the
/// monotonic clock, which doesn't count time asleep.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    pub wall: SystemTime,
    pub monotonic: Instant,
}

/// When the link should rotate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rotation {
    /// Once its PSK is older than [`Settings::rotation`].
    WhenDue,
    /// Now, if it works on its front candidate (a rotation asked for by the admin).
    Now,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Wait,
    /// Start an exchange: the link works on its front candidate, and is due for rotation.
    Rotate,
    /// Set this candidate on the link: it is dead with the PSK it has.
    Try(Key),
}

pub struct Link {
    keys: Vec<Key>,
    settings: Settings,
    /// When the agent last changed the link's PSK, or may have. Starts at the epoch with no
    /// stored candidates (any handshake confirms the link's PSK), and at start-up with some: a
    /// handshake from before the restart doesn't show which candidate the server has.
    changed: SystemTime,
    /// When the last rotation started (or the agent did).
    rotation_started: Instant,
    outage: Option<Outage>,
}

/// The link is dead: candidates being tried.
struct Outage {
    /// The rest of the current pass; ends on the front candidate.
    pass: VecDeque<Key>,
    /// When to set the next candidate.
    next_at: Instant,
    /// The rest after the next pass.
    rest: Duration,
}

impl Link {
    /// `keys`: the stored candidates, most likely first.
    pub fn new(keys: Vec<Key>, settings: Settings, now: Now) -> Self {
        let changed = if keys.is_empty() {
            SystemTime::UNIX_EPOCH
        } else {
            now.wall
        };
        Self {
            keys,
            settings,
            changed,
            rotation_started: now.monotonic,
            outage: None,
        }
    }

    /// The candidates to store, most likely first.
    pub fn keys(&self) -> &[Key] {
        &self.keys
    }

    /// The next step, given the link's PSK (`None` if it has none, or the server peer is
    /// missing) and its last handshake.
    pub fn step(
        &mut self,
        link_psk: Option<&Key>,
        last_handshake: Option<SystemTime>,
        now: Now,
        rotation: Rotation,
    ) -> Step {
        if let Some(psk) = link_psk
            && last_handshake.is_some_and(|time| time > self.changed)
        {
            self.confirm(psk);
        }
        let is_up = link_psk.is_some()
            && last_handshake.is_some_and(|time| {
                now.wall.duration_since(time).unwrap_or_default() < self.settings.dead_after
            });
        if is_up {
            self.outage = None;
            let is_due =
                now.monotonic.duration_since(self.rotation_started) >= self.settings.rotation;
            if self.is_settled(link_psk) && (is_due || rotation == Rotation::Now) {
                self.rotation_started = now.monotonic;
                return Step::Rotate;
            }
            return Step::Wait;
        }
        let Some(front) = self.keys.first() else {
            return Step::Wait;
        };
        let settings = self.settings;
        let outage = self.outage.get_or_insert_with(|| Outage {
            pass: VecDeque::new(),
            next_at: now.monotonic + settings.retry_after,
            rest: settings.retry_after,
        });
        if now.monotonic < outage.next_at {
            return Step::Wait;
        }
        if outage.pass.is_empty() {
            outage.pass = self
                .keys
                .iter()
                .filter(|key| Some(*key) != link_psk)
                .cloned()
                .collect();
            if outage.pass.back() != Some(front) {
                outage.pass.push_back(front.clone());
            }
        }
        let candidate = outage
            .pass
            .pop_front()
            .expect("a pass has at least the front candidate");
        outage.next_at = now.monotonic
            + if outage.pass.is_empty() {
                let rest = outage.rest;
                outage.rest = (rest * 2).min(settings.max_rest);
                rest
            } else {
                settings.retry_after
            };
        if Some(&candidate) == link_psk {
            return Step::Wait;
        }
        Step::Try(candidate)
    }

    /// Whether `link_psk` is the front candidate: confirmed by a handshake, or set by the
    /// agent itself. Only then can the link rotate.
    pub fn is_settled(&self, link_psk: Option<&Key>) -> bool {
        link_psk.is_some() && self.keys.first() == link_psk
    }

    /// Adds the next PSK of a rotation as the front candidate; store [`Self::keys`] before
    /// sending the answer.
    pub fn start_rotation(&mut self, next: Key) {
        self.keys.insert(0, next);
        self.keys.truncate(MAX_KEYS);
    }

    /// Drops the next PSK of a rotation the server refused: it never applies it.
    pub fn rotation_refused(&mut self, next: &Key) {
        self.keys.retain(|key| key != next);
    }

    /// Records that the agent changed the link's PSK, or may have: a rotation whose answer got
    /// no response may have changed the server's.
    pub fn record_change(&mut self, now: SystemTime) {
        self.changed = now;
    }

    fn confirm(&mut self, link_psk: &Key) {
        self.keys.retain(|key| key != link_psk);
        self.keys.insert(0, link_psk.clone());
        self.keys.truncate(MAX_KEYS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SETTINGS: Settings = Settings {
        rotation: Duration::from_secs(3600),
        dead_after: DEAD_AFTER,
        retry_after: RETRY_AFTER,
        max_rest: Duration::from_secs(120),
    };
    const OLD: Key = Key([1; 32]);
    const CURRENT: Key = Key([2; 32]);
    const NEW: Key = Key([3; 32]);

    /// A fake clock: `at(s)` is `s` seconds after the start on both clocks.
    struct Clock(Instant);

    impl Clock {
        fn new() -> Self {
            Self(Instant::now())
        }

        fn at(&self, s: u64) -> Now {
            Now {
                wall: wall(s),
                monotonic: self.0 + Duration::from_secs(s),
            }
        }
    }

    fn wall(s: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000 + s)
    }

    /// A link confirmed on `CURRENT` at 0 s, with `OLD` as its previous key.
    fn confirmed_link(clock: &Clock) -> Link {
        let mut link = Link::new(vec![CURRENT, OLD], SETTINGS, clock.at(0));
        assert_eq!(
            link.step(
                Some(&CURRENT),
                Some(wall(1)),
                clock.at(2),
                Rotation::WhenDue
            ),
            Step::Wait
        );
        link
    }

    /// A candidate the agent set on a dead link, and when.
    #[derive(Debug, PartialEq, Eq)]
    struct Tried {
        at_s: u64,
        key: Key,
    }

    fn try_at(at_s: u64, key: Key) -> Tried {
        Tried { at_s, key }
    }

    /// Steps a link that has been dead since 0 s with `psk` on it, every 5 s from `from` to `to`
    /// (in seconds), applying each `Try`.
    fn run_dead(link: &mut Link, clock: &Clock, psk: &mut Key, from: u64, to: u64) -> Vec<Tried> {
        let mut tried = Vec::new();
        for s in (from..=to).step_by(5) {
            if let Step::Try(candidate) =
                link.step(Some(psk), Some(wall(0)), clock.at(s), Rotation::WhenDue)
            {
                link.record_change(wall(s));
                *psk = candidate.clone();
                tried.push(try_at(s, candidate));
            }
        }
        tried
    }

    #[test]
    fn test_rotation_due_only_on_a_live_confirmed_link() {
        let clock = Clock::new();
        let mut link = confirmed_link(&clock);
        let due = SETTINGS.rotation.as_secs();
        assert_eq!(
            link.step(
                Some(&CURRENT),
                Some(wall(due - 5)),
                clock.at(due - 1),
                Rotation::WhenDue
            ),
            Step::Wait
        );
        assert_eq!(
            link.step(
                Some(&CURRENT),
                Some(wall(due - 5)),
                clock.at(due),
                Rotation::WhenDue
            ),
            Step::Rotate
        );
        // Started: not due again right away.
        assert_eq!(
            link.step(
                Some(&CURRENT),
                Some(wall(due - 5)),
                clock.at(due + 5),
                Rotation::WhenDue
            ),
            Step::Wait
        );
        // Dead: no rotation.
        let mut dead = confirmed_link(&clock);
        assert_ne!(
            dead.step(
                Some(&CURRENT),
                Some(wall(1)),
                clock.at(due),
                Rotation::WhenDue
            ),
            Step::Rotate
        );
    }

    #[test]
    fn test_rotation_now_on_a_live_confirmed_link() {
        let clock = Clock::new();
        let mut link = confirmed_link(&clock);
        let handshake = Some(wall(5));
        assert_eq!(
            link.step(Some(&CURRENT), handshake, clock.at(10), Rotation::Now),
            Step::Rotate
        );
        // It restarted the timer.
        let due = SETTINGS.rotation.as_secs();
        let live = Some(wall(due));
        assert_eq!(
            link.step(Some(&CURRENT), live, clock.at(due + 5), Rotation::WhenDue),
            Step::Wait
        );
        assert_eq!(
            link.step(Some(&CURRENT), live, clock.at(due + 10), Rotation::WhenDue),
            Step::Rotate
        );
    }

    #[test]
    fn test_rotation_now_needs_the_front_key() {
        // A rotation in progress: NEW is in front, the link is still on CURRENT.
        let clock = Clock::new();
        let mut link = confirmed_link(&clock);
        link.start_rotation(NEW);
        link.record_change(wall(10));
        assert_eq!(
            link.step(Some(&CURRENT), Some(wall(5)), clock.at(11), Rotation::Now),
            Step::Wait
        );
    }

    #[test]
    fn test_rotation_now_on_a_dead_link_tries_candidates() {
        let clock = Clock::new();
        let mut link = confirmed_link(&clock);
        assert_eq!(
            link.step(Some(&CURRENT), Some(wall(1)), clock.at(300), Rotation::Now),
            Step::Wait
        );
        assert_eq!(
            link.step(Some(&CURRENT), Some(wall(1)), clock.at(330), Rotation::Now),
            Step::Try(OLD)
        );
    }

    #[test]
    fn test_confirmed_rotation_keeps_older_keys() {
        let clock = Clock::new();
        let mut link = confirmed_link(&clock);
        link.start_rotation(NEW);
        assert_eq!(link.keys(), [NEW, CURRENT, OLD]);
        link.record_change(wall(11));
        assert_eq!(
            link.step(Some(&NEW), Some(wall(12)), clock.at(13), Rotation::WhenDue),
            Step::Wait
        );
        assert_eq!(link.keys(), [NEW, CURRENT, OLD]);
    }

    #[test]
    fn test_refused_rotation_is_dropped() {
        let clock = Clock::new();
        let mut link = confirmed_link(&clock);
        link.start_rotation(NEW);
        link.rotation_refused(&NEW);
        assert_eq!(link.keys(), [CURRENT, OLD]);
    }

    #[test]
    fn test_late_server_apply_recovers() {
        // The answer timed out; a handshake with the current key confirms it, then the server
        // applies the new key anyway and the link dies.
        let clock = Clock::new();
        let mut link = confirmed_link(&clock);
        link.start_rotation(NEW);
        link.record_change(wall(10));
        assert_eq!(
            link.step(
                Some(&CURRENT),
                Some(wall(20)),
                clock.at(21),
                Rotation::WhenDue
            ),
            Step::Wait
        );
        assert_eq!(link.keys(), [CURRENT, NEW, OLD]);
        let mut psk = CURRENT;
        let tried = run_dead(&mut link, &clock, &mut psk, 400, 430);
        assert_eq!(tried, [try_at(430, NEW)]);
        // The handshake with it confirms it.
        assert_eq!(
            link.step(
                Some(&NEW),
                Some(wall(431)),
                clock.at(432),
                Rotation::WhenDue
            ),
            Step::Wait
        );
        assert_eq!(link.keys(), [NEW, CURRENT, OLD]);
    }

    #[test]
    fn test_outage_passes_end_on_the_front_key_and_slow_down() {
        let clock = Clock::new();
        let mut link = confirmed_link(&clock);
        let mut psk = CURRENT;
        // Seen dead from 200 s: a grace of 30 s, OLD for 30 s, back to CURRENT and rest 30 s,
        // then 60 s, then 120 s (the maximum).
        let tried = run_dead(&mut link, &clock, &mut psk, 200, 800);
        assert_eq!(
            tried,
            [
                try_at(230, OLD),
                try_at(260, CURRENT),
                try_at(290, OLD),
                try_at(320, CURRENT),
                try_at(380, OLD),
                try_at(410, CURRENT),
                try_at(530, OLD),
                try_at(560, CURRENT),
                try_at(680, OLD),
                try_at(710, CURRENT),
            ]
        );
        // Up again: the next outage starts over.
        assert_eq!(
            link.step(
                Some(&CURRENT),
                Some(wall(800)),
                clock.at(801),
                Rotation::WhenDue
            ),
            Step::Wait
        );
        assert_eq!(
            run_dead(&mut link, &clock, &mut psk, 1000, 1030),
            [try_at(1030, OLD)]
        );
    }

    #[test]
    fn test_dead_link_with_unconfirmed_rotation_tries_the_new_key_first() {
        // Restarted after answering: the server may already have NEW.
        let clock = Clock::new();
        let mut link = Link::new(vec![NEW, CURRENT, OLD], SETTINGS, clock.at(100));
        let mut psk = CURRENT;
        let tried = run_dead(&mut link, &clock, &mut psk, 300, 400);
        assert_eq!(
            tried,
            [try_at(330, NEW), try_at(360, OLD), try_at(390, NEW)]
        );
    }

    #[test]
    fn test_missing_psk_counts_as_dead() {
        let clock = Clock::new();
        let mut link = confirmed_link(&clock);
        assert_eq!(
            link.step(None, Some(wall(10)), clock.at(11), Rotation::WhenDue),
            Step::Wait
        );
        assert_eq!(
            link.step(None, Some(wall(10)), clock.at(41), Rotation::WhenDue),
            Step::Try(CURRENT)
        );
    }

    #[test]
    fn test_unknown_link_key_is_confirmed_as_front() {
        // E.g. a manual `set-link-psk` on both ends.
        let clock = Clock::new();
        let mut link = confirmed_link(&clock);
        assert_eq!(
            link.step(Some(&NEW), Some(wall(20)), clock.at(21), Rotation::WhenDue),
            Step::Wait
        );
        assert_eq!(link.keys(), [NEW, CURRENT, OLD]);
    }

    #[test]
    fn test_fresh_link_trusts_an_earlier_handshake() {
        let clock = Clock::new();
        let mut link = Link::new(Vec::new(), SETTINGS, clock.at(100));
        assert_eq!(
            link.step(
                Some(&CURRENT),
                Some(wall(50)),
                clock.at(101),
                Rotation::WhenDue
            ),
            Step::Wait
        );
        assert_eq!(link.keys(), [CURRENT]);
    }

    #[test]
    fn test_restarted_link_waits_for_a_new_handshake() {
        let clock = Clock::new();
        let mut link = Link::new(vec![NEW, CURRENT, OLD], SETTINGS, clock.at(100));
        assert_eq!(
            link.step(
                Some(&CURRENT),
                Some(wall(50)),
                clock.at(101),
                Rotation::WhenDue
            ),
            Step::Wait
        );
        assert_eq!(link.keys(), [NEW, CURRENT, OLD]);
    }

    #[test]
    fn test_single_key_link_rests_when_dead() {
        let clock = Clock::new();
        let mut link = Link::new(vec![CURRENT], SETTINGS, clock.at(0));
        let mut psk = CURRENT;
        assert_eq!(run_dead(&mut link, &clock, &mut psk, 1000, 2000), []);
    }
}
