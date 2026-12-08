# innernet-pairpsk

Post-quantum, rotating WireGuard preshared keys between the peers of an innernet network.

innernet, with the [link-PSK patch][fork], gives each peer's link to the server a preshared key,
delivered in the invitation, and never touches other PSKs. This companion handles the rest: a
**mailbox** next to innernet-server relays fresh ML-KEM exchanges between peers over their links to
the server, so each pair derives and rotates its own WireGuard PSK, the server only ever sees public
data, and no direct path between peers is needed for the exchange. Each peer's **agent** also
rotates its own link to the server, through innernet's `set-link-psk` commands on both ends.

[fork]: https://github.com/gyscos/innernet/tree/psk-link

## How it works

- The mailbox listens on the server's innernet IP. It knows a sender by its source address:
  WireGuard only accepts a peer's innernet IP from that peer's tunnel. It keeps at most one
  message per (sender, recipient), in memory, until delivered or expired.
- Each peer runs an agent that reads its interface's peers (all but the server) and polls the
  mailbox. In each pair, the peer with the smaller public key is the initiator:
  1. the initiator sends a fresh ML-KEM-768 encapsulation key (`offer`);
  2. the responder encapsulates a secret to it, sends the ciphertext (`answer`), and sets the PSK;
  3. the initiator decapsulates and sets the same PSK.

  The PSK is HKDF-SHA256 of the shared secret, bound to both public keys and the exchange id.
  The ephemeral keys are dropped after each exchange.
- A peer that had no PSK yet is removed and re-added with it, which ends the session made
  without it. Later rotations set the PSK in place: the current session continues and the next
  handshake uses the new key.
- Recovery is automatic. The initiator offers again if no answer comes within the answer
  timeout, or when the responder sends a `request` because it lost its PSK (e.g. after
  `innernet down`/`up`). A pair whose handshakes stopped for 190 s (innernet keeps every peer in
  use with a keepalive) also gets a new exchange, e.g. after one side failed to set a PSK. It
  only needs the links to the server to work, never the pair's own tunnel.

### Server links

innernet stores and applies each link's PSK (server database, client config); the companion only
negotiates new ones and hands them to `set-link-psk`, so every place innernet re-applies a link
PSK uses the latest one.

1. The agent gets an offer from the mailbox: a fresh ML-KEM-768 encapsulation key.
2. It encapsulates a secret to it and derives the next PSK, **chained**: HKDF of the shared secret
   salted with the link's current PSK, so the new key stays secret if either input does. It adds
   the new PSK to its candidates (at most three, kept in a 0600 file), then sends the ciphertext
   and a confirmation value derived from the new PSK.
3. The mailbox decapsulates and runs the `link-apply` helper as root, which derives the PSK from
   the secret and the link's current PSK on the server's interface. It applies it only if the
   confirmation matches, i.e. if both ends chained from the same current PSK, by piping it to
   `innernet-server set-link-psk`; the server changes it in place, so the session carrying the
   reply survives. The mailbox never learns a link PSK.
4. Once applied, the agent pipes the new PSK to `innernet set-link-psk`. If refused, it drops it.

No PSK crosses the network: only the encapsulation key, the ciphertext and the confirmation do.

**Recovery.** If anything fails half-way (lost reply, a crash on either side, a server restart
that re-applies an older key from its database), the link goes dead, and one of the candidates is
the server's: the new one of a rotation stays a candidate until later rotations push it out,
even if the server applies it late. A handshake after the agent last changed the link confirms
the PSK on it. Once the agent has seen the link dead for 30 s (190 s without a handshake, or the
server peer without a PSK), it tries the other candidates, 30 s each, then rests on the most
likely one; the rests double, up to 15 minutes, so a plain outage only costs a few config writes.

## Requirements

- innernet with the link-PSK patch ([gyscos/innernet, branch `psk-link`][fork]) on the server
  and on every peer that runs an agent. It adds the link PSKs and `set-link-psk` on both ends (a
  key on stdin, changed in place); the agent's link rotation and the mailbox's `link-apply` rely
  on it.
- Pair keys alone also work with upstream innernet, which never changes the PSKs of existing
  peers: run the agents with `--link-rotation-s 0` and the mailbox without `--interface`.
- Linux with kernel WireGuard (other backends through `--backend`, untested).

## Usage

```sh
# On the innernet server (10.42.0.1 being its innernet IP), as an unprivileged user:
innernet-pairpsk mailbox --listen 10.42.0.1:51821 --interface mynet \
    --link-apply-command "sudo -n /usr/local/bin/innernet-pairpsk link-apply"

# On each peer, as root:
innernet-pairpsk agent mynet --mailbox 10.42.0.1:51821
```

`contrib/` has systemd units for both (`innernet-pairpsk-mailbox@mynet`,
`innernet-pairpsk-agent@mynet`, settings in `/etc/innernet-pairpsk/`) and the sudo rule.

To rotate now instead of waiting for the timers, ask the running agent (root only, through its
socket in `--run-dir`, default `/run/innernet-pairpsk`):

```sh
innernet-pairpsk rotate mynet                    # the server link and every pair
innernet-pairpsk rotate mynet --link             # the server link
innernet-pairpsk rotate mynet --peer 10.42.0.5   # one pair, from either side (repeatable)
```

It goes through the usual exchanges, prints one line per target, and exits 0 only if all
rotated. The link counts as rotated once both ends have the new PSK; a pair, once this end has
it (the other end has it too if this end is the initiator, else at its next poll). Either way,
the current session carries on with the old PSK until the next handshake, within about
2 minutes. The link only rotates once a handshake confirmed its PSK, which after a manual
`set-link-psk` can take up to 2 minutes. Only one agent can run per interface.

The mailbox user's sudo rule should fix everything but the peer IP and exchange id, e.g.:

```
pairpsk ALL=(root) NOPASSWD: /usr/local/bin/innernet-pairpsk link-apply --backend kernel mynet *
```

`link-apply` runs `/usr/bin/innernet-server` (set another absolute path with
`INNERNET_SERVER=... cargo build`). Without `--interface`, the mailbox only relays pair exchanges.
Without `--link-apply-command`, it runs its own `link-apply` directly (when it runs as root).

Options: `--backend` (any subcommand; passed on to the innernet programs). Mailbox: `--ttl-s`
(600, undelivered messages). Agent: `--poll-s` (5), `--rotation-s` (300, pairs),
`--answer-timeout-s` (30), `--link-rotation-s` (3600; 0 disables link rotation), `--state-dir`
(`/var/lib/innernet-pairpsk`), `--innernet` (`innernet`), `--run-dir`. Rotate: `--timeout-s`
(60).

## Security

- **Recorded traffic:** the mailbox relays only encapsulation keys and ciphertexts, so recording
  them, or stealing the server, reveals nothing about the PSKs. Each rotation uses fresh keys, so
  a later compromise of a peer exposes at most its current PSKs.
- **Active attackers:** a server that is compromised while running can swap encapsulation keys in
  transit and learn or choose the pair's PSKs. innernet already trusts the server to hand out
  every WireGuard public key, so this adds no new trust. Against a future attacker who can break
  X25519 live, the exchange is protected only if the server links have PSKs.
- **Sender identity** relies on the server's host accepting innernet source addresses only from
  the WireGuard interface, the same assumption as innernet's own API.
- **Server links** are chained, so a new link PSK stays secret if either the current one or
  ML-KEM does: a passive attacker, even one holding the current PSK, is locked out by the next
  rotation. An active attacker who holds the current PSK and can break X25519 live can sit in
  the middle of the exchange and follow every rotation; stopping that would take long-term
  post-quantum signatures, left out.
- **Privileges:** the network-facing mailbox can run unprivileged; only `link-apply` runs as
  root, with a fixed program to call, the interface and backend fixed by the sudo rule, and a
  short line of stdin. A compromised mailbox learns shared secrets but not link PSKs (chaining).
  It can't rotate a link on the server's side only either: that takes a confirmation derived
  from the link's current PSK, which only the client has. It can still deny service, like any
  relay.

## Limits

- After a rotation, the responder has the new PSK up to one poll before the initiator. A
  handshake in that window fails and WireGuard retries; the current session (valid for up to
  3 minutes) carries traffic meanwhile.
- Peers without an agent get an offer or a request every answer timeout, which the mailbox
  drops after its TTL.
- The mailbox handles each request on its own thread, at most 4 at once per peer; the helper
  runs one rotation at a time.
- IPv6 networks are untested.
- While the server is unreachable, each pass over the candidates rewrites the client config a
  few times (fewer as the rests grow).
- A link changed by hand on one end only, e.g. `innernet-server set-link-psk`, isn't fixed by
  the agent: rotations are refused, and the link dies with its old session (up to ~3 minutes)
  until the other end gets the same key. Likewise if the agent is removed for good in the
  middle of a rotation.

## Tests

- `cargo test`: protocol, ML-KEM exchange, mailbox, the control socket, a two-agent simulation
  (agreement in one exchange, rotation, lost answers, lost PSKs on either side, failed actions,
  dead pairs, requested exchanges), link offers, the helper's input, the link state machine
  (confirmation, late server applies, passes and rests on a dead link, missing PSKs, restarts
  mid-rotation), the state file.
- `tests/e2e/run.sh`: three containers with kernel WireGuard, configured by hand.
- `tests/innernet/run.sh`: a real innernet server and two peers (the `innernet` docker image of the
  link-PSK patch, from its `docker-tests/build-docker-images.sh`), with innernet fetching every
  second: pair keys as above, plus link rotation (both ends and the client config agree, a server
  restart keeps the rotated keys, a client left with a wrong link key or none recovers), `rotate`
  (link, pairs from either side, everything, failures), and a rotation refused while the ends
  disagree.
