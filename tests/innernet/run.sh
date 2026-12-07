#!/usr/bin/env bash
# Integration test with real innernet: a server and two peers set up as in innernet's own docker
# tests, plus the mailbox on the server and agents on the peers. Checks that:
# - the peers agree on a pair PSK and rotate it, and innernet's fetches (every second here)
#   never clobber it; a peer recovers after `innernet down`;
# - each server link rotates, with both ends and the client's config agreeing, survives a
#   server restart, and recovers after its client was given a wrong key, or lost its key;
# - `innernet-pairpsk rotate` rotates the link, a pair from either side, or everything, and
#   fails for an unknown peer or without an agent;
# - a rotation is refused while the two ends of a link have different keys (a manual
#   server-only `set-link-psk`), and the link works again once the client gets the key.
#
# Needs the `innernet` image of a link-PSK build (its `docker-tests/build-docker-images.sh`)
# and the `innernet-pairpsk-e2e` image (`tests/e2e/run.sh` builds it).
set -euo pipefail

SUBNET_PREFIX=${SUBNET_PREFIX:-172.29}
NETWORK=pairpsk-innernet
ROTATION_S=30
LINK_ROTATION_S=20
SERVER_IP=10.66.0.1
MAILBOX=$SERVER_IP:51821
cd "$(dirname "$0")/../.."
tmp_dir=$(mktemp -d)

cleanup() {
    docker rm -f pairpsk-server pairpsk-peer1 pairpsk-peer2 >/dev/null 2>&1 || true
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
    rm -rf "$tmp_dir"
}
trap cleanup EXIT
cleanup
mkdir -p "$tmp_dir"

info() { echo "- $*"; }
# The companion's log lines at info level and above.
show_logs() {
    for c in server peer1 peer2; do
        echo "--- $c"
        docker exec "pairpsk-$c" sh -c 'grep -v DEBUG /tmp/pairpsk.log 2>/dev/null | tail -40' || true
    done
}
fail() {
    echo "FAIL: $*"
    show_logs
    exit 1
}
retry() {
    local timeout_s=$1
    shift
    local deadline=$((SECONDS + timeout_s))
    until "$@"; do
        ((SECONDS < deadline)) || return 1
        sleep 1
    done
}

# Companion and `wg` binaries, from the e2e image (Debian bookworm, like the innernet image).
holder=$(docker create innernet-pairpsk-e2e)
docker cp -q "$holder:/usr/local/bin/innernet-pairpsk" "$tmp_dir/"
docker cp -q "$holder:/usr/bin/wg" "$tmp_dir/"
docker rm "$holder" >/dev/null

docker network create --subnet "$SUBNET_PREFIX.0.0/16" "$NETWORK" >/dev/null
run_container() {
    local name=$1 ip=$2
    shift 2
    docker create --name "pairpsk-$name" --network "$NETWORK" --ip "$ip" \
        --volume /dev/net/tun:/dev/net/tun --cap-add NET_ADMIN --env INTERFACE=evilcorp \
        "$@" >/dev/null
    docker cp -q "$tmp_dir/innernet-pairpsk" "pairpsk-$name:/usr/local/bin/"
    docker cp -q "$tmp_dir/wg" "pairpsk-$name:/usr/local/bin/"
}

info "Starting the server and peer1 (admin)."
run_container server "$SUBNET_PREFIX.1.1" --env EXTERNAL_ENDPOINT="$SUBNET_PREFIX.1.1:51820" innernet
docker start pairpsk-server >/dev/null
sleep 5
docker cp -q pairpsk-server:/app/peer1.toml "$tmp_dir/"
run_container peer1 "$SUBNET_PREFIX.1.2" innernet /app/start-client.sh
docker cp -q "$tmp_dir/peer1.toml" pairpsk-peer1:/app/invite.toml
docker start pairpsk-peer1 >/dev/null
sleep 10

info "Inviting peer2 from peer1."
docker exec pairpsk-peer1 innernet add-cidr evilcorp --name robots --cidr 10.66.2.0/24 \
    --parent evilcorp --yes >/dev/null
docker exec pairpsk-peer1 innernet add-association evilcorp humans robots >/dev/null
docker exec pairpsk-peer1 innernet add-peer evilcorp --name peer2 --cidr robots --admin false \
    --auto-ip --save-config /app/peer2.toml --invite-expires 30s --yes >/dev/null
docker cp -q pairpsk-peer1:/app/peer2.toml "$tmp_dir/"
run_container peer2 "$SUBNET_PREFIX.1.3" innernet /app/start-client.sh
docker cp -q "$tmp_dir/peer2.toml" pairpsk-peer2:/app/invite.toml
docker start pairpsk-peer2 >/dev/null
sleep 10

PEER1_IP=$(docker exec pairpsk-peer1 ip -4 -o addr show evilcorp | awk '{ split($4, a, "/"); print a[1] }')
PEER2_IP=$(docker exec pairpsk-peer2 ip -4 -o addr show evilcorp | awk '{ split($4, a, "/"); print a[1] }')
info "peer1 is $PEER1_IP, peer2 is $PEER2_IP."

# `innernet-server serve` ignores the top-level `--backend`, so the server's interface uses the
# kernel backend: so does the mailbox's (the default).
start_mailbox() {
    docker exec -d pairpsk-server sh -c "innernet-pairpsk mailbox --listen $MAILBOX \
        --interface evilcorp >> /tmp/pairpsk.log 2>&1"
}

info "Starting the mailbox and the agents."
start_mailbox
sleep 1
# Starts the agent of peer $1 with rotations every $2 s (pairs) and $3 s (link).
start_agent() {
    docker exec -d "pairpsk-$1" sh -c "echo \$\$ > /tmp/agent.pid && \
        exec innernet-pairpsk agent evilcorp --mailbox $MAILBOX --poll-s 1 \
        --rotation-s $2 --link-rotation-s $3 >> /tmp/pairpsk.log 2>&1"
}
for peer in peer1 peer2; do
    start_agent "$peer" $ROTATION_S $LINK_ROTATION_S
done

# Hash of the PSK container $1 uses with the peer whose allowed IP is $2 ("none" if unset).
psk_hash() {
    local key
    key=$(docker exec "pairpsk-$1" wg show evilcorp allowed-ips |
        awk -v ip="$2/32" '$2 == ip { print $1 }')
    docker exec "pairpsk-$1" wg show evilcorp preshared-keys |
        awk -v peer="$key" '$1 == peer { print $2 }' | sha256sum | cut -c1-12
}
NONE=$(printf '(none)\n' | sha256sum | cut -c1-12)
invitation_psk_hash() {
    sed -n 's/^preshared-key = "\(.*\)"$/\1/p' "$tmp_dir/$1.toml" | sha256sum | cut -c1-12
}

pair_agrees() {
    local a b
    a=$(psk_hash peer1 "$PEER2_IP")
    b=$(psk_hash peer2 "$PEER1_IP")
    [[ $a == "$b" && $a != "$NONE" ]]
}
can_ping() { docker exec "pairpsk-$1" ping -c1 -W1 "$2" >/dev/null; }
config_psk_hash() {
    docker exec "pairpsk-$1" sed -n 's/^preshared-key = "\(.*\)"$/\1/p' /etc/innernet/evilcorp.conf |
        sha256sum | cut -c1-12
}
# Whether peer $1's link to the server has the same PSK at both ends and in the client's config.
link_agrees() {
    local ip client
    ip=$(docker exec "pairpsk-$1" ip -4 -o addr show evilcorp | awk '{ split($4, a, "/"); print a[1] }')
    client=$(psk_hash "$1" $SERVER_IP)
    [[ $client != "$NONE" && $client == $(psk_hash server "$ip") && $client == $(config_psk_hash "$1") ]]
}
links_agree() { link_agrees peer1 && link_agrees peer2; }

retry 30 pair_agrees || fail "the peers never agreed on a pair PSK"
first=$(psk_hash peer1 "$PEER2_IP")
info "Agreed on pair PSK $first."
retry 30 can_ping peer1 "$PEER2_IP" || fail "peer1 cannot ping peer2"
retry 30 can_ping peer2 "$PEER1_IP" || fail "peer2 cannot ping peer1"
links_agree || fail "a server link disagrees"
info "Peers ping each other; server links agree."

info "Checking that innernet's fetches leave the pair PSK alone for 10 s."
for _ in $(seq 10); do
    [[ $(psk_hash peer1 "$PEER2_IP") == "$first" ]] || fail "peer1's pair PSK changed"
    [[ $(psk_hash peer2 "$PEER1_IP") == "$first" ]] || fail "peer2's pair PSK changed"
    sleep 1
done

info "Waiting for a rotation."
rotated() { pair_agrees && [[ $(psk_hash peer1 "$PEER2_IP") != "$first" ]]; }
retry $((ROTATION_S + 15)) rotated || fail "no rotation"
info "Rotated to $(psk_hash peer1 "$PEER2_IP")."
retry 30 can_ping peer1 "$PEER2_IP" || fail "peer1 cannot ping peer2 after rotation"
links_agree || fail "a server link disagrees after rotation"

info "Taking peer2's interface down; innernet brings it back, the agent re-keys the pair."
before=$(psk_hash peer1 "$PEER2_IP")
docker exec pairpsk-peer2 innernet down evilcorp >/dev/null
recovered() { pair_agrees && [[ $(psk_hash peer1 "$PEER2_IP") != "$before" ]]; }
retry 60 recovered || fail "the pair did not recover"
retry 30 can_ping peer2 "$PEER1_IP" || fail "peer2 cannot ping peer1 after recovery"
links_agree || fail "a server link disagrees after recovery"
info "Recovered with $(psk_hash peer1 "$PEER2_IP")."

info "Waiting for both server links to rotate away from their invitation PSKs."
link_rotated() {
    links_agree &&
        [[ $(psk_hash peer1 $SERVER_IP) != $(invitation_psk_hash peer1) ]] &&
        [[ $(psk_hash peer2 $SERVER_IP) != $(invitation_psk_hash peer2) ]]
}
retry $((LINK_ROTATION_S + 30)) link_rotated || fail "the server links did not rotate"
link1=$(psk_hash peer1 $SERVER_IP)
info "peer1's link rotated to $link1."
retry 30 can_ping peer1 $SERVER_IP || fail "peer1 cannot reach the server after link rotation"
rotated_again() { link_agrees peer1 && [[ $(psk_hash peer1 $SERVER_IP) != "$link1" ]]; }
retry $((LINK_ROTATION_S + 30)) rotated_again || fail "peer1's link did not rotate again"
info "peer1's link rotated again to $(psk_hash peer1 $SERVER_IP)."

info "Restarting the server: it must re-apply the rotated link PSKs from its database."
docker restart -t 1 pairpsk-server >/dev/null
retry 30 can_ping peer1 $SERVER_IP || fail "peer1 cannot reach the server after its restart"
retry 30 can_ping peer2 $SERVER_IP || fail "peer2 cannot reach the server after its restart"
# The mailbox binds to the server's innernet IP, which exists again once the server pings.
start_mailbox
retry 30 links_agree || fail "a server link disagrees after the server restart"

# Re-adds peer1's server peer without a PSK.
readd_server_peer_without_psk() {
    local server_key
    server_key=$(docker exec pairpsk-peer1 wg show evilcorp allowed-ips |
        awk -v ip="$SERVER_IP/32" '$2 == ip { print $1 }')
    docker exec pairpsk-peer1 sh -c "\
        wg show evilcorp endpoints | awk -v k=$server_key '\$1 == k { print \$2 }' > /tmp/endpoint && \
        wg set evilcorp peer $server_key remove && \
        wg set evilcorp peer $server_key allowed-ips $SERVER_IP/32 endpoint \$(cat /tmp/endpoint)"
}

info "Setting a wrong link key on peer1 only, config included; its agent must restore a working one."
docker exec pairpsk-peer1 sh -c "wg genpsk | innernet set-link-psk evilcorp >/dev/null"
retry 300 link_agrees peer1 || fail "peer1's link did not recover from a wrong key"
retry 30 can_ping peer1 $SERVER_IP || fail "peer1 cannot reach the server after recovery"
info "peer1's link recovered with $(psk_hash peer1 $SERVER_IP)."

info "Re-adding peer1's server peer without a PSK; innernet or the agent must restore one."
readd_server_peer_without_psk
retry 120 link_agrees peer1 || fail "peer1's link did not recover from a missing PSK"
retry 30 can_ping peer1 $SERVER_IP || fail "peer1 cannot reach the server after recovery"
info "peer1's link recovered with $(psk_hash peer1 $SERVER_IP)."

info "Restarting the agents with hour-long timers: from now on, only \`rotate\` rotates."
for peer in peer1 peer2; do
    docker exec "pairpsk-$peer" sh -c 'kill $(cat /tmp/agent.pid)'
    start_agent "$peer" 3600 3600
done
sleep 2
rotate() { docker exec "pairpsk-$1" innernet-pairpsk rotate evilcorp "${@:2}"; }

before=$(psk_hash peer1 $SERVER_IP)
rotate peer1 --link || fail "rotate --link failed"
link_agrees peer1 && [[ $(psk_hash peer1 $SERVER_IP) != "$before" ]] ||
    fail "rotate --link did not rotate the link"
retry 30 can_ping peer1 $SERVER_IP || fail "peer1 cannot reach the server after rotate --link"

for side in peer1 peer2; do
    [[ $side == peer1 ]] && other_ip=$PEER2_IP || other_ip=$PEER1_IP
    before=$(psk_hash peer1 "$PEER2_IP")
    rotate $side --peer "$other_ip" || fail "rotate --peer failed on $side"
    pair_rotated() { pair_agrees && [[ $(psk_hash peer1 "$PEER2_IP") != "$before" ]]; }
    retry 10 pair_rotated || fail "rotate --peer on $side did not rotate the pair"
done
retry 30 can_ping peer1 "$PEER2_IP" || fail "peer1 cannot ping peer2 after rotate --peer"

link_before=$(psk_hash peer2 $SERVER_IP)
pair_before=$(psk_hash peer1 "$PEER2_IP")
rotate peer2 || fail "rotate (all) failed"
link_agrees peer2 && [[ $(psk_hash peer2 $SERVER_IP) != "$link_before" ]] ||
    fail "rotate (all) did not rotate peer2's link"
all_rotated() { pair_agrees && [[ $(psk_hash peer1 "$PEER2_IP") != "$pair_before" ]]; }
retry 10 all_rotated || fail "rotate (all) did not rotate the pair"

rotate peer1 --peer 10.66.9.9 && fail "rotate succeeded for an unknown peer"
rotate server --link && fail "rotate succeeded without an agent"
info "rotate works for the link, a pair from either side, and everything; fails when it should."

info "Rotating peer2's link on the server only: \`rotate --link\` must be refused."
docker exec pairpsk-server sh -c "wg genpsk > /tmp/manual.psk && \
    innernet-server set-link-psk evilcorp $PEER2_IP < /tmp/manual.psk >/dev/null"
output=$(rotate peer2 --link) && fail "the mismatched rotation succeeded"
[[ $output == *refused* ]] || fail "the mismatched rotation failed otherwise: $output"
docker exec pairpsk-server cat /tmp/manual.psk |
    docker exec -i pairpsk-peer2 innernet set-link-psk evilcorp >/dev/null
docker exec pairpsk-server rm /tmp/manual.psk
retry 60 link_agrees peer2 || fail "peer2's link disagrees after the manual rotation"
retry 30 can_ping peer2 $SERVER_IP || fail "peer2 cannot reach the server after the manual rotation"
# The agent rotates the manual key only once a handshake confirmed it (within ~2 minutes).
rotate_link_quietly() { rotate "$1" --link >/dev/null 2>&1; }
retry 180 rotate_link_quietly peer2 || fail "peer2's link never rotated after the manual key"
link_agrees peer2 || fail "peer2's link disagrees after rotating from the manual key"
info "Refused, then peer2's link works with the manual key, and rotates once it is confirmed."

show_logs
echo PASS
