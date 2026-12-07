#!/usr/bin/env bash
# End-to-end test with kernel WireGuard: a server S and peers A and B, all linked, run the
# mailbox on S and agents on A and B; A and B must agree on a PSK, keep talking through a
# rotation, and leave their links to S alone. Needs docker and the host's WireGuard module.
set -euo pipefail

SUBNET_PREFIX=${SUBNET_PREFIX:-172.31.9}
NETWORK=pairpsk-e2e
IMAGE=innernet-pairpsk-e2e
ROTATION_S=20
cd "$(dirname "$0")/../.."

cleanup() {
    docker rm -f pairpsk-s pairpsk-a pairpsk-b >/dev/null 2>&1 || true
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker build -q -t "$IMAGE" -f tests/e2e/Dockerfile . >/dev/null
docker network create --subnet "$SUBNET_PREFIX.0/24" "$NETWORK" >/dev/null

declare -A UNDERLAY=([s]=$SUBNET_PREFIX.10 [a]=$SUBNET_PREFIX.11 [b]=$SUBNET_PREFIX.12)
declare -A TUNNEL=([s]=10.66.0.1 [a]=10.66.0.2 [b]=10.66.0.3)
declare -A PRIVATE PUBLIC
for node in s a b; do
    docker run -d --name "pairpsk-$node" --network "$NETWORK" --ip "${UNDERLAY[$node]}" \
        --cap-add NET_ADMIN "$IMAGE" sleep infinity >/dev/null
    PRIVATE[$node]=$(docker exec "pairpsk-$node" wg genkey)
    PUBLIC[$node]=$(echo "${PRIVATE[$node]}" | docker exec -i "pairpsk-$node" wg pubkey)
done

for node in s a b; do
    docker exec -i "pairpsk-$node" bash -s <<SCRIPT
set -e
ip link add wg0 type wireguard
echo "${PRIVATE[$node]}" > /tmp/key
wg set wg0 private-key /tmp/key listen-port 51820
ip addr add ${TUNNEL[$node]}/24 dev wg0
ip link set wg0 up
SCRIPT
    for other in s a b; do
        [ "$node" = "$other" ] && continue
        docker exec "pairpsk-$node" wg set wg0 peer "${PUBLIC[$other]}" \
            allowed-ips "${TUNNEL[$other]}/32" endpoint "${UNDERLAY[$other]}:51820"
    done
done

docker exec -d pairpsk-s sh -c "innernet-pairpsk mailbox --listen ${TUNNEL[s]}:51821 > /tmp/log 2>&1"
for node in a b; do
    docker exec -d "pairpsk-$node" sh -c "RUST_LOG=innernet_pairpsk=debug innernet-pairpsk agent wg0 \
        --mailbox ${TUNNEL[s]}:51821 --poll-s 1 --rotation-s $ROTATION_S > /tmp/log 2>&1"
done

# Hash of the PSK `node` uses with `other` ("none" if unset); never prints the key itself.
psk_hash() {
    docker exec "pairpsk-$1" wg show wg0 preshared-keys \
        | awk -v peer="${PUBLIC[$2]}" '$1 == peer { print $2 }' | sha256sum | cut -c1-12
}
NONE=$(printf '(none)\n' | sha256sum | cut -c1-12)

fail() {
    echo "FAIL: $*"
    for node in s a b; do echo "--- $node"; docker exec "pairpsk-$node" cat /tmp/log; done
    exit 1
}

# A peer whose entry was recreated drops the other side's old session; WireGuard notices and
# re-handshakes within ~15 s.
can_ping() {
    for _ in $(seq 30); do
        docker exec "pairpsk-$1" ping -c 1 -W 1 "${TUNNEL[$2]}" >/dev/null && return 0
    done
    return 1
}

wait_for_agreement() {
    for _ in $(seq 30); do
        a=$(psk_hash a b)
        b=$(psk_hash b a)
        if [ "$a" = "$b" ] && [ "$a" != "$NONE" ]; then
            echo "$a"
            return 0
        fi
        sleep 1
    done
    return 1
}

first=$(wait_for_agreement) || fail "A and B never agreed on a PSK"
echo "agreed on PSK $first"
can_ping a b || fail "A cannot ping B"
echo "A pings B with the PSK"

second=$first
for _ in $(seq $((ROTATION_S + 30))); do
    second=$(wait_for_agreement) || fail "A and B disagree after rotation"
    [ "$second" != "$first" ] && break
    sleep 1
done
[ "$first" != "$second" ] || fail "PSK did not rotate"
echo "rotated to PSK $second"
can_ping a b || fail "A cannot ping B after rotation"
echo "A pings B after rotation"

for node in a b; do
    [ "$(psk_hash "$node" s)" = "$NONE" ] || fail "$node's link to S got a PSK"
done
echo "links to S untouched"

# B's interface is recreated (as by `innernet down`/`up`): it must get a new PSK by itself.
docker exec pairpsk-b wg set wg0 peer "${PUBLIC[a]}" remove
docker exec pairpsk-b wg set wg0 peer "${PUBLIC[a]}" \
    allowed-ips "${TUNNEL[a]}/32" endpoint "${UNDERLAY[a]}:51820"
third=$(wait_for_agreement) || fail "no new PSK after B lost it"
echo "recovered after B lost its PSK: $third"
can_ping a b || fail "A cannot ping B after recovery"

echo PASS
