#!/bin/bash
# Exercise craba inside its own router netns: masquerade, port map, policy route, tun, detach.
set -euo pipefail

CRABA=${CRABA:?set CRABA to the craba binary}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORKDIR=$(mktemp -d /tmp/craba-netns.XXXXXX)
DIR="$WORKDIR/takeover"
LOG="$WORKDIR/craba.log"
mkdir -p "$DIR"

ns() { ip netns exec "$1" "${@:2}"; }

kill_tree() {
    local pid=$1
    local child
    [[ -n "$pid" ]] || return 0
    for child in $(pgrep -P "$pid" 2>/dev/null || true); do
        kill_tree "$child"
    done
    kill "$pid" 2>/dev/null || true
}

cleanup() {
    local status=$?
    set +e
    kill_tree "${CRABA_PID:-}"
    kill_tree "${HTTP_PID:-}"
    kill_tree "${UDP_PID:-}"
    kill_tree "${TUN_PID:-}"
    if [[ "$status" -ne 0 && -f "${WORKDIR:-}/tun.err" ]]; then
        echo "---- tun.err ----"
        cat "$WORKDIR/tun.err"
    fi
    ip netns del klan 2>/dev/null
    ip netns del kwan 2>/dev/null
    ip netns del krt 2>/dev/null
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

ip netns del klan 2>/dev/null || true
ip netns del kwan 2>/dev/null || true
ip netns del krt 2>/dev/null || true

ip netns add krt
ip netns add klan
ip netns add kwan

ip link add r-lan type veth peer name l-eth
ip link add r-wan type veth peer name w-eth
ip link set r-lan netns krt
ip link set l-eth netns klan
ip link set r-wan netns krt
ip link set w-eth netns kwan

ns krt sysctl -qw net.ipv4.ip_forward=1
ns krt sysctl -qw net.ipv4.conf.all.rp_filter=0
ns krt sysctl -qw net.ipv4.conf.default.rp_filter=0
for n in krt klan kwan; do
    ns "$n" ip link set lo up
done

ns krt ip addr add 10.1.0.1/24 dev r-lan
ns krt ip link set r-lan up
ns krt ip addr add 10.2.0.1/24 dev r-wan
ns krt ip link set r-wan up
ns krt sysctl -qw net.ipv4.conf.r-lan.rp_filter=0
ns krt sysctl -qw net.ipv4.conf.r-wan.rp_filter=0

ns klan ip addr add 10.1.0.2/24 dev l-eth
ns klan ip link set l-eth up
ns klan ip route add default via 10.1.0.1

ns kwan ip addr add 10.2.0.2/24 dev w-eth
ns kwan ip link set w-eth up

cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"

[[map]]
proto = "udp"
ext = "9000"
dst = "10.1.0.2:9000"

[[rule]]
from = "10.1.0.0/24"
table = 110

[[route]]
dst = "10.2.0.0/24"
table = 110
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"

ns krt "$CRABA" run "$DIR" >"$LOG" 2>&1 &
CRABA_PID=$!

wait_log() {
    local needle=$1
    for _ in $(seq 1 50); do
        if grep -q "$needle" "$LOG"; then
            return 0
        fi
        if ! kill -0 "$CRABA_PID" 2>/dev/null; then
            echo "craba exited early"
            cat "$LOG"
            return 1
        fi
        sleep 0.1
    done
    echo "timed out waiting for: $needle"
    cat "$LOG"
    return 1
}

wait_log "attached r-wan addr=10.2.0.1 l3_off=14"
ns krt ip rule show | grep -q "from 10.1.0.0/24 lookup 110"
ns krt ip route show table 110 | grep -q "10.2.0.0/24 dev r-wan"

echo "ping through policy route and snat"
ns klan ping -c 2 -W 2 10.2.0.2

echo "tcp dnat"
ns klan python3 -m http.server 80 --bind 10.1.0.2 >"$WORKDIR/http.log" 2>&1 &
HTTP_PID=$!
for _ in $(seq 1 30); do
    if ns klan python3 -c 'import socket;s=socket.create_connection(("10.1.0.2",80),1);s.close()' 2>/dev/null; then
        break
    fi
    sleep 0.1
done
ns kwan python3 -c 'import urllib.request; print(urllib.request.urlopen("http://10.2.0.1:8080/", timeout=3).status)' | grep -q 200

echo "udp dnat"
ns klan python3 -u - <<'PY' >"$WORKDIR/udp.log" 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.1.0.2", 9000))
data, addr = s.recvfrom(64)
s.sendto(b"pong:" + data, addr)
PY
UDP_PID=$!
sleep 0.2
got=$(ns kwan python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(b"ping", ("10.2.0.1", 9000))
print(s.recv(64).decode())
PY
)
[[ "$got" == "pong:ping" ]]

echo "drop policy rules, forwarding stays on the main table"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"

[[map]]
proto = "udp"
ext = "9000"
dst = "10.1.0.2:9000"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
for _ in $(seq 1 50); do
    if ! ns krt ip rule show | grep -q "10.1.0.0/24"; then
        break
    fi
    sleep 0.1
done
ns krt ip rule show | grep -q "10.1.0.0/24" && { echo "rule still present"; ns krt ip rule show; exit 1; }
ns krt ip route show table all proto 200 | grep -q . && { echo "proto 200 route still present"; ns krt ip route show table all proto 200; exit 1; }
ns klan ping -c 1 -W 2 10.2.0.2

echo "same icmp id from two internals"
ns klan ip addr add 10.1.0.3/24 dev l-eth
ns krt python3 - <<'PY' &
import os, socket, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
s.bind(("r-wan", 0))
s.settimeout(3)
ids = []
deadline = time.time() + 3
while time.time() < deadline and len(ids) < 2:
    try:
        data, _ = s.recvfrom(128)
    except TimeoutError:
        break
    if len(data) < 42 or data[12:14] != b"\x08\x00" or data[23] != 1:
        continue
    src = socket.inet_ntoa(data[26:30])
    dst = socket.inet_ntoa(data[30:34])
    ident = int.from_bytes(data[38:40], "big")
    if dst == "10.2.0.2" and src == "10.2.0.1":
        ids.append(ident)
open("/tmp/craba-icmp-ids", "w").write(" ".join(str(i) for i in ids))
print("wire_ids", ids)
PY
CAP_PID=$!
sleep 0.2
ns klan python3 - <<'PY'
import socket, struct, threading

def csum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
    s = (s & 0xffff) + (s >> 16)
    s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff

def ping(src):
    ident = 0x4242
    body = struct.pack("!BBHHH", 8, 0, 0, ident, 1) + b"craba"
    body = body[:2] + csum(body).to_bytes(2, "big") + body[4:]
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.bind((src, 0))
    s.settimeout(2)
    s.sendto(body, ("10.2.0.2", 0))
    try:
        s.recv(64)
    except Exception:
        pass

threading.Thread(target=ping, args=("10.1.0.2",)).start()
threading.Thread(target=ping, args=("10.1.0.3",)).start()
PY
wait "$CAP_PID" || true
ids=$(cat /tmp/craba-icmp-ids 2>/dev/null || true)
echo "captured $ids"
# two SNATed echoes should not share an ident
python3 - <<PY
ids = "${ids}".split()
assert len(ids) >= 2, ids
assert ids[0] != ids[1], ids
print("icmp ids unique")
PY
rm -f /tmp/craba-icmp-ids

echo "nomask_to leaves intranet source"
ns kwan ip route replace 10.1.0.0/24 via 10.2.0.1
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
nomask_to = ["10.2.0.0/24"]

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.6
src=$(ns krt python3 - <<'PY'
import socket, struct, os, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
s.bind(("r-wan", 0))
s.settimeout(2)
os.system("ip netns exec klan ping -c 1 -W 1 10.2.0.2 >/dev/null 2>&1 &")
try:
    while True:
        data, _ = s.recvfrom(128)
        if len(data) < 34:
            continue
        if data[12:14] != b"\x08\x00":
            continue
        proto = data[23]
        if proto != 1:
            continue
        src = socket.inet_ntoa(data[26:30])
        dst = socket.inet_ntoa(data[30:34])
        if dst == "10.2.0.2":
            print(src)
            break
except Exception:
    print("missing")
PY
)
[[ "$src" == "10.1.0.2" ]]
ns kwan ip route del 10.1.0.0/24 via 10.2.0.1 || true

echo "egress deny drops forwarded ping"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true

[policy]
egress = "deny"
ingress = "allow"

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.6
if ns klan ping -c 1 -W 1 10.2.0.2; then
    echo "ping should have been denied"
    exit 1
fi

echo "adding a map does not bump gen"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"

[[map]]
proto = "udp"
ext = "9000"
dst = "10.1.0.2:9000"

[[map]]
proto = "tcp"
ext = "9090"
dst = "10.1.0.2:80"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
wait_log "config r-wan addr=10.2.0.1 gen=1 maps=3"

echo "l3 tun masquerade"
ns krt python3 "$ROOT/tests/tun_peer.py" k-tun 10.9.0.1 10.9.0.2 >"$WORKDIR/tun.log" 2>"$WORKDIR/tun.err" &
TUN_PID=$!
tun_up=0
for _ in $(seq 1 50); do
    if ns krt ip link show k-tun >/dev/null 2>&1; then
        tun_up=1
        break
    fi
    sleep 0.1
done
[[ "$tun_up" == 1 ]]
ns krt sysctl -qw net.ipv6.conf.k-tun.disable_ipv6=1
ns krt sysctl -qw net.ipv4.conf.k-tun.rp_filter=0
ns krt ip addr add 10.9.0.1 peer 10.9.0.2 dev k-tun
ns krt ip link set k-tun up
: > "$DIR/k-tun.toml"
wait_log "attached k-tun addr=10.9.0.1 l3_off=0"
ns klan ping -c 1 -W 3 10.9.0.2
wait "$TUN_PID"
TUN_PID=
grep -q replied "$WORKDIR/tun.err"

echo "detach exit, return path disappears"
rm -f "$DIR/r-wan.toml"
wait_log "detached r-wan"
if ns klan ping -c 1 -W 2 10.2.0.2; then
    echo "ping still succeeded after detach"
    exit 1
fi

echo "ok"
cat "$LOG"
