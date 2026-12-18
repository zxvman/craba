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
    kill_tree "${HOSTHTTP_PID:-}"
    kill_tree "${MARK_PID:-}"
    kill_tree "${LIMIT_PID:-}"
    kill_tree "${REJECT_PID:-}"
    rm -f /tmp/craba-mark /tmp/craba-limit /tmp/craba-reject
    ip netns exec krt iptables -t mangle -D PREROUTING -i r-lan -p udp --dport 9999 -j MARK --set-mark 0x200 2>/dev/null
    if [[ "$status" -ne 0 && -f "${WORKDIR:-}/tun.err" ]]; then
        echo "---- tun.err ----"
        cat "$WORKDIR/tun.err"
    fi
    if [[ "$status" -ne 0 && -f "${LOG:-}" ]]; then
        echo "---- craba.log (tail) ----"
        tail -n 80 "$LOG"
    fi
    ip netns del klan 2>/dev/null
    ip netns del kwan 2>/dev/null
    ip netns del kout 2>/dev/null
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
    for _ in $(seq 1 150); do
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
import socket, struct

def csum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
    s = (s & 0xffff) + (s >> 16)
    s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff

got = [False, False]

def ping(src, idx):
    ident = 0x4242
    body = struct.pack("!BBHHH", 8, 0, 0, ident, 1) + b"craba"
    body = body[:2] + csum(body).to_bytes(2, "big") + body[4:]
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.bind((src, 0))
    s.settimeout(2)
    s.sendto(body, ("10.2.0.2", 0))
    try:
        s.recv(64)
        got[idx] = True
    except Exception:
        pass

# sequential so the second walk sees the first reverse CT
ping("10.1.0.2", 0)
ping("10.1.0.3", 1)
open("/tmp/craba-icmp-got", "w").write(f"{int(got[0])} {int(got[1])}\n")
PY
wait "$CAP_PID" || true
ids=$(cat /tmp/craba-icmp-ids 2>/dev/null || true)
echo "captured $ids"
python3 - <<PY
ids = "${ids}".split()
assert len(ids) >= 2, ids
assert ids[0] != ids[1], ids
print("icmp ids unique")
got = open("/tmp/craba-icmp-got").read().split()
assert got == ["1", "1"], got
print("icmp both replies")
PY
rm -f /tmp/craba-icmp-ids /tmp/craba-icmp-got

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

echo "nat.ifaces masquerades from listed ingress"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
ifaces = ["r-lan"]

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.6
src=$(ns krt python3 - <<'PY'
import socket, os
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
s.bind(("r-wan", 0))
s.settimeout(2)
os.system("ip netns exec klan ping -c 1 -W 1 10.2.0.2 >/dev/null 2>&1 &")
try:
    while True:
        data, _ = s.recvfrom(128)
        if len(data) < 34 or data[12:14] != b"\x08\x00" or data[23] != 1:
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
[[ "$src" == "10.2.0.1" ]]

echo "nat.ifaces skips other ingress"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
ifaces = ["lo"]

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.6
src=$(ns krt python3 - <<'PY'
import socket, os
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
s.bind(("r-wan", 0))
s.settimeout(2)
os.system("ip netns exec klan ping -c 1 -W 1 10.2.0.2 >/dev/null 2>&1 &")
try:
    while True:
        data, _ = s.recvfrom(128)
        if len(data) < 34 or data[12:14] != b"\x08\x00" or data[23] != 1:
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

echo "steer_from sends lan traffic to a second wan"
ip netns add kout
ip link add r-out type veth peer name o-eth
ip link set r-out netns krt
ip link set o-eth netns kout
ns krt ip addr add 10.9.0.1/24 dev r-out
ns krt ip link set r-out up
ns krt sysctl -qw net.ipv4.conf.r-out.rp_filter=0
ns kout ip link set lo up
ns kout ip addr add 10.9.0.2/24 dev o-eth
ns kout ip link set o-eth up
ns krt ip route add blackhole 10.9.0.2/32
if ns klan ping -c 1 -W 1 10.9.0.2 >/dev/null 2>&1; then
    echo "ping reached 10.9.0.2 before steer"
    exit 1
fi
cat > "$DIR/r-out.toml.tmp" <<'EOF'
steer_from = ["r-lan"]

[nat]
masquerade = true
EOF
mv "$DIR/r-out.toml.tmp" "$DIR/r-out.toml"
wait_log "attached r-out addr=10.9.0.1"
wait_log "attached r-lan steer-for r-out"
wait_log "config r-lan steer-for r-out"
ns klan ping -c 3 -W 2 10.9.0.2 >/dev/null
rm -f "$DIR/r-out.toml"
sleep 0.5
ns krt ip route del blackhole 10.9.0.2/32 || true
ip netns del kout 2>/dev/null || true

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

echo "ingress deny still reaches host port"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true

[policy]
egress = "allow"
ingress = "deny"

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.6
ns krt python3 -u - <<'PY' >"$WORKDIR/hosthttp.log" 2>&1 &
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"host-ok")
HTTPServer(("10.2.0.1", 18000), H).serve_forever()
PY
HOSTHTTP_PID=$!
for _ in $(seq 1 30); do
    if ns kwan python3 -c 'import urllib.request; print(urllib.request.urlopen("http://10.2.0.1:18000/", timeout=1).read())' 2>/dev/null | grep -q host-ok; then
        break
    fi
    sleep 0.1
done
ns kwan python3 -c 'import urllib.request; print(urllib.request.urlopen("http://10.2.0.1:18000/", timeout=2).read().decode())' | grep -q host-ok
kill_tree "$HOSTHTTP_PID"
HOSTHTTP_PID=

echo "ipv6 masquerade"
ns krt sysctl -qw net.ipv6.conf.all.forwarding=1
ns krt sysctl -qw net.ipv6.conf.r-lan.forwarding=1
ns krt sysctl -qw net.ipv6.conf.r-wan.forwarding=1
ns krt ip addr add fd00:1::1/64 dev r-lan nodad
ns krt ip addr add fd00:2::1/64 dev r-wan nodad
ns klan ip addr add fd00:1::2/64 dev l-eth nodad
ns klan ip -6 route replace default via fd00:1::1
ns kwan ip addr add fd00:2::2/64 dev w-eth nodad
ns kwan ip -6 route replace fd00:1::/64 via fd00:2::1
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
masquerade6 = true

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.6
ns klan ping -6 -c 1 -W 2 -I fd00:1::2 fd00:2::2

echo "ipv6 filter deny forwarded ping6"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
masquerade6 = true

[[filter]]
action = "deny"
dir = "egress"
from = "::/0"
to = "fd00:2::2/128"
proto = "icmp"

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.8
if ns klan ping -6 -c 1 -W 1 -I fd00:1::2 fd00:2::2; then
    echo "ping6 should have been denied by v6 filter"
    exit 1
fi
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
masquerade6 = true

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.8
ns klan ping -6 -c 1 -W 2 -I fd00:1::2 fd00:2::2

echo "ipv6 map allow_from"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
masquerade6 = true

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"

[[map6]]
proto = "udp"
ext = "9006"
dst = "fd00:1::2"
dport = "9006"
allow_from = ["fd00:2::2/128"]
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.8
rm -f /tmp/craba-udp6
ns klan python3 -u - <<'PY' >/dev/null 2>&1 &
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind(("fd00:1::2", 9006))
s.settimeout(4)
open("/tmp/craba-udp6", "w").write("none")
try:
    data, addr = s.recvfrom(64)
    s.sendto(b"ok6:" + data, addr)
    open("/tmp/craba-udp6", "w").write("got")
except Exception:
    pass
PY
UDP6_PID=$!
sleep 0.3
got=$(ns kwan python3 -c 'import socket;s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);s.bind(("fd00:2::2",0));s.settimeout(3);s.sendto(b"a",("fd00:2::1",9006));print(s.recv(64).decode())')
echo "udp6-allow $got"
echo "$got" | grep -q ok6:
ns kwan ip addr add fd00:2::3/64 dev w-eth nodad
ns kwan python3 -c 'import socket,sys;s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);s.bind(("fd00:2::3",0));s.settimeout(1);s.sendto(b"b",("fd00:2::1",9006));
try:
    print("udp6-deny", s.recv(64)); sys.exit("allow_from leaked")
except socket.timeout:
    print("udp6-deny timeout")'
wait "$UDP6_PID" || true
kill_tree "${UDP6_PID:-}" || true
rm -f /tmp/craba-udp6
ns kwan ip addr del fd00:2::3/64 dev w-eth || true

echo "ipv6 ingress deny still reaches second addr"
ns krt ip addr add fd00:2::9/64 dev r-wan nodad
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
masquerade6 = true

[policy]
egress = "allow"
ingress = "deny"

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.6
ns kwan ping -6 -c 1 -W 2 -I fd00:2::2 fd00:2::9

echo "hairpin via redirect_from"
# fd00:2::9 is listed first by ip -j, so drop it and keep fd00:2::1 as the masquerade address.
ns krt ip addr del fd00:2::9/64 dev r-wan 2>/dev/null || true
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
masquerade6 = true
redirect_from = ["r-lan"]

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"

[[map6]]
proto = "tcp"
ext = "18086"
dst = "fd00:1::2"
dport = "18086"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
wait_log "attached r-lan redirect-for r-wan"
wait_log "config r-lan redirect-for r-wan"
ns klan python3 -c 'import urllib.request; print(urllib.request.urlopen("http://10.2.0.1:8080/", timeout=3).status)' | grep -q 200

echo "ipv6 hairpin via redirect_from"
ns klan python3 - <<'PY' &
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("fd00:1::2", 18086))
s.listen(4)
s.settimeout(8)
c, peer = s.accept()
open("/tmp/craba-netns-v6hair", "w").write(peer[0])
c.sendall(b"ok6")
c.close()
PY
HPID=$!
for _ in $(seq 1 30); do
    if ns klan ss -ltn | grep -q '18086'; then
        break
    fi
    sleep 0.1
done
got=$(ns klan python3 -c 'import socket;s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM);s.settimeout(3);s.connect(("fd00:2::1",18086));s.sendall(b"x");print(s.recv(8).decode())')
echo "v6hair $got"
echo "$got" | grep -q ok6
test "$(cat /tmp/craba-netns-v6hair)" = "fd00:1::1"
rm -f /tmp/craba-netns-v6hair
wait "$HPID" || true

echo "status lists attached exit"
python3 - <<PY
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("$DIR/craba.sock")
s.sendall(b"STATUS\n")
out = s.recv(4096).decode()
print(out)
assert "r-wan addr=10.2.0.1" in out, out
assert "tcp 8080 -> 10.1.0.2:80" in out, out
assert "redirect=r-lan" in out, out
PY

echo "map add overrides a file map"
python3 - <<PY
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("$DIR/craba.sock")
s.sendall(b"MAP ADD r-wan tcp 8080 10.1.0.9 81\n")
out = s.recv(256).decode()
print(out)
assert out.startswith("ok"), out
PY
sleep 0.8
python3 - <<PY
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("$DIR/craba.sock")
s.sendall(b"STATUS\n")
out = s.recv(4096).decode()
print(out)
assert "tcp 8080 -> 10.1.0.9:81" in out, out
PY
python3 - <<PY
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("$DIR/craba.sock")
s.sendall(b"MAP DEL r-wan tcp 8080\n")
out = s.recv(256).decode()
print(out)
assert out.startswith("ok"), out
PY
sleep 0.8
python3 - <<PY
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("$DIR/craba.sock")
s.sendall(b"STATUS\n")
out = s.recv(4096).decode()
print(out)
assert "tcp 8080 -> 10.1.0.2:80" in out, out
PY

echo "ipv6 dest-opt still masquerades"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
masquerade6 = true
redirect_from = ["r-lan"]

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.6
LMAC=$(ns klan cat /sys/class/net/l-eth/address)
RMAC=$(ns krt cat /sys/class/net/r-lan/address)
ns krt python3 - <<'PY' &
import ipaddress, socket, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
s.bind(("r-wan", 0))
s.settimeout(3)
open("/tmp/craba-hbh", "w").write("miss")
try:
    end = time.time() + 2.5
    while time.time() < end:
        data = s.recv(256)
        if len(data) < 14 + 40 or data[12:14] != b"\x86\xdd":
            continue
        src_ip = ipaddress.IPv6Address(data[22:38])
        if src_ip in ipaddress.IPv6Network("fd00:2::/64"):
            open("/tmp/craba-hbh", "w").write("ok")
            break
except Exception:
    pass
PY
HBH_PID=$!
sleep 0.2
ns klan python3 - <<PY
import socket, struct
ident = 0x4243
body = struct.pack("!BBHHH", 128, 0, 0, ident, 1) + b"craba6"
def csum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
    s = (s & 0xffff) + (s >> 16)
    s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
src = socket.inet_pton(socket.AF_INET6, "fd00:1::2")
dst = socket.inet_pton(socket.AF_INET6, "fd00:2::2")
# Destination Options (60): intermediate routers skip them; parse6 still walks.
hbh = bytes([58, 0, 1, 4, 0, 0, 0, 0])
plen = len(hbh) + len(body)
pseudo = src + dst + struct.pack("!I3xB", len(body), 58)
ck = csum(pseudo + body)
body = body[:2] + ck.to_bytes(2, "big") + body[4:]
ip6 = bytes([0x60, 0, 0, 0]) + struct.pack("!HBB", plen, 60, 64) + src + dst
smac = bytes.fromhex("${LMAC}".replace(":", ""))
dmac = bytes.fromhex("${RMAC}".replace(":", ""))
frame = dmac + smac + b"\x86\xdd" + ip6 + hbh + body
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
s.bind(("l-eth", 0))
n = s.send(frame)
print("sent", n)
PY
wait "$HBH_PID" || true
test "$(cat /tmp/craba-hbh 2>/dev/null)" = ok
rm -f /tmp/craba-hbh
ns klan ping -6 -c 1 -W 2 -I fd00:1::2 fd00:2::2

echo "ipv6 non-zero iid ping"
ns klan ip addr add fd00:1::abcd/64 dev l-eth nodad
ns klan ping -6 -c 1 -W 2 -I fd00:1::abcd fd00:2::2

echo "icmp dest-unreach inner source is snat"
ns krt python3 - <<'PY' &
import socket, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
s.bind(("r-wan", 0))
s.settimeout(3)
leak = False
saw = False
try:
    end = time.time() + 2.5
    while time.time() < end:
        data = s.recv(256)
        if len(data) < 14 + 20 + 8 + 20:
            continue
        if data[12:14] != b"\x08\x00":
            continue
        if data[23] != 1:
            continue
        saw = True
        inner = data[14 + 20 + 8:]
        if len(inner) >= 16 and inner[12:16] == bytes([10, 1, 0, 2]):
            leak = True
            break
except Exception:
    pass
open("/tmp/craba-icmp-err", "w").write("leak" if leak else ("ok" if saw else "none"))
PY
ERR_PID=$!
sleep 0.2
ns klan python3 -c 'import socket;u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.sendto(b"x",("10.2.0.2",1))'
wait "$ERR_PID" || true
got=$(cat /tmp/craba-icmp-err 2>/dev/null || echo none)
echo "icmp-err $got"
test "$got" = ok
rm -f /tmp/craba-icmp-err

echo "icmp error reaches client end to end"
icmp_e2e=$(ns klan python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.connect(("10.2.0.2", 1))
s.send(b"x")
try:
    s.recv(64)
    print("noerror")
except ConnectionRefusedError:
    print("refused")
except socket.timeout:
    print("timeout")
except Exception as exc:
    print("other:" + type(exc).__name__)
PY
)
echo "icmp-e2e $icmp_e2e"
test "$icmp_e2e" = refused

echo "egress deny drops icmp error"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
masquerade6 = true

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
if ns klan python3 -c 'import socket;u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.settimeout(1);u.sendto(b"x",("10.2.0.2",1));u.recv(64)' 2>/dev/null; then
    echo "icmp error leaked under egress deny"
    exit 1
fi

echo "map delete purges conntrack"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
masquerade6 = true

[[map]]
proto = "udp"
ext = "9001"
dst = "10.1.0.2:9001"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 1
rm -f /tmp/craba-udp2
ns klan python3 -u - <<'PY' >"$WORKDIR/udp9001.log" 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.1.0.2", 9001))
s.settimeout(6)
open("/tmp/craba-udp2", "w").write("none")
try:
    data, addr = s.recvfrom(64)
    s.sendto(b"one:" + data, addr)
    s.settimeout(2)
    s.recvfrom(64)
    open("/tmp/craba-udp2", "w").write("got2")
except Exception:
    pass
PY
UDP2_PID=$!
sleep 0.3
got=$(ns kwan python3 -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);s.sendto(b"a",("10.2.0.1",9001));print(s.recv(64).decode())')
echo "udp1 $got"
echo "$got" | grep -q one:
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
masquerade6 = true
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 1
ns kwan python3 -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(1);s.sendto(b"b",("10.2.0.1",9001));
import sys
try:
    print("udp2", s.recv(64))
    sys.exit("still mapped")
except socket.timeout:
    print("udp2 timeout")'
wait "$UDP2_PID" || true
echo "klan-second $(cat /tmp/craba-udp2 2>/dev/null)"
test "$(cat /tmp/craba-udp2 2>/dev/null)" = none
rm -f /tmp/craba-udp2
kill_tree "${UDP2_PID:-}" || true

echo "configure failure retries next round"
python3 - <<PY
cidrs = ", ".join(f'"10.200.{i // 256}.{i % 256}/32"' for i in range(65))
open("$DIR/r-wan.toml.tmp", "w").write(f"""
[nat]
masquerade = true
nomask_to = [{cidrs}]
""")
PY
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
wait_log "config r-wan:"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
masquerade6 = true
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.8
ns klan ping -c 1 -W 2 10.2.0.2

echo "v6 address later enables masquerade6"
ns krt ip addr del fd00:2::1/64 dev r-wan 2>/dev/null || true
ns krt ip addr del fd00:2::9/64 dev r-wan 2>/dev/null || true
sleep 0.8
if ns klan ping -6 -c 1 -W 1 -I fd00:1::2 fd00:2::2; then
    echo "ping6 succeeded without wan ipv6"
    exit 1
fi
ns krt ip addr add fd00:2::1/64 dev r-wan nodad
sleep 0.8
ns klan ping -6 -c 1 -W 2 -I fd00:1::2 fd00:2::2

echo "pure v6 exit attaches"
ip link add r-pure type veth peer name p-eth
ip link set r-pure netns krt
ip link set p-eth netns kwan
ns krt sysctl -qw net.ipv6.conf.r-pure.forwarding=1
ns krt ip addr add fd00:9::1/64 dev r-pure nodad
ns krt ip link set r-pure up
ns kwan ip addr add fd00:9::2/64 dev p-eth nodad
ns kwan ip link set p-eth up
ns kwan ip -6 route replace fd00:1::/64 via fd00:9::1
ns krt ip -6 route replace fd00:9::/64 dev r-pure
ns klan ip -6 route replace fd00:9::/64 via fd00:1::1
cat > "$DIR/r-pure.toml.tmp" <<'EOF'
[nat]
masquerade = false
masquerade6 = true
EOF
mv "$DIR/r-pure.toml.tmp" "$DIR/r-pure.toml"
wait_log "attached r-pure addr=0.0.0.0"
ns klan ping -6 -c 1 -W 2 -I fd00:1::2 fd00:9::2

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

echo "unknown L4 fail-closed"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
masquerade6 = true
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.8
rm -f /tmp/craba-gre
ns kwan python3 -u - <<'PY' >/dev/null 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 47)
s.settimeout(2)
open("/tmp/craba-gre", "w").write("none")
try:
    data, addr = s.recvfrom(256)
    open("/tmp/craba-gre", "w").write("got:" + addr[0])
except Exception:
    pass
PY
GRE_PID=$!
sleep 0.2
ns klan python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 47)
s.sendto(b"\x00" * 8, ("10.2.0.2", 0))
PY
wait "$GRE_PID" || true
echo "gre $(cat /tmp/craba-gre 2>/dev/null)"
test "$(cat /tmp/craba-gre 2>/dev/null)" = none
rm -f /tmp/craba-gre
kill_tree "${GRE_PID:-}" || true

echo "same ext_port dst change purges conntrack"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true

[[map]]
proto = "udp"
ext = "9002"
dst = "10.1.0.2:9002"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 1
rm -f /tmp/craba-udp3
ns klan python3 -u - <<'PY' >"$WORKDIR/udp9002.log" 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.1.0.2", 9002))
s.settimeout(6)
open("/tmp/craba-udp3", "w").write("none")
try:
    data, addr = s.recvfrom(64)
    s.sendto(b"one:" + data, addr)
    s.settimeout(2)
    s.recvfrom(64)
    open("/tmp/craba-udp3", "w").write("got2")
except Exception:
    pass
PY
UDP3_PID=$!
sleep 0.3
got=$(ns kwan python3 -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);s.sendto(b"a",("10.2.0.1",9002));print(s.recv(64).decode())')
echo "udp-dst1 $got"
echo "$got" | grep -q one:
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true

[[map]]
proto = "udp"
ext = "9002"
dst = "10.1.0.2:9003"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 1
ns kwan python3 -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(1);s.sendto(b"b",("10.2.0.1",9002));
import sys
try:
    print("udp-dst2", s.recv(64))
    sys.exit("old backend still mapped")
except socket.timeout:
    print("udp-dst2 timeout")'
wait "$UDP3_PID" || true
echo "klan-dst $(cat /tmp/craba-udp3 2>/dev/null)"
test "$(cat /tmp/craba-udp3 2>/dev/null)" = none
rm -f /tmp/craba-udp3
kill_tree "${UDP3_PID:-}" || true

echo "redirect target enroll detaches old redirect"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
redirect_from = ["r-lan"]

[[map]]
proto = "tcp"
ext = "8080"
dst = "10.1.0.2:80"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
python3 - <<PY
import socket, time
def status():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect("$DIR/craba.sock")
    s.sendall(b"STATUS\n")
    return s.recv(8192).decode()
out = ""
for _ in range(80):
    out = status()
    if "redirect=r-lan" in out:
        break
    time.sleep(0.25)
else:
    print(out)
    raise SystemExit("r-lan redirect did not attach again")
PY
cat > "$DIR/r-lan.toml.tmp" <<'EOF'
[nat]
masquerade = false
EOF
mv "$DIR/r-lan.toml.tmp" "$DIR/r-lan.toml"
python3 - <<PY
import socket, time
def status():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect("$DIR/craba.sock")
    s.sendall(b"STATUS\n")
    return s.recv(8192).decode()
out = ""
for _ in range(80):
    out = status()
    if "redirect=r-lan" not in out and "r-lan addr=" in out:
        print(out)
        break
    time.sleep(0.25)
else:
    print(out)
    raise SystemExit("redirect still listed after enroll")
PY
rm -f "$DIR/r-lan.toml"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
python3 - <<PY
import socket, time
def status():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect("$DIR/craba.sock")
    s.sendall(b"STATUS\n")
    return s.recv(8192).decode()
out = ""
for _ in range(80):
    out = status()
    if "r-lan" not in out:
        break
    time.sleep(0.25)
else:
    print(out)
    raise SystemExit("r-lan still listed after unenroll")
PY

echo "filter set_mark then fwmark blackhole"
ns krt ip rule add fwmark 0x200 lookup 111 pref 50
ns krt ip route add blackhole default table 111
ns kwan ip route replace 10.1.0.0/24 via 10.2.0.1
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
nomask_from = ["10.1.0.0/24"]

[[filter]]
action = "mark"
dir = "ingress"
from = "10.2.0.0/24"
proto = "icmp"
set_mark = "0x200"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.8
if ns kwan ping -c 1 -W 1 10.1.0.2; then
    echo "marked icmp should have hit fwmark blackhole"
    exit 1
fi
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true
nomask_from = ["10.1.0.0/24"]
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.8
ns kwan ping -c 1 -W 2 10.1.0.2
ns krt ip rule del pref 50
ns krt ip route del blackhole default table 111 || true
ns kwan ip route del 10.1.0.0/24 via 10.2.0.1 || true

echo "filter deny by skb mark"
cat > "$DIR/r-wan.toml.tmp" <<'EOF'
[nat]
masquerade = true

[[filter]]
action = "deny"
dir = "egress"
proto = "udp"
dport = ["9999"]
mark = "0x200"
EOF
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.8
# veth scrubs SO_MARK across netns; set the mark in krt before WAN egress.
ns krt iptables -t mangle -A PREROUTING -i r-lan -p udp --dport 9999 -j MARK --set-mark 0x200
ns kwan python3 -u - <<'PY' >"$WORKDIR/udp9999.log" 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.2.0.2", 9999))
s.settimeout(4)
open("/tmp/craba-mark", "w").write("none")
try:
    data, addr = s.recvfrom(64)
    open("/tmp/craba-mark", "w").write(data.decode())
except Exception:
    pass
PY
MARK_PID=$!
sleep 0.2
ns klan python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"marked", ("10.2.0.2", 9999))
PY
sleep 0.4
if [[ "$(cat /tmp/craba-mark 2>/dev/null)" == "marked" ]]; then
    echo "udp with fwmark 0x200 should have been denied"
    ns krt iptables -t mangle -D PREROUTING -i r-lan -p udp --dport 9999 -j MARK --set-mark 0x200 || true
    kill_tree "${MARK_PID:-}" || true
    rm -f /tmp/craba-mark
    exit 1
fi
ns krt iptables -t mangle -D PREROUTING -i r-lan -p udp --dport 9999 -j MARK --set-mark 0x200
ns klan python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"plain", ("10.2.0.2", 9999))
PY
wait "$MARK_PID" || true
got=$(cat /tmp/craba-mark 2>/dev/null)
echo "udp-mark $got"
test "$got" = "plain"
rm -f /tmp/craba-mark
kill_tree "${MARK_PID:-}" || true

echo "filter reject and limit"
cat > "$DIR/r-wan.toml.tmp" <<'TOML'
version = 1

[rules.5]
tag = "masq"
oif = "r-wan"
saddr = "10.1.0.0/24"
action = { type = "snat", mode = "masquerade" }

[rules.10]
action = "reject"
tag = "reject-9998"
oif = "r-wan"
proto = "udp"
dport = [9998]

[rules.20]
action = { type = "limit", rate = "1/minute", burst = 2 }
tag = "limit-9997"
oif = "r-wan"
proto = "udp"
dport = [9997]
TOML
mv "$DIR/r-wan.toml.tmp" "$DIR/r-wan.toml"
sleep 0.8
ns kwan python3 -u - <<'PY' >"$WORKDIR/limit.log" 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.2.0.2", 9997))
s.settimeout(1.5)
n = 0
try:
    while True:
        data, addr = s.recvfrom(64)
        if data.startswith(b"p"):
            n += 1
except Exception:
    pass
open("/tmp/craba-limit", "w").write(str(n))
PY
LIMIT_PID=$!
ns kwan python3 -u - <<'PY' >"$WORKDIR/reject.log" 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.2.0.2", 9998))
s.settimeout(1.5)
try:
    s.recvfrom(64)
    open("/tmp/craba-reject", "w").write("got")
except Exception:
    open("/tmp/craba-reject", "w").write("none")
PY
REJECT_PID=$!
sleep 0.3
ns klan python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(4):
    s.sendto(b"p%d" % i, ("10.2.0.2", 9997))
s.sendto(b"r", ("10.2.0.2", 9998))
PY
wait "$LIMIT_PID" || true
wait "$REJECT_PID" || true
test "$(cat /tmp/craba-reject 2>/dev/null)" = "none"
echo "limit-got $(cat /tmp/craba-limit 2>/dev/null)"
test "$(cat /tmp/craba-limit 2>/dev/null)" = "2"
sleep 0.5
python3 - <<PY
import socket, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("$DIR/craba.sock")
s.sendall(b"STATS JSON\n")
data = json.loads(s.recv(65536).decode())
wan = [x for x in data["ifaces"] if x["name"] == "r-wan"][0]
assert wan["reject"] >= 1, wan
assert wan["limit"] >= 2, wan
by_tag = {r["tag"]: r for r in wan["rules"]}
assert by_tag["reject-9998"]["rule"] == 10, by_tag
assert by_tag["limit-9997"]["rule"] == 20, by_tag
assert by_tag["reject-9998"]["hits"] >= 1, by_tag
assert by_tag["limit-9997"]["hits"] >= 4, by_tag
PY
rm -f /tmp/craba-limit /tmp/craba-reject
kill_tree "${LIMIT_PID:-}" || true
kill_tree "${REJECT_PID:-}" || true

echo "detach exit, return path disappears"
rm -f "$DIR/r-wan.toml"
wait_log "detached r-wan"
if ns klan ping -c 1 -W 2 10.2.0.2; then
    echo "ping still succeeded after detach"
    exit 1
fi

echo "ok"
cat "$LOG"
