#!/bin/bash
# Show both sides of one flow with tcpdump: the client netns and the exit link.
set -euo pipefail

CRABA=${CRABA:?set CRABA to the craba binary}
ROOT=$(cd "$(dirname "$0")" && pwd)
WAN_IP=${WAN_IP:-223.5.5.5}
WORKDIR=$(mktemp -d /tmp/craba-capture.XXXXXX)
DIR="$WORKDIR/takeover"
LOG="$WORKDIR/craba.log"
mkdir -p "$DIR"
FAILS=0
CRABA_PID=
HTTP_PID=
UDP_PID=
RELAY_PID=
DUMPS=()

ns() { ip netns exec "$1" "${@:2}"; }
say() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
pass() { echo "PASS: $*"; }

kill_tree() {
    local pid=$1 child
    [[ -n "$pid" ]] || return 0
    for child in $(pgrep -P "$pid" 2>/dev/null || true); do
        kill_tree "$child"
    done
    kill "$pid" 2>/dev/null || true
}

cleanup() {
    set +e
    local pid
    for pid in "${DUMPS[@]:-}"; do
        kill -INT "$pid" 2>/dev/null || true
    done
    kill_tree "${CRABA_PID:-}"
    kill_tree "${HTTP_PID:-}"
    kill_tree "${UDP_PID:-}"
    kill_tree "${RELAY_PID:-}"
    ip netns del ka-cl 2>/dev/null
    ip netns del ka-rt 2>/dev/null
    ip link del ka-hw 2>/dev/null
    ip link del ka-hb 2>/dev/null
    ip link del ka-ht 2>/dev/null
    ip route del 10.52.0.1/32 2>/dev/null
    nft delete table ip crabatest 2>/dev/null
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

ip netns del ka-cl 2>/dev/null || true
ip netns del ka-rt 2>/dev/null || true
ip link del ka-hw 2>/dev/null || true
ip link del ka-hb 2>/dev/null || true
ip link del ka-ht 2>/dev/null || true
nft delete table ip crabatest 2>/dev/null || true
ip route | grep -q 'default via 192.168.5.1 dev eth0'
command -v tcpdump >/dev/null

nft add table ip crabatest
nft add chain ip crabatest post '{ type nat hook postrouting priority 100; policy accept; }'

reset_lab() {
    local pid
    for pid in "${DUMPS[@]:-}"; do
        kill -INT "$pid" 2>/dev/null || true
    done
    DUMPS=()
    kill_tree "${CRABA_PID:-}"
    kill_tree "${HTTP_PID:-}"
    kill_tree "${UDP_PID:-}"
    kill_tree "${RELAY_PID:-}"
    CRABA_PID=
    HTTP_PID=
    UDP_PID=
    RELAY_PID=
    ip netns del ka-cl 2>/dev/null || true
    ip netns del ka-rt 2>/dev/null || true
    ip link del ka-hw 2>/dev/null || true
    ip link del ka-hb 2>/dev/null || true
    ip link del ka-ht 2>/dev/null || true
    ip route del 10.52.0.1/32 2>/dev/null || true
    rm -rf "$DIR"
    mkdir -p "$DIR"
    : >"$LOG"
    ip netns add ka-rt
    ip netns add ka-cl
    ns ka-rt sysctl -qw net.ipv4.ip_forward=1
    ns ka-rt sysctl -qw net.ipv4.conf.all.rp_filter=0
    ns ka-rt sysctl -qw net.ipv4.conf.default.rp_filter=0
    ns ka-cl sysctl -qw net.ipv4.conf.all.rp_filter=0
    ns ka-rt ip link set lo up
    ns ka-cl ip link set lo up
}

uplink() {
    local host_if=$1 rt_if=$2 host_ip=$3 rt_ip=$4
    ip link add "$rt_if" type veth peer name "$host_if"
    ip link set "$rt_if" netns ka-rt
    ip addr add "$host_ip/24" dev "$host_if"
    ip link set "$host_if" up
    sysctl -qw "net.ipv4.conf.${host_if}.rp_filter=0"
    sysctl -qw "net.ipv4.conf.${host_if}.forwarding=1"
    ns ka-rt ip addr add "$rt_ip/24" dev "$rt_if"
    ns ka-rt ip link set "$rt_if" up
    ns ka-rt sysctl -qw "net.ipv4.conf.${rt_if}.rp_filter=0"
    nft add rule ip crabatest post oifname "eth0" ip saddr "$rt_ip" masquerade
}

client_veth() {
    ip link add ka-lan type veth peer name ka-end
    ip link set ka-lan netns ka-rt
    ip link set ka-end netns ka-cl
    ns ka-rt ip addr add 10.1.0.1/24 dev ka-lan
    ns ka-rt ip link set ka-lan up
    ns ka-rt sysctl -qw net.ipv4.conf.ka-lan.rp_filter=0
    ns ka-cl ip addr add 10.1.0.2/24 dev ka-end
    ns ka-cl ip link set ka-end up
    ns ka-cl ip route add default via 10.1.0.1
}

client_bridge() {
    ns ka-rt ip link add br-lan type bridge
    ns ka-rt ip link set br-lan type bridge stp_state 0
    ns ka-rt ip link set br-lan type bridge forward_delay 0 || true
    ns ka-rt ip addr add 10.1.0.1/24 dev br-lan
    ns ka-rt ip link set br-lan up
    ns ka-rt sysctl -qw net.ipv4.conf.br-lan.rp_filter=0
    ip link add ka-cbr type veth peer name ka-end
    ip link set ka-cbr netns ka-rt
    ip link set ka-end netns ka-cl
    ns ka-rt ip link set ka-cbr master br-lan
    ns ka-rt ip link set ka-cbr up
    ns ka-cl ip addr add 10.1.0.2/24 dev ka-end
    ns ka-cl ip link set ka-end up
    ns ka-cl ip route add default via 10.1.0.1
}

wait_log() {
    local needle=$1 _
    for _ in $(seq 1 50); do
        if grep -q "$needle" "$LOG"; then
            return 0
        fi
        if ! kill -0 "$CRABA_PID" 2>/dev/null; then
            echo "craba exited"
            cat "$LOG"
            return 1
        fi
        sleep 0.1
    done
    echo "timed out waiting for: $needle"
    cat "$LOG"
    return 1
}

start_services() {
    ns ka-cl python3 -u - <<'PY' >"$WORKDIR/http.log" 2>&1 &
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"craba-ok\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return

ThreadingHTTPServer(("10.1.0.2", 80), Handler).serve_forever()
PY
    HTTP_PID=$!
    ns ka-cl python3 -u - <<'PY' >"$WORKDIR/udp.log" 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.1.0.2", 9000))
while True:
    data, addr = s.recvfrom(4096)
    s.sendto(b"pong:" + data, addr)
PY
    UDP_PID=$!
}

start_dump() {
    local name=$1 iface=$2 netns=${3:-}
    local file="$WORKDIR/$name.pcap"
    if [[ -n "$netns" ]]; then
        ip netns exec "$netns" tcpdump --immediate-mode -U -nni "$iface" -w "$file" \
            'icmp or tcp port 80 or tcp port 18080 or udp port 9000' \
            >"$WORKDIR/$name.err" 2>&1 &
    else
        tcpdump --immediate-mode -U -nni "$iface" -w "$file" \
            'icmp or tcp port 80 or tcp port 18080 or udp port 9000' \
            >"$WORKDIR/$name.err" 2>&1 &
    fi
    DUMPS+=("$!")
}

stop_dumps() {
    local pid
    sleep 0.2
    for pid in "${DUMPS[@]:-}"; do
        kill -INT "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    DUMPS=()
}

show_dump() {
    local name=$1
    echo "-- $name --"
    wc -c "$WORKDIR/$name.pcap" "$WORKDIR/$name.err" 2>/dev/null || true
    cat "$WORKDIR/$name.err" 2>/dev/null || true
    tcpdump -nn -r "$WORKDIR/$name.pcap" 2>&1 || true
}

have() {
    local name=$1 pattern=$2 label=$3
    if tcpdump -nn -r "$WORKDIR/$name.pcap" 2>/dev/null | grep -F "$pattern" >/dev/null; then
        pass "$label"
    else
        fail "$label"
    fi
}

drive() {
    local exit_ip=$1 src=${2:-}
    ns ka-cl ping -4 -c 1 -W 3 "$WAN_IP" || true
    local curl_cmd=(curl -4 -m 3 -fsS)
    if [[ -n "$src" ]]; then
        curl_cmd+=(--interface "$src")
    fi
    "${curl_cmd[@]}" "http://$exit_ip:18080/" >/dev/null || true
    python3 - "$exit_ip" "$src" <<'PY' || true
import socket, sys
dest, src = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
if src:
    s.bind((src, 0))
s.sendto(b"ping", (dest, 9000))
print(s.recv(64).decode())
PY
}

check_pair() {
    local mode=$1 exit_ip=$2 outside=$3
    show_dump client
    show_dump outside
    have client "10.1.0.2 > $WAN_IP: ICMP echo request" "$mode client sends echo from 10.1.0.2"
    have outside "$exit_ip > $WAN_IP: ICMP echo request" "$mode exit sends echo from $exit_ip"
    have outside "$WAN_IP > $exit_ip: ICMP echo reply" "$mode echo reply returns to $exit_ip"
    have client "$WAN_IP > 10.1.0.2: ICMP echo reply" "$mode client receives echo reply"
    have outside "> $exit_ip.18080: Flags [S]," "$mode outside SYN to $exit_ip:18080"
    have client "> 10.1.0.2.80: Flags [S]," "$mode client sees SYN to :80"
    have client "10.1.0.2.80 >" "$mode client answers from :80"
    have outside "$exit_ip.18080 >" "$mode exit answers from :18080"
    have outside "> $exit_ip.9000: UDP, length 4" "$mode udp request to $exit_ip:9000"
    have client "10.1.0.2.9000 >" "$mode udp answer from client"
}

say "veth"
reset_lab
client_veth
uplink ka-hw ka-wan 10.51.0.2 10.51.0.1
ns ka-rt ip route add default via 10.51.0.2
cat >"$DIR/ka-wan.toml" <<'EOF'
[[map]]
proto = "tcp"
ext = "18080"
dst = "10.1.0.2:80"

[[map]]
proto = "udp"
ext = "9000"
dst = "10.1.0.2:9000"
EOF
ip netns exec ka-rt "$CRABA" run "$DIR" >"$LOG" 2>&1 &
CRABA_PID=$!
wait_log "config ka-wan addr=10.51.0.1 gen=1 maps=2"
start_services
sleep 0.3
start_dump client ka-end ka-cl
start_dump outside ka-hw
sleep 0.4
drive 10.51.0.1
stop_dumps
check_pair veth 10.51.0.1 10.51.0.2

say "bridge"
reset_lab
client_bridge
uplink ka-hb ka-wan 10.50.0.2 10.50.0.1
ns ka-rt ip route add default via 10.50.0.2
cat >"$DIR/ka-wan.toml" <<'EOF'
[[map]]
proto = "tcp"
ext = "18080"
dst = "10.1.0.2:80"

[[map]]
proto = "udp"
ext = "9000"
dst = "10.1.0.2:9000"
EOF
ip netns exec ka-rt "$CRABA" run "$DIR" >"$LOG" 2>&1 &
CRABA_PID=$!
wait_log "config ka-wan addr=10.50.0.1 gen=1 maps=2"
start_services
sleep 0.3
start_dump client ka-end ka-cl
start_dump outside ka-hb
sleep 0.4
drive 10.50.0.1
stop_dumps
check_pair bridge 10.50.0.1 10.50.0.2

say "tun"
reset_lab
client_veth
ip link add ka-rl type veth peer name ka-ht
ip link set ka-rl netns ka-rt
ip addr add 10.53.0.2/24 dev ka-ht
ip link set ka-ht up
sysctl -qw net.ipv4.conf.ka-ht.rp_filter=0
sysctl -qw net.ipv4.conf.ka-ht.forwarding=1
ns ka-rt ip addr add 10.53.0.1/24 dev ka-rl
ns ka-rt ip link set ka-rl up
ns ka-rt sysctl -qw net.ipv4.conf.ka-rl.rp_filter=0
ns ka-rt nft add table ip crabaraw
ns ka-rt nft add chain ip crabaraw pre '{ type filter hook prerouting priority -300; policy accept; }'
ns ka-rt nft add rule ip crabaraw pre iifname ka-rl ip daddr 10.52.0.1 drop
HOST_MAC=$(cat /sys/class/net/ka-ht/address)
ns ka-rt python3 "$ROOT/tun_relay.py" k-tun ka-rl "$HOST_MAC" 10.52.0.1 >"$WORKDIR/relay.log" 2>&1 &
RELAY_PID=$!
tun_up=0
for _ in $(seq 1 50); do
    if ns ka-rt ip link show k-tun >/dev/null 2>&1 && grep -q relay-ready "$WORKDIR/relay.log"; then
        tun_up=1
        break
    fi
    sleep 0.1
done
[[ "$tun_up" == 1 ]]
ns ka-rt sysctl -qw net.ipv6.conf.k-tun.disable_ipv6=1 || true
ns ka-rt sysctl -qw net.ipv4.conf.k-tun.rp_filter=0
ns ka-rt ip addr add 10.52.0.1 peer 10.52.0.2 dev k-tun
ns ka-rt ip link set k-tun up
ns ka-rt ip route add default via 10.52.0.2 dev k-tun
ip route replace 10.52.0.1/32 via 10.53.0.1 dev ka-ht
nft add rule ip crabatest post oifname "eth0" ip saddr 10.52.0.1 masquerade
cat >"$DIR/k-tun.toml" <<'EOF'
[[map]]
proto = "tcp"
ext = "18080"
dst = "10.1.0.2:80"

[[map]]
proto = "udp"
ext = "9000"
dst = "10.1.0.2:9000"

[[rule]]
from = "10.1.0.0/24"
table = 110

[[route]]
dst = "0.0.0.0/0"
via = "10.52.0.2"
table = 110
EOF
ip netns exec ka-rt "$CRABA" run "$DIR" >"$LOG" 2>&1 &
CRABA_PID=$!
wait_log "config k-tun addr=10.52.0.1 gen=1 maps=2"
start_services
sleep 0.3
start_dump client ka-end ka-cl
start_dump outside ka-ht
sleep 0.4
drive 10.52.0.1 192.168.5.80
stop_dumps
check_pair tun 10.52.0.1 192.168.5.80

say "done fails=$FAILS"
exit "$FAILS"
