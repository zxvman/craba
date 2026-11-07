#!/bin/bash
# Ping the real internet from a client netns through craba, on a host that
# already has a default route. The host only masquerades craba's exit address.
# Client addresses are not masqueraded, so a successful ping means craba
# rewrote the source.
#
# Modes: bridge (client on a bridge), veth (client on a veth), tun (exit is a tun).
# Each mode also publishes TCP 18080 to the client.
set -euo pipefail

CRABA=${CRABA:?set CRABA to the craba binary}
ROOT=$(cd "$(dirname "$0")" && pwd)
WAN_IP=${WAN_IP:-223.5.5.5}
WORKDIR=$(mktemp -d /tmp/craba-external.XXXXXX)
DIR="$WORKDIR/takeover"
LOG="$WORKDIR/craba.log"
mkdir -p "$DIR"
FAILS=0
CRABA_PID=
HTTP_PID=
RELAY_PID=
SNIFF_PID=

ns() { ip netns exec "$1" "${@:2}"; }

say() { printf '\n== %s\n' "$*"; }

fail() {
    echo "FAIL: $*"
    FAILS=$((FAILS + 1))
}

pass() { echo "PASS: $*"; }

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
    set +e
    kill_tree "${CRABA_PID:-}"
    kill_tree "${HTTP_PID:-}"
    kill_tree "${RELAY_PID:-}"
    kill_tree "${SNIFF_PID:-}"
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
[[ -x "$CRABA" ]]
[[ -e /dev/net/tun ]]

nft add table ip crabatest
nft add chain ip crabatest post '{ type nat hook postrouting priority 100; policy accept; }'

masq() {
    nft add rule ip crabatest post oifname "eth0" ip saddr "$1" masquerade
}

reset_lab() {
    kill_tree "${CRABA_PID:-}"
    kill_tree "${HTTP_PID:-}"
    kill_tree "${RELAY_PID:-}"
    kill_tree "${SNIFF_PID:-}"
    CRABA_PID=
    HTTP_PID=
    RELAY_PID=
    SNIFF_PID=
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
    ns ka-cl sysctl -qw net.ipv4.conf.default.rp_filter=0
    ns ka-rt ip link set lo up
    ns ka-cl ip link set lo up
}

uplink() {
    # $1 host iface, $2 router iface, $3 host ip, $4 router ip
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
}

write_map() {
    local exit_if=$1
    cat >"$DIR/${exit_if}.toml" <<'EOF'
[[map]]
proto = "tcp"
ext = "18080"
dst = "10.1.0.2:80"
EOF
}

start_craba() {
    ip netns exec ka-rt "$CRABA" run "$DIR" >"$LOG" 2>&1 &
    CRABA_PID=$!
}

wait_log() {
    local needle=$1
    local _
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

start_http() {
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
}

start_sniff() {
    local iface=$1
    python3 -c '
import socket, sys, time
iface, path = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
s.bind((iface, 0))
s.settimeout(0.4)
end = time.time() + 8
found = ""
while time.time() < end:
    try:
        pkt = s.recv(2000)
    except (TimeoutError, socket.timeout):
        continue
    if len(pkt) < 28 or pkt[0] >> 4 != 4 or pkt[9] != 1 or pkt[20] != 8:
        continue
    found = "%s -> %s" % (socket.inet_ntoa(pkt[12:16]), socket.inet_ntoa(pkt[16:20]))
    break
open(path, "w").write(found + "\n")
' "$iface" "$WORKDIR/sniff" &
    SNIFF_PID=$!
}

client_veth() {
    # Point-to-point LAN, no bridge.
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

check_ping() {
    local mode=$1 expect_src=$2 sniff_if=$3
    start_sniff "$sniff_if"
    sleep 0.2
    local ok=0
    if ns ka-cl ping -4 -c 2 -W 3 "$WAN_IP"; then
        ok=1
    fi
    wait "$SNIFF_PID" 2>/dev/null || true
    SNIFF_PID=
    local seen
    seen=$(cat "$WORKDIR/sniff" 2>/dev/null || true)
    echo "sniff $sniff_if: ${seen:-<none>}"
    if [[ "$ok" == 1 && "$seen" == "$expect_src -> $WAN_IP" ]]; then
        pass "$mode ping $WAN_IP src=$expect_src"
    else
        fail "$mode ping $WAN_IP (exit=$ok sniff='${seen:-}')"
        echo "---- craba log ----"
        cat "$LOG"
    fi
}

check_redirect() {
    local mode=$1 dest=$2 src=${3:-}
    local body=""
    local -a curl_cmd
    start_http
    curl_cmd=(curl -4 -m 3 -fsS)
    local _
    for _ in $(seq 1 20); do
        if ns ka-cl python3 -c 'import socket;s=socket.create_connection(("10.1.0.2",80),1);s.close()' 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    # A source address that is also configured on the router is delivered
    # locally and never reaches the tun. Bind the host's real address instead.
    if [[ -n "$src" ]]; then
        curl_cmd+=(--interface "$src")
    fi
    body=$("${curl_cmd[@]}" "http://$dest:18080/" 2>"$WORKDIR/curl.err" || true)
    if [[ "$body" == "craba-ok" ]]; then
        pass "$mode redirect $dest:18080 -> 10.1.0.2:80"
    else
        fail "$mode redirect $dest:18080 body='${body}'"
        cat "$WORKDIR/curl.err" 2>/dev/null || true
        echo "---- craba log ----"
        cat "$LOG"
        if [[ -f "$WORKDIR/relay.log" ]]; then
            echo "---- relay ----"
            cat "$WORKDIR/relay.log"
        fi
    fi
}

say "veth: client veth, craba on the uplink veth"
reset_lab
client_veth
uplink ka-hw ka-wan 10.51.0.2 10.51.0.1
masq 10.51.0.1
ns ka-rt ip route add default via 10.51.0.2
write_map ka-wan
start_craba
wait_log "config ka-wan addr=10.51.0.1 gen=1 maps=1"
check_ping veth 10.51.0.1 ka-hw
check_redirect veth 10.51.0.1

say "veth: detach craba, same ping must fail"
rm -f "$DIR/ka-wan.toml"
wait_log "detached ka-wan"
if ns ka-cl ping -4 -c 1 -W 2 "$WAN_IP"; then
    fail "veth ping still works after detach"
else
    pass "veth ping stops after detach"
fi

say "bridge: client on br-lan, craba on the uplink veth"
reset_lab
client_bridge
uplink ka-hb ka-wan 10.50.0.2 10.50.0.1
masq 10.50.0.1
ns ka-rt ip route add default via 10.50.0.2
write_map ka-wan
start_craba
wait_log "config ka-wan addr=10.50.0.1 gen=1 maps=1"
check_ping bridge 10.50.0.1 ka-hb
check_redirect bridge 10.50.0.1

say "tun: craba on the tun exit, relay carries the rewritten packets out"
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
# Keep the kernel from answering packets that belong to the tun address.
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
masq 10.52.0.1
cat >"$DIR/k-tun.toml" <<'EOF'
[[map]]
proto = "tcp"
ext = "18080"
dst = "10.1.0.2:80"

[[rule]]
from = "10.1.0.0/24"
table = 110

[[route]]
dst = "0.0.0.0/0"
via = "10.52.0.2"
table = 110
EOF
start_craba
wait_log "config k-tun addr=10.52.0.1 gen=1 maps=1"
check_ping tun 10.52.0.1 ka-ht
check_redirect tun 10.52.0.1 192.168.5.80

say "done fails=$FAILS"
exit "$FAILS"
