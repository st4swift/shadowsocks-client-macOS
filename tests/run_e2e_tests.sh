#!/usr/bin/env zsh
set -euo pipefail
unsetopt BG_NICE 2>/dev/null || true

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN_CLIENT="$ROOT_DIR/bin/ss2022"
BIN_SERVER="$ROOT_DIR/bin/ss2022-test-server"
TMP_DIR="$(mktemp -d /tmp/ss2022-e2e.XXXXXX)"

free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

P_SRV1=$(free_port); P_HTTP1=$(free_port); P_MIX1=$(free_port); P_SCK1=$(free_port)
P_SRV2=$(free_port); P_HTTP2=$(free_port); P_MIX2=$(free_port); P_SCK2=$(free_port)
P_SRV3=$(free_port); P_HTTP3=$(free_port); P_MIX3=$(free_port); P_SCK3=$(free_port)

cleanup() {
    "$BIN_CLIENT" stop --state-dir "$TMP_DIR/state1" >/dev/null 2>&1 || true
    "$BIN_CLIENT" stop --state-dir "$TMP_DIR/state2" >/dev/null 2>&1 || true
    "$BIN_CLIENT" stop --state-dir "$TMP_DIR/state3" >/dev/null 2>&1 || true
    if [[ -n "${SRV_PID:-}" ]]; then kill "$SRV_PID" >/dev/null 2>&1 || true; fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "=== Running End-to-End Loopback Integration Suite (IPv4 + IPv6 + All 3 SIP022 Ciphers + SIP023 + UDP) ==="

export SS2022_PROXY_LOOPBACK=1

# ---------------------------------------------------------------------------
# Case 1: IPv4 Remote Server (127.0.0.1) + 2022-blake3-aes-128-gcm
# ---------------------------------------------------------------------------
PSK_128="$("$BIN_CLIENT" keygen 2022-blake3-aes-128-gcm)"
"$BIN_SERVER" -b 127.0.0.1 -p "$P_SRV1" -m 2022-blake3-aes-128-gcm -k "$PSK_128" -H "$P_HTTP1" -R >/dev/null 2>&1 &
SRV_PID=$!
sleep 0.2

"$BIN_CLIENT" start \
    -s 127.0.0.1 -p "$P_SRV1" -m 2022-blake3-aes-128-gcm -k "$PSK_128" \
    -l "$P_MIX1" -S "$P_SCK1" --state-dir "$TMP_DIR/state1" >/dev/null

# Verify Dedicated SOCKS5 (ATYP=0x03 remote domain resolution), Mixed HTTP Proxy, HTTPS CONNECT (-p), and PAC
OUT1="$(/usr/bin/curl -fsS --socks5-hostname "127.0.0.1:${P_SCK1}" http://gemini.google.com/v1/chat)"
[[ "$OUT1" == *"SS2022-E2E-OK|GET /v1/chat"* ]]

OUT2="$(/usr/bin/curl -fsS -x "http://127.0.0.1:${P_MIX1}" http://antigravity.google/agent)"
[[ "$OUT2" == *"SS2022-E2E-OK|GET /agent"* ]]

OUT3="$(/usr/bin/curl -fsS -p -x "http://127.0.0.1:${P_MIX1}" http://gemini.google.com:80/connect-tunnel)"
[[ "$OUT3" == *"SS2022-E2E-OK|GET /connect-tunnel"* ]]

PAC1="$(/usr/bin/curl -fsS "http://127.0.0.1:${P_MIX1}/proxy.pac")"
[[ "$PAC1" == *"FindProxyForURL"* ]]

"$BIN_CLIENT" stop --state-dir "$TMP_DIR/state1" >/dev/null
kill "$SRV_PID" >/dev/null 2>&1 || true
wait "$SRV_PID" 2>/dev/null || true
unset SRV_PID
echo "[PASS] E2E Case 1: IPv4 Server + 2022-blake3-aes-128-gcm (SOCKS5h + HTTP + HTTPS CONNECT + PAC)"

# ---------------------------------------------------------------------------
# Case 2: IPv6 Remote Server ([::1]) + 2022-blake3-aes-256-gcm + SIP023 iPSK:uPSK + SOCKS5 UDP ASSOCIATE
# ---------------------------------------------------------------------------
IPSK_256="$("$BIN_CLIENT" keygen 2022-blake3-aes-256-gcm)"
UPSK_256="$("$BIN_CLIENT" keygen 2022-blake3-aes-256-gcm)"
CHAIN_256="${IPSK_256}:${UPSK_256}"

"$BIN_SERVER" -b ::1 -p "$P_SRV2" -m 2022-blake3-aes-256-gcm -k "$CHAIN_256" -H "$P_HTTP2" -R >/dev/null 2>&1 &
SRV_PID=$!
sleep 0.2

"$BIN_CLIENT" import "ss://2022-blake3-aes-256-gcm:${CHAIN_256}@[::1]:${P_SRV2}#IPv6-SIP023" -c "$TMP_DIR/ipv6.json" >/dev/null
"$BIN_CLIENT" start -c "$TMP_DIR/ipv6.json" -l "$P_MIX2" -S "$P_SCK2" --state-dir "$TMP_DIR/state2" >/dev/null

# Test IPv6 local Mixed port -> IPv6 remote SS-2022 server with SIP023 EIH
OUT_V6="$(/usr/bin/curl -fsS --socks5-hostname "[::1]:${P_MIX2}" http://antigravity.google/ipv6-eih)"
[[ "$OUT_V6" == *"SS2022-E2E-OK|GET /ipv6-eih"* ]]

# Test SOCKS5 UDP ASSOCIATE -> SIP022 + SIP023 UDP session over IPv6 remote server using Python3 socket check
P_SCK2="$P_SCK2" python3 - <<'PY'
import os, socket, struct

sck_port = int(os.environ["P_SCK2"])
tcp = socket.create_connection(("127.0.0.1", sck_port), timeout=5)
tcp.sendall(b"\x05\x01\x00")
assert tcp.recv(2) == b"\x05\x00"
# CMD = 0x03 (UDP ASSOCIATE)
tcp.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
rep = tcp.recv(32)
assert rep[:4] == b"\x05\x00\x00\x01"
relay_ip = socket.inet_ntoa(rep[4:8])
relay_port = struct.unpack("!H", rep[8:10])[0]

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(5)
domain = b"gemini.google.com"
pkt = b"\x00\x00\x00\x03" + bytes([len(domain)]) + domain + struct.pack("!H", 443) + b"hello-quic-2022"
udp.sendto(pkt, (relay_ip, relay_port))
resp, _ = udp.recvfrom(4096)
assert b"UDP-OK[gemini.google.com:443]:hello-quic-2022" in resp, f"Unexpected UDP reply: {resp!r}"
udp.close()
tcp.close()
PY

# Verify live daemon IPC mode & status commands
STATUS_OUT="$("$BIN_CLIENT" status --state-dir "$TMP_DIR/state2")"
[[ "$STATUS_OUT" == *"RUNNING"* ]]
"$BIN_CLIENT" mode rule --state-dir "$TMP_DIR/state2" >/dev/null
"$BIN_CLIENT" mode global --state-dir "$TMP_DIR/state2" >/dev/null

"$BIN_CLIENT" stop --state-dir "$TMP_DIR/state2" >/dev/null
kill "$SRV_PID" >/dev/null 2>&1 || true
wait "$SRV_PID" 2>/dev/null || true
unset SRV_PID
echo "[PASS] E2E Case 2: IPv6 Server ([::1]) + 2022-blake3-aes-256-gcm + SIP023 EIH + SOCKS5 UDP ASSOCIATE"

# ---------------------------------------------------------------------------
# Case 3: IPv6 Remote Server ([::1]) + 2022-blake3-chacha20-poly1305 (TCP + XChaCha20 UDP)
# ---------------------------------------------------------------------------
PSK_CHACHA="$("$BIN_CLIENT" keygen 2022-blake3-chacha20-poly1305)"
"$BIN_SERVER" -b ::1 -p "$P_SRV3" -m 2022-blake3-chacha20-poly1305 -k "$PSK_CHACHA" -H "$P_HTTP3" -R >/dev/null 2>&1 &
SRV_PID=$!
sleep 0.2

"$BIN_CLIENT" start \
    -s ::1 -p "$P_SRV3" -m 2022-blake3-chacha20-poly1305 -k "$PSK_CHACHA" \
    -l "$P_MIX3" -S "$P_SCK3" --state-dir "$TMP_DIR/state3" >/dev/null

OUT_CHACHA="$(/usr/bin/curl -fsS -p -x "http://127.0.0.1:${P_MIX3}" http://antigravity.google:80/chacha-connect)"
[[ "$OUT_CHACHA" == *"SS2022-E2E-OK|GET /chacha-connect"* ]]

P_SCK3="$P_SCK3" python3 - <<'PY'
import os, socket, struct

sck_port = int(os.environ["P_SCK3"])
tcp = socket.create_connection(("127.0.0.1", sck_port), timeout=5)
tcp.sendall(b"\x05\x01\x00")
assert tcp.recv(2) == b"\x05\x00"
tcp.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
rep = tcp.recv(32)
relay_ip = socket.inet_ntoa(rep[4:8])
relay_port = struct.unpack("!H", rep[8:10])[0]

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(5)
domain = b"antigravity.google"
pkt = b"\x00\x00\x00\x03" + bytes([len(domain)]) + domain + struct.pack("!H", 8443) + b"xchacha-udp-2022"
udp.sendto(pkt, (relay_ip, relay_port))
resp, _ = udp.recvfrom(4096)
assert b"UDP-OK[antigravity.google:8443]:xchacha-udp-2022" in resp
udp.close()
tcp.close()
PY

"$BIN_CLIENT" stop --state-dir "$TMP_DIR/state3" >/dev/null
kill "$SRV_PID" >/dev/null 2>&1 || true
wait "$SRV_PID" 2>/dev/null || true
unset SRV_PID
echo "[PASS] E2E Case 3: IPv6 Server ([::1]) + 2022-blake3-chacha20-poly1305 (TCP + XChaCha20-Poly1305 UDP)"

echo ""
echo "All End-to-End Shadowsocks 2022 tests passed!"
