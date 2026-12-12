# ss2022-mac — Native macOS Shadowsocks 2022 Client in C

English | [简体中文](README.zh-CN.md)

Pure C11 native macOS Shadowsocks 2022 (**SIP022** + **SIP023**) client compiled as a standalone Apple Silicon (`arm64`) binary with zero external non-system `.dylib` dependencies.

## Key Capabilities

- **Full Shadowsocks 2022 (`shadowsocks.org` SIP022 & SIP023)**
  - `2022-blake3-aes-128-gcm` (16-byte PSK)
  - `2022-blake3-aes-256-gcm` (32-byte PSK)
  - `2022-blake3-chacha20-poly1305` (32-byte PSK, XChaCha20-Poly1305 24-byte nonce for UDP)
  - **SIP023 Extensible Identity Headers** for multi-user setups (colon-separated `iPSK:uPSK`)
  - Full **TCP** stream relay & session-based **UDP** relay (`±30s` timestamp check + 2048-packet sliding-window anti-replay)
- **IPv4 / IPv6 Dual-Stack**
  - Remote server supports IPv4 literals, IPv6 literals (`2001:db8::1` or `[2001:db8::1]:8388`), and dual-stack domains (non-blocking async DNS + 60s in-memory cache + Happy-Eyeballs fallback).
  - Local listeners bind on both `127.0.0.1` and `[::1]`:
    - **Mixed Port (`7890` default)**: Auto-detects `SOCKS5`, `HTTP` (HTTP/1.1 Keep-Alive with multi-host reuse), `HTTPS CONNECT`, and `/proxy.pac`.
    - **Dedicated SOCKS5 Port (`1080` default)**: Supports `SOCKS5 CONNECT` and `UDP ASSOCIATE`.
- **Dual-Mode macOS Proxy + Sleep/Wake Self-Healing**
  - **System Proxy Mode (`--system-proxy` / `--pac`, rootless)**: Configures active macOS network services (`HTTP`, `HTTPS`, `SOCKS5`, or `PAC`), injects `launchctl` GUI environment variables, and restores original settings on exit.
  - **Transparent TUN + Fake-IP Mode (`--tun`, requires `sudo`)**: Creates a kernel `utunN` virtual NIC (`198.18.0.1/15`, MTU `1380`) with an embedded Fake-IP DNS responder (`198.18.0.1:53`), handles IPv4 TCP/UDP translation in userspace with real-IP reverse lookup for `DIRECT` domains, binds direct outbound sockets and direct DNS queries to the physical NIC via `IP_BOUND_IF` / `IPV6_BOUND_IF` to avoid DNS hairpinning, and performs staged multi-pass route/DNS/connection recovery after macOS lid-close sleep/wake.

## Build & Verify

```bash
make clean && make all
make test
```

Compiled binaries are placed in `./bin/ss2022` (plus the unit test runner `./bin/test_crypto_protocol`).

## Quick Start

### 1. Prepare `config.json`

```bash
# Generate a random Base64 PSK (optional, for server setup)
./bin/ss2022 keygen 2022-blake3-aes-256-gcm

# Import a Shadowsocks 2022 ss:// URI (IPv4, [IPv6], domain, or SIP023 iPSK:uPSK)
./bin/ss2022 import 'ss://2022-blake3-aes-256-gcm:<BASE64_PSK>@<SERVER_IP_OR_HOST>:8388#MyNode' -c config.json

# Or copy the example configuration:
cp configs/config.example.json config.json
```

### 2. Common Startup Modes

**Option A — Rootless System Proxy (Browsers, Terminal & Antigravity)**

```bash
# Start background daemon with macOS System Proxy and rule-based routing
./bin/ss2022 start -c config.json --system-proxy --mode rule

# Verify connectivity to Google, Gemini, and Antigravity
./bin/ss2022 test

# Launch or restart Antigravity with proxy environment variables & flags
./bin/ss2022 launch Antigravity --restart --system-proxy

# Stop daemon and automatically restore original macOS proxy settings
./bin/ss2022 stop
```

**Option B — Transparent TUN + System Proxy with `sudo` (Recommended, Required for `Gemini.app`)**

`Gemini.app` (`SwiftUI` + `grpc-swift`/`SwiftNIO`) ignores environment variables and macOS System Proxy, and Hardened Runtime blocks `DYLD` injection. Use `--tun` to capture its traffic transparently (see [docs/gemini-macos-tun-proxy.md](docs/gemini-macos-tun-proxy.md)).

```bash
# 1. Stop any non-root daemon first to free ports 7890 / 1080
./bin/ss2022 stop

# 2. Start TUN + System Proxy + rule-based split tunneling
#    Note: control.sock is automatically chowned to SUDO_UID, so passing
#    --state-dir "$HOME/.ss2022" lets you run status / mode / node / stop without sudo.
sudo ./bin/ss2022 start -c config.json --system-proxy --mode rule --tun --state-dir "$HOME/.ss2022"

# 3. Check status and connectivity (no sudo needed)
./bin/ss2022 status
./bin/ss2022 test

# 4. Stop and cleanly restore macOS routing table, DNS, and system proxy
./bin/ss2022 stop
```

## Core Parameters Explained

### `--mode` Routing Modes Comparison

| Mode | Behavior | Best For |
| :--- | :--- | :--- |
| `global` | **Global proxy**. Routes all traffic through the remote node (except loopback, LAN, and the proxy server itself). | Temporarily proxying everything without split-tunnel rules. |
| `rule` | **Local rule-based routing (recommended)**. All traffic enters `ss2022` (via System Proxy or `--tun`), and `ss2022` evaluates `rules` in order to decide `PROXY`, `DIRECT`, or `REJECT`. | Daily primary mode; works consistently across browsers, CLI tools, and `--tun` apps. |
| `pac` | **PAC auto-proxy**. Clients (browsers / OS network stack) fetch `http://127.0.0.1:<mixed_port>/proxy.pac` to decide direct vs. proxy locally; `--system-proxy` automatically switches macOS to PAC mode, and connections hitting local ports also fall back to `rules`. | Browser-only setups where direct traffic should bypass local proxy ports completely. |
| `direct` | **Direct all**. Keeps the daemon running while sending all outbound traffic directly over the physical NIC. | Temporarily pausing proxying without stopping the daemon. |

### `--system-proxy`, `--pac`, and `--tun`

- `--system-proxy`: Enables macOS System Proxy (`HTTP`/`HTTPS` on `mixed_port`, `SOCKS5` on `socks_port`) across active network services and injects `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `grpc_proxy` via `launchctl setenv`.
- `--pac`: Enables macOS System Proxy in **PAC auto-configuration mode** pointing to `http://127.0.0.1:<mixed_port>/proxy.pac` (implies `--system-proxy`).
- `--tun`: Creates a kernel `utunN` virtual interface and sets system DNS to `198.18.0.1` for transparent IP-layer TCP/UDP and DNS interception. Requires `sudo`.
- **Recommended combination**: `--system-proxy --mode rule --tun` covers both browsers (low-latency local proxy ports) and native/CLI apps that ignore macOS System Proxy (captured via `utun`).

### Full CLI Options (`run` / `start` / `launch`)

| Option | Short | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config <path>` | `-c` | `./config.json` or `~/.ss2022/config.json` | Path to JSON configuration file |
| `--server <host>` | `-s` | None | Remote SS-2022 server (IPv4, IPv6, or domain) without a config file |
| `--server-port <port>` | `-p` | None | Remote SS-2022 server port |
| `--method <cipher>` | `-m` | `2022-blake3-aes-256-gcm` | Cipher suite (see list below) |
| `--password <b64_psk>` | `-k` | None | Base64 PSK (or colon-separated `iPSK:uPSK` for SIP023 multi-user) |
| `--uri <ss://...>` | `-u` | None | Launch directly from an `ss://` URI without a config file |
| `--mixed-port <port>` | `-l` | `7890` | Local Mixed port (SOCKS5 + HTTP + HTTPS + `/proxy.pac`) |
| `--socks-port <port>` | `-S` | `1080` | Dedicated SOCKS5 port (TCP + UDP ASSOCIATE; `0` disables) |
| `--mode <mode>` | None | Config value or `global` | Initial routing mode: `global` \| `rule` \| `pac` \| `direct` |
| `--system-proxy` | None | Off | Enable macOS System Proxy and inject `launchctl` env vars |
| `--pac` | None | Off | Enable macOS System Proxy in PAC mode |
| `--tun` | None | Off | Enable macOS `utun` transparent TUN + Fake-IP DNS (requires `sudo`) |
| `--allow-lan` | None | Off | Bind on `0.0.0.0` / `::` to allow LAN clients (default: `127.0.0.1` / `::1`) |
| `--state-dir <dir>` | None | `~/.ss2022` | State directory for `control.sock`, `ss2022.log`, and proxy backup |
| `--restart` | `-r` | Off | (`launch` only) Quit running processes inside `<Target>.app/Contents/` before relaunching |
| `--new` | None | Off | (`launch` only) Open a new app instance (`open -n`) |
| `--verbose` | `-v` | Off | Enable `DEBUG`-level logging |
| `--version` | `-V` | Off | Print version information |
| `--help` | `-h` | Off | Show CLI usage help |

Supported ciphers (`--method`):
- `2022-blake3-aes-128-gcm`
- `2022-blake3-aes-256-gcm`
- `2022-blake3-chacha20-poly1305`

## Subcommand Reference

### `run` — Foreground Mode (Interactive Debugging)

```bash
# Run in foreground with live terminal logs; Ctrl+C auto-restores macOS proxy/DNS/routes
./bin/ss2022 run -c config.json --system-proxy --mode rule

# Run with TUN + verbose DEBUG logs for troubleshooting
sudo ./bin/ss2022 run -c config.json --system-proxy --mode rule --tun -v

# Run ad-hoc without a config file via flags or ss:// URI
./bin/ss2022 run -s 203.0.113.10 -p 8388 -m 2022-blake3-aes-256-gcm -k '<BASE64_PSK>' --system-proxy
./bin/ss2022 run -u 'ss://2022-blake3-aes-256-gcm:<BASE64_PSK>@203.0.113.10:8388#Temp' --system-proxy
```

### `start` / `stop` / `status` — Background Daemon Management

```bash
# Start background daemon (logs written to ~/.ss2022/ss2022.log)
sudo ./bin/ss2022 start -c config.json --system-proxy --mode rule --tun

# Inspect PID, active node, cipher, ports, routing mode, utun interface, and traffic stats
./bin/ss2022 status

# Stop daemon and restore macOS proxy, DNS, and routes
# Even if the daemon crashed previously, `stop` checks and restores leftover proxy backups
./bin/ss2022 stop
```

### `node` — List & Hot-Switch Remote Nodes

Up to 32 nodes can be defined via the top-level server plus the `servers` array. Switching nodes takes effect live (and refreshes physical-NIC server bypass routes in TUN mode):

```bash
# List all configured nodes (* marks the active node)
./bin/ss2022 node list

# Switch by 0-based index
./bin/ss2022 node use 1

# Switch by node name
./bin/ss2022 node use backup-ss2022-ipv6
```

### `mode` / `proxy` / `tun` — Live Runtime Control

Apply changes immediately over `control.sock` without restarting:

```bash
# Hot-switch routing mode
./bin/ss2022 mode rule
./bin/ss2022 mode pac
./bin/ss2022 mode global
./bin/ss2022 mode direct

# Live-toggle macOS System Proxy (`proxy off` also cleans up leftover settings when stopped)
./bin/ss2022 proxy on
./bin/ss2022 proxy pac
./bin/ss2022 proxy off

# Live-toggle TUN transparent proxy (when daemon was started with sudo)
./bin/ss2022 tun on
./bin/ss2022 tun off
```

### `launch` — Launch or Restart macOS Apps with Proxy Env

```bash
# Launch an app with grpc_proxy / HTTP_PROXY / HTTPS_PROXY / ALL_PROXY and Chromium flags
./bin/ss2022 launch Antigravity
./bin/ss2022 launch Gemini

# Cleanly terminate running processes under <App>.app/Contents/ before relaunching
./bin/ss2022 launch Antigravity -r --system-proxy
./bin/ss2022 launch Gemini --restart

# Open a new instance of the app
./bin/ss2022 launch Antigravity --new
```

### `import` / `keygen` / `test` / `service` — Utilities & LaunchAgent

```bash
# Import an ss:// URI into a config file (defaults to ./config.json)
./bin/ss2022 import 'ss://2022-blake3-aes-256-gcm:<BASE64_PSK>@[2001:db8::1]:8388#IPv6Node' -c config.json

# Generate a cryptographically random Base64 PSK (default: 2022-blake3-aes-256-gcm)
./bin/ss2022 keygen
./bin/ss2022 keygen 2022-blake3-aes-128-gcm
./bin/ss2022 keygen 2022-blake3-chacha20-poly1305

# End-to-end connectivity test (defaults to Google, Gemini, and Antigravity; or pass a custom URL)
./bin/ss2022 test
./bin/ss2022 test https://api.github.com

# Install / remove macOS login LaunchAgent (~/Library/LaunchAgents/com.carbon.ss2022.plist)
./bin/ss2022 service install -c config.json --system-proxy
./bin/ss2022 service uninstall
```

## Configuration (`config.json`)

See [configs/config.example.json](configs/config.example.json) for a ready-to-use template:

```json
{
  "name": "primary-ss2022-ipv4",
  "server": "203.0.113.10",
  "server_port": 8388,
  "method": "2022-blake3-aes-256-gcm",
  "password": "<BASE64_PSK>",
  "local_address": "127.0.0.1",
  "mixed_port": 7890,
  "socks_port": 1080,
  "allow_lan": false,
  "enable_ipv6_inbound": true,
  "mode": "rule",
  "system_proxy": false,
  "tun": false,
  "dns_remote": "8.8.8.8:53",
  "dns_direct": "223.5.5.5:53",
  "servers": [
    {
      "name": "backup-ss2022-ipv6",
      "server": "2001:db8::8388",
      "server_port": 8388,
      "method": "2022-blake3-chacha20-poly1305",
      "password": "<BASE64_PSK>"
    }
  ],
  "rules": [
    "DOMAIN-SUFFIX,ip138.com,DIRECT",
    "DOMAIN-SUFFIX,qq.com,DIRECT",
    "DOMAIN-SUFFIX,baidu.com,DIRECT",
    "DOMAIN-SUFFIX,163.com,DIRECT",
    "DOMAIN-SUFFIX,google.com,PROXY",
    "DOMAIN-SUFFIX,googleapis.com,PROXY",
    "DOMAIN-SUFFIX,gstatic.com,PROXY",
    "DOMAIN-SUFFIX,antigravity.google,PROXY",
    "DOMAIN-SUFFIX,cn,DIRECT",
    "IP-CIDR,192.168.0.0/16,DIRECT",
    "FINAL,PROXY"
  ]
}
```

### `rules` Syntax

Rules are evaluated top-to-bottom on first match. Supported types and actions (`PROXY` / `DIRECT` / `REJECT`):

- `DOMAIN,<exact-domain>,<ACTION>`: Exact domain match (e.g. `DOMAIN,example.com,DIRECT`).
- `DOMAIN-SUFFIX,<suffix>,<ACTION>`: Matches the domain and all subdomains (e.g. `DOMAIN-SUFFIX,qq.com,DIRECT`).
- `DOMAIN-KEYWORD,<keyword>,<ACTION>`: Matches any domain containing the keyword (e.g. `DOMAIN-KEYWORD,google,PROXY`).
- `IP-CIDR,<cidr>,<ACTION>`: Matches an IPv4 CIDR block (e.g. `IP-CIDR,192.168.0.0/16,DIRECT`).
- `FINAL,<ACTION>`: Fallback rule when no prior rule matches (typically `FINAL,PROXY`).

> CLI flags (`--mode`, `--system-proxy`, `--tun`, `-l`, `-S`, etc.) always override matching fields in `config.json`.

## Logs & Troubleshooting

- **Inspect daemon logs**: `tail -f ~/.ss2022/ss2022.log` (when running under `sudo` without `--state-dir`, logs may live in `/var/root/.ss2022`; pass `--state-dir "$HOME/.ss2022"` for consistent paths and non-root control).
- **After macOS sleep/wake**: TUN mode detects sleep/wake clock jumps and runs staged route, DNS, and stale-connection recovery automatically within seconds; check `./bin/ss2022 status` or `Repairing TUN network state` in the log if a network switch just occurred.
- **Restoring leftover system proxy after an unexpected crash**: Run `./bin/ss2022 stop` or `./bin/ss2022 proxy off` to restore original macOS proxy and DNS settings from `~/.ss2022/macos_proxy_backup.json`.

## Additional Documentation

- [docs/gemini-macos-tun-proxy.md](docs/gemini-macos-tun-proxy.md) — Why official macOS `Gemini.app` (`grpc-swift` / `SwiftNIO` + Hardened Runtime) requires `--tun` mode, plus architecture comparison with `Antigravity.app`.
