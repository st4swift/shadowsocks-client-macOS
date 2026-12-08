# ss2022-mac — Native macOS Shadowsocks 2022 Client in C

Pure C11 native macOS Shadowsocks 2022 (**SIP022** + **SIP023**) client compiled as a standalone Apple Silicon (`arm64`) binary with zero external non-system `.dylib` dependencies.

## Key Capabilities

- **Full Shadowsocks 2022 (`shadowsocks.org` SIP022 & SIP023)**:
  - `2022-blake3-aes-128-gcm` (16B PSK)
  - `2022-blake3-aes-256-gcm` (32B PSK)
  - `2022-blake3-chacha20-poly1305` (32B PSK, XChaCha20-Poly1305 24B-nonce UDP)
  - Multi-user **SIP023 Extensible Identity Headers** (`iPSK:uPSK` colon-separated PSKs)
  - Full **TCP** stream relay & session-based **UDP** relay (`±30s` timestamp check + 64-bit sliding-window anti-replay)
- **IPv4 & IPv6 Dual-Stack**:
  - Remote `shadowsocks-server` supports IPv4 literals, IPv6 literals (`2001:db8::1` or `[2001:db8::1]:8388`), and dual-stack DNS domains (`AAAA` / `A` Happy-Eyeballs fallback).
  - Local proxy ports listen on both `127.0.0.1` and `[::1]`:
    - **Mixed Port (`7890` default)**: Auto-detects `SOCKS5`, `HTTP`, `HTTPS CONNECT`, and `/proxy.pac`.
    - **Dedicated SOCKS5 Port (`1080` default)**: `SOCKS5 CONNECT` + `UDP ASSOCIATE`.
- **Dual-Mode macOS Proxy for Browsers, Gemini App & Antigravity App**:
  1. **System Proxy Mode (`--system-proxy` / `--pac`, no `sudo`)**:
     - Configures active macOS network services (`HTTP`, `HTTPS`, `SOCKS5`, or `PAC`) via `SystemConfiguration` / `networksetup`, injects `launchctl setenv` (`grpc_proxy`, `GRPC_PROXY`, `no_grpc_proxy`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`) for GUI apps, and auto-restores original macOS settings on `stop` / `Ctrl+C`.
     - Built-in `ss2022 launch <App> --restart (-r) [--system-proxy]`: uses `<libproc.h>` (`proc_listallpids` + `proc_pidpath`) to accurately stop running processes belonging only to `<Target>.app/Contents/` (main executable + helper daemons, without touching other apps) before relaunching via LaunchServices `open --env` with `grpc_proxy`, `HTTP_PROXY`, `ALL_PROXY`, and Electron/Chromium `--proxy-server` flags.
  2. **Transparent TUN + Fake-IP Mode (`sudo ./bin/ss2022 start --tun`)**:
     - Creates a macOS kernel `utunN` virtual NIC (`198.18.0.1/15`), runs an embedded O(1) **Fake-IP DNS engine (`198.18.0.0/15`)** with `AAAA`/`TYPE65 HTTPS` anti-leak handling, translates IPv4 TCP/UDP packets in userspace into Shadowsocks 2022 tunnels, and binds outbound sockets directly to the physical interface via `IP_BOUND_IF` / `IPV6_BOUND_IF`.
     - Captures 100% of traffic from **Gemini for macOS**, **Antigravity for macOS** (including Go `language_server` and OAuth flows), and all browsers without requiring app restarts.

## Build & Verify

```bash
make clean && make all
make test
```

## Quick Start

### 1. Import `ss://` URI or Edit `config.json`

```bash
# Generate a random Base64 PSK (optional, for server setup)
./bin/ss2022 keygen 2022-blake3-aes-256-gcm

# Import a Shadowsocks 2022 URI (IPv4, [IPv6], or domain)
./bin/ss2022 import 'ss://2022-blake3-aes-256-gcm:<BASE64_PSK>@<SERVER_IPV4_OR_IPV6>:8388#MyNode' -c config.json

# Or copy the example template:
cp configs/config.example.json config.json
```

### 2A. Mode A — Standard macOS System Proxy (Rootless — Browsers & Antigravity)

> **Important note on App Compatibility in Rootless Mode:**
> - **Web Browsers (Safari / Chrome / Arc / Firefox)**: Work automatically with `--system-proxy` (or `--pac`).
> - **Antigravity for macOS (`Electron` + Go `language_server`)**: Works in rootless mode via `./bin/ss2022 launch Antigravity --restart --system-proxy` (injects `HTTP_PROXY`/`HTTPS_PROXY` for the Go backend and `--proxy-server` for Electron; `--restart` cleanly terminates existing processes inside `Antigravity.app/Contents/` so macOS LaunchServices applies the new `--env`).
> - **Gemini for macOS (`SwiftUI` + `grpc-swift` / `SwiftNIO`)**: Its core RPC layer (`GRPCNIOTransportHTTP2Posix` / `NIOTransportServices`) **ignores both environment variables and macOS System Proxy**, and Hardened Runtime blocks `DYLD` injection. **Use Mode B (`--tun`) below for `Gemini.app`** — see detailed analysis in [docs/gemini-macos-tun-proxy.md](docs/gemini-macos-tun-proxy.md).

```bash
# 1. Start background daemon and enable macOS System Proxy (HTTP/HTTPS=7890, SOCKS5=1080)
./bin/ss2022 start -c config.json --system-proxy

# 2. Verify connectivity to Google, Gemini, and Antigravity endpoints
./bin/ss2022 test

# 3. Launch (or restart running instances of) Antigravity with proxy env & flags
./bin/ss2022 launch Antigravity
./bin/ss2022 launch Antigravity --restart --system-proxy

# 4. Hot-switch routing modes, nodes, or PAC
./bin/ss2022 mode rule
./bin/ss2022 proxy pac
./bin/ss2022 node list
./bin/ss2022 status

# 5. Stop daemon and automatically restore original macOS proxy settings
./bin/ss2022 stop
```

### 2B. Mode B — Transparent `utun` TUN + Fake-IP Mode (Required for Gemini.app, Recommended Overall)

In TUN mode, all TCP/UDP and DNS traffic from browsers, **`Gemini.app` (`SwiftUI` + `grpc-swift`/`SwiftNIO` + `Helpers/agy`)**, and **`Antigravity.app` (`Electron` + Go `language_server`)** is intercepted transparently at the macOS kernel `utun` virtual NIC layer (see [docs/gemini-macos-tun-proxy.md](docs/gemini-macos-tun-proxy.md) for the full packet flow):

```bash
# 1. Stop any non-root daemon first to free ports 7890 / 1080
./bin/ss2022 stop

# 2. Transparently intercept all TCP/UDP + DNS traffic via utun + Fake-IP (198.18.0.0/15)
sudo ./bin/ss2022 start -c config.json --tun --system-proxy
sudo ./bin/ss2022 start -c config.json --tun --system-proxy --state-dir "$HOME/.ss2022"

# 3. Check active utun interface, tunnel counters, and connectivity
./bin/ss2022 status
./bin/ss2022 test

# 4. If Gemini.app was already open before starting --tun, restart it once to clear cached DNS
./bin/ss2022 launch Antigravity
./bin/ss2022 launch Gemini
./bin/ss2022 launch Gemini --restart

# 5. Stop and cleanly restore macOS routing table, DNS, and system proxy
sudo ./bin/ss2022 stop
sudo ./bin/ss2022 stop --state-dir "$HOME/.ss2022"
```

## Documentation

- [docs/gemini-macos-tun-proxy.md](docs/gemini-macos-tun-proxy.md) — Why official macOS `Gemini.app` (`grpc-swift` / `SwiftNIO` + Hardened Runtime) requires `--tun` mode, plus architecture comparison with `Antigravity.app`.

## CLI Command Reference

| Command | Description |
| :--- | :--- |
| `./bin/ss2022 run -c config.json [--system-proxy] [--tun]` | Run in foreground (`Ctrl+C` auto-restores macOS proxy/DNS/routes) |
| `./bin/ss2022 start -c config.json [--system-proxy] [--tun]` | Start background daemon |
| `./bin/ss2022 stop` | Stop daemon and restore original macOS network state |
| `./bin/ss2022 status` | Display active node, cipher, ports, System Proxy, `utun`, and traffic stats |
| `./bin/ss2022 proxy <on\|off\|pac>` | Live-toggle macOS System Proxy + `launchctl` GUI env vars |
| `./bin/ss2022 tun <on\|off>` | Live-toggle `utun` transparent proxy (when daemon runs under `sudo`) |
| `./bin/ss2022 mode <global\|rule\|pac\|direct>` | Live-switch split-tunnel routing mode |
| `./bin/ss2022 node <list\|use> [index\|name]` | List configured servers or hot-switch active server |
| `./bin/ss2022 launch <App> [-r\|--restart] [--system-proxy] [--new]` | Launch or restart macOS `.app` with `grpc_proxy` + HTTP/SOCKS env & flags |
| `./bin/ss2022 import 'ss://...' -c config.json` | Import SIP002/SIP022 `ss://` URI (IPv4, `[IPv6]`, SIP023 `iPSK:uPSK`) |
| `./bin/ss2022 keygen [method]` | Generate cryptographically random Base64 PSK for SIP022 ciphers |
| `./bin/ss2022 test [url]` | Test end-to-end SOCKS5h & HTTP CONNECT to Google, Gemini & Antigravity |
| `./bin/ss2022 service <install\|uninstall> -c config.json [--system-proxy]` | Install or remove `~/Library/LaunchAgents/com.carbon.ss2022.plist` |
