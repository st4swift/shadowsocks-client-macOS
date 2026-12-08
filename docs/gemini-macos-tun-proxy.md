# 为什么 macOS 版 Gemini.app 只有 `--tun` 模式才能有效走代理

## 核心结论

官方 macOS 版 **Gemini.app**（`com.google.GeminiMacOS`）的核心对话通道基于 **Swift 原生 `grpc-swift` + `SwiftNIO`** 实现，且启用了 Apple **Hardened Runtime**。这使得它在操作系统层面同时绕过了以下三种常规免 root 代理手段：

1. **环境变量代理**（`http_proxy`、`https_proxy`、`grpc_proxy`、`all_proxy`）—— `grpc-swift` / `SwiftNIO` 不读取；
2. **macOS 系统代理**（`scutil --proxy` / `networksetup` 设置的 HTTP/HTTPS/SOCKS5/PAC）—— `GRPCNIOTransportHTTP2Posix` 直接走原生 POSIX socket；
3. **动态库劫持**（`DYLD_INSERT_LIBRARIES`）—— 被 Hardened Runtime（`flags=0x10000(runtime)`）禁止。

因此，在 macOS 上稳定代理 `Gemini.app` 的**唯一可靠方式**是启用内核虚拟网卡层面的 **`--tun` 透明代理 + Fake-IP DNS 模式**（`utun`）。

---

## 1. `Gemini.app` 二进制与网络栈剖析

对本机 `/Applications/Gemini.app`（v1.153.4.1690，内部项目代号 `Janus`）进行 `otool`、`codesign` 与符号表检查，可以确认其完整架构构成：

| 组件 | 路径与体积 | 编译语言 / 框架 | 网络栈与代理行为 |
| :--- | :--- | :--- | :--- |
| **主程序 UI 与业务** | `Contents/MacOS/Gemini`（289 MB） | **原生 Swift**（`SwiftUI`、`SwiftData`、`AppKit`、`libswift_Concurrency`） | 鉴权/REST 部分使用 `CFNetwork`（仅认 macOS 系统代理）；**主对话流使用 `grpc-swift` + `SwiftNIO`（既不认环境变量也不认系统代理）** |
| **主 RPC 传输层** | 静态链接在 `Gemini` 内 | **`GRPCNIOTransportCore` / `GRPCNIOTransportHTTP2Posix` / `NIOTransportServices`** | 通过 `JanusGRPCTransportImpl` 连接 `robinfrontend-pa.googleapis.com` 等后端，直接调用 `getaddrinfo()` + 原生 TCP `connect()` |
| **本地 Agent 引擎** | `Contents/Helpers/agy`（201 MB） | **Go** | Go `net/http` 网络栈，与 Antigravity 后台引擎同源 |
| **本地 MCP 工具集** | `Contents/Helpers/*_mcp_server`（各约 8 MB） | **Go** | 本地工具进程（Apple Apps、Git、Obsidian、Blender 等） |
| **代码签名安全策略** | `codesign -dvvv` | `flags=0x10000(runtime)`（`app-sandbox = false`） | 开启 Hardened Runtime，系统禁止注入 `DYLD_INSERT_LIBRARIES` |

> **说明**：二进制中虽然能看到少量 `grpc_proxy` / `grpc_core::HttpProxyMapper` 字符串，但它们仅来自某个附属 C++ 静态库残留，并非 `Gemini.app` 实际使用的 `JanusGRPCTransportImpl` 主对话通道。

---

## 2. 为什么免 root 代理方案对 `Gemini.app` 失效

1. **`open --env` 与 `launchctl setenv` 无效**：
   - 即便使用 `./bin/ss2022 launch Gemini --restart --system-proxy` 彻底重启 `Gemini.app` 进程树并完整注入 `grpc_proxy`、`GRPC_PROXY`、`http_proxy`、`https_proxy`、`all_proxy`，`grpc-swift`（`SwiftNIO`）在底层并不会读取任何 `*_proxy` 环境变量。
2. **仅开启 macOS 系统代理（`networksetup` / `scutil --proxy`）不完整**：
   - 系统代理只能覆盖 `CFNetwork` / `NSURLSession` 发起的登录或基础请求，但 `GRPCNIOTransportHTTP2Posix` 与 `NIOTSConnectionBootstrap` 建立的原生 TCP 连接不会读取 `scutil --proxy`，会直接尝试直连被阻断的 Google IP（或被本地 DNS 污染）。
3. **无法使用 `DYLD_INSERT_LIBRARIES` 劫持 `connect()`**：
   - `Gemini.app` 带有 Apple 签名与 Hardened Runtime（且未声明 `com.apple.security.cs.allow-dyld-environment-variables`），macOS `dyld` 启动时会自动剥离所有 `DYLD_*` 注入变量。

---

## 3. 与 `Antigravity.app` 的对比

| 维度 | `Gemini.app`（v1.153.4） | `Antigravity.app`（v2.38.0） |
| :--- | :--- | :--- |
| **主程序框架** | 原生 **Swift**（`SwiftUI` + `AppKit`） | **Electron**（`TypeScript/JS` + `Chromium`） |
| **核心后台引擎** | `Contents/Helpers/agy`（Go，201 MB） | `Contents/Resources/bin/language_server`（Go，192 MB） |
| **核心 API 网络栈** | **`grpc-swift` + `SwiftNIO`**（不读环境变量与系统代理） | **Go `net/http`**（读 `HTTP_PROXY`/`HTTPS_PROXY`）+ Chromium（读系统代理/`--proxy-server`） |
| **免 root 代理** | ❌ 主 RPC 通道绕过代理 | ✅ `launch Antigravity --restart --system-proxy` 可用 |
| **`--tun` 透明模式** | ✅ **100% 正常接管** | ✅ **100% 正常接管（免重启即用）** |

---

## 4. `ss2022 --tun` 透明接管原理

开启 `--tun` 后，`ss2022` 在 macOS 内核层创建 `utunN` 虚拟网卡并启用内置 Fake-IP DNS，彻底绕开应用层是否支持代理的限制：

```mermaid
flowchart LR
    Gemini["Gemini.app (grpc-swift / SwiftNIO)"] -->|"1. getaddrinfo(robinfrontend-pa.googleapis.com)"| FakeDNS["内置 Fake-IP DNS (198.18.0.1:53)"]
    FakeDNS -->|"2. 返回 A=198.18.x.y (对 AAAA / TYPE65 返回空 NOERROR)"| Gemini
    Gemini -->|"3. 原生 TCP connect(198.18.x.y:443)"| UTUN["macOS 内核 utunN (198.18.0.0/15 & 0.0.0.0/1)"]
    UTUN -->|"4. 反查 198.18.x.y -> 真实域名 ATYP=0x03"| SS2022["ss2022 用户态 TCP/UDP + SIP022 加密"]
    SS2022 -->|"5. 经物理网卡 en0 (IP_BOUND_IF / IPV6_BOUND_IF)"| Remote["远端 Shadowsocks 2022 服务器 (IPv4 / IPv6)"]
```

关键机制：
- **防 DNS 污染**：系统 DNS 临时指向 `198.18.0.1:53`（同时拦截直发 `8.8.8.8:53` 的 UDP 包），代理域名直接分配 `198.18.0.0/15` Fake-IP，并对 `AAAA` 与 `TYPE65 (HTTPS/SVCB)` 返回空 `NOERROR` 防止真实 IP 泄漏。
- **还原真实域名**：`utun` 收到发往 `198.18.x.y:443` 的 TCP/UDP 包后，O(1) 反查出原始域名并以 `ATYP=0x03` 封装进 Shadowsocks 2022 加密流，由远端服务器解析连接。
- **零路由环路**：所有发往远端 Shadowsocks 服务器（IPv4/IPv6）的出站 socket 均通过 `IP_BOUND_IF` / `IPV6_BOUND_IF` 直接绑定物理出口网卡（如 `en0`），并额外添加远端服务器主机直连路由。

---

## 5. 操作命令

```bash
# 1. 若此前运行过非 sudo 实例，先停止以释放 7890 / 1080 端口
./bin/ss2022 stop

# 2. 启动 --tun 透明代理 + 系统代理（请将 config.json 替换为你的实际配置，如 la.json / la6.json）
sudo ./bin/ss2022 start -c config.json --tun --system-proxy --state-dir "$HOME/.ss2022"

# 3. 确认 TUN 网卡已激活且代理连通性正常
./bin/ss2022 status
./bin/ss2022 test

# 4. 重启一次 Gemini.app，清除旧 DNS 缓存使其命中 198.18.x.y Fake-IP
./bin/ss2022 launch Gemini --restart

# 5. 使用完毕后停止并自动恢复 macOS 路由表、DNS 与系统代理设置
sudo ./bin/ss2022 stop --state-dir "$HOME/.ss2022"
```
