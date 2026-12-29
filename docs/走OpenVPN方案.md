# 走 OpenVPN 方案（Windows 技术路线设计）

> 状态：已落地实现（v1，2026-12-25；核心 PoC 见第 8.1 节，落地实现与差异见第 12 节）
> 范围：研究 Windows 上让「六度进程代理人」直接读取 `.ovpn` 文件建立通道，并像现有 `socks5` / `http` / `https` 三种代理一样按规则分配给指定进程使用；**不含 UI 设计**，本阶段不改程序代码。
> 参考：`E:\Trae\openvpn`（Linux 多 VPN + SOCKS5 实现）
> 日期：2026-12-25

## 1. 结论

**可行。推荐采用「每个 `.ovpn` 一个 `openvpn.exe` 子进程 + 专属虚拟网卡 + procproxy 进程内按 socket 绑定接口直连」的路线。**

- **复用 OpenVPN 官方实现，能力完整**：证书、私钥、`tls-crypt`、认证、cipher 协商、断线重连全部交给 `openvpn.exe`；procproxy 只负责拉起/监管隧道，并在规则命中时把上游连接强制从指定隧道发出。
- **必须有虚拟网卡，但不需要新开发/新安装驱动**：OpenVPN 数据面必须经过 TUN/TAP 虚拟网卡。本机已安装 OpenVPN 2.5.0，TAP-Windows6 与 Wintun 的驱动/适配器均已就绪，可以直接复用 **TAP-Windows6**。
- **完全不用虚拟网卡/驱动：没有低风险路线**：
  - 复用 OpenVPN 实现 → 必然使用它的虚拟网卡驱动；
  - 在 procproxy 内纯 Rust 实现 → 等于重写 OpenVPN 协议（TLS 控制通道、`tls-crypt`、多 cipher 协商、PUSH、重协商、数据通道加解密）+ 用户态 TCP/IP 协议栈，工程量和兼容风险不可接受；
  - 把 Linux netns 方案放进 WSL2/虚拟机 → 仍然存在虚拟网卡，且引入 WSL2/VM 重依赖，与当前单 exe 轻量形态冲突。
- **不能用全局路由劫持方案**：Windows 没有 network namespace，多个 full-tunnel OpenVPN 同时改默认路由（`redirect-gateway`）会互相冲突并劫持整机流量；服务端推送的 `dhcp-option`、`block-outside-dns` 在 Windows 上会改动全局 DNS/防火墙。因此必须屏蔽这些推送选项，改用 **按 socket 强制出接口**：`bind(隧道适配器 IP)` + `IP_UNICAST_IF`（IPv4）/ `IPV6_UNICAST_IF`（IPv6）。**PoC 已确认**：Windows 路由查找仍要求隧道网卡上存在覆盖目标的 route，因此每个隧道还需添加一条**高跃点数回退默认路由**（如 `0.0.0.0/0` 走隧道网关、metric 9999），普通流量仍走物理默认路由不受影响，停止隧道时删除该路由。
- **核心方法已完成 PoC 验证（2026-12-25，详见第 8.1 节）**：`6dgs.ovpn` 成功建隧道（10.8.0.2/24）；`bind(隧道 IP) + IP_UNICAST_IF` 的 TCP/UDP 均经隧道出口 `82.29.131.188`，直连出口保持 `111.57.145.210`；并经 WinDivert + 规则 + `IP检查.exe` 端到端验证通过（GUI 显示 `82.29.131.188`）。
- **仍需后续验证**：多隧道并发（需预创建多个 TAP 适配器）、Wintun、IPv6、长稳/重连等（见第 8.1 节剩余项）。

## 2. 目标、范围与约束

### 2.1 目标

- 新增第 4 种代理协议 `ovpn`：在 `config.json` 中登记一个 `.ovpn` 后得到与现有代理同级的命名代理，可被规则（`exe` / `name` / `dir`）、临时 PID 绑定、子进程继承引用。
- 命中规则的进程 TCP/UDP 流量经对应 OpenVPN 隧道出口；未命中进程与系统其余流量完全不受影响。
- 保持现有代理行为不变：失败 fail-closed 不回退直连、500ms 热加载、原子写、被规则引用的代理不可删除、日志与连接表可用。
- 不改变 WinDivert 主数据面架构；不做 UI。

### 2.2 非目标（本轮）

- UI：`.ovpn` 添加/导入、隧道状态展示、错误提示等界面设计（延后，届时遵循项目 UI 技能规范）。
- DNS 防泄漏、按域名分流（现有透明拦截只拿到已解析 IP，与现有 3 种代理一致）。
- OpenVPN 服务端、非 Windows 平台。

### 2.3 约束与事实

- 目标环境：Windows 10 x64（本机 10.0.19045），procproxy 以管理员权限运行，WinDivert 2.2.2。
- `openvpn.exe` 是外部依赖：本机 `C:\Program Files\OpenVPN\bin\openvpn.exe`（OpenVPN 2.5.0，GPLv2）。首版只调用本机已安装程序，不随包捆绑。
- 不得把 `.ovpn` 内的证书/私钥、代理/VPN 认证凭据写入日志或文档。

## 3. Linux 参考实现拆解与 Windows 映射

### 3.1 Linux 项目做法（`E:\Trae\openvpn`）

- `vpn-proxy-manager.sh` 扫描 `ovpn/<数字>.ovpn`，为每个通道创建独立 network namespace（`vpn1`、`vpn2`…）与 veth（`10.<n>.0.0/24`）。
- 在 netns 内运行 `openvpn --config N.ovpn` 建立 `tun`，再在 netns 内运行 `python-socks5-server.py --port <端口>`；宿主机用 iptables `nat PREROUTING/OUTPUT` 把 `127.0.0.1:端口` DNAT 进 netns 内的 SOCKS5。
- `vpn-proxy-user.conf` 提供全局/通道级认证与端口配置；`generate_proxy_info_file` 输出 `EXTERNAL_IP:port[:user:pass]`。
- 本质：**netns 提供网络隔离 + 隧道内 SOCKS5 提供入口 + iptables 暴露端口**。

### 3.2 映射到 Windows

| Linux 机制 | Windows 对应 | 说明 |
|---|---|---|
| 每隧道独立 netns | 无直接对应 | 用「每隧道独立虚拟网卡 + 每 socket 绑定接口」替代隔离 |
| veth、iptables | 不需要 | 不复制 Linux 的 veth/iptables/DNAT；Windows 侧仅可能为每隧道添加一条高跃点回退默认路由（不改全局 DNS，普通流量仍走物理默认路由，停止时删除） |
| netns 内 `openvpn` 进程 | 每隧道独立 `openvpn.exe` 子进程 | 复用官方 OpenVPN；驱动用 TAP-Windows6（PoC 再评估 Wintun） |
| netns 内 SOCKS5 服务 | **不需要**（推荐进程内直接拨号） | relay 本来就在 procproxy 进程内，绑定隧道 IP/接口后直接连目标，省一层本地转发与端口 |
| 宿主 iptables DNAT | 不需要 | 规则命中后由现有 relay 直接选择 ovpn 上游 |
| netns 内的 DNS/路由 | **必须屏蔽 OpenVPN 推送的全局路由/DNS 选项** | Windows 无 netns，推送选项会影响整机 |
| 自动扫描数字 `.ovpn` + 全局/通道认证 | `config.json` 登记为 `protocol:"ovpn"` 代理；`username/password` 承载 `auth-user-pass` | 命名、规则引用、改名同步全部沿用现有代理逻辑 |

## 4. Windows 平台限制与环境实测

### 4.1 平台限制

- Windows 没有 network namespace：路由表、DNS、防火墙全机共享；多个 OpenVPN 同时 `redirect-gateway` 会互相覆盖默认路由，并让未授权程序也走 VPN。
- Windows 支持按 socket 指定出接口：`setsockopt(IPPROTO_IP, IP_UNICAST_IF, &ifIndex)`（IPv4，ifIndex 为网络字节序）、`IPV6_UNICAST_IF`（IPv6），配合 `bind()` 到该适配器上的本地 IP，可让单条 TCP/UDP 连接强制从指定适配器发出。
- **PoC 发现（重要）**：只设置 `bind` + `IP_UNICAST_IF` 而隧道网卡上没有任何覆盖目标的 route 时，connect/sendto 报 `WSAENETUNREACH (10051)`；必须先为隧道适配器添加一条高跃点回退默认路由（`0.0.0.0/0` 经隧道网关，metric 远高于物理默认路由）。普通流量仍选物理默认路由，不受影响。
- 进程识别仍由现有 WinDivert FLOW 层完成；命中后 TCP/UDP 交给本地 relay，由 relay 创建绑定隧道的上游连接。

### 4.2 本机实测（2026-12-25，仅查询，未改配置与网络）

- `openvpn.exe --version`：**OpenVPN 2.5.0 x86_64-w64-mingw32**。
- `openvpn.exe --help` 已确认支持：
  - `--windows-driver tap-windows6（默认） | wintun`
  - `--dev-node <node>`、`--show-adapters`
  - `--management ...`、`--management-query-passwords`、`--pull-filter accept|ignore|reject <text>`
  - `--route-nopull`（忽略服务端推送的 routes 与 dhcp options）、`--block-outside-dns`
  - `--data-ciphers`、`--auth-nocache`、`--mssfix`、`--tun-mtu` 等
- `tapctl.exe` 支持 `create --name <name> --hwid root\tap0901|wintun`、`list`、`delete`；帮助明确说明 `--name` 的值可直接作为 OpenVPN 的 `--dev-node` 参数。
- `openvpn.exe --show-adapters` 当前列出：
  - `本地连接` `{D6678B63-…}` **tap-windows6**（Get-NetAdapter 显示为 TAP-Windows Adapter V9，ifIndex 15，Disconnected）
  - `OpenVPN Wintun` `{945ECFEE-…}` **wintun**（ifIndex 11，Disconnected）
- `sc query tap0901`、`sc query Wintun` 均 `RUNNING`；物理网卡 ifIndex 为 18（以太网）和 17（以太网 2）。
- `C:\Program Files\OpenVPN\bin` 与 `C:\Windows\System32` 下均**无 `wintun.dll`**；OpenVPN 2.5.0 若显式使用 `--windows-driver wintun` 需补齐/确认 dll，因此**首版用 tap-windows6**，Wintun 留到 PoC 评估。
- 现有 tap-windows6 适配器别名是中文「本地连接」：`--dev-node` 优先使用自建英文名（`tapctl create --name procproxy-xxx --hwid root\tap0901`）或 GUID，避免本地化名称问题。
- 现有 `1.ovpn` / `2.ovpn` 可作为兼容性测试样本（内嵌 `<ca>/<cert>/<key>/<tls-crypt>`，`client` / `dev tun` / `proto udp` / `cipher AES-256-CBC`；Linux 日志显示服务端实际协商 `AES-256-GCM`）。Windows OpenVPN 2.5 需在 PoC 验证 cipher 协商与认证方式兼容（必要时追加 `--data-ciphers-fallback AES-256-CBC` 等）。
- **注意**：`.ovpn` 中的 `block-outside-dns` 在 Linux 只被 `ignore-unknown-option` 忽略；在 Windows 上会被识别并**全局阻断非隧道网卡的 DNS**，必须剥离/忽略。

## 5. 推荐架构（方案 A）：每隧道 OpenVPN 子进程 + 进程内绑定接口直连

### 5.1 总览

```text
被代理进程 (PID)
  │  出向 TCP/UDP（原目标 IP:port）
  ▼
WinDivert H_out ── FLOW 取 PID ── 规则命中代理 'vpn1' (protocol=ovpn)
  │  TCP: 目的端口改写 + 入向注入本地 relay
  │  UDP: 取 payload 交给 UdpManager
  ▼
procproxy 本地中转 (relay)
  │  查 TunnelManager['vpn1'] → { if_index, local_v4, local_v6, ready }
  │  创建上游 socket：bind(local_v4:0) + IP_UNICAST_IF(if_index)
  ▼
Windows TCP/IP 栈 → 专属虚拟网卡（TAP-Windows6，如 procproxy-vpn1）
  ▼
openvpn.exe 子进程（每隧道一个，独立适配器，--route-nopull 无全局副作用）
  ▼
VPN 服务器 → 目标（TCP/UDP 均可；IPv6 视服务端分配）
```

要点：

- 每个 `protocol:"ovpn"` 代理对应一个 `openvpn.exe` 子进程 + 一个专属虚拟网卡。
- relay 在创建上游连接时绑定该隧道接口即可，**不需要每隧道 SOCKS5 辅助进程**（Linux 需要是因为 netns 隔离只能靠本地端口暴露）。
- 返回包经虚拟网卡回到 Windows 协议栈，进入 relay 上游 socket，再沿现有 TCP 中转/UDP 回注路径返回给原进程。
- 系统其他流量、未命中规则的进程完全不受影响。

### 5.2 配置模型扩展（`config.json`）

`ProxyConfig` 最小扩展（旧配置向后兼容）：

```rust
pub struct ProxyConfig {
    pub name: String,
    pub protocol: String,            // 新增合法值 "ovpn"（"openvpn" 归一化为 "ovpn"）
    #[serde(default)]
    pub host: String,                // ovpn 类型可为空
    #[serde(default)]
    pub port: u16,                   // ovpn 类型可为 0
    #[serde(default)]
    pub username: String,            // ovpn：auth-user-pass 用户名（可选）
    #[serde(default)]
    pub password: String,            // ovpn：auth-user-pass 密码（可选）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ovpn_file: Option<String>,   // .ovpn 绝对路径（protocol=ovpn 必填）
}
```

示例：

```json
{
  "name": "vpn1",
  "protocol": "ovpn",
  "host": "",
  "port": 0,
  "ovpn_file": "D:\\vpn\\1.ovpn",
  "username": "",
  "password": ""
}
```

- 校验：`normalize_protocol` 增加 `ovpn`/`openvpn`；`validate()` 对 ovpn 要求 `ovpn_file` 为非空绝对路径（文件存在性在添加/隧道启动时检查并报错，避免文件临时不可用导致整个配置无法加载）；ovpn 不要求 host/port；现有三种协议规则不变。
- 规则、临时绑定、改名同步、删除引用保护全部复用现有逻辑（只按代理名引用，无特殊处理）。
- `parse_proxy_line` / `import_proxy_file`（txt 批量导入）不处理 ovpn；`.ovpn` 作为单文件独立添加（后续 CLI/UI 入口）。
- `ProxyView`（`status` 输出）后续可增加 `ovpn_file`、`tunnel_state`、`tunnel_detail`；本轮只预留设计。
- OpenVPN 路径探测：`C:\Program Files\OpenVPN\bin\openvpn.exe`、`C:\Program Files (x86)\...`、`PATH`，后续可加配置覆盖；找不到时 ovpn 代理启动/测试报明确错误。

### 5.3 隧道进程管理（新增 `src-tauri/src/ovpn.rs`）

设计级结构：

```text
TunnelManager（EngineService 持有，进程内单实例）
  ├─ tunnels: Mutex<HashMap<代理名, Arc<Tunnel>>>
  ├─ bypass_pids: Arc<Mutex<HashSet<u32>>>   供数据面放行 openvpn.exe 子进程
  └─ Job Object（KILL_ON_JOB_CLOSE）          崩溃/强退时自动结束子进程

Tunnel
  ├─ config: ProxyConfig
  ├─ state: watch::Receiver<TunnelState>     // Starting | Ready(TunnelInfo) | Down | Error
  ├─ child: openvpn.exe 子进程
  ├─ mgmt_task: 管理接口客户端任务（读事件、回密码、发停止信号）
  └─ TunnelInfo { if_index, adapter_name, local_v4, local_v6 }
```

职责：

- **启动**：引擎启动时为配置中的 ovpn 代理异步启动（不阻塞 `start_engine`；命中连接时等待就绪）；生成 ASCII 运行目录（如 `%ProgramData%\procproxy\run\ovpn-<hash>\`，ACL 仅管理员/系统），写脱敏配置副本，拉起 `openvpn.exe`，连接管理接口。
- **监管**：读取管理接口状态；收到 `CONNECTED,SUCCESS` 后取隧道本地 IP，枚举适配器得到 `ifIndex` 与 IPv4/IPv6 地址，发布 `Ready(TunnelInfo)`；断线发布 `Down`（拒绝新连接，OpenVPN 自带 `ping-restart` 重连）；子进程异常退出按退避重启（如 2s/5s/10s 上限）。
- **管理接口认证响应**：管理任务需常驻，收到 `>PASSWORD:Need 'Auth'`（含重协商时的重复请求）时从内存重发 `username`/`password`，不写明文认证文件；管理端口只监听 `127.0.0.1` 随机端口并使用随机密码文件（ACL 限制）。
- **停止**：引擎停止、代理删除/修改/改名、应用退出时通过管理接口发 `signal SIGTERM`，超时强杀；删除运行目录临时文件（含证书副本）；适配器可保留复用，代理删除时按需用 `tapctl delete` 清理自建适配器。
- **重载**：`commit_config` / 500ms watcher / `reload_from_disk` 调用 `tunnels.sync(&cfg)`：对比（名称、`ovpn_file`、用户名、密码哈希）——新增启动、删除停止、变更重启。
- **旁路 PID**：`openvpn.exe` 子进程 PID 注册进 `bypass_pids`，数据面在规则判定前放行（与 `own_pid` 同处理），防止用户的 `exe`/`name`/`dir` 规则误命中 OpenVPN 造成「隧道套隧道」回环。

### 5.4 OpenVPN 启动参数与隔离全局副作用

不直接用原始 `.ovpn` 启动，而是**脱敏副本 + 受控命令行**：

1. **脱敏副本**（原文件不动；副本放 ASCII 运行目录）：
   - 使用 `--cd <原 .ovpn 所在目录>` 兼容相对路径引用的证书/密钥文件；若中文路径导致 OpenVPN 读取异常，PoC 验证后改为复制依赖文件到运行目录并改写路径。
   - 逐行解析并剥离（内嵌 `<ca>...</ca>` 等块保持原样）：
     - 路由/全局网络：`redirect-gateway*`、`redirect-private*`、`route `、`route-ipv6`、`route-metric`、`dhcp-option`
     - 全局 DNS/防火墙：`block-outside-dns`
     - 脚本类：`up`、`down`、`route-up`、`ipchange`、`learn-address`、`tls-verify`
     - 由我们接管的：`management*`、`windows-driver`、`dev-node`、`config`、`auth-user-pass`（按需由启动参数重新注入）
   - 保留：`client` / `dev tun` / `proto` / `remote` / `resolv-retry` / `nobind` / `persist-key` / `persist-tun` / `remote-cert-tls` / `auth` / `cipher` / `data-ciphers` / `tls-*` / `verb` 以及内嵌证书/密钥块。
2. **命令行**（示意）：
   ```text
   openvpn.exe
     --cd "<原 ovpn 所在目录>"
     --config "<运行目录>\client.ovpn"
     --windows-driver tap-windows6
     --dev-node "procproxy-vpn1"
     --route-nopull
     --pull-filter ignore "redirect-gateway"
     --pull-filter ignore "dhcp-option"
     --pull-filter ignore "block-outside-dns"
     --management 127.0.0.1 <随机端口> "<运行目录>\mgmt.pw"
     --management-query-passwords
     --auth-nocache
     --log "<运行目录>\openvpn.log" --verb 3
   ```
   - `--route-nopull`：忽略服务端 PUSH 的 route / dhcp-option / redirect-gateway，仅保留 `ifconfig` 等接口配置。
   - `--pull-filter ignore "redirect-gateway"`、`ignore "dhcp-option"`、`ignore "block-outside-dns"`：显式过滤服务端推送的全局路由/DNS/防火墙选项；PoC 实测可消除 OpenVPN 2.5 的 `option 'dhcp-option' cannot be used in this context ([PUSH-OPTIONS])` 告警并阻止 `block-outside-dns` 生效。
   - 若代理配置了 `username/password`：追加无文件参数的 `--auth-user-pass`，由管理接口应答认证；未配置认证且原 `.ovpn` 已自带带文件参数的 `auth-user-pass` 时保留原指令。
   - 兼容：如 2.5.0 与现有服务的 cipher 协商失败，按 PoC 结果追加 `--data-ciphers-fallback AES-256-CBC` / `--data-ciphers` 等。
   - 加密私钥（需要 passphrase）首版不支持，应明确报错提示；后续可扩展。
3. **路由与启动前后比对**：屏蔽服务端 `redirect-gateway` 后，TunnelManager 在隧道就绪时为该适配器添加高跃点回退默认路由（`New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceIndex <if> -NextHop <route-gateway> -RouteMetric 9999 -PolicyStore ActiveStore`；IPv6 若启用同理加 `::/0`）。验证：`route print` 不出现 `0.0.0.0/1`、`128.0.0.0/1`；仅新增一条高跃点 TAP 默认路由且普通流量出口不变（PoC 实测直连 IP 保持 `111.57.145.210`）；`Get-DnsClientServerAddress` 不变；无 `block-outside-dns` 防火墙规则；停止隧道时删除该路由。
4. **凭据安全**：管理密码、认证凭据不写日志；运行目录 ACL 收紧，停止时删除脱敏配置副本与 `mgmt.pw`；原始 `.ovpn` 保持用户路径不动。

### 5.5 适配器与隧道一一对应

- **推荐**：每个 ovpn 代理预创建专属 TAP 适配器：
  - `tapctl create --name procproxy-<ascii-id> --hwid root\tap0901`（幂等：已存在则复用）；
  - 启动时 `--dev-node procproxy-<ascii-id>`；
  - 优势：多隧道不争抢同一个 TAP 适配器（本机当前只有 1 个 TAP 适配器，必须预创建更多），适配器名 ↔ 代理名映射确定，`ifIndex` 可按名直接取得，不依赖启动时序。
- **备选**：省略 `--dev-node` 让 OpenVPN 自动选空闲适配器（需维护适配器池），连接后按管理接口返回的隧道 IP 枚举匹配；时序更脆弱。
- **Wintun（后续评估）**：`--windows-driver wintun` 可按实例创建适配器、无 DHCP 开销；本机 2.5.0 缺 `wintun.dll`，需补 dll 或升级 OpenVPN 后 PoC 验证。切换驱动只影响适配器创建/获取方式，上层 dialer 不变。
- **获取接口索引**：Windows API `GetAdaptersAddresses` 按适配器名匹配，读取 `IfIndex` 与 `FirstUnicastAddress`（IPv4/IPv6）；或 `ConvertInterfaceAliasToLuid` + `ConvertLengthToIfIndex`。

### 5.6 上游拨号（`upstream.rs` 的 ovpn 分支）

示意（伪代码）：

```text
// TCP
sock = TcpSocket::new_v4()
bind(local_v4:0)
setsockopt(IPPROTO_IP, IP_UNICAST_IF, htonl(if_index))   // 字节序按文档/PoC 确认；socket2 或 Winsock FFI
stream = sock.connect(target).await                      // 沿用现有超时 dur

// UDP（每流）
sock = UdpSocket 绑定 (local_v4:0) + 同上 IP_UNICAST_IF
sock.send_to(payload, orig_dst)                          // 直接发原始 UDP，无 SOCKS5 封装
```

- **前置条件（PoC 实测）**：隧道适配器必须已存在覆盖目标的 route（见 5.4 的高跃点回退默认路由），否则 `bind`/`IP_UNICAST_IF` 连接报 `WSAENETUNREACH (10051)`；`IP_UNICAST_IF` 必须传**网络字节序**（host 字节序会报无效地址）。`bind(隧道 IP)` + 回退路由本身即可走隧道，叠加 `IP_UNICAST_IF` 更利于多隧道时明确指定接口。
- 分派：`upstream::connect_through(proxy, target, dur, tunnels)`：
  - `ovpn` → 取同名隧道；未就绪则等待就绪信号（上限与现有超时接近或约 10s，可调）；就绪后按上法拨号；无隧道/未就绪/拨号失败均返回错误，**不回退直连**。
  - IPv6 目标：仅当隧道有 `local_v6` 时用 `IPV6_UNICAST_IF` + bind v6；否则明确报错 fail-closed（首版可只支持 IPv4）。
- `test_proxy(proxy)`：
  - 引擎运行中复用同名隧道；
  - 引擎未运行时临时拉起一条隧道（独立运行目录）→ 等待就绪 → 经隧道访问 `api.ipify.org` / `ifconfig.me`（复用 `read_response_ip`）→ 返回出口 IP/延迟 → 停止临时隧道。
- `relay.rs`：
  - TCP：`handle_tcp_conn` 通过 `RelayShared` 拿到 `TunnelManager` 传给 `connect_through`，双向拷贝逻辑不变。
  - UDP：`UdpManager` 增加 ovpn 上游类型（不再只认 SOCKS5）。`probe` 对 ovpn 按隧道就绪状态标记支持/原因；`handle_job` 对 ovpn 创建绑定隧道的 UDP socket，直接 `send_to(payload, orig_dst)`；`udp_recv_loop` 直接 `recv_from` 得到 payload（校验来源为 `orig_dst`），跳过 `encode_udp_packet` / `decode_udp_packet`，回注仍用 `build_udp_packet` + `inject_inbound_packet(if_index, sub_if_index)`；空闲 60s 回收沿用。隧道断开时清理该代理的 UDP 流（类似 `reset_state`）。
- `engine.rs` 的 `EngineStatus.proxies[].udp_detail` 需为 ovpn 单独处理，不能再按「非 socks5 即 HTTP 不支持 UDP」展示。

### 5.7 引擎与生命周期接入

- `EngineService` 增加 `tunnels: Arc<TunnelManager>`：
  - `start_engine()`：数据面就绪后异步启动 ovpn 隧道，不阻塞返回；隧道未就绪时命中连接等待或失败；隧道就绪时添加高跃点回退默认路由（见 5.4）。
  - `stop_engine()`：先停隧道（SIGTERM → 等待 → 强杀）并删除对应回退默认路由，再停 WinDivert 数据面；清空 `bypass_pids` 与运行目录。
  - 配置热加载/`commit_config`/`reload_from_disk`：调用 `tunnels.sync(&cfg)`；`remove_proxy` 先停隧道再删配置；改名/改 `.ovpn`/改认证重启对应隧道。
  - `Drop` 与进程退出：Job Object + 显式停止，保证无残留 `openvpn.exe`。
- 数据面 `dataplane/mod.rs`：在 `pid == ctx.own_pid` 放行处增加 `bypass_pids.contains(&pid)` 放行（只增不改原逻辑）；是否还需过滤隧道出站流量见 6.2。
- `commands.rs`：`test_proxy` 注入 `tunnels`；ovpn 代理添加/更新/删除做文件与隧道校验。
- `cli.rs`：`proxy add` 支持 `--protocol ovpn --ovpn-file <path>`（`host/port` 可省略，可选 `--username/--password`）。

### 5.8 失败语义与状态

- 隧道未就绪、启动失败、认证失败、进程退出、超时：`connect_through` 返回错误，连接表记录 `failed: ...`，日志写明原因，**不回退直连**；UDP 同样丢弃并记录。
- 隧道断开后 OpenVPN 自行重连：期间 `TunnelState=Down`，新连接失败；重连成功更新 IP/ifIndex 回到 `Ready`；服务端重新分配 IP/网关时同步更新回退默认路由（删旧加新）。
- 状态：`ProxyView` 预留 `tunnel_state` / `tunnel_detail`（如 `connected 10.x.x.x (tap: procproxy-vpn1, ifIndex 22)`、`error: ...`）；CLI/未来 UI 可用。
- 日志：`[OVPN]` 前缀记录启动/就绪/重连/停止/错误，不打印证书、私钥、密码；OpenVPN 自身日志写运行目录 `openvpn.log`，失败时摘取末尾若干行写入 procproxy 日志便于排错。

## 6. 关键取舍与边界

### 6.1 为什么不需要每隧道 SOCKS5 辅助（方案 B）

Linux 的 SOCKS5 服务必须放在 netns 内才能借 netns 路由出网；Windows 没有 netns，而 procproxy 的 relay 已经在进程内，直接创建绑定隧道的 socket 即可。方案 A 少一个常驻进程/监听端口和一次本地转发，UDP 也无需 UDP ASSOCIATE 封装，延迟与故障点更少。方案 B 依然要 `IP_UNICAST_IF`，没有规避核心难点。

### 6.2 WinDivert 叠加与自流量放行（高风险）

- relay 是所有上游连接的发起方（PID=procproxy）。现有数据面在规则前放行 `own_pid`，因此 relay 绑定隧道 IP + `IP_UNICAST_IF` 发出的包会走「WinDivert 捕获 → `handle.send(pkt)` 重注入」。
- **PoC 已验证（2026-12-25）**：headless procproxy（WinDivert 运行）下，`IP检查.exe` 命中 `name` 规则走本地 SOCKS5 桥（桥上游 socket 使用 `bind(10.8.0.2)` + `IP_UNICAST_IF(15)`）成功得到 `82.29.131.188`；桥进程发往公网目标的出向包经过数据面默认直连放行/重注入后仍从 TAP 适配器发出，`openvpn.exe` 外层 UDP 也正常，无回环。正式实现仍需把 `openvpn.exe` 子进程 PID 加入 `bypass_pids`。
- **原风险项（保留备选）**：若后续在多隧道/高负载下发现 WinDivert 重注入不保留接口选择，备选：
  1. 调整 WinDivert 过滤器，跳过源 IP 属于隧道适配器地址的包（隧道变化时重建句柄/过滤器）；
  2. 数据面在捕获回调中按源 IP/接口索引判断属于隧道流量则直接放行（仍走重注入，但避免规则/改写）。
  3. 不优先考虑 WFP 调用层等更重方案。
- `openvpn.exe` 子进程外层连接（到 VPN 服务器的 UDP/TCP）PID 不是 `own_pid`：默认无规则即直连放行；加入 `bypass_pids` 后在规则判定前放行，避免用户规则命中 OpenVPN 目录/进程时回环。若 VPN 服务器是私网地址，现有 `exempt_lan` 已先生效（同样经过重注入，需 PoC 确认不影响其从物理网卡发出）。

### 6.3 私网/内网访问（`exempt_lan`）

现有数据面在查 PID/规则**之前**先判断 `is_exempt_ip(dst_ip, exempt_lan)`：回环/链路本地/组播始终豁免；开启 `exempt_lan` 时私网/CGNAT/ULA 也豁免直连。因此：

- 命中 ovpn 规则的进程访问 VPN 服务端内网私网地址（如 `10.x`）时会被豁免直连，**不走隧道**；
- 这与现有 `socks5`/`http`/`https` 代理行为一致（避免把 LAN 流量误送代理）。

若后续需要「经 ovpn 访问服务端内网」，需单独设计（例如 ovpn 代理增加 `allow_private`/`route_private` 选项，或让规则命中优先于私网豁免且不影响正常 LAN 直连）；本轮与现有代理保持一致，作为扩展点记录。

### 6.4 DNS

目标进程在建立 TCP/UDP 连接前已用系统 DNS 解析域名，WinDivert/relay 只看到目标 IP；ovpn 隧道不接管系统 DNS，域名解析仍走本地网络（现有透明代理方式同样的限制）。若要防 DNS 泄漏或让域名解析走隧道，需另做 UDP 53 引流/DNS 转发，不在本轮。

### 6.5 MTU、性能与多实例

- 隧道 MTU 由 OpenVPN/服务端决定；样例中服务端推送 `ifconfig` 与 `topology subnet`。MTU/MSS 由 OpenVPN 与 TUN 适配器处理；PoC 用大文件/大包与 `curl`/`ping` 验证即可。
- `proto tcp` 的 `.ovpn` 存在 TCP-over-TCP 性能/队头阻塞特性（与 Linux 相同），属协议固有。
- 每隧道 1 个 `openvpn.exe` 进程 + 1 个虚拟适配器，资源线性增长；首版建议限制并发隧道数（如 ≤8/16，按实测调整）。多隧道共享物理带宽，OpenVPN 外层流量由旁路保证不重复进隧道。
- 重连若服务端重新分配 IP，需要更新 `TunnelInfo`；若适配器 IP 不变则无需重启子进程。

### 6.6 与现有三种代理能力对比

| 能力 | socks5 | http/https | ovpn（本方案） |
|---|---|---|---|
| TCP | 支持 | 支持（CONNECT） | 支持（隧道内直连） |
| UDP | 支持（UDP ASSOCIATE） | 不支持，阻断 | 支持（隧道内直连，已 PoC） |
| IPv4 | 支持 | 支持 | 支持（隧道分配 IPv4 时） |
| IPv6 | 支持（上游能力） | 支持（CONNECT 到 v6 目标） | 仅当服务端 push `ifconfig-ipv6`（首版可 fail-closed） |
| 认证 | 用户名密码 | Basic | 证书/密钥（内嵌或外置）+ 可选 `auth-user-pass`（复用 `username/password`） |
| 本机辅助进程 | 无 | 无 | 每隧道 1 个 `openvpn.exe` |
| 虚拟网卡/驱动 | 无 | 无 | OpenVPN 自带 TAP-Windows6 / Wintun（本机已装） |
| 规则/临时绑定/继承/热加载/fail-closed | 复用 | 复用 | 复用 |

## 7. 备选方案对比

| 方案 | 做法 | 虚拟网卡/驱动 | 评价 |
|---|---|---|---|
| **A（推荐，核心已 PoC）** | 每 `.ovpn` 一个 `openvpn.exe` + 专属 TAP/Wintun + procproxy 进程内 `bind(隧道IP)+IP_UNICAST_IF` 直连；每隧道加高跃点回退默认路由 | 复用 OpenVPN 自带驱动（本机已装，无需新开发驱动） | 屏蔽 redirect-gateway/DNS，仅新增高跃点回退路由（普通流量不受影响，已 PoC）；TCP/UDP 均支持；少一层转发；与现有 relay 集成自然；依赖本机安装 OpenVPN |
| B | 每隧道 `openvpn.exe` + 每隧道本地 SOCKS5 辅助（Rust 重写 Linux Python 脚本），复用现有 SOCKS5 上游 | 同上 | 仍需 socket 绑接口；多一个常驻进程/端口/转发，UDP 需 UDP ASSOCIATE；仅当 A 集成遇阻时考虑 |
| C | WSL2/轻量 Linux 虚拟机跑现有 netns 脚本，Windows 侧暴露本地 SOCKS5 端口 | 虚拟网卡/虚拟化平台 | 隔离最彻底、可复用现成脚本；但依赖 WSL2/VM、端口映射、资源占用大、部署复杂，与单 exe 轻量目标冲突 |
| D | procproxy 纯 Rust 实现 OpenVPN 协议 + 用户态 TCP/IP 栈（如 smoltcp），不装虚拟网卡 | 无（真正零驱动） | 理论可行但工程量极大，协议/加密/重协商/兼容/维护风险高，不推荐 |
| E | 用 OpenVPN 默认 `redirect-gateway` + 全局路由区分隧道 | 同上 | 多隧道默认路由冲突、劫持整机流量和 DNS，无法进程级分流；Windows 缺少 netns/按源策略路由，否决 |
| F | 用 WinDivert/WFP 按进程/接口强制隧道出站 | 同上 | 与现有数据面叠加复杂、内核风险高；仅在 A 的 `IP_UNICAST_IF` 失效时考虑 |

## 8. PoC 验证清单

### 8.1 已完成 PoC 结果（2026-12-25，Windows 10 19045 / OpenVPN 2.5.0 / `6dgs.ovpn`）

| 项目 | 结果 | 关键证据 |
|---|---|---|
| 驱动/隧道 | 通过（tap-windows6） | 使用现有 TAP 适配器「本地连接」ifIndex 15，OpenVPN 2.5.0 成功建立隧道并分配 `10.8.0.2/24`；`--route-nopull --pull-filter ignore redirect-gateway/dhcp-option/block-outside-dns` 屏蔽服务端推送的 `redirect-gateway`、DNS、`block-outside-dns`；服务端协商 `AES-256-GCM`（配置写 `AES-256-CBC`）无需额外 `--data-ciphers` 即连接成功 |
| 全局副作用 | 通过 | 启动隧道后 `route print`、DNS 与启动前一致（加测试回退路由前）；直连 `IP检查.exe` 出口保持 `111.57.145.210` |
| 核心 socket 绑定 | 通过（需回退路由） | 无覆盖目标的路由时 `bind(10.8.0.2)` / `IP_UNICAST_IF` 报 `WSAENETUNREACH(10051)`；添加 `0.0.0.0/0 via 10.8.0.1 if 15 metric 9999` 后：`bind + IP_UNICAST_IF(15, 网络字节序)` 访问 `myip.ipip.net` 出口 `82.29.131.188`；仅 `bind` 也经隧道出口 `82.29.131.188`；host 字节序报 `10049`；直连仍 `111.57.145.210` |
| 隧道 UDP | 通过 | 隧道绑定 UDP socket 向 `223.5.5.5:53`、`8.8.8.8:53`、`1.1.1.1:53` 发 DNS 查询均收到回复 |
| WinDivert 叠加 + 端到端 | 通过 | 临时目录 headless procproxy + 规则 `name IP检查.exe -> ovpn-test`（本地 SOCKS5 桥以 `bind(10.8.0.2)+IP_UNICAST_IF(15)` 出站）：`IP检查.exe --cli` 输出 `IP=82.29.131.188`；GUI 窗口显示 `82.29.131.188`；桥日志 `local=10.8.0.2`，procproxy 日志命中规则；无回环、未命中流量直连 |
| 尚未验证 | 待做 | 多隧道并发（需 `tapctl create` 预创建第二个 TAP 适配器）、Wintun（缺 `wintun.dll`）、IPv6、长时间稳定性/断线重连/路由清理、专属适配器命名、`--management` 完整流程与认证、加密私钥/`auth-user-pass`、`.ovpn` 中文路径 |

> 结论：方案 A 核心链路（OpenVPN 隧道 + 高跃点回退路由 + socket 绑定接口 + WinDivert/规则分流 + TCP/UDP）**已实测可行**；正式实现必须把「每隧道高跃点回退默认路由的添加/更新/删除」纳入 TunnelManager 生命周期。

### 8.2 完整 PoC 清单（供后续多隧道/健壮性验证）

> 使用系统临时 ASCII 目录与独立测试适配器；结束后清理适配器、路由、进程、临时文件，并确认系统路由/DNS 无变化。不得影响用户正在运行的 `procproxy.exe` 与其配置。

**P1 驱动与适配器**

- `tapctl create --name procproxy-test --hwid root\tap0901` 创建专属适配器，验证 OpenVPN 可用 `--dev-node procproxy-test`；确认 `tapctl delete` 清理；确认管理员权限满足。
- 实测 OpenVPN 2.5.0 缺 `wintun.dll` 时选择 `--windows-driver wintun` 的行为，决定是否只支持 tap-windows6。
- 判定：适配器可创建/复用/删除。

**P2 单隧道连接 + 无全局副作用**

- 用测试 `.ovpn` 的脱敏副本按 5.4 参数启动，管理接口状态到达 `CONNECTED,SUCCESS`，取得隧道 IP 与适配器。
- 对比启动前后 `route print`、`Get-DnsClientServerAddress`、防火墙规则；确认无 `0.0.0.0/1`、`128.0.0.0/1`、无 DNS/防火墙改动；普通直连出口不变。
- 若 2.5.0 与现有服务端（样例 `.ovpn`）协商失败，验证 `--data-ciphers`/`--data-ciphers-fallback`，或评估 OpenVPN 2.6；验证 `auth-user-pass` 由管理接口提供。
- 判定：隧道建立、系统网络配置无变化、未命中流量不受影响。

**P3 核心：socket 强制接口**

- 最小测试程序（Rust + socket2 或 Winsock FFI）：
  - TCP：`bind(隧道IP, 0)` + `setsockopt(IP_UNICAST_IF, htonl(ifIndex))`，请求 IP 测试接口；
  - UDP：同样绑定与设置，向 UDP 测试服务发包并收回包；
  - 对照组：仅 `bind(隧道IP, 0)`，不设 `IP_UNICAST_IF`；
  - 在双物理网卡（ifIndex 17/18）环境重复；如服务端分配 IPv6，验证 `IPV6_UNICAST_IF`。
- 判定：实验组 TCP/UDP 出口均为 VPN 出口，稳定可重复；对照组现象记录清楚。

**P4 多隧道并发**

- 同时启动两个不同 `.ovpn` 隧道（两个 TAP 适配器、两个 ifIndex）；两路并发请求测试端点，确认出口 IP 分别对应各自服务器、无串线；测试并发连接与断线重连。
- 判定：多隧道独立可用。

**P5 与 procproxy 数据面叠加（高风险）**

- 用 `run.bat` 的 debug 运行方式或临时副本做验证（不改/不覆盖用户现有 `procproxy.exe` 与 `config.json`）：引擎开启、规则将测试 exe 指向 ovpn 代理，`IP检查.exe --cli --out` 确认出口为隧道出口；未命中进程仍为直连出口。
- 重点验证：relay 的隧道出站包经 WinDivert `own_pid` 放行重注入后是否仍从指定 TAP 接口发出；`openvpn.exe` 外层连接是否被规则误劫持/回环；必要时按 6.2 增加过滤器/旁路。
- 判定：命中进程走隧道、无回环、其他进程不受影响。

**P6 故障与生命周期**

- 断线/认证失败/错误凭据/`.ovpn` 损坏/文件不存在：命中连接失败且不回退直连，日志明确；恢复后能重连。
- 停止引擎、退出 procproxy、强杀进程：无残留 `openvpn.exe`；Job Object 生效；运行目录证书副本/管理密码文件被清理；再次启动可恢复。
- `test_proxy`：引擎运行中复用隧道；引擎未运行时临时起隧道测试并清理。
- 判定：全部通过。

**P7 边界**

- `exempt_lan` 对私网目标的行为确认（是否需 `allow_private` 扩展）；IPv6 目标 fail-closed；大文件/大 UDP/MTU；`proto tcp` 的 `.ovpn`；中文路径的 `.ovpn`；需要 `auth-user-pass` 的 `.ovpn`；加密私钥（首版明确不支持/提示）。
- 判定：形成明确的「支持/不支持」矩阵并回填本文档。

## 9. 风险、依赖与合规

- **依赖 OpenVPN**：目标机器需安装 OpenVPN（本机已装 2.5.0，TAP-Windows6 / Wintun 驱动与适配器已存在）。未安装或驱动缺失时仅 ovpn 代理报错，不影响其他代理；后续可在 UI/CLI 提示安装。
- **GPLv2**：只调用用户已安装的 `openvpn.exe` 不涉及分发；若后续要捆绑 OpenVPN/驱动，需评估 GPL 合规（源码提供/声明）与驱动安装、签名。
- **版本差异**：OpenVPN 2.5/2.6、tap-windows6/wintun、服务端 cipher 兼容、`block-outside-dns` 行为差异需通过 PoC 固定参数。
- **安全**：`.ovpn` 可能含私钥与脚本指令；脱敏剥离脚本/路由/管理指令，运行目录 ACL 与清理必须落实，日志脱敏。
- **平台行为风险**：`IP_UNICAST_IF` 与回退路由已单隧道 PoC 通过；多隧道高跃点默认路由共存、WinDivert 重注入高负载、Windows/驱动版本差异仍需后续验证；若出现不可解问题按第 7 节降级 B/C。
- **性能**：多隧道进程/适配器开销、TCP-over-TCP 场景；首版限制隧道数并记录性能。

## 10. 分阶段实施建议

- **阶段 0（PoC，核心已完成）**：单隧道核心链路（驱动、`IP_UNICAST_IF`+回退路由、UDP、WinDivert 叠加、`IP检查.exe` 端到端）已验证（第 8.1 节）；正式编码前补做多隧道并发（预创建 TAP 适配器）、Wintun、IPv6、重连/清理等剩余项（第 8.2 节）。
- **阶段 1（后端最小可用）**：`config.rs` ovpn 扩展 + `ovpn.rs`（TunnelManager/脱敏/管理接口/适配器/dialer）+ `upstream.rs` TCP 分支 + `engine.rs` 启停与 Job 清理 + `test_proxy`；用 CLI/规则验证命中进程出口，不改 UI。
- **阶段 2（完整能力）**：UDP 上游、热加载/改名/删除同步、多隧道与重连、状态查询与日志、失败场景、私网访问选项（按需）、IPv6（按需）、清理与安全加固。
- **阶段 3（另立项，暂不做）**：UI 添加/导入 `.ovpn`、隧道状态与提示，严格遵循项目 UI 技能规范（`.trae/skills/...`、`.trae/rules/ui-beautify.md`）。

## 11. 涉及文件清单（实施时参考）

- 新增：`src-tauri/src/ovpn.rs`
- 修改：
  - `src-tauri/src/config.rs`：协议归一化、字段、校验
  - `src-tauri/src/upstream.rs`：ovpn 分派与 `test_proxy`
  - `src-tauri/src/relay.rs`：TCP 传 TunnelManager；UDP ovpn 上游直连 socket
  - `src-tauri/src/engine.rs`：TunnelManager 生命周期/热加载/状态/旁路 PID
  - `src-tauri/src/state.rs`：UDP 能力状态适配
  - `src-tauri/src/dataplane/mod.rs`：旁路 PID 放行（必要时过滤器）
  - `src-tauri/src/commands.rs`、`src-tauri/src/cli.rs`：添加/测试/状态
  - `src-tauri/Cargo.toml`：`socket2`（或直接 Winsock FFI 依赖）
- 不改（本轮）：前端 `src/App.svelte` / `src/app.css` / `src/lib/api.ts`；`实现方案.md` 待进入实现阶段再同步。

## 12. 落地实现与差异说明（v1，2026-12-25）

已按方案 A 集成进主程序（`src-tauri/src/ovpn.rs`、`upstream.rs`、`relay.rs`、`engine.rs`、`dataplane/mod.rs`、`commands.rs`、`cli.rs`、`config.rs`、`pathutil.rs` 与前端 `App.svelte`/`app.css`/`api.ts`）：

- **数据目录**：程序同级 `data/`（`config.json`、`ui-config.json`、`procproxy.log`）与 `data/ovpn/`；首次启动自动迁移根目录旧版配置/日志；运行时脱敏配置/日志在 `data/runtime/<adapter>/`，停止清理。
- **代理与文件**：`protocol:"ovpn"` + `ovpn_file`（仅文件名）；本地 `.ovpn` 复制到 `data/ovpn` 并按最小空闲序号自动命名 `ovpn-1.ovpn`…；编辑可更换覆盖；删除代理同步删除文件；启动时缺失托管文件则移除代理及引用规则、写日志并通过 `startup_notices` 提示。
- **隧道运行时（与设计的差异）**：
  - 每隧道通过 `tapctl create --name procproxy-<stem> --hwid root\tap0901` 幂等创建专属 TAP 适配器，不依赖默认适配器池；`--dev-node` 指定。
  - 就绪检测改为增量解析 `openvpn.log`（`PUSH_REPLY`、接口索引、`Initialization Sequence Completed`，遇 `With Errors` 判失败），**未使用管理接口**；`auth-user-pass` 使用 `data/runtime/<adapter>/auth.txt` 临时文件（停止删除），非管理接口密码查询。
  - 已按 PoC 修正：必须添加高跃点回退默认路由（`0.0.0.0/0` metric 9999）；WinDivert 过滤器必须排除 DHCP（UDP 67/68/546/547），否则新 TAP 适配器无法获得隧道 IP；启动前清理其他非 Up TAP 适配器同 IP 残留（Windows 重复本地 IP 会导致新适配器 DHCP 失败）；`openvpn.exe` PID 加入 `bypass_pids`。
  - 按需启动：首次规则命中/测试时启动，保持到引擎停止或代理修改/删除；`ensure_ready` 等待 16s；引擎未运行时测试用临时隧道测完即关。
- **UI**：代理页第 4 列改为「状态」（非 OVPN 显示 UDP 能力；OVPN 显示色点+未启动/连接中/已连接/失败）；地址列显示托管文件名；添加/编辑弹窗类型加 OVPN（文件选择/更换 + 可选用户名密码）；删除确认注明删除 `data/ovpn/<file>`；设置页新增 OpenVPN 路径（留空自动探测/选择/恢复自动）。
- **实测结论**：`6dgs.ovpn` 经 GUI 引擎按需隧道，`IP检查.exe` 出口 `82.29.131.188`（首次命中隧道启动约 9~10s，二次 ~1.4s）；停止引擎后进程/路由/适配器 IP/运行时目录清理干净；UI 添加/编辑/删除文件联动、缺失文件启动清理均通过。
- **已知限制**：OpenVPN 需本机已安装（默认 2.5.0 tap-windows6）；IPv6 目标仅当服务端分配 IPv6 地址时可用；多隧道若不同服务器分配相同隧道 IP（如都为 `10.8.0.2`）会因 Windows 重复 IP 受限（第二个隧道会失败并 fail-closed）；不捆绑 OpenVPN；免费/许可仍遵循 GPLv2 只调用已安装程序。
