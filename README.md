# 六度进程代理人（procproxy）

Windows 进程级强制代理工具：按进程规则将指定程序的网络流量透明重定向到命名代理，其余流量直连；支持 SOCKS5、HTTP/HTTPS 与 OpenVPN（`.ovpn`）代理，内置 DNS 污染修复与 SNI 域名还原。

## 功能特性

- **进程级规则**：按 exe 路径、所在目录、进程名、临时 PID 绑定命中进程，子进程沿父链继承；未命中直连，代理失败一律 fail-closed（不回退直连）。
- **多种上游协议**：
  - SOCKS5：TCP + UDP（UDP ASSOCIATE），支持用户名密码认证。
  - HTTP / HTTPS：HTTP CONNECT + Basic 认证，仅 TCP（UDP 阻断）。
  - OVPN：托管 `.ovpn` 文件，按需启动 `openvpn.exe` + tap-windows6 专属 TAP 适配器，流量经隧道直连。
- **DNS 与 SNI 处理**：命中进程的 53 端口查询经对应代理以 DNS-over-TCP 解析；HTTPS 443 连接预读 TLS ClientHello 提取 SNI，改用域名经代理连接，规避系统 DNS 污染。
- **界面与托盘**：Tauri 2 + Svelte 5 桌面界面（概览、进程、规则、代理、日志、设置），托盘菜单可启停引擎，支持 `--tray` 开机自启静默运行。
- **单 exe 三种形态**：无参数 / `--tray` 为 GUI + 托盘 + 内嵌引擎；带子命令为 CLI；`run` 为无界面 headless 引擎。单实例通过命名管道控制。

## 目录结构

```
.
├─ app/                 前端与 Rust 源码
│  ├─ src/              Svelte 前端（App.svelte、app.css、lib/api.ts）
│  ├─ src-tauri/        Rust 后端（引擎、数据面、OVPN、DNS/SNI、CLI 等）
│  └─ windivert/        WinDivert 2.2.2 运行文件（WinDivert.dll / WinDivert64.sys）
├─ docs/                实现方案、OpenVPN 方案等文档
├─ release/             发布目录（构建产物，不入库）
├─ run.bat              源码编译（debug）并运行
├─ build.bat            发布编译并部署到 release/
├─ env.bat              构建环境自动探测（被 run.bat / build.bat 调用）
└─ AGENTS.md            开发/修改须知
```

## 运行与构建

> 仅支持 Windows x64，需要管理员权限（WinDivert 与 TAP 适配器）。

开发/测试运行：

```bat
run.bat
```

流程：`env.bat` 探测环境 → 构建前端 → 同步源码到 ASCII 构建副本 `%BUILD%`（默认优先沿用已有 `D:\pcp_build`，否则 `%PUBLIC%\pcp_build`）→ debug 编译 → 以 `release\procproxy-dev.exe` 运行（共享 `release\data`，退出后自动删除）。

发布编译：

```bat
build.bat
```

产物部署到 `release\`：`六度进程代理人.exe`、`WebView2Loader.dll`、`WinDivert.dll`、`WinDivert64.sys`，整体拷贝即可使用。

构建环境由 `env.bat` 自动探测，可用环境变量覆盖（详见 [AGENTS.md](AGENTS.md)）：

- Rust GNU 工具链 `stable-x86_64-pc-windows-gnu`：按 `PCP_TOOL_ROOT` → `RUSTUP_HOME` → `%USERPROFILE%\.rustup` → `PATH` 中的 `cargo` → 各盘 `\Rust\rustup\toolchains` 等顺序探测；缺失时提示 `rustup toolchain install stable-x86_64-pc-windows-gnu`
- 完整 MinGW-w64（需 `gcc.exe` + `windres.exe` + `cc1`）：按 `PCP_MINGW` → MSYS2/MinGW 常见目录 → `PATH` 中的 `windres/gcc` 探测；兼容 `D:\pcp_mingw\mingw64\bin`
- 构建/目标/工具缓存位于 `PCP_ROOT`（默认沿用已有 `D:\pcp_build`，否则 `%PUBLIC%`）下的 `pcp_build`、`pcp_target`、`pcp_tools`
- 前端需 Node.js（`npm run build`）
- OVPN 代理需本机安装 OpenVPN（含 tap-windows6 驱动），可在设置页探测/指定 `openvpn.exe`

## 数据与配置

程序同级 `data\` 目录（开发目录下为 `release\data\`）：

| 文件 | 说明 |
| --- | --- |
| `config.json` | 代理与规则配置（含代理凭据，**禁止提交**） |
| `ui-config.json` | 界面设置（OpenVPN 路径、自动启动等） |
| `procproxy.log` | 运行日志（自动滚动，`.1` 为备份） |
| `ovpn\` | 托管的 `.ovpn` 文件（自动命名为 `ovpn-1.ovpn` 等） |
| `runtime\` | 运行时隧道临时文件（停止即清理） |

首次启动自动创建 `data\` 目录并迁移旧版根目录配置。

## CLI 示例

```bat
release\六度进程代理人.exe status
release\六度进程代理人.exe proxy list
release\六度进程代理人.exe proxy add work --protocol socks5 --host <host> --port <port> --user <user> --pass <pass>
release\六度进程代理人.exe proxy add vpn1 --protocol ovpn --ovpn-file <path.ovpn>
release\六度进程代理人.exe proxy test work
release\六度进程代理人.exe rule add --exe "C:\path\to\app.exe" --proxy work
release\六度进程代理人.exe rule list
release\六度进程代理人.exe attach <pid> work
release\六度进程代理人.exe detach <pid>
release\六度进程代理人.exe run --verbose
release\六度进程代理人.exe version
```

## 文档

- [实现方案](docs/实现方案.md) — 当前架构与实现细节
- [走OpenVPN方案](docs/走OpenVPN方案.md) — OpenVPN 通道技术方案

## 安全提示

- `data\` 下的配置、`.ovpn` 文件与日志可能包含代理凭据或证书私钥，已在 `.gitignore` 中排除，请勿提交到仓库。
- 本工具会接管指定进程流量并修改路由/适配器，仅用于合规的网络代理与测试场景。
