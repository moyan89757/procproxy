# AGENTS.md — 六度进程代理人（procproxy）开发/修改须知

本文件记录在本项目中开发、测试、编译、交付时必须遵守的流程与关键事实。开始改动前先读本文件与 `docs\实现方案.md`。

## 1. 运行与编译（必须使用脚本）

- **测试 / 代码运行**：使用根目录 `d:\cursor\进程配代理\run.bat`（脚本内项目路径均为 `%~dp0` 相对路径）
  - 流程：`call env.bat` 探测环境 → 在 `app\` 执行 `npm run build` → 同步 `app\dist`、`app\windivert`、`app\src-tauri` 与 `app\package.json` 到 ASCII 构建副本 `%BUILD%`（默认优先沿用已有 `D:\pcp_build`，否则 `%PUBLIC%\pcp_build`）→ debug 编译 → 复制为 `release\procproxy-dev.exe` 运行（共享 `release\data` 与同目录 DLL，退出后自动删除）。
  - 支持传参（如 `run.bat status`），但 GUI 测试直接双击或后台启动 `run.bat` 即可（后台测试若需常驻请用 WMI/explorer 独立启动，避免工具结束子进程）。
- **编译发布**：使用根目录 `d:\cursor\进程配代理\build.bat`
  - 流程：在 `app\` 前端构建 → 同步 → release 编译（`--features custom-protocol`）→ 部署到 `release\`（`六度进程代理人.exe`、`WebView2Loader.dll`、`WinDivert.dll`、`WinDivert64.sys`），不修改 `release\data\`。目标二进制内部仍名为 `procproxy.exe`，`build.bat` 用 PowerShell 按 Base64 中文名复制（保持 bat 纯 ASCII）。
  - 仅在需要交付新 release exe 时运行；日常测试不要反复 release 编译。
- 所有 bat（`run.bat`/`build.bat`/`env.bat`）**只能包含 ASCII 字符**（禁止中文/Emoji，保持 CRLF）；如修改脚本，改完要实际跑一遍验证。
- 构建环境由 `env.bat` 统一自动探测（被 `run.bat`/`build.bat` `call`）：Rust GNU 工具链（`PCP_TOOL_ROOT` → `%RUSTUP_HOME%\toolchains` → `%USERPROFILE%\.rustup\toolchains` → `where cargo.exe` 反推 → 各盘 `\Rust\rustup\toolchains` 等；本机为 `E:\Rust\rustup\toolchains\stable-x86_64-pc-windows-gnu`）、完整 MinGW（`PCP_MINGW` → MSYS2/MinGW 常见路径 → `where windres/gcc`；本机为 `D:\pcp_mingw\mingw64\bin`；需 `windres+gcc+cc1`，排除 Rust `self-contained` 精简 gcc）、缓存根 `PCP_ROOT`（已有 `D:\pcp_build` 时用 `D:`，否则 `%PUBLIC%`）下的 `pcp_build`/`pcp_target`/`pcp_tools`；可用 `PCP_ROOT`/`PCP_TOOL_ROOT`/`PCP_MINGW`/`RUSTUP_HOME`/`CARGO_HOME` 覆盖，缺失时打印安装提示。链接器直接用 MinGW 的 `x86_64-w64-mingw32-gcc.exe`（或 `gcc.exe`）。`WebView2Loader.dll` 必须与 exe 同目录。
- 不要手工拼 cargo/环境变量绕过脚本（项目路径含中文，直接在项目目录 cargo 构建会失败）；如脚本失败再排查脚本。
- 脚本已自动处理：构建环境探测、在 `app\` 构建前端、dist 变化时 touch `app.rs` 以重新内嵌前端资源、robocopy 同步。

## 2. 每次修改后必须做的事

1. **同步更新 `d:\cursor\进程配代理\docs\实现方案.md`**：每次对程序进行功能/界面/结构/配置/构建方式更新后，都要把实现方案改到最新状态；保持**精简、让 AI 能看懂**即可，不要写过度细节或冗长历史。
2. **更新 `d:\cursor\进程配代理\docs\项目进度.md`**：记录本轮变更内容、验证结果与收尾情况（项目进度文件按任务持续追加）。
3. **按需更新 `AGENTS.md`**：工作流、脚本、约定变化时同步修改本文件。
4. **测试**：
   - 界面/功能改动后用 `run.bat` 源码运行验证（运行态配置/日志在 `release\data\`；必要时截图、鼠标交互、看 `config.json`/`ui-config.json` 验证）。
   - 用户规则：需要先测试再写代码的可测试；先写代码后可能需要测试的，用户未强调自动测试时不强制自动测试，完成时说明即可；但涉及 UI/关键交互的改动仍建议用 `run.bat` 冒烟。
   - 只做与需求相关的最小改动，不改无关模块；引擎/数据面改动需格外谨慎并验证直连/代理链路。
5. **收尾清理（必须）**：
   - 结束 `六度进程代理人.exe` / `procproxy.exe` / `procproxy-dev.exe`、测试用 `openvpn.exe`；如存在 `WinDivert` 服务执行 `sc stop WinDivert`；清理测试临时路由、TAP 适配器 IP 与测试创建的 `procproxy-ovpn-*` 适配器（`tapctl delete <name>`）。
   - 删除测试产物：`release\procproxy-dev.exe`、`release\data\ui-config.json`、`release\data\procproxy.log`、`release\data\runtime\`、`release\data\ovpn\` 下的测试 `.ovpn` 文件、测试截图/临时 txt/脚本（不要删 `.trae` 环境目录）。
   - 测试后恢复 `release\data\config.json` 为用户原配置（当前为 `work` + `6dgs` 代理、Chrome→work 规则、`exempt_lan: true`），不留测试规则与临时绑定。
   - 临时测试脚本/目录放系统临时目录（如 `D:\pcp_test_runtime`），不要留在项目根目录。

## 3. 项目关键事实（改动前必读）

- 项目名对外 **六度进程代理人**；crate/可执行文件名 `procproxy`；根目录 `d:\cursor\进程配代理`。
- **目录布局**：`app\`（前端 `src\`、Rust `src-tauri\`、`windivert\`、`node_modules\`、`dist\` 与前端/Rust 构建配置）、`docs\`（`实现方案.md`、`项目进度.md`、`走OpenVPN方案.md`、`vpn失败原因.md`）、`release\`（可拷贝运行目录：`六度进程代理人.exe`、`WebView2Loader.dll`、`WinDivert.dll`、`WinDivert64.sys`、`data\`）、根目录 `AGENTS.md`/`run.bat`/`build.bat`/`env.bat`、`.trae\`（工作区技能与规则环境，保留）；测试/验收脚本（原 `scripts\`、`IP检查.exe`、`代理.txt` 等）已清理。
- **程序图标**：EXE/窗口图标在 `app\src-tauri\icons\`（`icon.ico` 为 Windows 可执行文件图标，另 `icon.png`、`32x32.png`、`128x128.png`）；托盘图标 `tray_stopped.png`、`tray_running.png`（`tray.rs` 通过 `include_bytes!` 编译进 exe）；界面标题栏左上角品牌图标由 `App.svelte` 引入 `../src-tauri/icons/32x32.png`（Vite 资源导入，`app\src\vite-env.d.ts` 提供类型），16×16 显示。`app\src-tauri\build.rs` 已显式声明图标文件的 `cargo:rerun-if-changed`，替换图标后重新运行 `build.bat` 会重建 Windows 图标资源并更新 exe 图标与窗口/任务栏图标（窗口图标运行时读取 exe 内嵌图标资源）。
- **驱动被拦截提示**：`dataplane::start_dataplane` 将 WinDivertOpen 的 `1450`（杀毒拦截实测返回的资源不足）/`577`/`1275`/驱动文件缺失 `2/3` 归类为驱动被安全软件拦截或隔离，错误含 `DRIVER_BLOCKED_HINT`；`EngineService` 记录 `driver_blocked_error` 并随 `EngineStatus` 返回，前端弹出「驱动被安全软件拦截」提示框（按钮「知道了」调用 `ack_driver_blocked_error` 清除），提示解除杀毒软件对 `WinDivert64.sys` 的拦截/隔离并确认文件与程序同目录。
- 技术栈：Tauri 2 + Svelte 5（legacy 语法 `$:` / `on:click`，无 runes、无组件拆分，界面集中在 `app\src\App.svelte` + `app\src\app.css`，接口在 `app\src\lib\api.ts`）+ Vite 6 + TypeScript；Rust 1.100.1 GNU 工具链、WinDivert 2.2.2。
- 单 exe 三种形态：无参数/`--tray` 进 GUI+托盘+内嵌引擎（同进程，requireAdministrator）；子命令进 CLI；`run` 无 UI headless。单实例通过命名管道 `\\.\pipe\procproxy-ctrl`。
- 引擎默认停止；`ui-config.json` 的 `auto_start_engine` 开启后：手动打开弹 5 秒倒计时确认框（按钮 `启动(5)`，取消/Esc 不启动），`--tray` 登录自启则直接启动引擎不弹框。
- **所有前端弹出框禁止点击外部遮罩关闭**（仅按钮或 Esc）；所有说明类文案保持精简。
- 托盘右键菜单只有一个引擎启停项（停止显示「启动引擎」，运行显示「停止引擎」），由 `tray.rs` 的 `ENGINE_MENU_ITEM` + `refresh_tray` 动态改字。
- 代理协议：`socks5`（TCP+UDP，用户名密码认证；支持 `ATYP=3` 域名目标由代理解析）、`http`/`https`（HTTP CONNECT 隧道 + Basic 认证，仅 TCP；HTTPS 不对代理服务器做 TLS）、`ovpn`（OpenVPN 官方 `openvpn.exe` + tap-windows6 专属 TAP 适配器，TCP/UDP 隧道内直连）。HTTP/HTTPS 的 UDP 显示「不支持」并阻断不回退直连。
- **数据目录**：程序同级 `data\`（开发根目录下即 `release\data\`）存放 `config.json`、`ui-config.json`、`procproxy.log`；`data\ovpn\` 存放程序托管并自动命名的 `.ovpn`（`ovpn-1.ovpn`、`ovpn-2.ovpn`…）；首次启动 `pathutil::ensure_data_layout` 自动把旧版根目录配置/日志迁入 `data\`；运行时临时隧道文件在 `data\runtime\`（停止清理）。`release\` 当前携带 `data\config.json`（`work`+`6dgs`、Chrome→work 规则）与 `data\ovpn\ovpn-1.ovpn`，不带 `ui-config.json`/日志/runtime。
- **OVPN 生命周期**：`proxy add`/弹窗类型 OVPN 选择本地 `.ovpn` → 复制到 `data\ovpn\` 自动命名（原文件保留）；编辑可更换覆盖同一托管文件；删除代理（仍被规则引用时沿用拒绝）同时停止隧道并删除对应 `.ovpn`；启动时若发现某 ovpn 代理的托管文件缺失 → 移除该代理及所有引用规则、写日志并通过 `Bootstrap.startup_notices` 界面提示；`ovpn_file` 仅保存文件名（无路径分隔符/`..`）。
- **OVPN 运行时**：`ovpn.rs` 的 `TunnelManager` 按需启动（首次命中规则或测试触发；保持到引擎停止/代理变更；等待上限 16s；失败 fail-closed）。OpenVPN 路径取 `ui-config.json` 的 `openvpn_path`（设置页可配置，留空自动探测 Program Files/PATH）；`tapctl create --name procproxy-<file stem>` 幂等创建专属 TAP 适配器；脱敏 `.ovpn` 剥离路由/DNS/脚本/管理指令，启动参数 `--route-nopull --pull-filter ignore redirect-gateway/dhcp-option/block-outside-dns --windows-driver tap-windows6 --dev-node <adapter>`；就绪后加高跃点回退默认路由 `0.0.0.0/0` metric 9999，停止/失败时删除；拨号 `bind(隧道IP)+setsockopt(IP_UNICAST_IF，网络字节序)`。**重要坑**：WinDivert 过滤器必须排除 DHCP（UDP 67/68/546/547）否则新 TAP 适配器无法获取 IP；启动前需清理其他非 Up TAP 适配器上的同 IP 残留避免重复 IP 冲突；`openvpn.exe` 子进程 PID 通过 `bypass_pids` 在规则判定前放行；调 PowerShell 使用系统绝对路径（`run.bat` 的受限 PATH 找不到 `powershell.exe`）。
- 代理导入/解析：`config.rs` 的 `parse_proxy_line` / `parse_proxy_text` 兼容市面常见单行格式；导入前选类型 HTTP/HTTPS/SOCKS5，行内协议前缀优先；名称「前缀-序号」，同名且 host+port 相同覆盖，同名异地址追加 `-2`、`-3`… 后缀；添加/编辑代理共用同一弹窗（仅标题不同），新增调 `add_proxy`、编辑调 `update_proxy`（支持改名并同步规则/临时绑定）；OVPN 弹窗隐藏快速解析/主机端口，改为 `.ovpn` 文件选择/更换与可选用户名密码（`ProxyInput.ovpn_source` 需 serde 兼容 `ovpnSource`）。
- 规则判定：临时 PID 绑定 > 精确 exe > 进程名 > 目录（最长前缀）> 父链继承 > 直连；删被引用代理会被拒绝；配置修改热生效（500ms 轮询 + 原子写）。
- 数据面：WinDivert 单出向句柄 `H_out` + FLOW PID；TCP 目的端口改本地中转端口 + swap IP 入向注入（监听 `0.0.0.0:p4` / `[::]:p6`）；UDP 仅 SOCKS5（SOCKS5 UDP ASSOCIATE，回包注入须带接口索引；OVPN 为隧道内每流 UDP socket）；代理/认证失败 fail-closed；`exempt_lan` 默认开启。
- **DNS 污染与域名解析（关键）**：`dns.rs`/`sni.rs`/`relay.rs`/`upstream.rs` 实现两层修复：① 命中进程的 53 端口（UDP/TCP，非环回目标，含内网 DNS 如 `192.168.3.1:53`，不被 `exempt_lan` 放行）由 `relay` 转 `dns::resolve_via_proxy`，经对应代理以 DNS-over-TCP 查询公共 DNS `8.8.8.8/1.1.1.1/9.9.9.9:53` 后注入响应（失败不回退直连，日志 `[DNS] 经代理 '...' 解析 <域名> <类型>`）；② HTTPS 443 连接先预读 TLS ClientHello 解析 SNI（`sni::parse_client_hello_sni`，最多 16KB/1.5s），改用 `TargetAddr::Domain` 经代理连接（SOCKS5 `ATYP=3`、HTTP CONNECT 域名；OVPN 用 `dns::resolve_domain_ovpn` 在隧道内 TCP 53 解析 A 记录），首包转发给上游，无 SNI 时回退原 IP；日志 `[TCP] SNI 域名：... 原目标=<IP> → <域名>:443`。注意 Windows 上 Chrome 的 DNS 常由系统 Dnscache（svchost）代发、包 PID 不属于 Chrome，因此 SNI 是 Chrome 场景的主路径。OVPN 调 PowerShell 使用 `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` 绝对路径（受限 PATH 下必需）。
- **概览/日志/监控与规则选择器**：日志默认收缩、按时间正序（最新在下）；连接默认开始时间正序（最新在下）；两者默认底部跟随滚动，仅用户输入（wheel/pointerdown/键盘）期间更新跟随状态，手动滚离后停止、滚回底部恢复（DOM 增删/500 条截断/自动滚动不得误判）。日志「停止/启用」默认启用（停止后 `Logger` 不写文件/内存/控制台）；「清空」同时清空内存并截断当前 `data\procproxy.log`（保留 `.1`）。活跃连接标题行「监控/停止」默认停止且引擎停止时禁用（`ConnTable.enabled=false` 不记录并清空；开启后展示全部记录）；引擎启动/停止恢复默认（日志启用、监控停止）。进程底层过滤系统进程：排除 Session 0 与核心系统进程名（`csrc` 等见 `engine.rs::is_core_system_process`），进程页与进程选择弹窗共用；进程页加规则弹窗只读显示 exe/所在目录/进程名；规则页进程名输入框有「选择」打开进程选择弹窗（图标/进程名/PID/选择，搜索/排序/后端分页滚动加载）；设置页 OpenVPN 无输入框，按钮「探测」（自动探测并保存 `ui-config.json` 的 `openvpn_path`）与「选择」（手动指定保存）。新增命令 `set_logs_enabled`、`set_monitor_enabled`、`probe_openvpn_path`、`ack_driver_blocked_error`，`EngineStatus` 含 `logs_enabled`/`monitor_enabled`/`driver_blocked_error`。
- 概览连接表「程序 / PID」显示进程名（悬浮 title 显示完整 exe 路径）；进程表路径列表头为「路径」；进程页虚拟滚动参数 `PROC_ROW_H=32`、`PROC_PAGE=60`，按需分页、无自动轮询、图标常驻不闪烁。
- 代理页第 4 列表头为「状态」：SOCKS5/HTTP 显示 UDP 能力标签；OVPN 行地址列显示托管文件名（悬浮完整路径）、认证列「证书 / 证书+账密」、状态列色点+「未启动/连接中/已连接/失败」（悬浮 `tunnel_detail`）；设置页新增「OpenVPN」分组（路径输入/选择/自动，说明显示当前生效路径）；删除 OVPN 确认文案注明同时删除 `data/ovpn/<file>`。
- Tauri 权限在 `src-tauri/capabilities/default.json`：需保留 `core:window:allow-start-dragging`、`core:window:allow-start-resize-dragging`（缺了标题栏无法拖动/缩放）。
- UI 设计任务必须遵循项目内技能与规则：`.trae/skills/design-taste-frontend/`（taste-skill）、`.trae/skills/impeccable/`、`.trae/rules/ui-beautify.md`：
  - 专业网络控制台（Operate）风格、深/浅双主题；**4px 圆角 + 1px 硬边分隔**；无渐变、无发光、无毛玻璃、无彩色胶囊徽章；
  - 统一自绘线性 SVG 图标（禁止 Unicode 符号当图标）；禁止左侧激活竖条、hero 大数字统计卡模板；
  - 默认 780×540、最小 720×480 不裁切（表格用 `.tbl.fixed` 固定列宽）；紧凑密度；文案精简。
- 验收基线（原测试工具已清理）：直连 IP `111.57.145.210`，`work` 代理出口 `82.29.131.188`；`6dgs`（`data\ovpn\ovpn-1.ovpn`）隧道出口 `82.29.131.188`，隧道 IP `10.8.0.2`，适配器 `procproxy-ovpn-1`。
- 构建产物/运行文件不要放回根目录：release 部署仅在 `release\`；源码与前端构建配置在 `app\`；文档在 `docs\`（除本文件外）。
- 禁止提交/外泄代理凭据；回复用户使用中文。

## 4. 常用验证命令（示例）

```bat
run.bat                                  rem 以源码方式编译（app）并启动界面（运行 release\data）
run.bat status                           rem 用 debug 二进制调用 CLI（避免占用 GUI 端口）
build.bat                                rem 发布编译，产物部署到 release\
release\六度进程代理人.exe version      rem 检查发布产物版本
```

（注：运行 GUI 时另开命令调用 CLI `status` 可同时使用；同一时间只运行一个宿主实例。）
