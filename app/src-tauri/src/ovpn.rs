//! OpenVPN 隧道管理：按需启动 openvpn.exe、专属 TAP 适配器、高跃点回退默认路由、
//! 隧道状态跟踪，以及绑定隧道接口的 TCP/UDP 拨号。

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::config::{Config, ProxyConfig};
use crate::logger::Logger;
use crate::socks5::{Socks5Error, TargetAddr};
use crate::ui_settings::UiConfig;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Debug)]
pub struct TunnelInfo {
    pub if_index: u32,
    pub adapter_name: String,
    pub local_v4: Option<Ipv4Addr>,
    pub local_v6: Option<Ipv6Addr>,
    pub gateway_v4: Option<Ipv4Addr>,
}

#[derive(Clone, Debug)]
pub struct TunnelStatus {
    pub phase: String,
    pub detail: String,
}

struct TunnelInner {
    phase: String,
    detail: String,
    info: Option<TunnelInfo>,
    signature: String,
    generation: u64,
    stop: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
    join: Option<JoinHandle<()>>,
    pid: Option<u32>,
}

struct Tunnel {
    inner: Mutex<TunnelInner>,
}

impl Tunnel {
    fn new() -> Self {
        Tunnel {
            inner: Mutex::new(TunnelInner {
                phase: "stopped".into(),
                detail: String::new(),
                info: None,
                signature: String::new(),
                generation: 0,
                stop: Arc::new(AtomicBool::new(false)),
                child: Arc::new(Mutex::new(None)),
                join: None,
                pid: None,
            }),
        }
    }
}

pub struct TunnelManager {
    ovpn_dir: PathBuf,
    runtime_root: PathBuf,
    ui_config_path: PathBuf,
    logger: Arc<Logger>,
    tunnels: Mutex<HashMap<String, Arc<Tunnel>>>,
    bypass_pids: Arc<Mutex<HashSet<u32>>>,
    active: AtomicBool,
}

impl Drop for TunnelManager {
    fn drop(&mut self) {
        let list: Vec<Arc<Tunnel>> = {
            let mut g = self.tunnels.lock().unwrap();
            g.drain().map(|(_, v)| v).collect()
        };
        for t in list {
            halt_tunnel(&t);
        }
    }
}

impl TunnelManager {
    pub fn new(ovpn_dir: PathBuf, runtime_root: PathBuf, ui_config_path: PathBuf, logger: Arc<Logger>) -> Arc<Self> {
        Arc::new(TunnelManager {
            ovpn_dir,
            runtime_root,
            ui_config_path,
            logger,
            tunnels: Mutex::new(HashMap::new()),
            bypass_pids: Arc::new(Mutex::new(HashSet::new())),
            active: AtomicBool::new(false),
        })
    }

    pub fn bypass_pids(&self) -> Arc<Mutex<HashSet<u32>>> {
        self.bypass_pids.clone()
    }

    pub fn set_active(&self, on: bool) {
        self.active.store(on, Ordering::SeqCst);
        if !on {
            // 清理残留的 bypass PID
            self.bypass_pids.lock().unwrap().clear();
        }
    }

    fn signature(proxy: &ProxyConfig) -> String {
        format!(
            "{}|{}|{}",
            proxy.ovpn_file.clone().unwrap_or_default(),
            proxy.username,
            proxy.password
        )
    }

    fn get_or_create(&self, name: &str) -> Arc<Tunnel> {
        let mut g = self.tunnels.lock().unwrap();
        g.entry(name.to_string())
            .or_insert_with(|| Arc::new(Tunnel::new()))
            .clone()
    }

    pub fn status_for(&self, name: &str) -> TunnelStatus {
        let tunnel = { self.tunnels.lock().unwrap().get(name).cloned() };
        match tunnel {
            Some(t) => {
                let g = t.inner.lock().unwrap();
                TunnelStatus {
                    phase: g.phase.clone(),
                    detail: g.detail.clone(),
                }
            }
            None => TunnelStatus {
                phase: "stopped".into(),
                detail: String::new(),
            },
        }
    }

    pub fn stop_tunnel(&self, name: &str) {
        let tunnel = { self.tunnels.lock().unwrap().remove(name) };
        if let Some(t) = tunnel {
            halt_tunnel(&t);
        }
    }

    pub fn stop_all(&self) {
        self.active.store(false, Ordering::SeqCst);
        let list: Vec<Arc<Tunnel>> = {
            let mut g = self.tunnels.lock().unwrap();
            g.drain().map(|(_, v)| v).collect()
        };
        for t in list {
            halt_tunnel(&t);
        }
        self.bypass_pids.lock().unwrap().clear();
        let _ = std::fs::remove_dir(&self.runtime_root);
    }

    /// 配置热加载同步：停止已删除、改为非 ovpn 或配置签名变化的隧道。
    pub fn sync(&self, cfg: &Config) {
        let desired: HashMap<String, &ProxyConfig> = cfg
            .proxies
            .iter()
            .filter(|p| p.protocol == "ovpn")
            .map(|p| (p.name.clone(), p))
            .collect();
        let to_stop: Vec<Arc<Tunnel>> = {
            let mut map = self.tunnels.lock().unwrap();
            let names: Vec<String> = map.keys().cloned().collect();
            let mut stop = Vec::new();
            for name in names {
                let keep = match (desired.get(&name), map.get(&name)) {
                    (Some(p), Some(t)) => {
                        let ok = {
                            let g = t.inner.lock().unwrap();
                            g.signature == Self::signature(p)
                        };
                        ok
                    }
                    _ => false,
                };
                if !keep {
                    if let Some(t) = map.remove(&name) {
                        stop.push(t);
                    }
                }
            }
            stop
        };
        for t in to_stop {
            halt_tunnel(&t);
        }
    }

    /// 等待隧道就绪；按需启动；失败返回明确错误（不回退直连）。
    pub async fn ensure_ready(self: &Arc<Self>, proxy: &ProxyConfig, timeout: Duration) -> Result<TunnelInfo, String> {
        if proxy.protocol != "ovpn" {
            return Err(format!("代理 '{}' 不是 OVPN 代理", proxy.name));
        }
        if !self.active.load(Ordering::SeqCst) {
            return Err("引擎未启动，无法建立 OpenVPN 隧道".into());
        }
        let ovpn_file = proxy
            .ovpn_file
            .clone()
            .ok_or_else(|| format!("代理 '{}' 缺少 .ovpn 文件", proxy.name))?;
        if !self.ovpn_dir.join(&ovpn_file).is_file() {
            return Err(format!("OVPN 文件不存在：{}", self.ovpn_dir.join(&ovpn_file).display()));
        }
        let sig = Self::signature(proxy);
        let deadline = Instant::now() + timeout;
        let mut started = false;
        loop {
            if !self.active.load(Ordering::SeqCst) {
                return Err("引擎已停止".into());
            }
            let tunnel = self.get_or_create(&proxy.name);
            let (phase, sig_ok, detail, info) = {
                let g = tunnel.inner.lock().unwrap();
                (g.phase.clone(), g.signature == sig, g.detail.clone(), g.info.clone())
            };
            match (phase.as_str(), sig_ok) {
                ("ready", true) => {
                    if let Some(info) = info {
                        return Ok(info);
                    }
                }
                ("starting", true) => { /* 等待后台线程 */ }
                ("failed", true) if started => {
                    return Err(format!("OpenVPN 隧道 '{}' 启动失败：{}", proxy.name, detail));
                }
                _ if !started => {
                    halt_tunnel(&tunnel);
                    self.spawn_attempt(&tunnel, proxy, sig.clone());
                    started = true;
                }
                _ => { /* started 且状态短暂变化，继续等待 */ }
            }
            if Instant::now() >= deadline {
                let d = self.status_for(&proxy.name).detail;
                return Err(format!(
                    "等待 OpenVPN 隧道 '{}' 就绪超时{}{}",
                    proxy.name,
                    if d.is_empty() { "" } else { "：" },
                    d
                ));
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }

    fn spawn_attempt(self: &Arc<Self>, tunnel: &Arc<Tunnel>, proxy: &ProxyConfig, sig: String) {
        let stop = Arc::new(AtomicBool::new(false));
        let child_slot: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
        let gen = {
            let mut g = tunnel.inner.lock().unwrap();
            if g.phase == "starting" && g.signature == sig {
                return;
            }
            g.generation += 1;
            let gen = g.generation;
            g.phase = "starting".into();
            g.detail = "正在连接".into();
            g.info = None;
            g.signature = sig;
            g.stop = stop.clone();
            g.child = child_slot.clone();
            g.pid = None;
            gen
        };
        let mgr = self.clone();
        let tun = tunnel.clone();
        let px = proxy.clone();
        let stop2 = stop.clone();
        let child2 = child_slot.clone();
        let join = std::thread::Builder::new()
            .name(format!("ovpn-{}", proxy.name))
            .spawn(move || run_attempt(mgr, tun, px, gen, stop2, child2))
            .ok();
        if let Some(j) = join {
            let mut g = tunnel.inner.lock().unwrap();
            if g.generation == gen {
                g.join = Some(j);
            } else {
                drop(g);
                let _ = j.join();
            }
        }
    }
}

fn halt_tunnel(tunnel: &Arc<Tunnel>) {
    let (stop, child_slot, join, my_gen) = {
        let mut g = tunnel.inner.lock().unwrap();
        g.generation += 1;
        let my_gen = g.generation;
        let stop = g.stop.clone();
        stop.store(true, Ordering::SeqCst);
        let child_slot = g.child.clone();
        if let Some(c) = child_slot.lock().unwrap().as_mut() {
            let _ = c.kill();
        }
        let join = g.join.take();
        (stop, child_slot, join, my_gen)
    };
    let _ = (stop, child_slot);
    if let Some(j) = join {
        let _ = j.join();
    }
    let mut g = tunnel.inner.lock().unwrap();
    if g.generation == my_gen {
        g.phase = "stopped".into();
        g.detail.clear();
        g.info = None;
        g.pid = None;
    }
}

/// 由托管文件名推导专属 TAP 适配器名（ASCII）。
pub fn adapter_name_for(ovpn_file: &str) -> String {
    let stem = Path::new(ovpn_file)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("ovpn");
    let mut s: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if s.len() > 32 {
        s.truncate(32);
    }
    format!("procproxy-{}", s)
}

fn detect_openvpn_exe() -> Option<(PathBuf, PathBuf)> {
    let mut bases: Vec<PathBuf> = Vec::new();
    if let Ok(pf) = std::env::var("ProgramFiles") {
        bases.push(PathBuf::from(pf));
    }
    if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
        bases.push(PathBuf::from(pf86));
    }
    bases.push(PathBuf::from(r"C:\Program Files"));
    bases.push(PathBuf::from(r"C:\Program Files (x86)"));
    for b in bases {
        let p = b.join("OpenVPN").join("bin").join("openvpn.exe");
        if p.is_file() {
            return Some((p.clone(), p.with_file_name("tapctl.exe")));
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let p = dir.join("openvpn.exe");
            if p.is_file() {
                return Some((p.clone(), p.with_file_name("tapctl.exe")));
            }
        }
    }
    None
}

pub fn resolve_openvpn_exe(ui_config_path: &Path) -> Result<(PathBuf, PathBuf), String> {
    let ui = UiConfig::load(ui_config_path);
    let configured = ui.openvpn_path.trim();
    if !configured.is_empty() {
        let p = PathBuf::from(configured);
        if !p.is_file() {
            return Err(format!("设置的 OpenVPN 路径不存在：{}", p.display()));
        }
        let tapctl = p.with_file_name("tapctl.exe");
        return Ok((p, tapctl));
    }
    detect_openvpn_exe().ok_or_else(|| "未找到 OpenVPN（请在设置页指定 openvpn.exe 路径或安装 OpenVPN）".into())
}

/// 自动探测 OpenVPN 路径（忽略配置的指定路径）：找到返回 openvpn.exe 绝对路径。
pub fn detect_openvpn_path() -> Option<String> {
    detect_openvpn_exe().map(|(p, _)| p.to_string_lossy().to_string())
}

/// 供设置/状态页展示：已配置路径优先，否则返回自动探测到的路径（未找到为空）。
pub fn current_openvpn_display(ui_config_path: &Path) -> String {
    let ui = UiConfig::load(ui_config_path);
    let configured = ui.openvpn_path.trim();
    if !configured.is_empty() {
        return configured.to_string();
    }
    detect_openvpn_exe()
        .map(|(p, _)| p.to_string_lossy().to_string())
        .unwrap_or_default()
}

// ============================== 隧道后台线程 ==============================

struct AttemptState {
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    gateway_v4: Option<Ipv4Addr>,
    peer_v4: Option<Ipv4Addr>,
    if_index: Option<u32>,
    init_done: bool,
    init_failed: bool,
    ready_announced: bool,
    log_offset: u64,
    partial: String,
    last_lines: Vec<String>,
    errors: Vec<String>,
    pending_duplicate_clear: Option<Ipv4Addr>,
    cleared_for: Option<Ipv4Addr>,
    route: Option<(u32, Ipv4Addr)>,
    runtime_dir: Option<PathBuf>,
    pid: Option<u32>,
}

fn run_attempt(
    mgr: Arc<TunnelManager>,
    tunnel: Arc<Tunnel>,
    proxy: ProxyConfig,
    gen: u64,
    stop: Arc<AtomicBool>,
    child_slot: Arc<Mutex<Option<Child>>>,
) {
    let mut st = AttemptState {
        local_v4: None,
        local_v6: None,
        gateway_v4: None,
        peer_v4: None,
        if_index: None,
        init_done: false,
        init_failed: false,
        ready_announced: false,
        log_offset: 0,
        partial: String::new(),
        last_lines: Vec::new(),
        errors: Vec::new(),
        pending_duplicate_clear: None,
        cleared_for: None,
        route: None,
        runtime_dir: None,
        pid: None,
    };
    let result = attempt_inner(&mgr, &tunnel, &proxy, gen, &stop, &child_slot, &mut st);
    if result.is_err() {
        // 启动失败/初始化错误时确保结束残留的 openvpn.exe
        if let Some(c) = child_slot.lock().unwrap().as_mut() {
            let _ = c.kill();
        }
    }
    // 清理：路由、运行目录、旁路 PID
    if let Some((idx, gw)) = st.route.take() {
        if let Err(e) = remove_default_route(idx, gw) {
            mgr.logger.warn(format!("[OVPN] 删除回退路由失败（if={} gw={}）：{}", idx, gw, e));
        }
    }
    if let Some(if_index) = st.if_index {
        // 释放托管适配器上的 IPv4，避免下一隧道拿到相同服务端 IP 时发生重复地址冲突
        clear_adapter_ipv4(if_index);
    }
    if let Some(dir) = st.runtime_dir.take() {
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir(&mgr.runtime_root);
    }
    if let Some(pid) = st.pid.take() {
        mgr.bypass_pids.lock().unwrap().remove(&pid);
    }
    let mut g = tunnel.inner.lock().unwrap();
    if g.generation == gen {
        g.pid = None;
        match result {
            Ok(()) => {
                g.phase = "stopped".into();
                g.detail.clear();
                g.info = None;
            }
            Err(e) => {
                if stop.load(Ordering::SeqCst) {
                    g.phase = "stopped".into();
                    g.detail.clear();
                    g.info = None;
                } else {
                    let detail = if e.is_empty() { "OpenVPN 进程异常退出".to_string() } else { e };
                    g.phase = "failed".into();
                    g.detail = detail.clone();
                    g.info = None;
                    mgr.logger.warn(format!("[OVPN] 隧道 '{}' 失败：{}", proxy.name, detail));
                }
            }
        }
    }
}

fn set_tunnel_pid(tunnel: &Arc<Tunnel>, gen: u64, pid: u32) {
    let mut g = tunnel.inner.lock().unwrap();
    if g.generation == gen {
        g.pid = Some(pid);
    }
}

fn set_tunnel_detail(tunnel: &Arc<Tunnel>, gen: u64, detail: &str) {
    let mut g = tunnel.inner.lock().unwrap();
    if g.generation == gen {
        g.detail = detail.to_string();
    }
}

fn publish_ready(tunnel: &Arc<Tunnel>, gen: u64, info: TunnelInfo) {
    let mut g = tunnel.inner.lock().unwrap();
    if g.generation == gen {
        g.phase = "ready".into();
        g.detail = format!(
            "已连接 · {} · {}",
            info.local_v4.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            info.adapter_name
        );
        g.info = Some(info);
    }
}

fn attempt_inner(
    mgr: &Arc<TunnelManager>,
    tunnel: &Arc<Tunnel>,
    proxy: &ProxyConfig,
    gen: u64,
    stop: &Arc<AtomicBool>,
    child_slot: &Arc<Mutex<Option<Child>>>,
    st: &mut AttemptState,
) -> Result<(), String> {
    let ovpn_file = proxy
        .ovpn_file
        .clone()
        .ok_or_else(|| format!("代理 '{}' 缺少 .ovpn 文件", proxy.name))?;
    let managed_path = mgr.ovpn_dir.join(&ovpn_file);
    if !managed_path.is_file() {
        return Err(format!("OVPN 文件不存在：{}", managed_path.display()));
    }
    let (openvpn_exe, tapctl_exe) = resolve_openvpn_exe(&mgr.ui_config_path)?;
    let adapter_name = adapter_name_for(&ovpn_file);

    if stop.load(Ordering::SeqCst) {
        return Ok(());
    }
    set_tunnel_detail(tunnel, gen, "正在准备 TAP 适配器");
    ensure_adapter(&tapctl_exe, &adapter_name)?;
    if stop.load(Ordering::SeqCst) {
        return Ok(());
    }

    let runtime_dir = mgr.runtime_root.join(format!("{}", adapter_name));
    let _ = std::fs::remove_dir_all(&runtime_dir);
    std::fs::create_dir_all(&runtime_dir).map_err(|e| format!("创建 OpenVPN 运行目录失败：{}", e))?;
    st.runtime_dir = Some(runtime_dir.clone());

    // 脱敏配置副本
    let raw = std::fs::read_to_string(&managed_path).map_err(|e| format!("读取 .ovpn 文件失败：{}", e))?;
    let sanitized = sanitize_ovpn(&raw);
    let client_conf = runtime_dir.join("client.ovpn");
    std::fs::write(&client_conf, sanitized.as_bytes()).map_err(|e| format!("写入 OpenVPN 配置失败：{}", e))?;

    // 可选用户名密码认证
    let has_auth = !proxy.username.is_empty() || !proxy.password.is_empty();
    let auth_file = runtime_dir.join("auth.txt");
    if has_auth {
        let mut f = std::fs::File::create(&auth_file).map_err(|e| format!("写入认证文件失败：{}", e))?;
        let _ = f.write_all(format!("{}\n{}\n", proxy.username, proxy.password).as_bytes());
        let _ = f.flush();
    }

    if stop.load(Ordering::SeqCst) {
        return Ok(());
    }
    let log_path = runtime_dir.join("openvpn.log");
    let mut cmd = Command::new(&openvpn_exe);
    cmd.arg("--cd")
        .arg(&mgr.ovpn_dir)
        .arg("--config")
        .arg(&client_conf)
        .arg("--windows-driver")
        .arg("tap-windows6")
        .arg("--dev-node")
        .arg(&adapter_name)
        .arg("--route-nopull")
        .arg("--pull-filter")
        .arg("ignore")
        .arg("redirect-gateway")
        .arg("--pull-filter")
        .arg("ignore")
        .arg("dhcp-option")
        .arg("--pull-filter")
        .arg("ignore")
        .arg("block-outside-dns")
        .arg("--verb")
        .arg("3")
        .arg("--log")
        .arg(&log_path);
    if has_auth {
        cmd.arg("--auth-user-pass").arg(&auth_file);
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    cmd.creation_flags(CREATE_NO_WINDOW);

    set_tunnel_detail(tunnel, gen, "正在启动 OpenVPN");
    let child = cmd.spawn().map_err(|e| format!("启动 OpenVPN 失败：{}", e))?;
    let pid = child.id();
    st.pid = Some(pid);
    *child_slot.lock().unwrap() = Some(child);
    mgr.bypass_pids.lock().unwrap().insert(pid);
    set_tunnel_pid(tunnel, gen, pid);
    mgr.logger.info(format!(
        "[OVPN] 正在启动隧道 '{}'：适配器={} 文件={} pid={}",
        proxy.name, adapter_name, ovpn_file, pid
    ));

    loop {
        if stop.load(Ordering::SeqCst) {
            if let Some(c) = child_slot.lock().unwrap().as_mut() {
                let _ = c.kill();
            }
            return Ok(());
        }
        // 检查进程是否退出
        let exit_status = {
            let mut guard = child_slot.lock().unwrap();
            match guard.as_mut() {
                Some(c) => c.try_wait().ok().flatten(),
                None => None,
            }
        };
        if let Some(status) = exit_status {
            let mut msg = format!("OpenVPN 进程已退出（{}）", status);
            let tail: Vec<String> = if !st.errors.is_empty() {
                st.errors.iter().rev().take(2).cloned().collect()
            } else {
                st.last_lines.iter().rev().take(2).cloned().collect()
            };
            if !tail.is_empty() {
                msg.push_str("：");
                msg.push_str(&tail.into_iter().rev().collect::<Vec<_>>().join(" | "));
            }
            return Err(msg);
        }

        // 增量读取 OpenVPN 日志
        if let Ok(bytes) = std::fs::read(&log_path) {
            let len = bytes.len() as u64;
            if len > st.log_offset {
                let start = st.log_offset as usize;
                let chunk = String::from_utf8_lossy(&bytes[start..len as usize]).to_string();
                st.log_offset = len;
                st.partial.push_str(&chunk);
                let mut lines: Vec<String> = Vec::new();
                while let Some(pos) = st.partial.find('\n') {
                    let line = st.partial[..pos].trim_end_matches('\r').to_string();
                    st.partial.drain(..=pos);
                    lines.push(line);
                }
                for line in lines {
                    process_log_line(&line, st);
                }
            }
        }
        // 解析到服务端分配的隧道 IP 后，清理其他未启用 TAP 适配器上的同 IP 残留，
        // 避免 Windows 因重复本地 IP 导致新适配器 DHCP 获取失败。
        if let Some(ip) = st.pending_duplicate_clear.take() {
            if st.cleared_for != Some(ip) {
                st.cleared_for = Some(ip);
                clear_stale_duplicate_tap_ip(ip);
            }
        }

        if st.init_failed {
            return Err("OpenVPN 初始化失败（TAP 适配器未获取到 IP，请检查 DHCP 客户端与适配器状态）".into());
        }
        if st.init_done && !st.ready_announced {
            let local = st
                .local_v4
                .ok_or_else(|| "OpenVPN 已连接但未获取到隧道 IPv4 地址（缺少 ifconfig）".to_string())?;
            let if_index = match st.if_index {
                Some(i) if i > 0 => i,
                _ => query_adapter_if_index(&adapter_name).or_else(|e| {
                    Err(format!("未找到 TAP 适配器 '{}' 的接口索引：{}", adapter_name, e))
                })?,
            };
            let gateway = st
                .gateway_v4
                .or(st.peer_v4)
                .unwrap_or_else(|| {
                    let o = local.octets();
                    Ipv4Addr::new(o[0], o[1], o[2], 1)
                });
            set_tunnel_detail(tunnel, gen, "正在添加回退路由");
            // 一条 PowerShell 命令完成：清理该适配器残留默认路由 + 添加高跃点回退路由
            install_default_route(if_index, gateway)?;
            st.route = Some((if_index, gateway));
            let info = TunnelInfo {
                if_index,
                adapter_name: adapter_name.clone(),
                local_v4: Some(local),
                local_v6: st.local_v6,
                gateway_v4: Some(gateway),
            };
            st.ready_announced = true;
            publish_ready(tunnel, gen, info.clone());
            mgr.logger.info(format!(
                "[OVPN] 隧道 '{}' 已就绪：本地={} 网关={} ifIndex={} 适配器={}",
                proxy.name, local, gateway, if_index, adapter_name
            ));
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn process_log_line(line: &str, st: &mut AttemptState) {
    let t = line.trim();
    if t.is_empty() {
        return;
    }
    // 保留最近日志行用于错误摘要（去掉时间戳前缀）
    let msg = strip_log_prefix(t);
    if !msg.is_empty() {
        st.last_lines.push(truncate_chars(msg, 240));
        if st.last_lines.len() > 8 {
            st.last_lines.remove(0);
        }
    }
    if t.contains("PUSH: Received control message:") || t.contains("PUSH_REPLY") {
        parse_push_reply(t, st);
    }
    if t.contains("Initialization Sequence Completed") {
        if t.contains("With Errors") {
            st.init_failed = true;
            if !msg.is_empty() && st.errors.len() < 4 {
                st.errors.push(truncate_chars(msg, 240));
            }
        } else {
            st.init_done = true;
        }
    }
    // 适配器接口索引（OpenVPN 日志：Successful ARP Flush on interface [15] / IPv4 MTU set to 1500 on interface 15）
    if let Some(idx) = parse_interface_index(t) {
        st.if_index = Some(idx);
    }
    let lower = t.to_ascii_lowercase();
    if lower.contains("auth_failed")
        || lower.contains("exiting due to fatal error")
        || lower.contains("cannot open tun/tap")
        || lower.contains("options error")
        || lower.contains("tls error")
        || lower.contains("all tap-windows adapters")
    {
        // 不立即判失败，仅记录，进程退出时作为错误摘要
        if !msg.is_empty() && st.errors.len() < 4 {
            st.errors.push(truncate_chars(msg, 240));
        }
    }
}

fn strip_log_prefix(line: &str) -> &str {
    // 形如 "2026-12-25 14:25:52 ..."：取时间后内容
    let bytes = line.as_bytes();
    if bytes.len() > 20 && bytes[4] == b'-' && bytes[7] == b'-' {
        let mut i = 0;
        let mut spaces = 0;
        while i < bytes.len() {
            if bytes[i] == b' ' {
                spaces += 1;
                if spaces == 2 {
                    return line[i + 1..].trim();
                }
            }
            i += 1;
        }
    }
    line.trim()
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

fn parse_push_reply(line: &str, st: &mut AttemptState) {
    let Some(pos) = line.find("PUSH_REPLY,") else {
        return;
    };
    let rest = &line[pos + "PUSH_REPLY,".len()..];
    let end = rest.find('\'').unwrap_or(rest.len());
    let body = &rest[..end];
    for tok in body.split(',') {
        let tok = tok.trim();
        if let Some(v) = tok.strip_prefix("ifconfig ") {
            let parts: Vec<&str> = v.split_whitespace().collect();
            if parts.len() >= 2 {
                if let Ok(ip) = parts[0].parse::<Ipv4Addr>() {
                    st.local_v4 = Some(ip);
                }
                if let Ok(second) = parts[1].parse::<Ipv4Addr>() {
                    let o = second.octets();
                    let is_mask = o[0] == 255 && o[1] == 255;
                    if is_mask {
                        // topology subnet：网关来自 route-gateway 或默认 .1
                    } else {
                        st.peer_v4 = Some(second);
                    }
                }
            }
        } else if let Some(v) = tok.strip_prefix("ifconfig-ipv6 ") {
            let parts: Vec<&str> = v.split_whitespace().collect();
            if let Some(first) = parts.first() {
                let addr = first.split('/').next().unwrap_or("");
                if let Ok(ip) = addr.parse::<Ipv6Addr>() {
                    st.local_v6 = Some(ip);
                }
            }
        } else if let Some(v) = tok.strip_prefix("route-gateway ") {
            if let Ok(ip) = v.trim().parse::<Ipv4Addr>() {
                st.gateway_v4 = Some(ip);
            }
        }
    }
    if let Some(local) = st.local_v4 {
        st.pending_duplicate_clear = Some(local);
    }
}

fn parse_interface_index(line: &str) -> Option<u32> {
    if let Some(pos) = line.find("Successful ARP Flush on interface [") {
        let rest = &line[pos + "Successful ARP Flush on interface [".len()..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(v) = digits.parse::<u32>() {
            if v > 0 {
                return Some(v);
            }
        }
    }
    if let Some(pos) = line.find("MTU set to 1500 on interface ") {
        let rest = &line[pos + "MTU set to 1500 on interface ".len()..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(v) = digits.parse::<u32>() {
            if v > 0 {
                return Some(v);
            }
        }
    }
    None
}

fn ensure_adapter(tapctl: &Path, name: &str) -> Result<(), String> {
    if !tapctl.is_file() {
        return Err(format!("未找到 tapctl.exe：{}", tapctl.display()));
    }
    // 先看是否已存在
    if list_tap_names(tapctl).iter().any(|n| n == name) {
        return Ok(());
    }
    let out = Command::new(tapctl)
        .arg("create")
        .arg("--name")
        .arg(name)
        .arg("--hwid")
        .arg(r"root\tap0901")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("执行 tapctl create 失败：{}", e))?;
    if out.status.success() {
        return Ok(());
    }
    // 并发或已存在时复查
    if list_tap_names(tapctl).iter().any(|n| n == name) {
        return Ok(());
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Err(format!("创建 TAP 适配器 '{}' 失败：{}", name, text.trim()))
}

fn list_tap_names(tapctl: &Path) -> Vec<String> {
    let out = Command::new(tapctl).arg("list").creation_flags(CREATE_NO_WINDOW).output();
    match out {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            text.lines()
                .filter_map(|l| {
                    // 形如 "{GUID}\tname"
                    let mut it = l.splitn(2, '\t');
                    let _guid = it.next()?;
                    let name = it.next()?.trim();
                    if name.is_empty() { None } else { Some(name.to_string()) }
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

/// 优先使用系统绝对路径的 Windows PowerShell，避免受限 PATH（如 run.bat）下找不到 powershell.exe。
fn powershell_exe() -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let p = root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if p.is_file() {
        p
    } else {
        std::path::PathBuf::from("powershell.exe")
    }
}

fn query_adapter_if_index(adapter_name: &str) -> Result<u32, String> {
    let safe = adapter_name.replace('\'', "''");
    let script = format!("(Get-NetAdapter -Name '{}' -ErrorAction Stop).ifIndex", safe);
    let out = Command::new(powershell_exe())
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("查询适配器失败：{}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|e| format!("解析 ifIndex 失败：{}", e))
}

/// 清理其他 TAP 适配器上残留的同 IP（仅处理状态非 Up 的 TAP-Windows 适配器）。
fn clear_stale_duplicate_tap_ip(ip: Ipv4Addr) {
    let script = format!(
        "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {{ $_.IPAddress -eq '{}' }} | ForEach-Object {{ $a = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue; if ($a -and $a.InterfaceDescription -like 'TAP-Windows Adapter*' -and $a.Status -ne 'Up') {{ Remove-NetIPAddress -InterfaceIndex $_.InterfaceIndex -IPAddress $_.IPAddress -Confirm:$false -ErrorAction SilentlyContinue }} }}",
        ip
    );
    let _ = Command::new(powershell_exe())
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

/// 隧道结束/停止时清除托管适配器上的隧道 IPv4（保留 APIPA）。
fn clear_adapter_ipv4(if_index: u32) {
    let script = format!(
        "Get-NetIPAddress -InterfaceIndex {} -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {{ $_.IPAddress -notlike '169.254.*' }} | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue | Out-Null",
        if_index
    );
    let _ = Command::new(powershell_exe())
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

fn install_default_route(if_index: u32, gateway: Ipv4Addr) -> Result<(), String> {
    let script = format!(
        "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex {0} -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue | Out-Null; New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex {0} -NextHop '{1}' -RouteMetric 9999 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null",
        if_index, gateway
    );
    let out = Command::new(powershell_exe())
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("添加隧道回退路由失败：{}", e))?;
    if !out.status.success() {
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return Err(format!("添加隧道回退路由失败（if={} gw={}）：{}", if_index, gateway, msg.trim()));
    }
    Ok(())
}

fn remove_default_route(if_index: u32, gateway: Ipv4Addr) -> Result<(), String> {
    let script = format!(
        "Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex {} -NextHop '{}' -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue | Out-Null",
        if_index, gateway
    );
    let out = Command::new(powershell_exe())
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("删除隧道回退路由失败：{}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

/// 剥离会产生全局副作用或执行脚本的指令；保留内嵌证书/密钥块。
pub fn sanitize_ovpn(raw: &str) -> String {
    let mut out = String::new();
    let mut in_inline = false;
    for line in raw.trim_start_matches('\u{feff}').lines() {
        let t = line.trim();
        if in_inline {
            out.push_str(line);
            out.push('\n');
            if t.starts_with("</") {
                in_inline = false;
            }
            continue;
        }
        if t.starts_with('<') && t.ends_with('>') && !t.starts_with("</") {
            in_inline = true;
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let lower = t.to_ascii_lowercase();
        let blocked_exact = [
            "daemon",
            "service",
            "block-outside-dns",
            "redirect-gateway",
            "redirect-private",
            "route-up",
            "ipchange",
            "learn-address",
            "tls-verify",
            "askpass",
            "auth-user-pass",
            "script-security",
            "plugin",
            "windows-driver",
            "dev-node",
            "writepid",
        ];
        let blocked_prefix = [
            "redirect-gateway ",
            "redirect-private ",
            "route ",
            "route-ipv6 ",
            "route-metric ",
            "dhcp-option ",
            "block-outside-dns ",
            "up ",
            "down ",
            "route-up ",
            "ipchange ",
            "learn-address ",
            "tls-verify ",
            "management ",
            "management-hold",
            "management-query",
            "windows-driver ",
            "dev-node ",
            "config ",
            "auth-user-pass ",
            "askpass ",
            "plugin ",
            "script-security ",
            "log ",
            "log-append ",
            "status ",
            "writepid ",
            "daemon ",
            "service ",
            "user ",
            "group ",
        ];
        if blocked_exact.iter().any(|b| lower == *b) || blocked_prefix.iter().any(|b| lower.starts_with(b)) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

// ============================== 拨号（绑定隧道接口） ==============================

#[cfg(windows)]
mod winsock {
    use std::os::windows::io::AsRawSocket;

    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    }

    const IPPROTO_IP: i32 = 0;
    const IPPROTO_IPV6: i32 = 41;
    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;

    fn set_opt<S: AsRawSocket>(sock: &S, level: i32, optname: i32, if_index: u32) -> std::io::Result<()> {
        // Winsock 要求接口索引为网络字节序（DWORD）
        let val = if_index.to_be();
        let rc = unsafe {
            setsockopt(
                sock.as_raw_socket() as usize,
                level,
                optname,
                &val as *const u32 as *const u8,
                4,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    pub fn set_unicast_if_v4<S: AsRawSocket>(sock: &S, if_index: u32) -> std::io::Result<()> {
        set_opt(sock, IPPROTO_IP, IP_UNICAST_IF, if_index)
    }

    pub fn set_unicast_if_v6<S: AsRawSocket>(sock: &S, if_index: u32) -> std::io::Result<()> {
        set_opt(sock, IPPROTO_IPV6, IPV6_UNICAST_IF, if_index)
    }
}

pub async fn dial_tcp(info: &TunnelInfo, target: TargetAddr, dur: Duration) -> Result<TcpStream, Socks5Error> {
    match target {
        TargetAddr::V4(ip, port) => {
            let local = info
                .local_v4
                .ok_or_else(|| Socks5Error::Io(format!("OpenVPN 隧道 {} 未分配 IPv4 地址", info.adapter_name)))?;
            let sock = TcpSocket::new_v4().map_err(|e| Socks5Error::Io(format!("创建隧道 socket 失败：{}", e)))?;
            sock.bind(SocketAddr::V4(SocketAddrV4::new(local, 0)))
                .map_err(|e| Socks5Error::Io(format!("绑定隧道地址失败：{}", e)))?;
            winsock::set_unicast_if_v4(&sock, info.if_index)
                .map_err(|e| Socks5Error::Io(format!("设置隧道接口失败：{}", e)))?;
            let stream = match tokio::time::timeout(dur, sock.connect(SocketAddr::V4(SocketAddrV4::new(ip, port)))).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    return Err(Socks5Error::Io(format!(
                        "经 OpenVPN 隧道连接 {}:{} 失败：{}",
                        ip, port, e
                    )))
                }
                Err(_) => return Err(Socks5Error::Timeout("经 OpenVPN 隧道连接")),
            };
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
        TargetAddr::V6(ip, port) => {
            let local = info
                .local_v6
                .ok_or_else(|| Socks5Error::Io("OpenVPN 隧道未分配 IPv6 地址".into()))?;
            let sock = TcpSocket::new_v6().map_err(|e| Socks5Error::Io(format!("创建隧道 IPv6 socket 失败：{}", e)))?;
            sock.bind(SocketAddr::V6(SocketAddrV6::new(local, 0, 0, 0)))
                .map_err(|e| Socks5Error::Io(format!("绑定隧道 IPv6 地址失败：{}", e)))?;
            winsock::set_unicast_if_v6(&sock, info.if_index)
                .map_err(|e| Socks5Error::Io(format!("设置隧道 IPv6 接口失败：{}", e)))?;
            let stream = match tokio::time::timeout(dur, sock.connect(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)))).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    return Err(Socks5Error::Io(format!(
                        "经 OpenVPN 隧道连接 [{}]:{} 失败：{}",
                        ip, port, e
                    )))
                }
                Err(_) => return Err(Socks5Error::Timeout("经 OpenVPN 隧道连接")),
            };
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
        TargetAddr::Domain(_, _) => Err(Socks5Error::Protocol(
            "OpenVPN 隧道拨号前必须先解析域名".into(),
        )),
    }
}

/// 创建绑定隧道 IPv4 地址与接口的 UDP socket（用于每流直接收发原始 UDP）。
pub async fn bind_udp_v4(info: &TunnelInfo) -> Result<UdpSocket, String> {
    let local = info
        .local_v4
        .ok_or_else(|| format!("OpenVPN 隧道 {} 未分配 IPv4 地址", info.adapter_name))?;
    let sock = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(local, 0)))
        .await
        .map_err(|e| format!("创建隧道 UDP socket 失败：{}", e))?;
    winsock::set_unicast_if_v4(&sock, info.if_index).map_err(|e| format!("设置隧道 UDP 接口失败：{}", e))?;
    Ok(sock)
}

/// 检查目标 IP 是否为可经隧道拨号的地址族（用于快速失败判断）。
pub fn supports_target(info: &TunnelInfo, target: IpAddr) -> bool {
    match target {
        IpAddr::V4(_) => info.local_v4.is_some(),
        IpAddr::V6(_) => info.local_v6.is_some(),
    }
}

#[allow(dead_code)]
fn _socket_addr_used(a: SocketAddr) -> SocketAddr {
    a
}
