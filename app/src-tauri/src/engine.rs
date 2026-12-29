//! 引擎服务：配置管理、热加载、引擎线程启停、状态/进程/连接查询、IPC 命令后端。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch};

use crate::config::{self, Config, ProxyConfig, Rule};
use crate::dataplane::{self, TcpNatTable};
use crate::logger::Logger;
use crate::ovpn::{self, TunnelManager};
use crate::pathutil;
use crate::proc_info::{file_name_of, ProcessResolver, ProcessRow};
use crate::relay::{self, RelayShared};
use crate::rules::{AttachRow, RuleEngine};
use crate::state::{ActiveConn, ConnTable, UdpCaps, UdpJob};
use crate::sys;

pub const APP_NAME: &str = "六度进程代理人";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyView {
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password_set: bool,
    pub udp_state: String,
    pub udp_detail: String,
    /// OVPN 托管文件名（仅文件名，如 ovpn-1.ovpn）
    #[serde(default)]
    pub ovpn_file: String,
    /// OVPN 托管文件完整路径（供界面悬浮显示）
    #[serde(default)]
    pub ovpn_path: String,
    /// OVPN 隧道状态：stopped | starting | ready | failed
    #[serde(default)]
    pub tunnel_state: String,
    #[serde(default)]
    pub tunnel_detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EngineStatus {
    pub engine_running: bool,
    pub started_at: Option<String>,
    pub config_path: String,
    pub log_path: String,
    pub version: String,
    pub app_name: String,
    pub exempt_lan: bool,
    pub proxies: Vec<ProxyView>,
    pub rules: Vec<Rule>,
    pub attachments: Vec<AttachRow>,
    pub connections: Vec<ActiveConn>,
    /// 当前生效的 OpenVPN 路径（已配置路径优先，否则自动探测结果；未找到为空）
    #[serde(default)]
    pub openvpn_path: String,
    /// 日志记录开关（默认启用；停止后既不写文件也不进内存）
    #[serde(default)]
    pub logs_enabled: bool,
    /// 活跃连接监控开关（默认停止；开启后才记录连接）
    #[serde(default)]
    pub monitor_enabled: bool,
    /// 最近一次启动引擎因 WinDivert 驱动被安全软件拦截而失败的提示（前端弹窗展示并确认后清除）
    #[serde(default)]
    pub driver_blocked_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessPage {
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub rows: Vec<ProcessRow>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportSummary {
    pub total: usize,
    pub added: usize,
    pub updated: usize,
    pub names: Vec<String>,
}

#[derive(Clone, Debug)]
struct ProcBaseRow {
    pid: u32,
    name: String,
    exe: String,
    cwd: Option<String>,
    matched_proxy: Option<String>,
    matched_by: String,
}

struct ProcCache {
    built_at: Instant,
    rows: Vec<ProcBaseRow>,
}

struct EngineRuntime {
    stop_tx: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

pub struct EngineService {
    pub logger: Arc<Logger>,
    pub resolver: Arc<ProcessResolver>,
    pub rules: Arc<RuleEngine>,
    pub conns: Arc<ConnTable>,
    pub udp_caps: Arc<UdpCaps>,
    pub config_path: PathBuf,
    pub ui_config_path: PathBuf,
    pub ovpn_dir: PathBuf,
    pub ovpn_runtime_root: PathBuf,
    pub tunnels: Arc<TunnelManager>,
    runtime: Mutex<Option<EngineRuntime>>,
    reload_tx: Arc<Mutex<Option<watch::Sender<u64>>>>,
    started_at: Mutex<Option<String>>,
    config_lock: Mutex<()>,
    last_mtime: Arc<Mutex<Option<SystemTime>>>,
    host_mutex: Option<sys::NamedMutex>,
    watcher_stop: Arc<AtomicBool>,
    proc_cache: Mutex<Option<ProcCache>>,
    startup_notices: Mutex<Vec<String>>,
    driver_blocked_error: Mutex<Option<String>>,
}

/// 是否 Windows 核心系统进程（即使位于当前用户会话也隐藏）。
fn is_core_system_process(pname: &str) -> bool {
    matches!(
        pname.to_ascii_lowercase().as_str(),
        "system"
            | "idle"
            | "registry"
            | "memory compression"
            | "secure system"
            | "vmmem"
            | "vmmemwsl"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "services.exe"
            | "lsass.exe"
            | "winlogon.exe"
            | "fontdrvhost.exe"
            | "dwm.exe"
            | "svchost.exe"
            | "conhost.exe"
            | "lsm.exe"
    )
}

fn file_mtime(path: &PathBuf) -> Option<SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

impl EngineService {
    /// 创建服务并获取宿主单实例互斥量（Local\procproxy-host）。
    pub fn new(config_path: PathBuf, ui_config_path: PathBuf, console_log: bool) -> Result<Arc<Self>, String> {
        let host_mutex = sys::NamedMutex::acquire("Local\\procproxy-host");
        if host_mutex.is_none() {
            return Err("已有「六度进程代理人」实例或引擎进程在运行".into());
        }
        let logger = Logger::new(Some(pathutil::default_log_path()), console_log);
        // OVPN 目录：与配置文件同级的 ovpn/（默认即 data/ovpn），运行时临时目录位于同级 runtime/
        let config_dir = config_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(pathutil::exe_dir);
        let ovpn_dir = config_dir.join("ovpn");
        let ovpn_runtime_root = config_dir.join("runtime");
        let _ = std::fs::create_dir_all(&ovpn_dir);
        let mut cfg = match Config::load(&config_path) {
            Ok(c) => c,
            Err(e) => {
                logger.error(format!("启动加载配置失败（将按空配置运行）：{}", e));
                Config::empty()
            }
        };
        // 启动清理：用户手动删除 .ovpn 文件后，下次启动移除对应代理及引用规则并提示
        let notices = crate::config::prune_missing_ovpn(&mut cfg, &ovpn_dir);
        if !notices.is_empty() {
            if let Err(e) = cfg.save(&config_path) {
                logger.error(format!("[OVPN] 保存启动清理后的配置失败：{}", e));
            }
            for n in &notices {
                logger.warn(format!("[OVPN] 启动清理：{}", n));
            }
        }
        let tunnels = TunnelManager::new(ovpn_dir.clone(), ovpn_runtime_root.clone(), ui_config_path.clone(), logger.clone());
        let resolver = Arc::new(ProcessResolver::new());
        let rules = Arc::new(RuleEngine::new(cfg.clone(), resolver.clone()));
        let conns = Arc::new(ConnTable::new());
        let udp_caps = Arc::new(UdpCaps::new());
        let names: Vec<String> = cfg.proxies.iter().map(|p| p.name.clone()).collect();
        udp_caps.reset(&names);
        let initial_mtime = file_mtime(&config_path);

        let svc = Arc::new(EngineService {
            logger,
            resolver,
            rules,
            conns,
            udp_caps,
            config_path,
            ui_config_path,
            ovpn_dir,
            ovpn_runtime_root,
            tunnels,
            runtime: Mutex::new(None),
            reload_tx: Arc::new(Mutex::new(None)),
            started_at: Mutex::new(None),
            config_lock: Mutex::new(()),
            last_mtime: Arc::new(Mutex::new(initial_mtime)),
            host_mutex,
            watcher_stop: Arc::new(AtomicBool::new(false)),
            proc_cache: Mutex::new(None),
            startup_notices: Mutex::new(notices),
            driver_blocked_error: Mutex::new(None),
        });
        svc.spawn_config_watcher();
        Ok(svc)
    }

    pub fn take_startup_notices(&self) -> Vec<String> {
        std::mem::take(&mut *self.startup_notices.lock().unwrap())
    }

    pub fn clear_driver_blocked_error(&self) {
        *self.driver_blocked_error.lock().unwrap() = None;
    }

    fn spawn_config_watcher(self: &Arc<Self>) {
        let rules = self.rules.clone();
        let logger = self.logger.clone();
        let config_path = self.config_path.clone();
        let last_mtime = self.last_mtime.clone();
        let reload_tx = self.reload_tx.clone();
        let stop = self.watcher_stop.clone();
        let resolver = self.resolver.clone();
        let udp_caps = self.udp_caps.clone();
        let tunnels = self.tunnels.clone();
        let _ = std::thread::Builder::new().name("procproxy-config-watch".into()).spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(500));
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let mt = file_mtime(&config_path);
                let changed = {
                    let mut last = last_mtime.lock().unwrap();
                    if mt.is_some() && *last != mt {
                        *last = mt;
                        true
                    } else {
                        false
                    }
                };
                if changed {
                    match Config::load(&config_path) {
                        Ok(cfg) => {
                            let names: Vec<String> = cfg.proxies.iter().map(|p| p.name.clone()).collect();
                            tunnels.sync(&cfg);
                            rules.update_config(cfg);
                            udp_caps.reset(&names);
                            bump_reload(&reload_tx);
                            logger.info("检测到 config.json 变化，已热加载配置");
                        }
                        Err(e) => {
                            logger.error(format!("config.json 变化但校验失败（保留旧配置）：{}", e));
                        }
                    }
                }
                let _ = (&resolver,);
            }
        });
    }

    pub fn is_engine_running(&self) -> bool {
        self.runtime.lock().unwrap().is_some()
    }

    pub fn start_engine(self: &Arc<Self>) -> Result<(), String> {
        let mut rt_guard = self.runtime.lock().unwrap();
        if rt_guard.is_some() {
            return Err("引擎已在运行".into());
        }
        // 每次启动引擎恢复默认：日志启用、活跃连接监控停止
        self.logger.set_enabled(true);
        self.conns.set_enabled(false);
        self.clear_driver_blocked_error();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let (reload_signal_tx, reload_rx) = watch::channel(0u64);
        *self.reload_tx.lock().unwrap() = Some(reload_signal_tx);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

        let rules = self.rules.clone();
        let resolver = self.resolver.clone();
        let conns = self.conns.clone();
        let udp_caps = self.udp_caps.clone();
        let logger = self.logger.clone();
        let tunnels = self.tunnels.clone();
        self.tunnels.set_active(true);

        let thread = std::thread::Builder::new()
            .name("procproxy-engine".into())
            .spawn(move || {
                engine_thread_main(rules, resolver, conns, udp_caps, logger, tunnels, reload_rx, stop_rx, ready_tx);
            })
            .map_err(|e| format!("启动引擎线程失败：{}", e))?;

        match ready_rx.recv_timeout(Duration::from_secs(15)) {
            Ok(Ok(())) => {
                *rt_guard = Some(EngineRuntime {
                    stop_tx: Some(stop_tx),
                    thread: Some(thread),
                });
                *self.started_at.lock().unwrap() = Some(pathutil::now_string());
                self.logger.info("引擎已启动（管理员模式，WinDivert 数据面就绪）");
                Ok(())
            }
            Ok(Err(e)) => {
                let _ = thread.join();
                self.tunnels.stop_all();
                *self.reload_tx.lock().unwrap() = None;
                if e.contains(dataplane::DRIVER_BLOCKED_HINT) {
                    *self.driver_blocked_error.lock().unwrap() = Some(e.clone());
                }
                self.logger.error(format!("引擎启动失败：{}", e));
                Err(e)
            }
            Err(_) => {
                let _ = stop_tx.send(());
                let _ = thread.join();
                self.tunnels.stop_all();
                *self.reload_tx.lock().unwrap() = None;
                Err("引擎启动超时".into())
            }
        }
    }

    pub fn stop_engine(&self) -> Result<(), String> {
        let mut rt_guard = self.runtime.lock().unwrap();
        let Some(mut rt) = rt_guard.take() else {
            return Err("引擎未在运行".into());
        };
        if let Some(tx) = rt.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(th) = rt.thread.take() {
            let _ = th.join();
        }
        // 停止引擎后关闭所有按需建立的 OpenVPN 隧道并清理回退路由
        self.tunnels.stop_all();
        *self.reload_tx.lock().unwrap() = None;
        *self.started_at.lock().unwrap() = None;
        // 停止引擎恢复默认：监控停止并释放连接记录，日志恢复启用
        self.conns.set_enabled(false);
        self.logger.set_enabled(true);
        self.logger.info("引擎已停止，所有流量恢复直连");
        Ok(())
    }

    pub fn config(&self) -> Arc<Config> {
        self.rules.config()
    }

    pub fn status(&self) -> EngineStatus {
        let cfg = self.rules.config();
        let caps = self.udp_caps.snapshot();
        let engine_running = self.is_engine_running();
        let openvpn_path = ovpn::current_openvpn_display(&self.ui_config_path);
        let proxies = cfg
            .proxies
            .iter()
            .map(|p| {
                let c = caps.get(&p.name).cloned().unwrap_or_default();
                let mut udp_state = if c.state.is_empty() { "unknown".into() } else { c.state };
                let mut udp_detail = c.detail;
                let mut ovpn_file = String::new();
                let mut ovpn_path = String::new();
                let mut tunnel_state = String::new();
                let mut tunnel_detail = String::new();
                if p.protocol == "ovpn" {
                    if let Some(f) = p.ovpn_file.as_deref() {
                        ovpn_file = f.to_string();
                        ovpn_path = self.ovpn_dir.join(f).to_string_lossy().to_string();
                    }
                    udp_state = "supported".into();
                    udp_detail = "OpenVPN 隧道".into();
                    let st = if engine_running {
                        self.tunnels.status_for(&p.name)
                    } else {
                        ovpn::TunnelStatus {
                            phase: "stopped".into(),
                            detail: String::new(),
                        }
                    };
                    tunnel_state = st.phase;
                    tunnel_detail = st.detail;
                } else if p.protocol != "socks5" && udp_state == "unknown" {
                    udp_state = "unsupported".into();
                    udp_detail = "HTTP 代理不支持 UDP".into();
                }
                ProxyView {
                    name: p.name.clone(),
                    protocol: p.protocol.clone(),
                    host: p.host.clone(),
                    port: p.port,
                    username: p.username.clone(),
                    password_set: !p.password.is_empty(),
                    udp_state,
                    udp_detail,
                    ovpn_file,
                    ovpn_path,
                    tunnel_state,
                    tunnel_detail,
                }
            })
            .collect();
        EngineStatus {
            engine_running,
            started_at: self.started_at.lock().unwrap().clone(),
            config_path: self.config_path.to_string_lossy().to_string(),
            log_path: self
                .logger
                .path()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
            version: APP_VERSION.to_string(),
            app_name: APP_NAME.to_string(),
            exempt_lan: cfg.exempt_lan,
            proxies,
            rules: cfg.rules.clone(),
            attachments: self.rules.list_attachments(),
            connections: self.conns.snapshot(),
            openvpn_path,
            logs_enabled: self.logger.is_enabled(),
            monitor_enabled: self.conns.is_enabled(),
            driver_blocked_error: self.driver_blocked_error.lock().unwrap().clone(),
        }
    }

    fn commit_config(&self, cfg: Config) -> Result<(), String> {
        cfg.validate()?;
        cfg.save(&self.config_path)?;
        let names: Vec<String> = cfg.proxies.iter().map(|p| p.name.clone()).collect();
        self.tunnels.sync(&cfg);
        self.rules.update_config(cfg);
        self.udp_caps.reset(&names);
        *self.last_mtime.lock().unwrap() = file_mtime(&self.config_path);
        bump_reload(&self.reload_tx);
        Ok(())
    }

    fn mutate_config<F, T>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&mut Config) -> Result<T, String>,
    {
        let _guard = self.config_lock.lock().unwrap();
        let mut cfg = Config::load(&self.config_path)?;
        let out = f(&mut cfg)?;
        self.commit_config(cfg)?;
        Ok(out)
    }

    pub fn reload_from_disk(&self) -> Result<(), String> {
        let _guard = self.config_lock.lock().unwrap();
        let cfg = Config::load(&self.config_path)?;
        let names: Vec<String> = cfg.proxies.iter().map(|p| p.name.clone()).collect();
        self.tunnels.sync(&cfg);
        self.rules.update_config(cfg);
        self.udp_caps.reset(&names);
        *self.last_mtime.lock().unwrap() = file_mtime(&self.config_path);
        bump_reload(&self.reload_tx);
        self.logger.info("已手动重载配置");
        Ok(())
    }

    pub fn upsert_proxy(&self, proxy: ProxyConfig) -> Result<(), String> {
        self.mutate_config(|cfg| cfg.upsert_proxy(proxy))
    }

    pub fn add_proxy(&self, proxy: ProxyConfig) -> Result<(), String> {
        if proxy.protocol == "ovpn" {
            return self.add_proxy_ext(proxy, None);
        }
        let name = proxy.name.clone();
        self.mutate_config(|cfg| cfg.add_proxy(proxy))?;
        self.logger.info(format!("新增代理：{}", name));
        Ok(())
    }

    /// 添加代理（OVPN 需提供本地 .ovpn 源文件，由程序复制到 ovpn/ 并自动命名）。
    pub fn add_proxy_ext(&self, mut proxy: ProxyConfig, ovpn_source: Option<&std::path::Path>) -> Result<(), String> {
        let proto = config::normalize_protocol(&proxy.protocol)
            .ok_or_else(|| format!("不支持的代理协议：{}", proxy.protocol))?;
        proxy.protocol = proto;
        if proxy.protocol != "ovpn" {
            return self.add_proxy(proxy);
        }
        let src = ovpn_source.ok_or_else(|| "请选择 .ovpn 文件".to_string())?;
        let name = proxy.name.clone();
        let _guard = self.config_lock.lock().unwrap();
        let mut cfg = Config::load(&self.config_path)?;
        if cfg.proxies.iter().any(|p| p.name == proxy.name) {
            return Err(format!("代理名称已存在：{}", proxy.name));
        }
        let file_name = config::next_ovpn_file_name(&cfg, &self.ovpn_dir);
        config::copy_ovpn_source(src, &self.ovpn_dir, &file_name)?;
        proxy.ovpn_file = Some(file_name.clone());
        proxy.host.clear();
        proxy.port = 0;
        let result = (|| -> Result<(), String> {
            cfg.add_proxy(proxy.clone())?;
            self.commit_config(cfg)?;
            Ok(())
        })();
        if let Err(e) = result {
            let _ = config::delete_managed_ovpn(&self.ovpn_dir, &file_name);
            return Err(e);
        }
        self.logger.info(format!("新增代理：{}（OVPN 文件 {}）", name, file_name));
        Ok(())
    }

    pub fn update_proxy(&self, orig_name: &str, proxy: ProxyConfig) -> Result<(), String> {
        if proxy.protocol == "ovpn" && proxy.ovpn_file.is_none() {
            return self.update_proxy_ext(orig_name, proxy, None);
        }
        let old = orig_name.trim().to_string();
        let new_name = proxy.name.trim().to_string();
        let old_proxy = self.config().proxy(&old).cloned();
        self.mutate_config(|cfg| cfg.update_proxy(&old, proxy))?;
        if new_name != old {
            self.rules.rename_proxy_refs(&old, &new_name);
            self.logger.info(format!("代理改名：{} -> {}", old, new_name));
        } else {
            self.logger.info(format!("修改代理：{}", old));
        }
        // 从 OVPN 改为普通代理：清理隧道与旧托管文件
        if let Some(op) = old_proxy {
            if op.protocol == "ovpn" {
                self.tunnels.stop_tunnel(&old);
                self.tunnels.stop_tunnel(&new_name);
                if let Some(f) = op.ovpn_file.as_deref() {
                    if let Err(e) = config::delete_managed_ovpn(&self.ovpn_dir, f) {
                        self.logger.warn(format!("[OVPN] 删除旧 .ovpn 文件失败：{}", e));
                    }
                }
            }
        }
        Ok(())
    }

    /// 修改代理（OVPN 可提供新的本地 .ovpn 源文件以覆盖托管文件；不提供则保留原文件）。
    pub fn update_proxy_ext(
        &self,
        orig_name: &str,
        mut proxy: ProxyConfig,
        ovpn_source: Option<&std::path::Path>,
    ) -> Result<(), String> {
        let proto = config::normalize_protocol(&proxy.protocol)
            .ok_or_else(|| format!("不支持的代理协议：{}", proxy.protocol))?;
        proxy.protocol = proto;
        if proxy.protocol != "ovpn" {
            return self.update_proxy(orig_name, proxy);
        }
        let old = orig_name.trim().to_string();
        let new_name = proxy.name.trim().to_string();
        let _guard = self.config_lock.lock().unwrap();
        let mut cfg = Config::load(&self.config_path)?;
        let old_proxy = cfg
            .proxy(&old)
            .cloned()
            .ok_or_else(|| format!("代理不存在：{}", old))?;
        let existing_file = if old_proxy.protocol == "ovpn" {
            old_proxy.ovpn_file.clone()
        } else {
            None
        };
        let target_file = match &existing_file {
            Some(f) => f.clone(),
            None => config::next_ovpn_file_name(&cfg, &self.ovpn_dir),
        };
        if existing_file.is_none() && ovpn_source.is_none() {
            return Err("请选择 .ovpn 文件".into());
        }
        let target_path = self.ovpn_dir.join(&target_file);
        let old_bytes = std::fs::read(&target_path).ok();
        let file_changed = ovpn_source.is_some();
        if let Some(src) = ovpn_source {
            config::copy_ovpn_source(src, &self.ovpn_dir, &target_file)?;
        }
        proxy.ovpn_file = Some(target_file.clone());
        proxy.host.clear();
        proxy.port = 0;
        let result = (|| -> Result<(), String> {
            cfg.update_proxy(&old, proxy.clone())?;
            self.commit_config(cfg)?;
            Ok(())
        })();
        if let Err(e) = result {
            if file_changed {
                match old_bytes {
                    Some(b) => {
                        let _ = pathutil::atomic_write_bytes(&target_path, &b);
                    }
                    None => {
                        let _ = std::fs::remove_file(&target_path);
                    }
                }
            }
            return Err(e);
        }
        // 成功：停止旧隧道（下次命中/测试按新配置启动），同步改名引用
        self.tunnels.stop_tunnel(&old);
        self.tunnels.stop_tunnel(&new_name);
        if new_name != old {
            self.rules.rename_proxy_refs(&old, &new_name);
            self.logger.info(format!("代理改名：{} -> {}", old, new_name));
        } else {
            self.logger.info(format!("修改代理：{}", old));
        }
        if file_changed {
            self.logger.info(format!("[OVPN] 代理 '{}' 已更新 .ovpn 文件：{}", new_name, target_file));
        }
        Ok(())
    }

    pub fn remove_proxy(&self, name: &str) -> Result<(), String> {
        let proxy = self.config().proxy(name).cloned();
        self.mutate_config(|cfg| cfg.remove_proxy(name))?;
        self.tunnels.stop_tunnel(name);
        self.rules.detach_by_proxy(name);
        if let Some(p) = proxy {
            if p.protocol == "ovpn" {
                if let Some(f) = p.ovpn_file.as_deref() {
                    match config::delete_managed_ovpn(&self.ovpn_dir, f) {
                        Ok(()) => self.logger.info(format!("[OVPN] 已删除代理 '{}' 的 .ovpn 文件：{}", name, f)),
                        Err(e) => self.logger.warn(format!("[OVPN] 删除代理 '{}' 的 .ovpn 文件失败：{}", name, e)),
                    }
                }
            }
        }
        Ok(())
    }

    /// 测试代理连通性：普通代理走既有上游；OVPN 在引擎运行时复用/按需建立隧道，
    /// 引擎未运行时临时起隧道测试并在结束后关闭。
    pub async fn test_proxy(&self, proxy: &ProxyConfig) -> Result<(String, u64), String> {
        if proxy.protocol != "ovpn" {
            return crate::upstream::test_proxy(proxy).await;
        }
        if self.is_engine_running() {
            let info = self.tunnels.ensure_ready(proxy, Duration::from_secs(15)).await?;
            crate::upstream::test_ovpn_with_info(&info).await
        } else {
            crate::upstream::test_ovpn_standalone(proxy, &self.ovpn_dir, &self.ovpn_runtime_root, &self.ui_config_path).await
        }
    }

    /// 从文本文件批量导入代理（每行一条）。
    /// 命名规则：`前缀-序号`；若同名且 host+port 完全相同则覆盖，同名但地址不同则追加 `-2`、`-3` 后缀。
    pub fn import_proxy_file(&self, prefix: &str, protocol: &str, path: &std::path::Path) -> Result<ImportSummary, String> {
        let proto = config::normalize_protocol(protocol)
            .ok_or_else(|| format!("不支持的代理协议：{}（仅支持 http/https/socks5）", protocol))?;
        if proto == "ovpn" {
            return Err("OpenVPN 代理请通过 .ovpn 文件添加".into());
        }
        let prefix = prefix.trim();
        if prefix.is_empty() {
            return Err("代理名称前缀不能为空".into());
        }
        let raw = std::fs::read_to_string(path).map_err(|e| format!("读取代理文件失败：{}", e))?;
        let parsed = config::parse_proxy_text(&raw, &proto)?;
        let sep = if prefix.ends_with('-') || prefix.ends_with('_') { "" } else { "-" };
        self.mutate_config(|cfg| {
            let mut added = 0usize;
            let mut updated = 0usize;
            let mut names = Vec::new();
            for (i, item) in parsed.iter().enumerate() {
                let base = format!("{}{}{}", prefix, sep, i + 1);
                let chosen = resolve_import_name(cfg, &base, &item.host, item.port);
                let pc = ProxyConfig {
                    name: chosen.clone(),
                    protocol: item.protocol.clone().unwrap_or_else(|| proto.clone()),
                    host: item.host.clone(),
                    port: item.port,
                    username: item.username.clone(),
                    password: item.password.clone(),
                    ovpn_file: None,
                };
                if let Some(pos) = cfg.proxies.iter().position(|p| p.name == chosen) {
                    cfg.proxies[pos] = pc;
                    updated += 1;
                } else {
                    cfg.proxies.push(pc);
                    added += 1;
                }
                names.push(chosen);
            }
            cfg.validate()?;
            Ok(ImportSummary {
                total: parsed.len(),
                added,
                updated,
                names,
            })
        })
    }

    pub fn add_rule(&self, kind: &str, value: &str, proxy: &str) -> Result<Rule, String> {
        self.mutate_config(|cfg| cfg.add_rule(kind, value, proxy))
    }

    pub fn remove_rule(&self, id: &str) -> Result<(), String> {
        self.mutate_config(|cfg| cfg.remove_rule(id).map(|_| ()))
    }

    pub fn set_rule_enabled(&self, id: &str, enabled: bool) -> Result<(), String> {
        self.mutate_config(|cfg| cfg.set_rule_enabled(id, enabled))
    }

    pub fn get_proxy_secret(&self, name: &str) -> Result<(String, String), String> {
        let cfg = self.rules.config();
        let p = cfg.proxy(name).ok_or_else(|| format!("代理不存在：{}", name))?;
        Ok((p.username.clone(), p.password.clone()))
    }

    pub fn attach_pid(&self, pid: u32, proxy: &str) -> Result<(), String> {
        self.rules.attach(pid, proxy)?;
        self.logger.info(format!("临时绑定：PID {} -> 代理 '{}'", pid, proxy));
        Ok(())
    }

    pub fn detach_pid(&self, pid: u32) -> bool {
        let ok = self.rules.detach(pid);
        if ok {
            self.logger.info(format!("解除临时绑定：PID {}", pid));
        }
        ok
    }

    pub fn list_attachments(&self) -> Vec<AttachRow> {
        self.rules.list_attachments()
    }

    pub fn list_connections(&self) -> Vec<ActiveConn> {
        self.conns.snapshot()
    }

    fn collect_proc_base(&self) -> Vec<ProcBaseRow> {
        let cfg = self.rules.config();
        let has_dir = cfg.rules.iter().any(|r| r.enabled && r.kind == "dir");
        let snap = sys::process_snapshot();
        let mut rows: Vec<ProcBaseRow> = Vec::with_capacity(snap.len());
        for (pid, _ppid, pname) in snap {
            if pid == 0 {
                continue;
            }
            // 底层过滤系统进程：Session 0 的 Windows 系统/服务进程全部隐藏；
            // 当前用户会话中的核心系统进程（csrss/winlogon/dwm/svchost 等）同样隐藏，只保留用户进程。
            if sys::process_session_id(pid) == Some(0) || is_core_system_process(&pname) {
                continue;
            }
            let exe = sys::process_exe_path(pid).unwrap_or_default();
            let name = if !exe.is_empty() { file_name_of(&exe) } else { pname.clone() };
            let exe_disp = if exe.is_empty() { format!("(系统进程 {})", pname) } else { exe.clone() };
            let dec = self.rules.decide(pid);
            let cwd = if has_dir && !exe.is_empty() {
                let ct = sys::process_create_time(pid);
                self.resolver.cwd(pid, ct)
            } else {
                None
            };
            rows.push(ProcBaseRow {
                pid,
                name,
                exe: exe_disp,
                cwd,
                matched_proxy: dec.proxy.map(|p| p.name),
                matched_by: dec.matched_by,
            });
        }
        rows
    }

    fn get_proc_base(&self, force: bool) -> Vec<ProcBaseRow> {
        let mut g = self.proc_cache.lock().unwrap();
        if !force {
            if let Some(c) = g.as_ref() {
                if c.built_at.elapsed() < Duration::from_secs(4) {
                    return c.rows.clone();
                }
            }
        }
        let rows = self.collect_proc_base();
        *g = Some(ProcCache {
            built_at: Instant::now(),
            rows: rows.clone(),
        });
        rows
    }

    /// 进程分页查询：后端缓存基础行（4s TTL，force 可强制刷新），按过滤/排序切片返回；
    /// 图标只为本次返回的切片行按需提取（磁盘/exe 路径缓存），避免全量加载与重复提取。
    #[allow(clippy::too_many_arguments)]
    pub fn list_processes_page(
        &self,
        filter: Option<&str>,
        sort_by: Option<&str>,
        sort_dir: Option<&str>,
        offset: usize,
        limit: usize,
        with_icons: bool,
        force: bool,
    ) -> ProcessPage {
        let base = self.get_proc_base(force);
        let filter_l = filter.unwrap_or("").trim().to_lowercase();
        let mut rows: Vec<ProcBaseRow> = base
            .into_iter()
            .filter(|r| {
                if filter_l.is_empty() {
                    return true;
                }
                let hay = format!("{} {} {}", r.pid, r.name, r.exe).to_lowercase();
                hay.contains(&filter_l)
            })
            .collect();
        let sb = sort_by.unwrap_or("name");
        let desc = sort_dir.map(|d| d.eq_ignore_ascii_case("desc")).unwrap_or(false);
        rows.sort_by(|a, b| {
            let ord = match sb {
                "pid" => a.pid.cmp(&b.pid),
                "match" => {
                    let ka = format!("{}|{}", a.matched_proxy.clone().unwrap_or_default(), a.matched_by);
                    let kb = format!("{}|{}", b.matched_proxy.clone().unwrap_or_default(), b.matched_by);
                    ka.to_lowercase().cmp(&kb.to_lowercase())
                }
                "exe" => a.exe.to_lowercase().cmp(&b.exe.to_lowercase()),
                _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            };
            let ord = if desc { ord.reverse() } else { ord };
            ord.then(a.pid.cmp(&b.pid))
        });
        let total = rows.len();
        let limit = if limit == 0 { 60 } else { limit };
        let start = offset.min(total);
        let end = start.saturating_add(limit).min(total);
        let out_rows = rows[start..end]
            .iter()
            .map(|r| ProcessRow {
                pid: r.pid,
                name: r.name.clone(),
                exe: r.exe.clone(),
                cwd: r.cwd.clone(),
                matched_proxy: r.matched_proxy.clone(),
                matched_by: r.matched_by.clone(),
                icon: if with_icons && !r.exe.starts_with('(') {
                    self.resolver.icon_data_url(&r.exe)
                } else {
                    None
                },
            })
            .collect();
        ProcessPage {
            total,
            offset: start,
            limit,
            rows: out_rows,
        }
    }

    pub fn list_processes(&self, filter: Option<&str>, with_icons: bool) -> Vec<ProcessRow> {
        self.list_processes_page(filter, Some("name"), Some("asc"), 0, usize::MAX / 2, with_icons, false)
            .rows
    }
}

impl Drop for EngineService {
    fn drop(&mut self) {
        self.watcher_stop.store(true, Ordering::Relaxed);
        let _ = self.stop_engine();
        self.tunnels.stop_all();
        drop(self.host_mutex.take());
    }
}

/// 导入命名的同名冲突处理：同名且 host+port 完全相同则覆盖（沿用原名）；同名但地址不同则追加 `-2`、`-3`… 后缀。
fn resolve_import_name(cfg: &Config, base: &str, host: &str, port: u16) -> String {
    let same_endpoint = |p: &ProxyConfig| p.host.eq_ignore_ascii_case(host) && p.port == port;
    match cfg.proxies.iter().find(|p| p.name == base) {
        None => return base.to_string(),
        Some(existing) if same_endpoint(existing) => return base.to_string(),
        Some(_) => {}
    }
    let mut n = 2u32;
    loop {
        let cand = format!("{}-{}", base, n);
        match cfg.proxies.iter().find(|p| p.name == cand) {
            None => return cand,
            Some(existing) if same_endpoint(existing) => return cand,
            Some(_) => n += 1,
        }
    }
}

fn bump_reload(tx: &Arc<Mutex<Option<watch::Sender<u64>>>>) {
    if let Some(sender) = tx.lock().unwrap().as_ref() {
        let cur = *sender.borrow();
        let _ = sender.send(cur.wrapping_add(1));
    }
}

#[allow(clippy::too_many_arguments)]
fn engine_thread_main(
    rules: Arc<RuleEngine>,
    resolver: Arc<ProcessResolver>,
    conns: Arc<ConnTable>,
    udp_caps: Arc<UdpCaps>,
    logger: Arc<Logger>,
    tunnels: Arc<TunnelManager>,
    reload_rx: watch::Receiver<u64>,
    stop_rx: oneshot::Receiver<()>,
    ready_tx: std::sync::mpsc::SyncSender<Result<(), String>>,
) {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            let _ = ready_tx.send(Err(format!("创建 Tokio 运行时失败：{}", e)));
            return;
        }
    };

    // 绑定本地中转 TCP 监听
    let bound = rt.block_on(async {
        // 中转监听绑定到本机地址（0.0.0.0 / ::），客户端报文经入向注入抵达本机真实地址
        let l4 = tokio::net::TcpListener::bind(("0.0.0.0", 0))
            .await
            .map_err(|e| format!("绑定 IPv4 TCP 中转端口失败：{}", e))?;
        let p4 = l4.local_addr().map_err(|e| e.to_string())?.port();
        let l6 = tokio::net::TcpListener::bind(("::", 0)).await.ok();
        let p6 = l6
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(p4);
        Ok::<_, String>((l4, l6, p4, p6))
    });
    let (l4, l6, p4, p6) = match bound {
        Ok(v) => v,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };

    let nat = Arc::new(Mutex::new(TcpNatTable::new()));
    let (udp_tx, udp_rx) = tokio::sync::mpsc::unbounded_channel::<UdpJob>();
    let dp = match dataplane::start_dataplane(
        p4,
        p6,
        rules.clone(),
        resolver.clone(),
        nat.clone(),
        udp_tx,
        tunnels.bypass_pids(),
        logger.clone(),
    ) {
        Ok(d) => d,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };
    let out_handle = dp.out.clone();

    let shared = Arc::new(RelayShared {
        nat: nat.clone(),
        conns,
        logger: logger.clone(),
        udp_caps,
        rules,
        resolver,
        tunnels,
        sni_domains: relay::SniDomainCache::new(),
    });

    // 启动中转与 UDP 任务
    rt.spawn(relay::tcp_accept_loop(l4, shared.clone()));
    if let Some(l6) = l6 {
        rt.spawn(relay::tcp_accept_loop(l6, shared.clone()));
    } else {
        logger.warn("IPv6 本地中转端口 [::1] 绑定失败，IPv6 代理连接将不可用");
    }
    rt.spawn(relay::UdpManager::new(shared, out_handle, udp_rx, reload_rx).run());

    logger.info(format!(
        "WinDivert 数据面已就绪：TCP 中转端口 IPv4={} IPv6={}",
        p4, p6
    ));
    let _ = ready_tx.send(Ok(()));

    // 等待停止信号
    let _ = rt.block_on(async move {
        let _ = stop_rx.await;
    });
    logger.info("正在清理 WinDivert 数据面与本地中转...");
    dp.stop();
    drop(rt);
}
