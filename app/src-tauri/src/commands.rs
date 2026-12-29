//! Tauri commands：前端与 Rust 后端的全部接口。

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;

use crate::app::AppState;
use crate::config::{self, ProxyConfig, Rule};
use crate::engine::{EngineStatus, ImportSummary, ProcessPage};
use crate::logger::LogEntry;
use crate::state::ActiveConn;
use crate::tray;
use crate::ui_settings::UiConfig;

#[derive(Serialize)]
pub struct Bootstrap {
    pub status: EngineStatus,
    pub ui_settings: UiConfig,
    pub exe_path: String,
    /// 仅在手动启动且开启「启动时直接启动引擎」的首次引导时为 true，前端据此弹出倒计时确认框。
    pub prompt_start_engine: bool,
    /// 启动清理提示（如 .ovpn 文件缺失导致代理与引用规则被移除）
    pub startup_notices: Vec<String>,
}

fn default_protocol_input() -> String {
    "socks5".into()
}

#[derive(Deserialize)]
pub struct ProxyInput {
    pub name: String,
    #[serde(default = "default_protocol_input")]
    pub protocol: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// OVPN 添加/编辑时选择的本地 .ovpn 文件路径（不落盘）
    #[serde(default, rename = "ovpnSource", alias = "ovpn_source")]
    pub ovpn_source: Option<String>,
}

#[derive(Serialize)]
pub struct Secret {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct TestResult {
    pub ok: bool,
    pub exit_ip: String,
    pub latency_ms: u64,
    pub error: String,
}

#[derive(Serialize)]
pub struct ParsedProxyView {
    pub protocol: Option<String>,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

#[tauri::command]
pub fn bootstrap(state: State<AppState>) -> Bootstrap {
    let prompt_start_engine = state
        .prompt_start_engine
        .swap(false, std::sync::atomic::Ordering::SeqCst)
        && !state.service.is_engine_running();
    Bootstrap {
        status: state.service.status(),
        ui_settings: state.ui_config.lock().unwrap().clone(),
        exe_path: std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default(),
        prompt_start_engine,
        startup_notices: state.service.take_startup_notices(),
    }
}

#[tauri::command]
pub fn get_status(state: State<AppState>) -> EngineStatus {
    state.service.status()
}

#[tauri::command]
pub async fn start_engine(app: AppHandle) -> Result<EngineStatus, String> {
    let a = app.clone();
    tokio::task::spawn_blocking(move || tray::start_engine_action(&a))
        .await
        .map_err(|e| e.to_string())??;
    Ok(app.state::<AppState>().service.status())
}

#[tauri::command]
pub async fn stop_engine(app: AppHandle) -> Result<EngineStatus, String> {
    let a = app.clone();
    tokio::task::spawn_blocking(move || tray::stop_engine_action(&a))
        .await
        .map_err(|e| e.to_string())??;
    Ok(app.state::<AppState>().service.status())
}

fn proxy_from_input(proxy: ProxyInput) -> Result<(ProxyConfig, Option<String>), String> {
    let protocol = config::normalize_protocol(&proxy.protocol)
        .ok_or_else(|| format!("不支持的代理协议：{}（仅支持 http/https/socks5/ovpn）", proxy.protocol))?;
    Ok((
        ProxyConfig {
            name: proxy.name.trim().to_string(),
            protocol,
            host: proxy.host.trim().to_string(),
            port: proxy.port,
            username: proxy.username,
            password: proxy.password,
            ovpn_file: None,
        },
        proxy.ovpn_source,
    ))
}

/// 添加代理（名称已存在时报错；OVPN 需提供本地 .ovpn 文件路径）。
#[tauri::command]
pub fn add_proxy(app: AppHandle, state: State<AppState>, proxy: ProxyInput) -> Result<(), String> {
    let (p, src) = proxy_from_input(proxy)?;
    state
        .service
        .add_proxy_ext(p, src.as_deref().map(std::path::Path::new))?;
    tray::refresh_tray(&app);
    Ok(())
}

/// 修改代理（orig_name 为原名称，可改名并同步规则/绑定引用；OVPN 可提供新 .ovpn 文件覆盖）。
#[tauri::command]
pub fn update_proxy(app: AppHandle, state: State<AppState>, orig_name: String, proxy: ProxyInput) -> Result<(), String> {
    let (p, src) = proxy_from_input(proxy)?;
    state
        .service
        .update_proxy_ext(&orig_name, p, src.as_deref().map(std::path::Path::new))?;
    tray::refresh_tray(&app);
    Ok(())
}

/// 解析单行代理文本（供“添加代理”快速解析使用，也用于预览格式兼容性）。
#[tauri::command]
pub fn parse_proxy_line(line: String) -> Result<ParsedProxyView, String> {
    let p = config::parse_proxy_line(&line)?;
    Ok(ParsedProxyView {
        protocol: p.protocol,
        host: p.host,
        port: p.port,
        username: p.username,
        password: p.password,
    })
}

#[tauri::command]
pub fn delete_proxy(app: AppHandle, state: State<AppState>, name: String) -> Result<(), String> {
    state.service.remove_proxy(&name)?;
    tray::refresh_tray(&app);
    Ok(())
}

#[tauri::command]
pub fn get_proxy_secret(state: State<AppState>, name: String) -> Result<Secret, String> {
    let (username, password) = state.service.get_proxy_secret(&name)?;
    Ok(Secret { username, password })
}

#[tauri::command]
pub fn import_proxy_file(
    app: AppHandle,
    state: State<AppState>,
    prefix: String,
    protocol: String,
    path: String,
) -> Result<ImportSummary, String> {
    let summary = state
        .service
        .import_proxy_file(&prefix, &protocol, std::path::Path::new(&path))?;
    tray::refresh_tray(&app);
    Ok(summary)
}

#[tauri::command]
pub async fn test_proxy(state: State<'_, AppState>, name: String) -> Result<TestResult, String> {
    let svc = state.service.clone();
    let cfg = svc.config();
    let proxy = cfg.proxy(&name).cloned().ok_or_else(|| format!("代理不存在：{}", name))?;
    match svc.test_proxy(&proxy).await {
        Ok((ip, ms)) => Ok(TestResult {
            ok: true,
            exit_ip: ip,
            latency_ms: ms,
            error: String::new(),
        }),
        Err(e) => Ok(TestResult {
            ok: false,
            exit_ip: String::new(),
            latency_ms: 0,
            error: e,
        }),
    }
}

#[tauri::command]
pub fn add_rule(app: AppHandle, state: State<AppState>, kind: String, value: String, proxy: String) -> Result<Rule, String> {
    let rule = state.service.add_rule(&kind, &value, &proxy)?;
    tray::refresh_tray(&app);
    Ok(rule)
}

#[tauri::command]
pub fn delete_rule(app: AppHandle, state: State<AppState>, id: String) -> Result<(), String> {
    state.service.remove_rule(&id)?;
    tray::refresh_tray(&app);
    Ok(())
}

#[tauri::command]
pub fn set_rule_enabled(app: AppHandle, state: State<AppState>, id: String, enabled: bool) -> Result<(), String> {
    state.service.set_rule_enabled(&id, enabled)?;
    tray::refresh_tray(&app);
    Ok(())
}

#[derive(Deserialize, Default)]
pub struct ProcessQuery {
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub sort_by: Option<String>,
    #[serde(default)]
    pub sort_dir: Option<String>,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub with_icons: Option<bool>,
    #[serde(default)]
    pub force: Option<bool>,
}

#[tauri::command]
pub async fn list_processes(state: State<'_, AppState>, query: Option<ProcessQuery>) -> Result<ProcessPage, String> {
    let q = query.unwrap_or_default();
    let svc = state.service.clone();
    tokio::task::spawn_blocking(move || {
        svc.list_processes_page(
            q.filter.as_deref(),
            q.sort_by.as_deref(),
            q.sort_dir.as_deref(),
            q.offset.unwrap_or(0),
            q.limit.unwrap_or(60),
            q.with_icons.unwrap_or(true),
            q.force.unwrap_or(false),
        )
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn attach_pid(state: State<AppState>, pid: u32, proxy: String) -> Result<(), String> {
    state.service.attach_pid(pid, &proxy)
}

#[tauri::command]
pub fn detach_pid(state: State<AppState>, pid: u32) -> Result<bool, String> {
    Ok(state.service.detach_pid(pid))
}

#[tauri::command]
pub fn get_connections(state: State<AppState>) -> Vec<ActiveConn> {
    state.service.list_connections()
}

#[tauri::command]
pub fn get_logs(state: State<AppState>, since_seq: Option<u64>, limit: Option<usize>) -> Vec<LogEntry> {
    match since_seq {
        Some(seq) if seq > 0 => state.service.logger.since(seq),
        _ => state.service.logger.recent(limit.unwrap_or(200)),
    }
}

#[tauri::command]
pub fn clear_logs(state: State<AppState>) {
    state.service.logger.clear();
}

/// 前端确认已阅读「WinDivert 驱动被安全软件拦截」弹窗后清除提示。
#[tauri::command]
pub fn ack_driver_blocked_error(state: State<AppState>) -> EngineStatus {
    state.service.clear_driver_blocked_error();
    state.service.status()
}

#[tauri::command]
pub fn set_logs_enabled(state: State<AppState>, enabled: bool) -> bool {
    state.service.logger.set_enabled(enabled);
    state.service.logger.is_enabled()
}

#[tauri::command]
pub fn set_monitor_enabled(state: State<AppState>, enabled: bool) -> Result<bool, String> {
    if enabled && !state.service.is_engine_running() {
        return Err("请先启动引擎".into());
    }
    state.service.conns.set_enabled(enabled);
    Ok(state.service.conns.is_enabled())
}

/// 自动探测 OpenVPN 路径并保存到 ui-config.json（覆盖原手动指定路径）；找不到则报错且不改动配置。
#[tauri::command]
pub fn probe_openvpn_path(state: State<AppState>) -> Result<UiConfig, String> {
    let detected = crate::ovpn::detect_openvpn_path()
        .ok_or_else(|| "未找到 OpenVPN（Program Files 与 PATH 均未找到 openvpn.exe）".to_string())?;
    let mut ui = state.ui_config.lock().unwrap();
    ui.openvpn_path = detected;
    let snap = ui.clone();
    drop(ui);
    snap.save(&state.ui_config_path)?;
    Ok(state.ui_config.lock().unwrap().clone())
}

#[tauri::command]
pub fn get_ui_settings(state: State<AppState>) -> UiConfig {
    state.ui_config.lock().unwrap().clone()
}

#[tauri::command]
pub fn set_ui_settings(
    state: State<AppState>,
    theme: Option<String>,
    autostart: Option<bool>,
    auto_start_engine: Option<bool>,
    openvpn_path: Option<String>,
) -> Result<UiConfig, String> {
    if let Some(t) = theme {
        if t != "dark" && t != "light" {
            return Err(format!("主题非法：{}", t));
        }
        let mut ui = state.ui_config.lock().unwrap();
        ui.theme = t;
        let snap = ui.clone();
        drop(ui);
        snap.save(&state.ui_config_path)?;
    }
    if let Some(a) = autostart {
        let mut ui = state.ui_config.lock().unwrap();
        ui.set_autostart(a)?;
        let snap = ui.clone();
        drop(ui);
        snap.save(&state.ui_config_path)?;
    }
    if let Some(s) = auto_start_engine {
        let mut ui = state.ui_config.lock().unwrap();
        ui.auto_start_engine = s;
        let snap = ui.clone();
        drop(ui);
        snap.save(&state.ui_config_path)?;
    }
    if let Some(p) = openvpn_path {
        let p = p.trim().to_string();
        if !p.is_empty() {
            let pb = std::path::PathBuf::from(&p);
            if !pb.is_file() {
                return Err(format!("OpenVPN 路径不存在：{}", p));
            }
        }
        let mut ui = state.ui_config.lock().unwrap();
        ui.openvpn_path = p;
        let snap = ui.clone();
        drop(ui);
        snap.save(&state.ui_config_path)?;
    }
    Ok(state.ui_config.lock().unwrap().clone())
}

#[tauri::command]
pub fn set_last_tab(state: State<AppState>, tab: String) -> Result<(), String> {
    let valid = matches!(tab.as_str(), "overview" | "proxies" | "rules" | "processes" | "settings");
    if !valid {
        return Err(format!("未知页签：{}", tab));
    }
    {
        let mut ui = state.ui_config.lock().unwrap();
        ui.last_tab = tab;
    }
    state.save_ui_config();
    Ok(())
}

#[tauri::command]
pub fn ui_ready(app: AppHandle) {
    crate::window::on_ui_ready(&app);
}

#[tauri::command]
pub fn hide_to_tray(app: AppHandle) -> Result<(), String> {
    crate::window::hide_to_tray_now(&app)
}

#[tauri::command]
pub fn quit_app(app: AppHandle) {
    std::thread::spawn(move || {
        tray::quit_app(&app);
    });
}

#[tauri::command]
pub fn open_config_dir(state: State<AppState>) -> Result<(), String> {
    let dir = state
        .service
        .config_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    std::process::Command::new("explorer.exe")
        .arg(&dir)
        .spawn()
        .map_err(|e| format!("打开配置目录失败：{}", e))?;
    Ok(())
}

/// 打开系统文件/文件夹选择对话框。kind: "exe" | "txt" | "ovpn" | "dir" | "any"
#[tauri::command]
pub async fn pick_path(app: AppHandle, kind: Option<String>) -> Result<Option<String>, String> {
    let res = tokio::task::spawn_blocking(move || {
        let dlg = app.dialog().file();
        let kind_s = kind.unwrap_or_else(|| "any".into());
        let picked = match kind_s.as_str() {
            "dir" => dlg.blocking_pick_folder(),
            "exe" => dlg.add_filter("可执行文件 (*.exe)", &["exe"]).blocking_pick_file(),
            "txt" => dlg.add_filter("文本文件 (*.txt)", &["txt"]).blocking_pick_file(),
            "ovpn" => dlg.add_filter("OpenVPN 配置 (*.ovpn)", &["ovpn"]).blocking_pick_file(),
            _ => dlg.blocking_pick_file(),
        };
        picked.and_then(|fp| fp.into_path().ok()).map(|p| p.to_string_lossy().to_string())
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(res)
}
