//! GUI 宿主：Tauri 2 + 托盘 + WebView 生命周期；管理 AppState 与退出策略。

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};

use tauri::{Manager, RunEvent};

use crate::engine::EngineService;
use crate::ipc::{self, Request};
use crate::pathutil;
use crate::ui_settings::{UiConfig, WindowRect};

pub struct AppState {
    pub service: Arc<EngineService>,
    pub ui_config: Mutex<UiConfig>,
    pub ui_config_path: PathBuf,
    pub ipc_shutdown: Mutex<Option<tokio::sync::watch::Sender<bool>>>,
    pub creating_window: AtomicBool,
    /// 手动启动且开启「启动时直接启动引擎」时置 true，前端 bootstrap 读取一次后清除。
    pub prompt_start_engine: AtomicBool,
}

impl AppState {
    pub fn save_ui_config(&self) {
        let g = self.ui_config.lock().unwrap();
        let _ = g.save(&self.ui_config_path);
    }
}

static APP_HANDLE: OnceLock<tauri::AppHandle> = OnceLock::new();

/// 通过 IPC 的 show_window 请求唤起已有 GUI 实例的窗口。
pub fn show_main_window_global() {
    if let Some(app) = APP_HANDLE.get() {
        crate::window::show_main_window(app);
    }
}

pub fn run_gui(tray_only: bool) -> Result<(), String> {
    pathutil::ensure_data_layout();
    // 单实例：若已有宿主运行，尝试唤起已有窗口后退出
    if let Ok(resp) = ipc::call(&Request::Ping) {
        if resp.ok {
            let _ = ipc::call(&Request::ShowWindow);
            return Ok(());
        }
    }

    let config_path = pathutil::default_config_path();
    let ui_config_path = pathutil::default_ui_config_path();
    let service = EngineService::new(config_path, ui_config_path.clone(), false)?;
    let ui_cfg = UiConfig::load(&ui_config_path);
    let prompt_start_engine = !tray_only && ui_cfg.auto_start_engine;
    let tray_auto_start = tray_only && ui_cfg.auto_start_engine;
    let app_state = AppState {
        service: service.clone(),
        ui_config: Mutex::new(ui_cfg),
        ui_config_path,
        ipc_shutdown: Mutex::new(None),
        creating_window: AtomicBool::new(false),
        prompt_start_engine: AtomicBool::new(prompt_start_engine),
    };

    let service_for_setup = service.clone();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            crate::window::show_main_window(app);
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            crate::commands::bootstrap,
            crate::commands::get_status,
            crate::commands::start_engine,
            crate::commands::stop_engine,
            crate::commands::add_proxy,
            crate::commands::update_proxy,
            crate::commands::delete_proxy,
            crate::commands::get_proxy_secret,
            crate::commands::import_proxy_file,
            crate::commands::parse_proxy_line,
            crate::commands::test_proxy,
            crate::commands::add_rule,
            crate::commands::delete_rule,
            crate::commands::set_rule_enabled,
            crate::commands::list_processes,
            crate::commands::attach_pid,
            crate::commands::detach_pid,
            crate::commands::get_connections,
            crate::commands::get_logs,
            crate::commands::clear_logs,
            crate::commands::ack_driver_blocked_error,
            crate::commands::set_logs_enabled,
            crate::commands::set_monitor_enabled,
            crate::commands::probe_openvpn_path,
            crate::commands::get_ui_settings,
            crate::commands::set_ui_settings,
            crate::commands::set_last_tab,
            crate::commands::ui_ready,
            crate::commands::hide_to_tray,
            crate::commands::quit_app,
            crate::commands::open_config_dir,
            crate::commands::pick_path,
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let _ = APP_HANDLE.set(handle.clone());
            let (tx, _th) = ipc::start_server(service_for_setup.clone());
            app.state::<AppState>().ipc_shutdown.lock().unwrap().replace(tx);
            crate::tray::setup_tray(&handle)?;
            crate::tray::refresh_tray(&handle);
            if !tray_only {
                crate::window::show_main_window(&handle);
            }
            if tray_auto_start {
                // 登录 Windows 后自动以 --tray 启动：按设置直接启动引擎（不弹询问框）
                handle
                    .state::<AppState>()
                    .service
                    .logger
                    .info("登录自启（--tray）：按设置直接启动引擎");
                let h = handle.clone();
                std::thread::spawn(move || {
                    let _ = crate::tray::start_engine_action(&h);
                });
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .map_err(|e| format!("构建 Tauri 应用失败：{}", e))?;

    app.run(move |app_handle, event| match event {
        RunEvent::ExitRequested { api, code, .. } => {
            if code.is_none() {
                api.prevent_exit();
            }
        }
        RunEvent::Exit => {
            let state = app_handle.state::<AppState>();
            let _ = state.service.stop_engine();
            if let Some(tx) = state.ipc_shutdown.lock().unwrap().take() {
                let _ = tx.send(true);
            };
        }
        _ => {}
    });
    Ok(())
}

// 保持 WindowRect 导入被使用（供后续按需扩展）
#[allow(dead_code)]
fn _default_rect() -> WindowRect {
    WindowRect::default()
}
