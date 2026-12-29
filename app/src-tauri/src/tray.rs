//! 托盘：动态两态图标、悬停提示、右键菜单、气泡通知，以及从托盘/UI 启停引擎的统一入口。

use std::sync::OnceLock;

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};
use tauri_plugin_notification::NotificationExt;

use crate::app::AppState;

pub const TRAY_ID: &str = "main-tray";
const ICON_STOPPED: &[u8] = include_bytes!("../icons/tray_stopped.png");
const ICON_RUNNING: &[u8] = include_bytes!("../icons/tray_running.png");

/// 托盘菜单中唯一的引擎启停项，文字随引擎状态在“启动引擎 / 停止引擎”间切换。
static ENGINE_MENU_ITEM: OnceLock<MenuItem<tauri::Wry>> = OnceLock::new();

pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "显示主界面", true, None::<&str>)?;
    let toggle = MenuItem::with_id(app, "toggle_engine", "启动引擎", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &sep1, &toggle, &sep2, &quit])?;
    let _ = ENGINE_MENU_ITEM.set(toggle);

    let icon = Image::from_bytes(ICON_STOPPED)?;
    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip("六度进程代理人 · 引擎已停止")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| {
            let id = event.id().as_ref();
            match id {
                "show" => crate::window::show_main_window(app),
                "toggle_engine" => {
                    let a = app.clone();
                    std::thread::spawn(move || {
                        let running = a.state::<AppState>().service.is_engine_running();
                        if running {
                            let _ = crate::tray::stop_engine_action(&a);
                        } else {
                            let _ = crate::tray::start_engine_action(&a);
                        }
                    });
                }
                "quit" => {
                    let a = app.clone();
                    std::thread::spawn(move || {
                        crate::tray::quit_app(&a);
                    });
                }
                _ => {}
            }
        })
        .on_tray_icon_event(|tray, event| match event {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } => {
                crate::window::show_main_window(tray.app_handle());
            }
            TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => {
                crate::window::show_main_window(tray.app_handle());
            }
            _ => {}
        })
        .build(app)?;
    Ok(())
}

pub fn refresh_tray(app: &AppHandle) {
    let state = app.state::<AppState>();
    let running = state.service.is_engine_running();
    let cfg = state.service.config();
    let tip = format!(
        "六度进程代理人 · {} · {} 个代理 · {} 条规则",
        if running { "引擎运行中" } else { "引擎已停止" },
        cfg.proxies.len(),
        cfg.rules.len()
    );
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let bytes = if running { ICON_RUNNING } else { ICON_STOPPED };
        if let Ok(img) = Image::from_bytes(bytes) {
            let _ = tray.set_icon(Some(img));
        }
        let _ = tray.set_tooltip(Some(tip));
    }
    if let Some(item) = ENGINE_MENU_ITEM.get() {
        let _ = item.set_text(if running { "停止引擎" } else { "启动引擎" });
    }
}

pub fn notify(app: &AppHandle, title: &str, body: &str) {
    let _ = app.notification().builder().title(title).body(body).show();
}

/// 启动引擎（供 UI 命令、托盘菜单共用），负责托盘刷新与气泡通知。
pub fn start_engine_action(app: &AppHandle) -> Result<(), String> {
    let svc = app.state::<AppState>().service.clone();
    match svc.start_engine() {
        Ok(()) => {
            refresh_tray(app);
            notify(app, "六度进程代理人", "引擎已启动，命中规则的进程流量将使用代理");
            Ok(())
        }
        Err(e) => {
            refresh_tray(app);
            notify(app, "六度进程代理人", &format!("引擎启动失败：{}", e));
            Err(e)
        }
    }
}

pub fn stop_engine_action(app: &AppHandle) -> Result<(), String> {
    let svc = app.state::<AppState>().service.clone();
    match svc.stop_engine() {
        Ok(()) => {
            refresh_tray(app);
            notify(app, "六度进程代理人", "引擎已停止，所有流量恢复直连");
            Ok(())
        }
        Err(e) => {
            refresh_tray(app);
            Err(e)
        }
    }
}

pub fn quit_app(app: &AppHandle) {
    let state = app.state::<AppState>();
    let svc = state.service.clone();
    let _ = svc.stop_engine();
    if let Some(tx) = state.ipc_shutdown.lock().unwrap().take() {
        let _ = tx.send(true);
    }
    app.exit(0);
}
