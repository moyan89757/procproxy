//! 主窗口生命周期：无边框圆角窗口创建、首帧显示、关闭即隐藏到托盘并销毁 WebView、唤起时重建。

use std::sync::atomic::Ordering;
use std::time::Duration;

use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};

use crate::app::AppState;

pub const WINDOW_LABEL: &str = "main";
pub const DEFAULT_W: f64 = 780.0;
pub const DEFAULT_H: f64 = 540.0;
pub const MIN_W: f64 = 720.0;
pub const MIN_H: f64 = 480.0;

pub fn show_main_window(app: &AppHandle) {
    let app2 = app.clone();
    let _ = app.run_on_main_thread(move || {
        let _ = show_or_create(&app2);
    });
}

fn show_or_create(app: &AppHandle) -> Result<(), String> {
    if let Some(win) = app.get_webview_window(WINDOW_LABEL) {
        let _ = win.show();
        let _ = win.set_focus();
        return Ok(());
    }
    let state = app.state::<AppState>();
    if state.creating_window.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    let res = create_window(app);
    state.creating_window.store(false, Ordering::SeqCst);
    res
}

fn create_window(app: &AppHandle) -> Result<(), String> {
    let state = app.state::<AppState>();
    let ui = state.ui_config.lock().unwrap().clone();
    let w = ui.window.width.max(MIN_W);
    let h = ui.window.height.max(MIN_H);
    let mut x = ui.window.x;
    let mut y = ui.window.y;
    let mut valid = false;
    if let (Some(px), Some(py)) = (x, y) {
        if let Ok(mons) = app.available_monitors() {
            for m in mons {
                let s = m.scale_factor();
                let mx = m.position().x as f64 / s;
                let my = m.position().y as f64 / s;
                let mw = m.size().width as f64 / s;
                let mh = m.size().height as f64 / s;
                if px + w > mx + 60.0 && px < mx + mw - 60.0 && py + 60.0 > my && py < my + mh - 60.0 {
                    valid = true;
                    break;
                }
            }
        }
    }
    if !valid {
        if let Ok(Some(m)) = app.primary_monitor() {
            let s = m.scale_factor();
            let mx = m.position().x as f64 / s;
            let my = m.position().y as f64 / s;
            let mw = m.size().width as f64 / s;
            let mh = m.size().height as f64 / s;
            x = Some(mx + (mw - w).max(0.0) / 2.0);
            y = Some(my + (mh - h).max(0.0) / 2.0);
        } else {
            x = Some(200.0);
            y = Some(120.0);
        }
    }

    let mut builder = WebviewWindowBuilder::new(app, WINDOW_LABEL, WebviewUrl::App("index.html".into()))
        .title("六度进程代理人")
        .inner_size(w, h)
        .min_inner_size(MIN_W, MIN_H)
        .decorations(false)
        .transparent(true)
        .shadow(false)
        .resizable(true)
        .visible(false);
    if let (Some(px), Some(py)) = (x, y) {
        builder = builder.position(px, py);
    }
    let win = builder.build().map_err(|e| format!("创建主窗口失败：{}", e))?;

    let app_ev = app.clone();
    win.on_window_event(move |event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            api.prevent_close();
            let a = app_ev.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(10));
                let a2 = a.clone();
                let _ = a.run_on_main_thread(move || {
                    let _ = hide_to_tray_now(&a2);
                });
            });
        }
    });

    // 兜底看门狗：前端未能及时调用 ui_ready 时也强制显示窗口
    let app_wd = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(450));
        let a2 = app_wd.clone();
        let _ = app_wd.run_on_main_thread(move || {
            if let Some(win) = a2.get_webview_window(WINDOW_LABEL) {
                if let Ok(vis) = win.is_visible() {
                    if !vis {
                        let _ = win.show();
                        let _ = win.set_focus();
                    }
                }
            }
        });
    });
    Ok(())
}

/// 前端首批数据就绪后显示窗口（防白屏）。
pub fn on_ui_ready(app: &AppHandle) {
    let app2 = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(win) = app2.get_webview_window(WINDOW_LABEL) {
            let _ = win.show();
            let _ = win.set_focus();
        }
    });
}

/// 隐藏到托盘并销毁 WebView 窗口（释放 WebView2 内存），记录窗口位置尺寸。
pub fn hide_to_tray_now(app: &AppHandle) -> Result<(), String> {
    let Some(win) = app.get_webview_window(WINDOW_LABEL) else {
        return Ok(());
    };
    if let (Ok(pos), Ok(size), Ok(scale)) = (win.outer_position(), win.inner_size(), win.scale_factor()) {
        let s = if scale > 0.0 { scale } else { 1.0 };
        let st = app.state::<AppState>();
        {
            let mut ui = st.ui_config.lock().unwrap();
            ui.window.x = Some(pos.x as f64 / s);
            ui.window.y = Some(pos.y as f64 / s);
            ui.window.width = (size.width as f64 / s).max(MIN_W);
            ui.window.height = (size.height as f64 / s).max(MIN_H);
        }
        st.save_ui_config();
    }
    win.destroy().map_err(|e| format!("销毁窗口失败：{}", e))
}
