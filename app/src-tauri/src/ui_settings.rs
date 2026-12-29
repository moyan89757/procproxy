//! ui-config.json（主题、上次页签、窗口位置尺寸、开机自启）与注册表 Run 项同步。

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::pathutil;
use crate::sys;

fn default_version() -> u32 {
    1
}

fn default_theme() -> String {
    "dark".into()
}

fn default_tab() -> String {
    "overview".into()
}

fn default_w() -> f64 {
    780.0
}

fn default_h() -> f64 {
    540.0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WindowRect {
    #[serde(default)]
    pub x: Option<f64>,
    #[serde(default)]
    pub y: Option<f64>,
    #[serde(default = "default_w")]
    pub width: f64,
    #[serde(default = "default_h")]
    pub height: f64,
}

impl Default for WindowRect {
    fn default() -> Self {
        WindowRect {
            x: None,
            y: None,
            width: default_w(),
            height: default_h(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UiConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_tab")]
    pub last_tab: String,
    #[serde(default)]
    pub window: WindowRect,
    #[serde(default)]
    pub autostart: bool,
    /// 启动时直接启动引擎：手动打开弹出 5 秒倒计时确认框；登录自启（--tray）则直接启动引擎。
    #[serde(default)]
    pub auto_start_engine: bool,
    /// 手动指定的 OpenVPN 可执行文件路径（留空自动探测）。
    #[serde(default)]
    pub openvpn_path: String,
}

impl Default for UiConfig {
    fn default() -> Self {
        UiConfig {
            version: 1,
            theme: default_theme(),
            last_tab: default_tab(),
            window: WindowRect::default(),
            autostart: false,
            auto_start_engine: false,
            openvpn_path: String::new(),
        }
    }
}

impl UiConfig {
    pub fn load(path: &Path) -> UiConfig {
        let mut cfg: UiConfig = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
            .unwrap_or_default();
        if cfg.version != 1 {
            cfg.version = 1;
        }
        if cfg.theme != "light" && cfg.theme != "dark" {
            cfg.theme = "dark".into();
        }
        match cfg.last_tab.as_str() {
            "overview" | "proxies" | "rules" | "processes" | "settings" => {}
            _ => cfg.last_tab = "overview".into(),
        }
        if !(cfg.window.width.is_finite() && cfg.window.width >= 720.0) {
            cfg.window.width = default_w();
        }
        if !(cfg.window.height.is_finite() && cfg.window.height >= 480.0) {
            cfg.window.height = default_h();
        }
        // 以注册表实际状态为准
        cfg.autostart = sys::autostart_get();
        cfg
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        pathutil::atomic_write_json(path, self).map_err(|e| format!("写入界面配置失败：{}", e))
    }

    pub fn set_autostart(&mut self, enabled: bool) -> Result<(), String> {
        let exe = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
        sys::autostart_set(enabled, &exe).map_err(|e| format!("设置开机自启失败：{}", e))?;
        self.autostart = enabled;
        Ok(())
    }
}
