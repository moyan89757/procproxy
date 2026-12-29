//! 路径、原子写与通用工具。

use std::fs;
use std::path::{Path, PathBuf};

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 程序同级目录下的数据目录（配置、日志与 OVPN 文件）。
pub fn data_dir() -> PathBuf {
    exe_dir().join("data")
}

/// 托管的 .ovpn 文件目录：data/ovpn。
pub fn ovpn_dir() -> PathBuf {
    data_dir().join("ovpn")
}

pub fn default_config_path() -> PathBuf {
    data_dir().join("config.json")
}

pub fn default_ui_config_path() -> PathBuf {
    data_dir().join("ui-config.json")
}

pub fn default_log_path() -> PathBuf {
    data_dir().join("procproxy.log")
}

/// 首次启动时创建 data/ 与 data/ovpn/，并把旧版放在程序根目录的配置/日志移动到 data/。
/// 仅当 data 下目标不存在且根目录旧文件存在时迁移；两者都存在时不覆盖。
pub fn ensure_data_layout() {
    let exe = exe_dir();
    let data = exe.join("data");
    let _ = fs::create_dir_all(data.join("ovpn"));
    for name in ["config.json", "ui-config.json", "procproxy.log"] {
        let old = exe.join(name);
        let new = data.join(name);
        if old.is_file() && !new.exists() {
            if fs::rename(&old, &new).is_err() && fs::copy(&old, &new).is_ok() {
                let _ = fs::remove_file(&old);
            }
        }
    }
}

pub fn now_string() -> String {
    crate::sys::local_time_string()
}

/// 清理路径：去引号/首尾空白、统一反斜杠、折叠重复分隔符、去末尾分隔符（保留盘符根 `X:\` 与 UNC 前缀）。
pub fn clean_path(input: &str) -> String {
    let t = input.trim().trim_matches('"').trim();
    if t.is_empty() {
        return String::new();
    }
    let s = t.replace('/', "\\");
    let unc = s.starts_with("\\\\");
    let body = if unc { &s[2..] } else { &s[..] };
    let mut out = String::new();
    let mut prev_bs = false;
    for ch in body.chars() {
        if ch == '\\' {
            if !prev_bs {
                out.push(ch);
            }
            prev_bs = true;
        } else {
            out.push(ch);
            prev_bs = false;
        }
    }
    let mut r = if unc { format!("\\\\{}", out) } else { out };
    // 去掉末尾反斜杠（但保留 `C:\` 根）
    while r.len() > 3 && r.ends_with('\\') {
        r.pop();
    }
    if r.len() == 3 && r.ends_with(":\\") {
        // keep
    } else if r.ends_with('\\') && !(r.len() == 3 && r.as_bytes()[1] == b':') {
        if r.len() > 1 {
            r.pop();
        }
    }
    r
}

pub fn norm_key(p: &str) -> String {
    clean_path(p).to_lowercase()
}

/// 转为绝对路径并清理。
pub fn to_abs_clean(p: &str) -> String {
    let c = clean_path(p);
    let pb = Path::new(&c);
    if pb.is_absolute() {
        c
    } else {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        clean_path(&format!("{}\\{}", cwd.display(), c))
    }
}

/// 原子写文件：先写同目录临时文件，再 MoveFileExW 替换。
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let pid = std::process::id();
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp = path.with_file_name(format!("{}.tmp{}", fname, pid));
    fs::write(&tmp, bytes)?;
    match crate::sys::move_file_replace(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

pub fn atomic_write_json<T: serde::Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let mut s = serde_json::to_string_pretty(value).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    s.push('\n');
    atomic_write_bytes(path, s.as_bytes())
}

/// 简易 FNV-1a 32 位哈希（生成规则 id）。
pub fn fnv1a(s: &str) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for b in s.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}
