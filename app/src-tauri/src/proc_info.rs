//! 进程信息采集（exe/名称/创建时间/cwd/父进程）与缓存、进程列表、图标。

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::sys;

#[derive(Clone, Debug, Default)]
pub struct ProcBasics {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub create_time: Option<u64>,
}

pub fn file_name_of(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessRow {
    pub pid: u32,
    pub name: String,
    pub exe: String,
    pub cwd: Option<String>,
    pub matched_proxy: Option<String>,
    pub matched_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

pub struct ProcessResolver {
    cwd_cache: Mutex<HashMap<u32, (Option<u64>, Option<String>, Instant)>>,
    parent_cache: Mutex<Option<(HashMap<u32, u32>, Instant)>>,
    icon_cache: Mutex<HashMap<String, Option<String>>>,
}

impl ProcessResolver {
    pub fn new() -> Self {
        Self {
            cwd_cache: Mutex::new(HashMap::new()),
            parent_cache: Mutex::new(None),
            icon_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn basics(&self, pid: u32) -> Option<ProcBasics> {
        if pid == 0 {
            return None;
        }
        let ct = sys::process_create_time(pid)?;
        let exe = sys::process_exe_path(pid);
        let name = exe.as_deref().map(file_name_of).unwrap_or_default();
        Some(ProcBasics {
            pid,
            name,
            exe,
            create_time: Some(ct),
        })
    }

    pub fn cwd(&self, pid: u32, create_time: Option<u64>) -> Option<String> {
        {
            let g = self.cwd_cache.lock().unwrap();
            if let Some((ct, val, at)) = g.get(&pid) {
                if *ct == create_time && at.elapsed() < Duration::from_secs(1) {
                    return val.clone();
                }
            }
        }
        let val = sys::process_cwd(pid);
        let mut g = self.cwd_cache.lock().unwrap();
        if g.len() > 2048 {
            g.clear();
        }
        g.insert(pid, (create_time, val.clone(), Instant::now()));
        val
    }

    fn refresh_parents(&self) -> HashMap<u32, u32> {
        let mut g = self.parent_cache.lock().unwrap();
        if let Some((m, at)) = g.as_ref() {
            if at.elapsed() < Duration::from_secs(1) {
                return m.clone();
            }
        }
        let m = sys::parent_map();
        *g = Some((m.clone(), Instant::now()));
        m
    }

    pub fn parent_of(&self, pid: u32) -> Option<u32> {
        self.refresh_parents().get(&pid).copied()
    }

    pub fn parent_map(&self) -> HashMap<u32, u32> {
        self.refresh_parents()
    }

    pub fn icon_data_url(&self, exe: &str) -> Option<String> {
        if exe.is_empty() {
            return None;
        }
        {
            let g = self.icon_cache.lock().unwrap();
            if let Some(v) = g.get(exe) {
                return v.clone();
            }
        }
        let val = sys::exe_icon_png(exe).map(|png| {
            let b64 = base64::engine::general_purpose::STANDARD.encode(png);
            format!("data:image/png;base64,{}", b64)
        });
        let mut g = self.icon_cache.lock().unwrap();
        if g.len() > 1024 {
            g.clear();
        }
        g.insert(exe.to_string(), val.clone());
        val
    }
}
