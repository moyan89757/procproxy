//! 日志：内存环形缓冲（UI 日志页/status 用）+ 同目录 procproxy.log（简单滚动）。

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

const RING_CAP: usize = 500;
const LOG_MAX_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub time: String,
    pub level: String,
    pub message: String,
}

struct Inner {
    ring: VecDeque<LogEntry>,
    file: Option<File>,
    console: bool,
}

pub struct Logger {
    inner: Mutex<Inner>,
    seq: AtomicU64,
    path: Option<PathBuf>,
    enabled: AtomicBool,
}

impl Logger {
    pub fn new(path: Option<PathBuf>, console: bool) -> Arc<Self> {
        let file = open_log_file(&path);
        Arc::new(Self {
            inner: Mutex::new(Inner {
                ring: VecDeque::with_capacity(RING_CAP),
                file,
                console,
            }),
            seq: AtomicU64::new(1),
            path,
            enabled: AtomicBool::new(true),
        })
    }

    pub fn path(&self) -> Option<&PathBuf> {
        self.path.as_ref()
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    fn write(&self, level: &str, message: String) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let time = crate::pathutil::now_string();
        let entry = LogEntry {
            seq,
            time: time.clone(),
            level: level.to_string(),
            message: message.clone(),
        };
        let mut guard = self.inner.lock().unwrap();
        guard.ring.push_back(entry);
        while guard.ring.len() > RING_CAP {
            guard.ring.pop_front();
        }
        let line = format!("[{}] [{}] {}\n", time, level, message);
        if let Some(f) = guard.file.as_mut() {
            let _ = f.write_all(line.as_bytes());
            let _ = f.flush();
        }
        if guard.console {
            let out = &line;
            if sys_stdout_ok() {
                let _ = std::io::stdout().write_all(out.as_bytes());
                let _ = std::io::stdout().flush();
            } else {
                let _ = std::io::stderr().write_all(out.as_bytes());
            }
        }
    }

    pub fn info(&self, msg: impl Into<String>) {
        self.write("INFO", msg.into());
    }

    pub fn warn(&self, msg: impl Into<String>) {
        self.write("WARN", msg.into());
    }

    pub fn error(&self, msg: impl Into<String>) {
        self.write("ERROR", msg.into());
    }

    pub fn debug(&self, msg: impl Into<String>) {
        self.write("DEBUG", msg.into());
    }

    pub fn recent(&self, limit: usize) -> Vec<LogEntry> {
        let g = self.inner.lock().unwrap();
        let n = g.ring.len();
        let start = n.saturating_sub(limit);
        g.ring.iter().skip(start).cloned().collect()
    }

    pub fn since(&self, after_seq: u64) -> Vec<LogEntry> {
        let g = self.inner.lock().unwrap();
        g.ring.iter().filter(|e| e.seq > after_seq).cloned().collect()
    }

    /// 清空内存缓冲并截断当前日志文件（保留 .1 滚动备份）。
    pub fn clear(&self) {
        let mut g = self.inner.lock().unwrap();
        g.ring.clear();
        if let Some(p) = self.path.as_ref() {
            g.file = None;
            let _ = std::fs::write(p, b"");
            g.file = OpenOptions::new().create(true).append(true).open(p).ok();
        }
    }
}

fn sys_stdout_ok() -> bool {
    crate::sys::stdout_handle_valid()
}

fn open_log_file(path: &Option<PathBuf>) -> Option<File> {
    let p = path.as_ref()?;
    // 简单滚动：超过 1MB 时重命名为 .1
    if let Ok(meta) = std::fs::metadata(p) {
        if meta.len() > LOG_MAX_BYTES {
            let mut bak = p.clone();
            let name = format!(
                "{}.1",
                p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()
            );
            bak.set_file_name(name);
            let _ = std::fs::remove_file(&bak);
            let _ = std::fs::rename(p, &bak);
        }
    }
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    OpenOptions::new().create(true).append(true).open(p).ok()
}
