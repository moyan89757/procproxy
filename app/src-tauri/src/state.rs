//! 引擎共享运行时数据结构：活跃连接表、UDP 能力表、UDP 转发任务。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::config::ProxyConfig;

/// UDP 流键：客户端端点 + 原始目标端点。
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct UdpFlowKey {
    pub client: SocketAddr,
    pub orig_dst: SocketAddr,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActiveConn {
    pub id: u64,
    pub pid: u32,
    pub exe: String,
    pub proxy: String,
    pub proto: String,
    pub target: String,
    pub matched_by: String,
    pub status: String,
    pub started_at: String,
    pub started_ts: i64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    #[serde(skip)]
    pub finished_at: Option<std::time::Instant>,
}

struct ConnInner {
    next_id: u64,
    map: HashMap<u64, ActiveConn>,
}

pub struct ConnTable {
    inner: Mutex<ConnInner>,
    /// 活跃连接监控开关：默认关闭，关闭时不记录连接（节省内存）
    enabled: AtomicBool,
}

impl ConnTable {
    pub fn new() -> Self {
        ConnTable {
            inner: Mutex::new(ConnInner {
                next_id: 1,
                map: HashMap::new(),
            }),
            enabled: AtomicBool::new(false),
        }
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
        if !enabled {
            self.inner.lock().unwrap().map.clear();
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert(&self, pid: u32, exe: String, proxy: String, proto: &str, target: String, matched_by: String, status: &str) -> u64 {
        if !self.enabled.load(Ordering::Relaxed) {
            return 0;
        }
        let mut g = self.inner.lock().unwrap();
        if !self.enabled.load(Ordering::Relaxed) {
            return 0;
        }
        let id = g.next_id;
        g.next_id += 1;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let conn = ActiveConn {
            id,
            pid,
            exe,
            proxy,
            proto: proto.to_string(),
            target,
            matched_by,
            status: status.to_string(),
            started_at: crate::pathutil::now_string(),
            started_ts: now,
            bytes_up: 0,
            bytes_down: 0,
            finished_at: None,
        };
        g.map.insert(id, conn);
        // 上限保护：超过 2048 条时淘汰最早的非活动
        if g.map.len() > 2048 {
            if let Some(&oldest) = g.map.keys().min() {
                g.map.remove(&oldest);
            }
        }
        id
    }

    pub fn set_status(&self, id: u64, status: &str) {
        if id == 0 {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        if let Some(c) = g.map.get_mut(&id) {
            c.status = status.to_string();
            if status == "closed" || status.starts_with("failed") {
                if c.finished_at.is_none() {
                    c.finished_at = Some(std::time::Instant::now());
                }
            }
        }
    }

    pub fn set_bytes(&self, id: u64, up: u64, down: u64) {
        if id == 0 {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        if let Some(c) = g.map.get_mut(&id) {
            c.bytes_up = up;
            c.bytes_down = down;
        }
    }

    pub fn set_target(&self, id: u64, target: String) {
        if id == 0 {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        if let Some(c) = g.map.get_mut(&id) {
            c.target = target;
        }
    }

    pub fn remove(&self, id: u64) {
        if id == 0 {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        g.map.remove(&id);
    }

    pub fn cleanup(&self) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        g.map.retain(|_, c| match c.finished_at {
            None => true,
            Some(t) => t.elapsed().as_secs() < if c.status.starts_with("failed") { 60 } else { 11 },
        });
    }

    pub fn snapshot(&self) -> Vec<ActiveConn> {
        if !self.enabled.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let mut list: Vec<ActiveConn> = self.inner.lock().unwrap().map.values().cloned().collect();
        list.sort_by(|a, b| b.started_ts.cmp(&a.started_ts).then(b.id.cmp(&a.id)));
        list
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct UdpCap {
    /// unknown | supported | unsupported | failed
    pub state: String,
    pub detail: String,
}

pub struct UdpCaps {
    inner: Mutex<HashMap<String, UdpCap>>,
}

impl UdpCaps {
    pub fn new() -> Self {
        UdpCaps {
            inner: Mutex::new(HashMap::new()),
        }
    }
    pub fn set(&self, proxy: &str, state: &str, detail: &str) {
        let mut g = self.inner.lock().unwrap();
        g.insert(
            proxy.to_string(),
            UdpCap {
                state: state.to_string(),
                detail: detail.to_string(),
            },
        );
    }
    pub fn get(&self, proxy: &str) -> UdpCap {
        let g = self.inner.lock().unwrap();
        g.get(proxy).cloned().unwrap_or(UdpCap {
            state: "unknown".into(),
            detail: String::new(),
        })
    }
    pub fn snapshot(&self) -> HashMap<String, UdpCap> {
        self.inner.lock().unwrap().clone()
    }
    pub fn reset(&self, proxies: &[String]) {
        let mut g = self.inner.lock().unwrap();
        let mut new_map = HashMap::new();
        for p in proxies {
            new_map.insert(
                p.clone(),
                UdpCap {
                    state: "unknown".into(),
                    detail: String::new(),
                },
            );
        }
        *g = new_map;
    }
}

/// 数据面发给 UDP 转发管理器的任务（每个命中进程的 UDP 数据报一条）。
#[derive(Clone, Debug)]
pub struct UdpJob {
    pub client: SocketAddr,
    pub orig_dst: SocketAddr,
    pub payload: Vec<u8>,
    pub pid: u32,
    pub exe: String,
    pub proxy: ProxyConfig,
    pub matched_by: String,
    pub if_index: u32,
    pub sub_if_index: u32,
}
