//! 规则引擎：临时 PID 绑定 > 精确 exe > 进程名 > 目录（最长前缀）；子进程继承父进程代理；地址豁免。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::{Config, ProxyConfig};
use crate::pathutil;
use crate::proc_info::{ProcBasics, ProcessResolver};

#[derive(Clone, Debug)]
pub struct Decision {
    pub proxy: Option<ProxyConfig>,
    pub matched_by: String, // "direct" | "attach" | "exe" | "name" | "dir:<dir>" | "inherit:<pid>"
}

impl Decision {
    pub fn direct() -> Self {
        Decision {
            proxy: None,
            matched_by: "direct".into(),
        }
    }
    pub fn is_proxy(&self) -> bool {
        self.proxy.is_some()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttachRow {
    pub pid: u32,
    pub proxy: String,
    pub exe: String,
    pub assigned_at: i64,
}

#[derive(Clone, Debug)]
struct AttachEntry {
    proxy: String,
    created_time: Option<u64>,
    assigned_at: i64,
}

#[derive(Clone, Debug)]
struct CachedDecision {
    create_time: Option<u64>,
    decided_at: Instant,
    decision: Decision,
}

struct Inner {
    config: Arc<Config>,
    config_gen: u64,
    attach: HashMap<u32, AttachEntry>,
    attach_gen: u64,
    cache: HashMap<u32, CachedDecision>,
    last_cleanup: Instant,
}

pub struct RuleEngine {
    resolver: Arc<ProcessResolver>,
    inner: RwLock<Inner>,
}

impl RuleEngine {
    pub fn new(config: Config, resolver: Arc<ProcessResolver>) -> Self {
        RuleEngine {
            resolver,
            inner: RwLock::new(Inner {
                config: Arc::new(config),
                config_gen: 1,
                attach: HashMap::new(),
                attach_gen: 1,
                cache: HashMap::new(),
                last_cleanup: Instant::now(),
            }),
        }
    }

    pub fn resolver(&self) -> Arc<ProcessResolver> {
        self.resolver.clone()
    }

    pub fn config(&self) -> Arc<Config> {
        self.inner.read().unwrap().config.clone()
    }

    /// 当前配置/临时绑定的代数（变化即表示缓存需失效）。
    pub fn generation(&self) -> (u64, u64) {
        let g = self.inner.read().unwrap();
        (g.config_gen, g.attach_gen)
    }

    pub fn update_config(&self, cfg: Config) {
        let mut g = self.inner.write().unwrap();
        g.config = Arc::new(cfg);
        g.config_gen += 1;
        g.cache.clear();
    }

    pub fn attach(&self, pid: u32, proxy_name: &str) -> Result<(), String> {
        let info = self
            .resolver
            .basics(pid)
            .ok_or_else(|| format!("进程不存在或无法访问：PID {}", pid))?;
        let mut g = self.inner.write().unwrap();
        if g.config.proxy(proxy_name).is_none() {
            return Err(format!("代理不存在：{}", proxy_name));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        g.attach.insert(
            pid,
            AttachEntry {
                proxy: proxy_name.to_string(),
                created_time: info.create_time,
                assigned_at: now,
            },
        );
        g.attach_gen += 1;
        g.cache.clear();
        Ok(())
    }

    pub fn detach(&self, pid: u32) -> bool {
        let mut g = self.inner.write().unwrap();
        let removed = g.attach.remove(&pid).is_some();
        if removed {
            g.attach_gen += 1;
            g.cache.clear();
        }
        removed
    }

    pub fn detach_by_proxy(&self, proxy_name: &str) {
        let mut g = self.inner.write().unwrap();
        let before = g.attach.len();
        g.attach.retain(|_, v| v.proxy != proxy_name);
        if g.attach.len() != before {
            g.attach_gen += 1;
            g.cache.clear();
        }
    }

    /// 代理改名后同步临时绑定中的代理名引用。
    pub fn rename_proxy_refs(&self, old_name: &str, new_name: &str) {
        let mut g = self.inner.write().unwrap();
        let mut changed = false;
        for v in g.attach.values_mut() {
            if v.proxy == old_name {
                v.proxy = new_name.to_string();
                changed = true;
            }
        }
        if changed {
            g.attach_gen += 1;
            g.cache.clear();
        }
    }

    /// 列出临时绑定（顺带清理已退出/已替换的进程）。
    pub fn list_attachments(&self) -> Vec<AttachRow> {
        let snapshot: Vec<(u32, String, i64)> = {
            let g = self.inner.read().unwrap();
            g.attach
                .iter()
                .map(|(pid, e)| (*pid, e.proxy.clone(), e.assigned_at))
                .collect()
        };
        let mut out = Vec::new();
        let mut dead = Vec::new();
        for (pid, proxy, assigned_at) in snapshot {
            match self.resolver.basics(pid) {
                Some(info) => {
                    let ct_ok = {
                        let g = self.inner.read().unwrap();
                        g.attach
                            .get(&pid)
                            .map(|e| e.created_time.is_none() || info.create_time == e.created_time)
                            .unwrap_or(false)
                    };
                    if !ct_ok {
                        dead.push(pid);
                        continue;
                    }
                    out.push(AttachRow {
                        pid,
                        proxy,
                        exe: info.exe.unwrap_or_else(|| info.name.clone()),
                        assigned_at,
                    });
                }
                None => dead.push(pid),
            }
        }
        if !dead.is_empty() {
            let mut g = self.inner.write().unwrap();
            for p in dead {
                g.attach.remove(&p);
            }
            g.attach_gen += 1;
            g.cache.clear();
        }
        out.sort_by_key(|r| r.pid);
        out
    }

    /// 核心判定：返回该 PID 的代理决策。
    pub fn decide(&self, pid: u32) -> Decision {
        if pid == 0 {
            return Decision::direct();
        }
        let basics = match self.resolver.basics(pid) {
            Some(b) => b,
            None => return Decision::direct(),
        };
        let (config_gen, attach_gen, cfg_snapshot) = {
            let g = self.inner.read().unwrap();
            if let Some(c) = g.cache.get(&pid) {
                if c.create_time == basics.create_time
                    && g.config_gen == g.config_gen
                    && c.decided_at.elapsed() < Duration::from_secs(2)
                    && c.create_time == basics.create_time
                {
                    // 注：缓存带 generation 校验（见下方快速路径）
                }
            }
            (g.config_gen, g.attach_gen, g.config.clone())
        };
        // 快速缓存检查（需要同时验证 config_gen/attach_gen，使用单独读取）
        {
            let g = self.inner.read().unwrap();
            if let Some(c) = g.cache.get(&pid) {
                if c.create_time == basics.create_time && c.decided_at.elapsed() < Duration::from_secs(2) {
                    // 缓存条目只在 generation 匹配时保留（reload/attach 会 clear），可直接返回
                    return c.decision.clone();
                }
            }
        }
        let _ = (config_gen, attach_gen);
        let decision = self.decide_uncached(&cfg_snapshot, &basics);
        {
            let mut g = self.inner.write().unwrap();
            if g.config_gen == config_gen && g.attach_gen == attach_gen {
                if g.cache.len() > 4096 {
                    g.cache.clear();
                }
                g.cache.insert(
                    pid,
                    CachedDecision {
                        create_time: basics.create_time,
                        decided_at: Instant::now(),
                        decision: decision.clone(),
                    },
                );
                // 顺带清理过期缓存
                if g.last_cleanup.elapsed() > Duration::from_secs(10) {
                    g.cache.retain(|_, v| v.decided_at.elapsed() < Duration::from_secs(2));
                    g.last_cleanup = Instant::now();
                }
            }
        }
        decision
    }

    fn decide_uncached(&self, cfg: &Config, info: &ProcBasics) -> Decision {
        // 1. 临时 PID 绑定
        {
            let g = self.inner.read().unwrap();
            if let Some(entry) = g.attach.get(&info.pid) {
                let ct_ok = entry.created_time.is_none() || entry.created_time == info.create_time;
                if ct_ok {
                    if let Some(p) = cfg.proxy(&entry.proxy) {
                        return Decision {
                            proxy: Some(p.clone()),
                            matched_by: format!("attach:{}", info.pid),
                        };
                    }
                }
            }
        }
        // 2. 自身持久化规则
        if let Some(d) = self.resolve_direct(cfg, info) {
            return d;
        }
        // 3. 沿父进程链继承
        let mut visited = HashSet::new();
        let mut cur = info.pid;
        let mut child_ct = info.create_time;
        for _ in 0..32 {
            let parent = match self.resolver.parent_of(cur) {
                Some(p) if p != 0 && p != cur => p,
                _ => break,
            };
            if !visited.insert(cur) {
                break;
            }
            let pinfo = match self.resolver.basics(parent) {
                Some(b) => b,
                None => break,
            };
            if let (Some(pct), Some(cct)) = (pinfo.create_time, child_ct) {
                if pct > cct {
                    break;
                }
            }
            // 祖先的临时绑定优先
            {
                let g = self.inner.read().unwrap();
                if let Some(entry) = g.attach.get(&parent) {
                    let ct_ok = entry.created_time.is_none() || entry.created_time == pinfo.create_time;
                    if ct_ok {
                        if let Some(p) = cfg.proxy(&entry.proxy) {
                            return Decision {
                                proxy: Some(p.clone()),
                                matched_by: format!("inherit:{}", parent),
                            };
                        }
                    }
                }
            }
            if let Some(d) = self.resolve_direct(cfg, &pinfo) {
                return Decision {
                    proxy: d.proxy,
                    matched_by: format!("inherit:{}", parent),
                };
            }
            child_ct = pinfo.create_time;
            cur = parent;
        }
        Decision::direct()
    }

    fn resolve_direct(&self, cfg: &Config, info: &ProcBasics) -> Option<Decision> {
        let exe_key = info.exe.as_deref().map(pathutil::norm_key);
        // 1) 精确 exe
        if let Some(ek) = exe_key.as_deref() {
            for r in cfg.rules.iter().filter(|r| r.enabled && r.kind == "exe") {
                if pathutil::norm_key(&r.value) == ek {
                    if let Some(p) = cfg.proxy(&r.proxy) {
                        return Some(Decision {
                            proxy: Some(p.clone()),
                            matched_by: "exe".into(),
                        });
                    }
                }
            }
            // 2) 进程名
            let name_lower = info.name.to_lowercase();
            if !name_lower.is_empty() {
                for r in cfg.rules.iter().filter(|r| r.enabled && r.kind == "name") {
                    if r.value.trim().to_lowercase() == name_lower {
                        if let Some(p) = cfg.proxy(&r.proxy) {
                            return Some(Decision {
                                proxy: Some(p.clone()),
                                matched_by: "name".into(),
                            });
                        }
                    }
                }
            }
            // 3) 目录（exe 路径或 cwd 任一命中，取最长目录前缀）
            let cwd_key = if cfg.rules.iter().any(|r| r.enabled && r.kind == "dir") {
                self.resolver.cwd(info.pid, info.create_time).map(|c| pathutil::norm_key(&c))
            } else {
                None
            };
            let mut best: Option<(usize, &crate::config::Rule)> = None;
            for r in cfg.rules.iter().filter(|r| r.enabled && r.kind == "dir") {
                let dk = pathutil::norm_key(&r.value);
                if dk.is_empty() {
                    continue;
                }
                let hit = prefix_match(ek, &dk) || cwd_key.as_deref().map(|c| prefix_match(c, &dk)).unwrap_or(false);
                if hit {
                    let len = dk.len();
                    if best.map(|(bl, _)| len > bl).unwrap_or(true) {
                        best = Some((len, r));
                    }
                }
            }
            if let Some((_, r)) = best {
                if let Some(p) = cfg.proxy(&r.proxy) {
                    return Some(Decision {
                        proxy: Some(p.clone()),
                        matched_by: format!("dir:{}", r.value),
                    });
                }
            }
        }
        None
    }
}

fn prefix_match(path_key: &str, dir_key: &str) -> bool {
    if path_key == dir_key {
        return true;
    }
    let mut prefix = String::with_capacity(dir_key.len() + 1);
    prefix.push_str(dir_key);
    if !prefix.ends_with('\\') {
        prefix.push('\\');
    }
    path_key.starts_with(&prefix)
}

/// 目标地址是否豁免（直连放行）。
/// 环回/未指定/链路本地/组播/广播始终豁免；私网/CGNAT/ULA 受 exempt_lan 开关控制。
pub fn is_exempt_ip(ip: IpAddr, exempt_lan: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_exempt_v4(v4, exempt_lan),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_exempt_v4(v4, exempt_lan);
            }
            is_exempt_v6(v6, exempt_lan)
        }
    }
}

fn is_exempt_v4(ip: Ipv4Addr, exempt_lan: bool) -> bool {
    let o = ip.octets();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast() {
        return true;
    }
    // 0.0.0.0/8、240.0.0.0/4
    if o[0] == 0 || o[0] >= 240 {
        return true;
    }
    if exempt_lan {
        if o[0] == 10 {
            return true;
        }
        if o[0] == 172 && (16..=31).contains(&o[1]) {
            return true;
        }
        if o[0] == 192 && o[1] == 168 {
            return true;
        }
        if o[0] == 100 && (64..=127).contains(&o[1]) {
            return true;
        }
    }
    false
}

fn is_exempt_v6(ip: Ipv6Addr, exempt_lan: bool) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let seg = ip.segments();
    if (seg[0] & 0xffc0) == 0xfe80 {
        return true; // fe80::/10
    }
    if exempt_lan && (seg[0] & 0xfe00) == 0xfc00 {
        return true; // fc00::/7
    }
    false
}

/// 供 `status` 与 UI 使用的代理能力摘要（简化）。
pub fn proxy_snapshot(cfg: &Config) -> Vec<ProxyConfig> {
    cfg.proxies.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exempt_ranges_v4_v6() {
        let v4 = |s: &str| is_exempt_ip(s.parse().unwrap(), true);
        assert!(v4("127.0.0.1"));
        assert!(v4("192.168.1.20"));
        assert!(v4("10.0.0.5"));
        assert!(v4("172.16.0.1"));
        assert!(v4("169.254.1.1"));
        assert!(v4("224.0.0.1"));
        assert!(!v4("8.8.8.8"));
        assert!(!v4("82.29.131.188"));
        assert!(!is_exempt_ip("192.168.1.20".parse().unwrap(), false));

        let v6 = |s: &str| is_exempt_ip(s.parse().unwrap(), true);
        assert!(v6("::1"));
        assert!(v6("fe80::1"));
        assert!(v6("fc00::1"));
        assert!(v6("::ffff:192.168.1.5"));
        assert!(!v6("2400:3200::1"));
        assert!(!is_exempt_ip("fc00::1".parse().unwrap(), false));
    }

    #[test]
    fn dir_prefix_match() {
        assert!(prefix_match(r"d:\cursor\scripts", r"d:\cursor\scripts"));
        assert!(prefix_match(r"d:\cursor\scripts\sub\a.py", r"d:\cursor\scripts"));
        assert!(!prefix_match(r"d:\cursor\scripts2\a.py", r"d:\cursor\scripts"));
        assert!(prefix_match(r"c:\python313\python.exe", r"c:\python313"));
    }
}
