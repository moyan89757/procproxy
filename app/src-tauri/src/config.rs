//! config.json 数据模型、加载校验、原子写与规则/代理修改辅助。

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::pathutil;

fn default_version() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

fn default_protocol() -> String {
    "socks5".to_string()
}

/// 规范化代理协议名（大小写不敏感，兼容常见别名）。不支持时返回 None。
pub fn normalize_protocol(s: &str) -> Option<String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "socks5" | "socks5h" | "socks" => Some("socks5".into()),
        "http" => Some("http".into()),
        "https" => Some("https".into()),
        "ovpn" | "openvpn" => Some("ovpn".into()),
        _ => None,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ProxyConfig {
    pub name: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// OVPN 托管文件名（仅文件名，位于配置目录下的 ovpn/ 目录内，如 `ovpn-1.ovpn`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ovpn_file: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Rule {
    #[serde(default)]
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
    pub proxy: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct Config {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default = "default_true")]
    pub exempt_lan: bool,
    #[serde(default)]
    pub proxies: Vec<ProxyConfig>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

impl Config {
    pub fn empty() -> Self {
        Config {
            version: 1,
            exempt_lan: true,
            proxies: Vec::new(),
            rules: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> Result<Config, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::empty()),
            Err(e) => return Err(format!("读取配置失败：{}", e)),
        };
        let text = text.trim_start_matches('\u{feff}');
        let mut cfg: Config = serde_json::from_str(text).map_err(|e| format!("config.json 解析失败：{}", e))?;
        cfg.ensure_ids();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        pathutil::atomic_write_json(path, self).map_err(|e| format!("写入配置失败：{}", e))
    }

    /// 为缺失 id 的规则生成确定性 id（同内容+位置稳定）。
    pub fn ensure_ids(&mut self) {
        let mut used: HashSet<String> = self.rules.iter().filter(|r| !r.id.is_empty()).map(|r| r.id.clone()).collect();
        for (i, r) in self.rules.iter_mut().enumerate() {
            if r.id.is_empty() {
                let seed = format!("{}|{}|{}|{}", r.kind, r.value, r.proxy, i);
                let mut id = format!("r-{:08x}", pathutil::fnv1a(&seed));
                let mut n = 1u32;
                while used.contains(&id) {
                    id = format!("r-{:08x}", pathutil::fnv1a(&format!("{}#{}", seed, n)));
                    n += 1;
                }
                r.id = id;
                used.insert(r.id.clone());
            }
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("不支持的配置版本：{}（仅支持 version=1）", self.version));
        }
        let mut names = HashSet::new();
        let mut ovpn_files = HashSet::new();
        for p in &self.proxies {
            let name = p.name.trim();
            if name.is_empty() {
                return Err("代理名称不能为空".into());
            }
            if name != p.name {
                return Err(format!("代理名称 '{}' 首尾不能有空白", p.name));
            }
            if !names.insert(p.name.clone()) {
                return Err(format!("代理名称重复：{}", p.name));
            }
            if !matches!(p.protocol.as_str(), "socks5" | "http" | "https" | "ovpn") {
                return Err(format!(
                    "代理 '{}' 的协议仅支持 socks5/http/https/ovpn（当前：{}）",
                    p.name, p.protocol
                ));
            }
            if p.protocol == "ovpn" {
                let f = match p.ovpn_file.as_deref() {
                    Some(f) if is_valid_ovpn_file_name(f) => f,
                    Some(f) => return Err(format!("代理 '{}' 的 .ovpn 文件名非法：{}", p.name, f)),
                    None => return Err(format!("代理 '{}' 缺少 .ovpn 文件", p.name)),
                };
                if !ovpn_files.insert(f.to_string()) {
                    return Err(format!("多个代理引用了同一个 .ovpn 文件：{}", f));
                }
                continue;
            }
            if p.host.trim().is_empty() {
                return Err(format!("代理 '{}' 的主机不能为空", p.name));
            }
            if p.port == 0 {
                return Err(format!("代理 '{}' 的端口必须在 1–65535", p.name));
            }
        }
        let mut ids = HashSet::new();
        for (i, r) in self.rules.iter().enumerate() {
            match r.kind.as_str() {
                "exe" | "name" | "dir" => {}
                other => return Err(format!("第 {} 条规则类型非法：{}（仅支持 exe/name/dir）", i + 1, other)),
            }
            if r.value.trim().is_empty() {
                return Err(format!("第 {} 条规则的值为空", i + 1));
            }
            if r.kind == "dir" && !Path::new(&r.value).is_absolute() {
                return Err(format!("第 {} 条目录规则必须为绝对路径：{}", i + 1, r.value));
            }
            if !names.contains(&r.proxy) {
                return Err(format!("第 {} 条规则引用了不存在的代理：{}", i + 1, r.proxy));
            }
            if !r.id.is_empty() && !ids.insert(r.id.clone()) {
                return Err(format!("规则 id 重复：{}", r.id));
            }
        }
        Ok(())
    }

    pub fn proxy(&self, name: &str) -> Option<&ProxyConfig> {
        self.proxies.iter().find(|p| p.name == name)
    }

    /// 若仍有规则引用该代理，返回引用规则索引（1 基）。
    pub fn referencing_rules(&self, proxy_name: &str) -> Vec<usize> {
        self.rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.proxy == proxy_name)
            .map(|(i, _)| i + 1)
            .collect()
    }

    pub fn upsert_proxy(&mut self, proxy: ProxyConfig) -> Result<(), String> {
        let mut test = self.clone();
        if let Some(existing) = test.proxies.iter_mut().find(|p| p.name == proxy.name) {
            *existing = proxy;
        } else {
            test.proxies.push(proxy);
        }
        test.validate()?;
        *self = test;
        Ok(())
    }

    /// 新增代理：名称已存在时报错（与编辑更新区分）。
    pub fn add_proxy(&mut self, proxy: ProxyConfig) -> Result<(), String> {
        if self.proxies.iter().any(|p| p.name == proxy.name) {
            return Err(format!("代理名称已存在：{}", proxy.name));
        }
        self.upsert_proxy(proxy)
    }

    /// 修改代理（orig_name 为原名称）：允许改名；改名时同步更新引用该代理的规则。
    pub fn update_proxy(&mut self, orig_name: &str, proxy: ProxyConfig) -> Result<(), String> {
        let orig = orig_name.trim();
        if !self.proxies.iter().any(|p| p.name == orig) {
            return Err(format!("代理不存在：{}", orig));
        }
        let new_name = proxy.name.trim().to_string();
        if new_name.is_empty() {
            return Err("代理名称不能为空".into());
        }
        if new_name != orig && self.proxies.iter().any(|p| p.name == new_name) {
            return Err(format!("代理名称已存在：{}", new_name));
        }
        let mut test = self.clone();
        let mut proxy = proxy;
        proxy.name = new_name.clone();
        if let Some(existing) = test.proxies.iter_mut().find(|p| p.name == orig) {
            *existing = proxy;
        }
        if new_name != orig {
            for r in test.rules.iter_mut() {
                if r.proxy == orig {
                    r.proxy = new_name.clone();
                }
            }
        }
        test.validate()?;
        *self = test;
        Ok(())
    }

    pub fn remove_proxy(&mut self, name: &str) -> Result<(), String> {
        if !self.proxies.iter().any(|p| p.name == name) {
            return Err(format!("代理不存在：{}", name));
        }
        let refs = self.referencing_rules(name);
        if !refs.is_empty() {
            let list: Vec<String> = refs.iter().map(|i| i.to_string()).collect();
            return Err(format!("代理 '{}' 仍被规则 #{} 引用，请先删除或修改这些规则", name, list.join("、")));
        }
        self.proxies.retain(|p| p.name != name);
        Ok(())
    }

    pub fn add_rule(&mut self, kind: &str, value: &str, proxy: &str) -> Result<Rule, String> {
        let kind = kind.trim().to_lowercase();
        if !matches!(kind.as_str(), "exe" | "name" | "dir") {
            return Err(format!("规则类型非法：{}（仅支持 exe/name/dir）", kind));
        }
        let v = value.trim();
        if v.is_empty() {
            return Err("规则值不能为空".into());
        }
        if !self.proxies.iter().any(|p| p.name == proxy) {
            return Err(format!("代理不存在：{}", proxy));
        }
        let cleaned = match kind.as_str() {
            "exe" => {
                let c = pathutil::to_abs_clean(v);
                if !Path::new(&c).is_absolute() {
                    return Err("exe 规则需要绝对路径".into());
                }
                c
            }
            "dir" => pathutil::to_abs_clean(v),
            _ => v.to_string(),
        };
        let mut test = self.clone();
        let mut id;
        let mut n = 0u32;
        loop {
            let seed = format!("{}|{}|{}|{}|{}", kind, cleaned, proxy, test.rules.len(), n);
            id = format!("r-{:08x}", pathutil::fnv1a(&seed));
            if !test.rules.iter().any(|r| r.id == id) {
                break;
            }
            n += 1;
        }
        let rule = Rule {
            id,
            kind,
            value: cleaned,
            proxy: proxy.to_string(),
            enabled: true,
            note: None,
        };
        test.rules.push(rule.clone());
        test.validate()?;
        *self = test;
        Ok(rule)
    }

    pub fn remove_rule(&mut self, id_or_index: &str) -> Result<Rule, String> {
        let s = id_or_index.trim();
        let pos = if let Ok(idx) = s.parse::<usize>() {
            if idx >= 1 && idx <= self.rules.len() {
                Some(idx - 1)
            } else {
                None
            }
        } else {
            None
        };
        let pos = match pos.or_else(|| self.rules.iter().position(|r| r.id == s)) {
            Some(p) => p,
            None => return Err(format!("未找到规则：{}", s)),
        };
        let removed = self.rules.remove(pos);
        Ok(removed)
    }

    pub fn set_rule_enabled(&mut self, id_or_index: &str, enabled: bool) -> Result<(), String> {
        let s = id_or_index.trim();
        let pos = if let Ok(idx) = s.parse::<usize>() {
            if idx >= 1 && idx <= self.rules.len() {
                Some(idx - 1)
            } else {
                None
            }
        } else {
            None
        };
        let pos = pos
            .or_else(|| self.rules.iter().position(|r| r.id == s))
            .ok_or_else(|| format!("未找到规则：{}", s))?;
        self.rules[pos].enabled = enabled;
        Ok(())
    }
}

/// OVPN 托管文件名合法：仅文件名（不含路径分隔符与 `..`），且以 `.ovpn` 结尾。
pub fn is_valid_ovpn_file_name(name: &str) -> bool {
    let t = name.trim();
    if t.is_empty() || t != name || t.len() > 80 {
        return false;
    }
    if t.contains('/') || t.contains('\\') || t.contains("..") || t.contains(':') {
        return false;
    }
    t.to_ascii_lowercase().ends_with(".ovpn")
}

/// 取未占用的最小序号：`ovpn-1.ovpn`、`ovpn-2.ovpn`…
pub fn next_ovpn_file_name(cfg: &Config, ovpn_dir: &Path) -> String {
    let used: HashSet<String> = cfg.proxies.iter().filter_map(|p| p.ovpn_file.clone()).collect();
    for n in 1..=999999u32 {
        let cand = format!("ovpn-{}.ovpn", n);
        if !used.contains(&cand) && !ovpn_dir.join(&cand).exists() {
            return cand;
        }
    }
    format!("ovpn-{}.ovpn", crate::pathutil::fnv1a(&format!("{:?}", std::time::SystemTime::now())))
}

/// 将用户选择的本地 .ovpn 复制为托管文件（自动命名后调用）。
pub fn copy_ovpn_source(source: &Path, ovpn_dir: &Path, name: &str) -> Result<(), String> {
    if !is_valid_ovpn_file_name(name) {
        return Err(format!("非法 .ovpn 文件名：{}", name));
    }
    let meta = std::fs::metadata(source).map_err(|e| format!("读取 .ovpn 文件失败：{}", e))?;
    if !meta.is_file() {
        return Err(".ovpn 路径不是文件".into());
    }
    if meta.len() == 0 {
        return Err(".ovpn 文件为空".into());
    }
    if meta.len() > 5 * 1024 * 1024 {
        return Err(".ovpn 文件过大（超过 5 MB）".into());
    }
    let fname = source.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if !fname.to_ascii_lowercase().ends_with(".ovpn") {
        return Err("请选择扩展名为 .ovpn 的文件".into());
    }
    let data = std::fs::read(source).map_err(|e| format!("读取 .ovpn 文件失败：{}", e))?;
    std::fs::create_dir_all(ovpn_dir).map_err(|e| format!("创建 ovpn 目录失败：{}", e))?;
    crate::pathutil::atomic_write_bytes(&ovpn_dir.join(name), &data).map_err(|e| format!("保存 .ovpn 文件失败：{}", e))?;
    Ok(())
}

/// 删除托管 .ovpn 文件（不存在视为成功）。
pub fn delete_managed_ovpn(ovpn_dir: &Path, name: &str) -> Result<(), String> {
    if !is_valid_ovpn_file_name(name) {
        return Err(format!("非法 .ovpn 文件名：{}", name));
    }
    let p = ovpn_dir.join(name);
    match std::fs::remove_file(&p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("删除 .ovpn 文件失败：{}", e)),
    }
}

/// 启动清理：移除 .ovpn 文件已缺失（或文件名非法）的 ovpn 代理及其引用规则，返回提示文案。
pub fn prune_missing_ovpn(cfg: &mut Config, ovpn_dir: &Path) -> Vec<String> {
    let mut missing: Vec<String> = Vec::new();
    let mut missing_set: HashSet<String> = HashSet::new();
    for p in &cfg.proxies {
        if p.protocol != "ovpn" {
            continue;
        }
        let ok = p
            .ovpn_file
            .as_deref()
            .map(|f| is_valid_ovpn_file_name(f) && ovpn_dir.join(f).is_file())
            .unwrap_or(false);
        if !ok {
            missing.push(p.name.clone());
            missing_set.insert(p.name.clone());
        }
    }
    if missing.is_empty() {
        return Vec::new();
    }
    let mut rule_counts: HashMap<String, usize> = HashMap::new();
    cfg.rules.retain(|r| {
        if missing_set.contains(&r.proxy) {
            *rule_counts.entry(r.proxy.clone()).or_insert(0) += 1;
            false
        } else {
            true
        }
    });
    cfg.proxies.retain(|p| !missing_set.contains(&p.name));
    missing
        .into_iter()
        .map(|name| {
            let rn = rule_counts.get(&name).copied().unwrap_or(0);
            if rn > 0 {
                format!("代理「{}」的 .ovpn 文件缺失，已移除该代理及 {} 条引用规则", name, rn)
            } else {
                format!("代理「{}」的 .ovpn 文件缺失，已移除该代理", name)
            }
        })
        .collect()
}

/// 单行代理解析结果（protocol 仅在行内自带 scheme 时为 Some，已规范化）。
#[derive(Clone, Debug, PartialEq)]
pub struct ParsedProxy {
    pub protocol: Option<String>,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

fn looks_like_host(s: &str) -> bool {
    !s.is_empty()
        && !s.contains(char::is_whitespace)
        && !s.contains('@')
        && !s.contains('/')
        && !s.contains(':')
}

fn parse_port(s: &str) -> Option<u16> {
    let t = s.trim();
    if t.is_empty() || !t.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let p: u16 = t.parse().ok()?;
    if p == 0 {
        None
    } else {
        Some(p)
    }
}

fn parse_host_port(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let port_s = rest[close + 1..].strip_prefix(':')?;
        let port = parse_port(port_s)?;
        return Some((host.to_ascii_lowercase(), port));
    }
    let (host, port_s) = s.rsplit_once(':')?;
    if !looks_like_host(host) {
        return None;
    }
    let port = parse_port(port_s)?;
    Some((host.to_ascii_lowercase(), port))
}

fn parse_cred(s: &str) -> Option<(String, String)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    match s.split_once(':') {
        Some((u, p)) => {
            if u.is_empty() && p.is_empty() {
                None
            } else {
                Some((u.to_string(), p.to_string()))
            }
        }
        None => Some((s.to_string(), String::new())),
    }
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// 解析单行代理文本，兼容市面常见格式：
/// - `host:port` / `host:port:user:pass` / `user:pass@host:port` / `host:port@user:pass` / `user:pass:host:port`
/// - `scheme://host:port` / `scheme://user:pass@host:port`（scheme: socks5/socks5h/socks/http/https）
/// - 空白 / 制表符 / 逗号 / 分号 / 竖线分隔的 `host port [user pass]`
/// - IPv6 使用方括号：`[2001:db8::1]:1080`、`[2001:db8::1]:1080:user:pass`、`user:pass@[2001:db8::1]:1080`
pub fn parse_proxy_line(line: &str) -> Result<ParsedProxy, String> {
    let mut s = line.trim().trim_start_matches('\u{feff}').trim();
    if s.is_empty() {
        return Err("内容为空".into());
    }
    if s.starts_with('#') || s.starts_with("//") {
        return Err("注释行".into());
    }
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s = &s[1..s.len() - 1];
    }
    let mut protocol: Option<String> = None;
    let mut url_form = false;
    if let Some(pos) = s.find("://") {
        let scheme = &s[..pos];
        let proto =
            normalize_protocol(scheme).ok_or_else(|| format!("不支持的协议：{}", scheme.trim()))?;
        if proto == "ovpn" {
            return Err("OpenVPN 代理请通过 .ovpn 文件添加".into());
        }
        protocol = Some(proto);
        s = &s[pos + 3..];
        url_form = true;
        if let Some(cut) = s.find(|c| c == '/' || c == '?' || c == '#') {
            s = &s[..cut];
        }
    }
    let s = s.trim().trim_end_matches('/');
    if s.is_empty() {
        return Err("缺少主机与端口".into());
    }

    let mut hostport: Option<(String, u16)> = None;
    let mut cred: Option<(String, String)> = None;

    // 1) 含 @：user:pass@host:port 或 host:port@user:pass
    if let Some(at) = s.rfind('@') {
        let left = &s[..at];
        let right = &s[at + 1..];
        if let Some(hp) = parse_host_port(right) {
            hostport = Some(hp);
            cred = if left.is_empty() {
                Some((String::new(), String::new()))
            } else {
                Some(parse_cred(left).ok_or_else(|| "用户名密码格式无法识别".to_string())?)
            };
        } else if let Some(hp) = parse_host_port(left) {
            hostport = Some(hp);
            cred = Some(parse_cred(right).ok_or_else(|| "用户名密码格式无法识别".to_string())?);
        } else {
            return Err("主机或端口格式无法识别".into());
        }
    }

    // 2) 空白/逗号/分号/竖线分隔格式
    if hostport.is_none()
        && s.contains(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '|')
    {
        let fields: Vec<&str> = s
            .split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '|')
            .filter(|x| !x.is_empty())
            .collect();
        match fields.len() {
            2 => {
                let hp_s = format!("{}:{}", fields[0], fields[1]);
                if let Some(hp) = parse_host_port(&hp_s) {
                    hostport = Some(hp);
                }
            }
            3 => {
                if let Some(hp) = parse_host_port(fields[0]) {
                    hostport = Some(hp);
                    cred = Some((fields[1].to_string(), fields[2].to_string()));
                } else if let Some(p) = parse_port(fields[1]) {
                    if let Some(h) = clean_host(fields[0]) {
                        hostport = Some((h, p));
                        cred = Some(parse_cred(fields[2]).ok_or_else(|| "用户名密码格式无法识别".to_string())?);
                    }
                }
            }
            4 => {
                if parse_port(fields[1]).is_some() {
                    if let Some(h) = clean_host(fields[0]) {
                        if let Some(p) = parse_port(fields[1]) {
                            hostport = Some((h, p));
                            cred = Some((fields[2].to_string(), fields[3].to_string()));
                        }
                    }
                } else if let Some(p) = parse_port(fields[3]) {
                    if let Some(h) = clean_host(fields[2]) {
                        hostport = Some((h, p));
                        cred = Some((fields[0].to_string(), fields[1].to_string()));
                    }
                }
            }
            _ => {}
        }
    }

    // 3) 纯冒号分隔格式
    if hostport.is_none() {
        if let Some(rest) = s.strip_prefix('[') {
            if let Some(close) = rest.find(']') {
                let h = &rest[..close];
                if let Some(after) = rest[close + 1..].strip_prefix(':') {
                    let mut it = after.splitn(2, ':');
                    let port_s = it.next().unwrap_or("");
                    let tail = it.next();
                    if let Some(p) = parse_port(port_s) {
                        if h.parse::<std::net::Ipv6Addr>().is_ok() {
                            hostport = Some((h.to_ascii_lowercase(), p));
                            if let Some(tail) = tail {
                                cred = Some(
                                    parse_cred(tail)
                                        .ok_or_else(|| "用户名密码格式无法识别".to_string())?,
                                );
                            }
                        }
                    }
                }
            }
        }
        if hostport.is_none() {
            let parts: Vec<&str> = s.split(':').collect();
            match parts.len() {
                2 => {
                    if let Some(hp) = parse_host_port(s) {
                        hostport = Some(hp);
                    }
                }
                n if n >= 4 => {
                    // host:port:user:pass（密码可含冒号）
                    if let Some(p) = parse_port(parts[1]) {
                        if let Some(h) = clean_host(parts[0]) {
                            hostport = Some((h, p));
                            cred = Some((parts[2].to_string(), parts[3..].join(":")));
                        }
                    }
                    // user:pass:host:port
                    if hostport.is_none() {
                        if let Some(p) = parse_port(parts[n - 1]) {
                            if let Some(h) = clean_host(parts[n - 2]) {
                                hostport = Some((h, p));
                                cred = Some((parts[0].to_string(), parts[1..n - 2].join(":")));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let (mut host, port) = hostport.ok_or_else(|| "格式无法识别（需包含 主机:端口）".to_string())?;
    let (mut username, mut password) = cred.unwrap_or_default();
    if url_form {
        host = pct_decode(&host);
        username = pct_decode(&username);
        password = pct_decode(&password);
    }
    if host.trim().is_empty() {
        return Err("主机为空".into());
    }
    Ok(ParsedProxy {
        protocol,
        host,
        port,
        username,
        password,
    })
}

fn clean_host(s: &str) -> Option<String> {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix('[') {
        let h = rest.strip_suffix(']')?;
        if h.parse::<std::net::Ipv6Addr>().is_ok() {
            return Some(h.to_ascii_lowercase());
        }
        return None;
    }
    if looks_like_host(t) {
        Some(t.to_ascii_lowercase())
    } else {
        None
    }
}

/// 解析多行代理文本（每行一条，空行与 # / // 注释行忽略）；无协议前缀的行使用 default_protocol。
pub fn parse_proxy_text(text: &str, default_protocol: &str) -> Result<Vec<ParsedProxy>, String> {
    let dp = normalize_protocol(default_protocol)
        .ok_or_else(|| format!("不支持的代理协议：{}（仅支持 http/https/socks5）", default_protocol))?;
    if dp == "ovpn" {
        return Err("OpenVPN 代理请通过 .ovpn 文件添加".into());
    }
    let mut out = Vec::new();
    for (idx, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        match parse_proxy_line(line) {
            Ok(mut p) => {
                if p.protocol.is_none() {
                    p.protocol = Some(dp.clone());
                }
                out.push(p);
            }
            Err(e) => {
                let shown: String = if line.chars().count() > 60 {
                    format!("{}…", line.chars().take(60).collect::<String>())
                } else {
                    line.to_string()
                };
                return Err(format!("第 {} 行格式无法识别：{}（{}）", idx + 1, shown, e));
            }
        }
    }
    if out.is_empty() {
        return Err("文件中没有可导入的代理（每行一条，空行与 # 注释会被忽略）".into());
    }
    Ok(out)
}

/// 旧版 4 行代理文件（主机/端口/用户名/密码），仅用于 CLI 兼容。
fn parse_legacy_proxy_file(raw: &str) -> Result<(String, u16, String, String), String> {
    let lines: Vec<String> = raw
        .trim_start_matches('\u{feff}')
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 4 {
        return Err("旧版 4 行格式不完整".into());
    }
    let host = lines[0].clone();
    if host.is_empty() {
        return Err("主机为空".into());
    }
    let port: u16 = lines[1]
        .parse()
        .map_err(|_| format!("端口非法：{}", lines[1]))?;
    if port == 0 {
        return Err("端口非法：0".into());
    }
    Ok((host, port, lines[2].clone(), lines[3].clone()))
}

/// CLI `proxy add --from-file`：优先按新的一行一条格式解析（仅允许单条），否则兼容旧版 4 行格式。
pub fn make_proxy_from_file(name: &str, path: &Path, default_protocol: &str) -> Result<ProxyConfig, String> {
    let n = name.trim();
    if n.is_empty() {
        return Err("代理名称不能为空".into());
    }
    let proto = normalize_protocol(default_protocol)
        .ok_or_else(|| format!("不支持的代理协议：{}（仅支持 http/https/socks5）", default_protocol))?;
    if proto == "ovpn" {
        return Err("OpenVPN 代理请通过 --ovpn-file 添加".into());
    }
    let raw = std::fs::read_to_string(path).map_err(|e| format!("读取代理文件失败：{}", e))?;
    match parse_proxy_text(&raw, &proto) {
        Ok(list) => {
            if list.len() > 1 {
                return Err(format!(
                    "文件包含 {} 条代理，命令行 --from-file 仅支持单条；多条请在界面中导入",
                    list.len()
                ));
            }
            let one = list.into_iter().next().unwrap();
            Ok(ProxyConfig {
                name: n.to_string(),
                protocol: one.protocol.unwrap_or(proto),
                host: one.host,
                port: one.port,
                username: one.username,
                password: one.password,
                ovpn_file: None,
            })
        }
        Err(new_err) => match parse_legacy_proxy_file(&raw) {
            Ok((host, port, username, password)) => Ok(ProxyConfig {
                name: n.to_string(),
                protocol: proto,
                host,
                port,
                username,
                password,
                ovpn_file: None,
            }),
            Err(_) => Err(new_err),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg() -> Config {
        let mut cfg = Config::empty();
        cfg.upsert_proxy(ProxyConfig {
            name: "work".into(),
            protocol: "socks5".into(),
            host: "127.0.0.1".into(),
            port: 1080,
            username: "u".into(),
            password: "p".into(),
            ovpn_file: None,
        })
        .unwrap();
        cfg
    }

    #[test]
    fn validate_and_rule_lifecycle() {
        let mut cfg = sample_cfg();
        let r1 = cfg.add_rule("exe", r"C:\Python\python.exe", "work").unwrap();
        let r2 = cfg.add_rule("dir", r"D:\test\scripts", "work").unwrap();
        let r3 = cfg.add_rule("name", "python.exe", "work").unwrap();
        assert_ne!(r1.id, r2.id);
        assert_ne!(r2.id, r3.id);
        cfg.validate().unwrap();

        // 删除被引用的代理应被拒绝
        assert!(cfg.remove_proxy("work").is_err());
        cfg.set_rule_enabled(&r3.id, false).unwrap();
        assert!(!cfg.rules[2].enabled);
        cfg.remove_rule(&r1.id).unwrap();
        cfg.remove_rule(&r2.id).unwrap();
        cfg.remove_rule(&r3.id).unwrap();
        cfg.remove_proxy("work").unwrap();
        assert!(cfg.proxies.is_empty());
    }

    #[test]
    fn reject_invalid_configs() {
        let mut cfg = sample_cfg();
        cfg.rules.push(Rule {
            id: "x1".into(),
            kind: "exe".into(),
            value: "C:\\a.exe".into(),
            proxy: "missing".into(),
            enabled: true,
            note: None,
        });
        assert!(cfg.validate().unwrap_err().contains("不存在的代理"));

        let mut cfg = sample_cfg();
        cfg.rules.push(Rule {
            id: "x2".into(),
            kind: "dir".into(),
            value: "relative\\dir".into(),
            proxy: "work".into(),
            enabled: true,
            note: None,
        });
        assert!(cfg.validate().unwrap_err().contains("绝对路径"));

        let mut cfg = sample_cfg();
        cfg.upsert_proxy(ProxyConfig {
            name: "bad".into(),
            protocol: "ftp".into(),
            host: "127.0.0.1".into(),
            port: 8080,
            username: String::new(),
            password: String::new(),
            ovpn_file: None,
        })
        .unwrap_err();
        assert_eq!(cfg.proxies.len(), 1);

        for proto in ["http", "https", "socks5"] {
            let mut c = sample_cfg();
            c.upsert_proxy(ProxyConfig {
                name: format!("p-{}", proto),
                protocol: proto.into(),
                host: "127.0.0.1".into(),
                port: 8080,
                username: String::new(),
                password: String::new(),
                ovpn_file: None,
            })
            .unwrap();
            assert_eq!(c.proxies.len(), 2);
        }
    }

    #[test]
    fn parse_proxy_lines_market_formats() {
        let p = parse_proxy_line("p.04826d.cn:1081").unwrap();
        assert_eq!((p.host.as_str(), p.port, p.protocol), ("p.04826d.cn", 1081, None));
        assert!(p.username.is_empty() && p.password.is_empty());

        let p = parse_proxy_line("p.04826d.cn:1081:user1:pass1").unwrap();
        assert_eq!((p.host.as_str(), p.port, p.username.as_str(), p.password.as_str()), ("p.04826d.cn", 1081, "user1", "pass1"));

        let p = parse_proxy_line("user1:pass1@p.04826d.cn:1081").unwrap();
        assert_eq!((p.host.as_str(), p.port, p.username.as_str(), p.password.as_str()), ("p.04826d.cn", 1081, "user1", "pass1"));

        let p = parse_proxy_line("p.04826d.cn:1081@user1:pass1").unwrap();
        assert_eq!((p.host.as_str(), p.port, p.username.as_str(), p.password.as_str()), ("p.04826d.cn", 1081, "user1", "pass1"));

        let p = parse_proxy_line("user1:pass1:p.04826d.cn:1081").unwrap();
        assert_eq!((p.host.as_str(), p.port, p.username.as_str(), p.password.as_str()), ("p.04826d.cn", 1081, "user1", "pass1"));

        let p = parse_proxy_line("socks5://user1:pass1@p.04826d.cn:1081").unwrap();
        assert_eq!(p.protocol.as_deref(), Some("socks5"));

        let p = parse_proxy_line("http://p.04826d.cn:8080").unwrap();
        assert_eq!((p.protocol.as_deref(), p.host.as_str(), p.port), (Some("http"), "p.04826d.cn", 8080));

        let p = parse_proxy_line("https://user1:pass1@p.04826d.cn:8443/#HK").unwrap();
        assert_eq!((p.protocol.as_deref(), p.host.as_str(), p.port, p.username.as_str(), p.password.as_str()), (Some("https"), "p.04826d.cn", 8443, "user1", "pass1"));

        let p = parse_proxy_line("socks5h://u%40x:p%3Ass@[2001:db8::1]:1080").unwrap();
        assert_eq!((p.protocol.as_deref(), p.host.as_str(), p.port, p.username.as_str(), p.password.as_str()), (Some("socks5"), "2001:db8::1", 1080, "u@x", "p:ss"));

        let p = parse_proxy_line("[2001:db8::1]:1080:user1:pass1").unwrap();
        assert_eq!((p.host.as_str(), p.port, p.username.as_str(), p.password.as_str()), ("2001:db8::1", 1080, "user1", "pass1"));

        let p = parse_proxy_line("user1:pass1@[2001:db8::1]:1080").unwrap();
        assert_eq!((p.host.as_str(), p.port, p.username.as_str(), p.password.as_str()), ("2001:db8::1", 1080, "user1", "pass1"));

        let p = parse_proxy_line("p.04826d.cn 1081 user1 pass1").unwrap();
        assert_eq!((p.host.as_str(), p.port, p.username.as_str(), p.password.as_str()), ("p.04826d.cn", 1081, "user1", "pass1"));

        let p = parse_proxy_line("p.04826d.cn,1081,user1,pass1").unwrap();
        assert_eq!((p.host.as_str(), p.port, p.username.as_str(), p.password.as_str()), ("p.04826d.cn", 1081, "user1", "pass1"));

        let p = parse_proxy_line("p.04826d.cn:1081:user1:pa:ss").unwrap();
        assert_eq!(p.password, "pa:ss");

        for bad in ["not a proxy", "p.04826d.cn:99999", "p.04826d.cn:0", "ftp://p.04826d.cn:21", "user@:1080"] {
            assert!(parse_proxy_line(bad).is_err(), "should reject: {}", bad);
        }
    }

    #[test]
    fn parse_proxy_text_batches_and_comments() {
        let text = "# comment\n\nhttp://p1.example.com:8080\np2.example.com:8080:u:p\n\nsocks5://u:p@p3.example.com:1080\n";
        let list = parse_proxy_text(text, "socks5").unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].protocol.as_deref(), Some("http"));
        assert_eq!(list[1].protocol.as_deref(), Some("socks5"));
        assert_eq!(list[2].protocol.as_deref(), Some("socks5"));
        let err = parse_proxy_text("p1.example.com:8080\nbad line\n", "http").unwrap_err();
        assert!(err.contains("第 2 行"));
        assert!(parse_proxy_text("# only comments\n\n", "http").is_err());
    }

    #[test]
    fn legacy_four_line_file_compat() {
        let p = std::env::temp_dir().join("procproxy_test_proxy_legacy.txt");
        std::fs::write(&p, "p.example.com\r\n1081\r\nuser1\r\npass1\r\n").unwrap();
        let cfg = make_proxy_from_file("work", &p, "socks5").unwrap();
        assert_eq!((cfg.host.as_str(), cfg.port, cfg.username.as_str(), cfg.password.as_str()), ("p.example.com", 1081, "user1", "pass1"));

        std::fs::write(&p, "user1:pass1@p.example.com:1081\n").unwrap();
        let cfg = make_proxy_from_file("work", &p, "http").unwrap();
        assert_eq!((cfg.protocol.as_str(), cfg.host.as_str(), cfg.port), ("http", "p.example.com", 1081));

        std::fs::write(&p, "p1.example.com:1080\np2.example.com:1080\n").unwrap();
        assert!(make_proxy_from_file("work", &p, "socks5").is_err());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn path_normalize_and_ids() {
        assert_eq!(crate::pathutil::norm_key(r"C:\Foo\Bar\"), r"c:\foo\bar");
        assert_eq!(crate::pathutil::norm_key("D:/a/b//c"), r"d:\a\b\c");
        let mut cfg = Config::empty();
        cfg.rules.push(Rule {
            id: String::new(),
            kind: "name".into(),
            value: "python.exe".into(),
            proxy: "work".into(),
            enabled: true,
            note: None,
        });
        cfg.ensure_ids();
        assert!(cfg.rules[0].id.starts_with("r-"));
    }
}
