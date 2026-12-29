//! 本地 TCP 中转（监听 accept → SOCKS5 CONNECT → 双向拷贝）与 UDP 转发管理器（每流 socket + SOCKS5 UDP ASSOCIATE）。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::watch;
use windivert::prelude::*;

use crate::config::ProxyConfig;
use crate::dataplane::{inject_inbound_packet, packet, TcpNatEntry, TcpNatKey, TcpNatTable};
use crate::dns;
use crate::logger::Logger;
use crate::ovpn::{self, TunnelManager};
use crate::proc_info::ProcessResolver;
use crate::rules::RuleEngine;
use crate::sni;
use crate::socks5::{self, Socks5Error};
use crate::state::{ConnTable, UdpCaps, UdpFlowKey, UdpJob};

/// 「目标 IP:端口 → SNI 域名」映射有效期与容量上限。
const SNI_DOMAIN_TTL: Duration = Duration::from_secs(600);
const SNI_DOMAIN_MAX: usize = 512;

/// 记录由 SNI 解析得到的「污染 IP:端口 → 域名」映射。
/// 同一污染 IP 上的后续无 SNI 连接（进程探活、延迟发送握手、按 IP 拨号的客户端）可复用已知域名
/// 经代理拨号，避免直接连接无法通过的污染 IP。
pub struct SniDomainCache {
    entries: Mutex<HashMap<SocketAddr, (String, Instant)>>,
}

impl SniDomainCache {
    pub fn new() -> Self {
        SniDomainCache {
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn remember(&self, dst: SocketAddr, host: &str) {
        let mut g = self.entries.lock().unwrap();
        g.retain(|_, (_, at)| at.elapsed() < SNI_DOMAIN_TTL);
        if g.len() >= SNI_DOMAIN_MAX {
            if let Some(oldest) = g.iter().min_by_key(|(_, (_, at))| *at).map(|(k, _)| *k) {
                g.remove(&oldest);
            }
        }
        g.insert(dst, (host.to_string(), Instant::now()));
    }

    pub fn lookup(&self, dst: &SocketAddr) -> Option<String> {
        let mut g = self.entries.lock().unwrap();
        match g.get(dst) {
            Some((host, at)) if at.elapsed() < SNI_DOMAIN_TTL => Some(host.clone()),
            Some(_) => {
                g.remove(dst);
                None
            }
            None => None,
        }
    }
}

pub struct RelayShared {
    pub nat: Arc<Mutex<TcpNatTable>>,
    pub conns: Arc<ConnTable>,
    pub logger: Arc<Logger>,
    pub udp_caps: Arc<UdpCaps>,
    pub rules: Arc<RuleEngine>,
    pub resolver: Arc<ProcessResolver>,
    pub tunnels: Arc<TunnelManager>,
    pub sni_domains: SniDomainCache,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub async fn tcp_accept_loop(listener: TcpListener, shared: Arc<RelayShared>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                // 入向注入的客户端报文交换了源目 IP，peer 地址为伪原目标，端口仍为客户端源端口
                let key: TcpNatKey = peer.port();
                let entry = { shared.nat.lock().unwrap().get(&key).cloned() };
                let Some(entry) = entry else {
                    drop(stream);
                    continue;
                };
                shared.logger.debug(format!(
                    "[TCP] 中转已接受连接：客户端端口={} 原目标={}",
                    key,
                    crate::sys::format_addr(entry.orig_dst)
                ));
                let sh = shared.clone();
                tokio::spawn(async move {
                    handle_tcp_conn(stream, entry, sh).await;
                });
            }
            Err(e) => {
                shared.logger.warn(format!("[Relay] TCP accept 失败：{}", e));
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_tcp_conn(mut client: TcpStream, entry: TcpNatEntry, shared: Arc<RelayShared>) {
    let _ = client.set_nodelay(true);
    let target_str = crate::sys::format_addr(entry.orig_dst);
    let conn_id = shared.conns.insert(
        entry.pid,
        entry.exe.clone(),
        entry.proxy.name.clone(),
        "TCP",
        target_str.clone(),
        entry.decided_by.clone(),
        "connecting",
    );
    if entry.orig_dst.port() == 53 {
        handle_dns_tcp(client, entry, shared, conn_id).await;
        return;
    }
    let dur = Duration::from_secs(8);

    // HTTPS（443）：先读取客户端首包解析 TLS SNI，经代理按域名连接，避免本地 DNS 污染导致连到错误 IP。
    let mut first_buf: Vec<u8> = Vec::new();
    let mut target = socks5::TargetAddr::from_socket(entry.orig_dst);
    let mut log_target = target_str.clone();
    if entry.orig_dst.port() == 443 {
        let pread = pread_tls_client_hello(&mut client, Duration::from_millis(1500)).await;
        first_buf = pread.buf;
        if let Some(host) = pread.sni {
            shared.logger.info(format!(
                "[TCP] SNI 域名：pid={} exe={} 原目标={} → {}:443 代理={}",
                entry.pid, entry.exe, target_str, host, entry.proxy.name
            ));
            shared.sni_domains.remember(entry.orig_dst, &host);
            let shown = format!("{}:443", host);
            shared.conns.set_target(conn_id, shown.clone());
            log_target = shown;
            target = socks5::TargetAddr::Domain(host, 443);
        } else if pread.closed_empty {
            // 客户端尚未发送任何数据就已断开（短命进程/探活连接）：不再拨号，避免误报连接失败。
            shared.logger.debug(format!(
                "[TCP] 客户端在发送握手前已断开，跳过上游连接：pid={} exe={} 原目标={}",
                entry.pid, entry.exe, target_str
            ));
            shared.conns.set_status(conn_id, "closed");
            return;
        } else if let Some(host) = shared.sni_domains.lookup(&entry.orig_dst) {
            // 无 SNI（非 TLS 或延迟发送握手）：复用同一目标 IP 已解析出的域名经代理拨号，
            // 避免把本地 DNS 污染得到的 IP 原样交给代理/隧道连接而超时。
            shared.logger.info(format!(
                "[TCP] 无 SNI，按已记录域名连接：pid={} exe={} 原目标={} → {}:443 代理={}",
                entry.pid, entry.exe, target_str, host, entry.proxy.name
            ));
            let shown = format!("{}:443", host);
            shared.conns.set_target(conn_id, shown.clone());
            log_target = shown;
            target = socks5::TargetAddr::Domain(host, 443);
        }
    }

    let upstream = match crate::upstream::connect_through(&entry.proxy, target, dur, &shared.tunnels).await {
        Ok(s) => s,
        Err(e) => {
            shared.conns.set_status(conn_id, &format!("failed: {}", e));
            shared.logger.warn(format!(
                "[TCP] 经代理 '{}' 连接 {} 失败（pid={} {}）：{}（不回退直连）",
                entry.proxy.name, log_target, entry.pid, entry.exe, e
            ));
            return;
        }
    };
    shared.conns.set_status(conn_id, "active");
    shared.logger.info(format!(
        "[TCP] 已建立代理连接：pid={} exe={} 目标={} 代理={}",
        entry.pid, entry.exe, log_target, entry.proxy.name
    ));
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    if !first_buf.is_empty() {
        if let Err(e) = uw.write_all(&first_buf).await {
            shared.logger.warn(format!(
                "[TCP] 转发客户端首包到代理连接失败（目标={}）：{}",
                log_target, e
            ));
            shared.conns.set_status(conn_id, "closed");
            return;
        }
    }
    let up = async move {
        let n = tokio::io::copy(&mut cr, &mut uw).await.unwrap_or(0);
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut uw).await;
        n
    };
    let down = async move {
        let n = tokio::io::copy(&mut ur, &mut cw).await.unwrap_or(0);
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut cw).await;
        n
    };
    let (up_bytes, down_bytes) = tokio::join!(up, down);
    shared.conns.set_bytes(conn_id, up_bytes, down_bytes);
    shared.conns.set_status(conn_id, "closed");
}

struct TlsPread {
    /// 已读取的首包字节（需转发给上游）
    buf: Vec<u8>,
    /// 解析得到的 SNI 域名
    sni: Option<String>,
    /// 客户端在未发送任何数据之前已关闭/重置连接
    closed_empty: bool,
}

/// 预读 HTTPS 连接首包并解析 TLS SNI；同时标记「未发数据即断开」的客户端连接。
async fn pread_tls_client_hello(client: &mut TcpStream, timeout: Duration) -> TlsPread {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    let deadline = Instant::now() + timeout;
    loop {
        match sni::parse_client_hello_sni(&buf) {
            sni::ClientHelloParse::Sni(host) => {
                return TlsPread {
                    buf,
                    sni: Some(host),
                    closed_empty: false,
                }
            }
            sni::ClientHelloParse::NoSni => {
                return TlsPread {
                    buf,
                    sni: None,
                    closed_empty: false,
                }
            }
            sni::ClientHelloParse::NeedMore => {}
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || buf.len() >= 16 * 1024 {
            return TlsPread {
                buf,
                sni: None,
                closed_empty: false,
            };
        }
        match tokio::time::timeout(left, client.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                let closed_empty = buf.is_empty();
                return TlsPread {
                    buf,
                    sni: None,
                    closed_empty,
                };
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => {
                let closed_empty = buf.is_empty();
                return TlsPread {
                    buf,
                    sni: None,
                    closed_empty,
                };
            }
            Err(_) => {
                return TlsPread {
                    buf,
                    sni: None,
                    closed_empty: false,
                }
            }
        }
    }
}

/// 命中进程的 DNS over TCP（53 端口）经对应代理转发解析。
async fn handle_dns_tcp(mut client: TcpStream, entry: TcpNatEntry, shared: Arc<RelayShared>, conn_id: u64) {
    let dur = Duration::from_secs(6);
    let mut active = false;
    loop {
        let mut lb = [0u8; 2];
        match tokio::time::timeout(Duration::from_secs(30), client.read_exact(&mut lb)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let len = u16::from_be_bytes(lb) as usize;
        if len == 0 {
            break;
        }
        let mut query = vec![0u8; len];
        match tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut query)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let qdesc = dns::describe_query(&query);
        let t0 = Instant::now();
        match dns::resolve_via_proxy(&entry.proxy, &query, dur, &shared.tunnels).await {
            Ok(resp) => {
                if !active {
                    shared.conns.set_status(conn_id, "active");
                    active = true;
                }
                let mut out = Vec::with_capacity(resp.len() + 2);
                out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                out.extend_from_slice(&resp);
                if client.write_all(&out).await.is_err() {
                    break;
                }
                shared.conns.set_bytes(conn_id, len as u64, resp.len() as u64);
                let ip = dns::parse_a_response(&resp)
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| format!("响应 {} 字节", resp.len()));
                shared.logger.info(format!(
                    "[DNS] 经代理 '{}' 解析 {}（TCP，{}ms）：{}",
                    entry.proxy.name,
                    qdesc,
                    t0.elapsed().as_millis(),
                    ip
                ));
            }
            Err(e) => {
                shared.conns.set_status(conn_id, &format!("failed: {}", e));
                shared.logger.warn(format!(
                    "[DNS] 经代理 '{}' 解析 {} 失败（pid={} {}，TCP）：{}（不回退直连）",
                    entry.proxy.name, qdesc, entry.pid, entry.exe, e
                ));
                return;
            }
        }
    }
    shared.conns.set_status(conn_id, "closed");
}

// ============================== UDP ==============================

enum AssocState {
    Supported {
        relay: SocketAddr,
        _control: TcpStream,
    },
    Unsupported,
    Failed {
        at: Instant,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UdpFlowKind {
    Socks5 { relay: SocketAddr },
    Ovpn { local_v4: std::net::Ipv4Addr },
}

struct UdpFlowState {
    socket: Arc<UdpSocket>,
    kind: UdpFlowKind,
    proxy_name: String,
    conn_id: u64,
    last_active: Arc<AtomicU64>,
    alive: Arc<AtomicBool>,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
}

pub struct UdpManager {
    shared: Arc<RelayShared>,
    out_handle: Arc<WinDivert<NetworkLayer>>,
    rx: UnboundedReceiver<UdpJob>,
    reload_rx: watch::Receiver<u64>,
    assoc: HashMap<String, AssocState>,
    flows: HashMap<UdpFlowKey, UdpFlowState>,
    tick_count: u64,
}

impl UdpManager {
    pub fn new(
        shared: Arc<RelayShared>,
        out_handle: Arc<WinDivert<NetworkLayer>>,
        rx: UnboundedReceiver<UdpJob>,
        reload_rx: watch::Receiver<u64>,
    ) -> Self {
        UdpManager {
            shared,
            out_handle,
            rx,
            reload_rx,
            assoc: HashMap::new(),
            flows: HashMap::new(),
            tick_count: 0,
        }
    }

    pub async fn run(mut self) {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                changed = self.reload_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    self.reset_state();
                }
                job = self.rx.recv() => {
                    match job {
                        Some(j) => self.handle_job(j).await,
                        None => break,
                    }
                }
                _ = interval.tick() => {
                    self.cleanup();
                }
            }
        }
    }

    fn reset_state(&mut self) {
        self.assoc.clear();
        for (_, f) in self.flows.drain() {
            f.alive.store(false, Ordering::Relaxed);
            self.shared.conns.set_status(f.conn_id, "closed");
        }
        let names: Vec<String> = self.shared.rules.config().proxies.iter().map(|p| p.name.clone()).collect();
        self.shared.udp_caps.reset(&names);
        self.shared.logger.info("[UDP] 配置已变更，UDP 转发关联与流已重置");
    }

    fn cleanup(&mut self) {
        self.tick_count += 1;
        let now = now_ms();
        let mut remove_keys = Vec::new();
        for (k, f) in self.flows.iter() {
            let idle = now.saturating_sub(f.last_active.load(Ordering::Relaxed));
            let idle_limit = if f.proxy_name.is_empty() { 60_000 } else { 60_000 };
            if idle > idle_limit {
                remove_keys.push(*k);
            }
        }
        for k in remove_keys {
            if let Some(f) = self.flows.remove(&k) {
                f.alive.store(false, Ordering::Relaxed);
                self.shared.conns.set_bytes(
                    f.conn_id,
                    f.bytes_up.load(Ordering::Relaxed),
                    f.bytes_down.load(Ordering::Relaxed),
                );
                self.shared.conns.set_status(f.conn_id, "closed");
            }
        }
        if self.tick_count % 5 == 0 {
            let removed = self.shared.nat.lock().unwrap().cleanup(Duration::from_secs(120));
            if removed > 0 {
                self.shared.logger.debug(format!("[清理] 移除 {} 条空闲 TCP NAT 表项", removed));
            }
        }
        self.shared.conns.cleanup();
    }

    async fn probe(&mut self, proxy: &ProxyConfig) {
        let name = proxy.name.clone();
        if proxy.protocol != "socks5" {
            self.shared.udp_caps.set(&name, "unsupported", "HTTP 代理不支持 UDP");
            self.shared.logger.warn(format!(
                "[UDP] 代理 '{}' 为 {} 代理，不支持 UDP ASSOCIATE；命中进程的 UDP 将被阻断（不回退直连）",
                name,
                proxy.protocol.to_ascii_uppercase()
            ));
            self.assoc.insert(name, AssocState::Unsupported);
            return;
        }
        match socks5::udp_associate(proxy, Duration::from_secs(4)).await {
            Ok(assoc) => {
                self.shared.udp_caps.set(&name, "supported", &crate::sys::format_addr(assoc.relay));
                self.shared
                    .logger
                    .info(format!("[UDP] 代理 '{}' 支持 UDP ASSOCIATE，中继地址 {}", name, crate::sys::format_addr(assoc.relay)));
                self.assoc.insert(
                    name,
                    AssocState::Supported {
                        relay: assoc.relay,
                        _control: assoc.control,
                    },
                );
            }
            Err(Socks5Error::Reply(code, text)) => {
                self.shared.udp_caps.set(&name, "unsupported", &format!("REP=0x{:02X} {}", code, text));
                self.shared.conns.cleanup();
                self.shared.logger.warn(format!(
                    "[UDP] 代理 '{}' 不支持 UDP ASSOCIATE：REP=0x{:02X} {}；命中进程的 UDP 将被阻断（不回退直连）",
                    name, code, text
                ));
                self.assoc.insert(name, AssocState::Unsupported);
            }
            Err(e) => {
                self.shared.udp_caps.set(&name, "failed", &e.to_string());
                self.shared
                    .logger
                    .warn(format!("[UDP] 探测代理 '{}' 的 UDP 能力失败：{}（稍后重试）", name, e));
                self.assoc.insert(name, AssocState::Failed { at: Instant::now() });
            }
        }
    }

    async fn handle_job(&mut self, job: UdpJob) {
        if job.orig_dst.port() == 53 {
            self.handle_dns_udp(job).await;
            return;
        }
        let name = job.proxy.name.clone();
        if job.proxy.protocol == "ovpn" {
            self.handle_ovpn_job(job).await;
            return;
        }
        // 需要探测/重试？
        let need_probe = match self.assoc.get(&name) {
            None => true,
            Some(AssocState::Failed { at, .. }) => at.elapsed() > Duration::from_secs(10),
            _ => false,
        };
        if need_probe {
            self.probe(&job.proxy).await;
        }
        let relay = match self.assoc.get(&name) {
            Some(AssocState::Supported { relay, .. }) => *relay,
            _ => {
                // 不支持或暂时失败：丢弃（fail-closed）
                return;
            }
        };

        let key = UdpFlowKey {
            client: job.client,
            orig_dst: job.orig_dst,
        };
        let flow_exists = self
            .flows
            .get(&key)
            .map(|f| f.proxy_name == name && f.kind == UdpFlowKind::Socks5 { relay })
            .unwrap_or(false);
        if !flow_exists {
            if let Some(old) = self.flows.remove(&key) {
                old.alive.store(false, Ordering::Relaxed);
                self.shared.conns.set_status(old.conn_id, "closed");
            }
            let bind_addr = if relay.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" };
            let socket = match UdpSocket::bind(bind_addr).await {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    self.shared.logger.warn(format!("[UDP] 创建本地 UDP socket 失败：{}", e));
                    return;
                }
            };
            if self.flows.len() >= 512 {
                if let Some(old_key) = self.flows.keys().next().copied() {
                    if let Some(old) = self.flows.remove(&old_key) {
                        old.alive.store(false, Ordering::Relaxed);
                        self.shared.conns.set_status(old.conn_id, "closed");
                    }
                }
            }
            let conn_id = self.shared.conns.insert(
                job.pid,
                job.exe.clone(),
                name.clone(),
                "UDP",
                crate::sys::format_addr(job.orig_dst),
                job.matched_by.clone(),
                "active",
            );
            let last_active = Arc::new(AtomicU64::new(now_ms()));
            let alive = Arc::new(AtomicBool::new(true));
            let bytes_up = Arc::new(AtomicU64::new(0));
            let bytes_down = Arc::new(AtomicU64::new(0));
            let if_index = job.if_index;
            let sub_if_index = job.sub_if_index;
            let flow = UdpFlowState {
                socket: socket.clone(),
                kind: UdpFlowKind::Socks5 { relay },
                proxy_name: name.clone(),
                conn_id,
                last_active: last_active.clone(),
                alive: alive.clone(),
                bytes_up: bytes_up.clone(),
                bytes_down: bytes_down.clone(),
            };
            self.flows.insert(key, flow);
            self.shared.logger.info(format!(
                "[UDP] 命中规则：pid={} exe={} 目标={} 代理={} 来源={}",
                job.pid,
                job.exe,
                crate::sys::format_addr(job.orig_dst),
                name,
                job.matched_by
            ));
            let sh = self.shared.clone();
            let out = self.out_handle.clone();
            let client = job.client;
            let orig_dst = job.orig_dst;
            tokio::spawn(async move {
                udp_recv_loop(
                    socket,
                    orig_dst,
                    client,
                    conn_id,
                    sh,
                    out,
                    last_active,
                    alive,
                    bytes_up,
                    bytes_down,
                    if_index,
                    sub_if_index,
                    true,
                )
                .await;
            });
        }
        // 发送本次数据报
        let (socket, relay, last_active, bytes_up, conn_id) = {
            let f = self.flows.get(&key).unwrap();
            let UdpFlowKind::Socks5 { relay } = f.kind else {
                return;
            };
            (f.socket.clone(), relay, f.last_active.clone(), f.bytes_up.clone(), f.conn_id)
        };
        let wrapped = socks5::encode_udp_packet(job.orig_dst, &job.payload);
        match socket.send_to(&wrapped, relay).await {
            Ok(n) => {
                last_active.store(now_ms(), Ordering::Relaxed);
                bytes_up.fetch_add(job.payload.len() as u64, Ordering::Relaxed);
                let down = self.flows.get(&key).map(|f| f.bytes_down.load(Ordering::Relaxed)).unwrap_or(0);
                self.shared.conns.set_bytes(conn_id, bytes_up.load(Ordering::Relaxed), down);
                let _ = n;
            }
            Err(e) => {
                self.shared.logger.warn(format!(
                    "[UDP] 发送至代理 '{}' UDP 中继 {} 失败：{}",
                    name,
                    crate::sys::format_addr(relay),
                    e
                ));
            }
        }
    }

    /// 命中进程的 DNS over UDP（53 端口）经对应代理转发解析；按查询异步处理并注入响应。
    async fn handle_dns_udp(&mut self, job: UdpJob) {
        let conn_id = self.shared.conns.insert(
            job.pid,
            job.exe.clone(),
            job.proxy.name.clone(),
            "UDP",
            crate::sys::format_addr(job.orig_dst),
            job.matched_by.clone(),
            "active",
        );
        let sh = self.shared.clone();
        let out = self.out_handle.clone();
        let UdpJob {
            client,
            orig_dst,
            payload,
            pid,
            exe,
            proxy,
            if_index,
            sub_if_index,
            ..
        } = job;
        let qdesc = dns::describe_query(&payload);
        let qlen = payload.len() as u64;
        tokio::spawn(async move {
            let dur = Duration::from_secs(6);
            let t0 = Instant::now();
            match dns::resolve_via_proxy(&proxy, &payload, dur, &sh.tunnels).await {
                Ok(resp) => {
                    if let Some((pkt, is_v6)) = packet::build_udp_packet(orig_dst, client, &resp) {
                        inject_inbound_packet(&out, pkt, is_v6, if_index, sub_if_index);
                    }
                    sh.conns.set_bytes(conn_id, qlen, resp.len() as u64);
                    sh.conns.set_status(conn_id, "closed");
                    let ip = dns::parse_a_response(&resp)
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| format!("响应 {} 字节", resp.len()));
                    sh.logger.info(format!(
                        "[DNS] 经代理 '{}' 解析 {}（UDP，{}ms）：{}",
                        proxy.name,
                        qdesc,
                        t0.elapsed().as_millis(),
                        ip
                    ));
                }
                Err(e) => {
                    sh.conns.set_status(conn_id, &format!("failed: {}", e));
                    sh.logger.warn(format!(
                        "[DNS] 经代理 '{}' 解析 {} 失败（pid={} {}，UDP）：{}（不回退直连）",
                        proxy.name, qdesc, pid, exe, e
                    ));
                }
            }
        });
    }

    async fn handle_ovpn_job(&mut self, job: UdpJob) {
        let name = job.proxy.name.clone();
        if !job.orig_dst.is_ipv4() {
            self.shared.logger.warn(format!(
                "[UDP] OVPN 代理 '{}' 暂不支持 IPv6 目标 {}（fail-closed）",
                name,
                crate::sys::format_addr(job.orig_dst)
            ));
            return;
        }
        let info = match self.shared.tunnels.ensure_ready(&job.proxy, Duration::from_secs(16)).await {
            Ok(i) => i,
            Err(e) => {
                self.shared.udp_caps.set(&name, "failed", &e);
                self.shared
                    .logger
                    .warn(format!("[UDP] OVPN 代理 '{}' 隧道未就绪：{}（丢弃，不回退直连）", name, e));
                return;
            }
        };
        let Some(local_v4) = info.local_v4 else {
            self.shared.logger.warn(format!("[UDP] OVPN 代理 '{}' 未分配 IPv4 地址", name));
            return;
        };
        self.shared.udp_caps.set(&name, "supported", "OpenVPN 隧道");
        let key = UdpFlowKey {
            client: job.client,
            orig_dst: job.orig_dst,
        };
        let want_kind = UdpFlowKind::Ovpn { local_v4 };
        let flow_exists = self
            .flows
            .get(&key)
            .map(|f| f.proxy_name == name && f.kind == want_kind)
            .unwrap_or(false);
        if !flow_exists {
            if let Some(old) = self.flows.remove(&key) {
                old.alive.store(false, Ordering::Relaxed);
                self.shared.conns.set_status(old.conn_id, "closed");
            }
            let socket = match ovpn::bind_udp_v4(&info).await {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    self.shared.logger.warn(format!("[UDP] 创建 OVPN 隧道 UDP socket 失败：{}", e));
                    return;
                }
            };
            if self.flows.len() >= 512 {
                if let Some(old_key) = self.flows.keys().next().copied() {
                    if let Some(old) = self.flows.remove(&old_key) {
                        old.alive.store(false, Ordering::Relaxed);
                        self.shared.conns.set_status(old.conn_id, "closed");
                    }
                }
            }
            let conn_id = self.shared.conns.insert(
                job.pid,
                job.exe.clone(),
                name.clone(),
                "UDP",
                crate::sys::format_addr(job.orig_dst),
                job.matched_by.clone(),
                "active",
            );
            let last_active = Arc::new(AtomicU64::new(now_ms()));
            let alive = Arc::new(AtomicBool::new(true));
            let bytes_up = Arc::new(AtomicU64::new(0));
            let bytes_down = Arc::new(AtomicU64::new(0));
            let if_index = job.if_index;
            let sub_if_index = job.sub_if_index;
            self.flows.insert(
                key,
                UdpFlowState {
                    socket: socket.clone(),
                    kind: want_kind,
                    proxy_name: name.clone(),
                    conn_id,
                    last_active: last_active.clone(),
                    alive: alive.clone(),
                    bytes_up: bytes_up.clone(),
                    bytes_down: bytes_down.clone(),
                },
            );
            self.shared.logger.info(format!(
                "[UDP] 命中规则：pid={} exe={} 目标={} 代理={}（OpenVPN 隧道）来源={}",
                job.pid,
                job.exe,
                crate::sys::format_addr(job.orig_dst),
                name,
                job.matched_by
            ));
            let sh = self.shared.clone();
            let out = self.out_handle.clone();
            let client = job.client;
            let orig_dst = job.orig_dst;
            tokio::spawn(async move {
                udp_recv_loop(
                    socket,
                    orig_dst,
                    client,
                    conn_id,
                    sh,
                    out,
                    last_active,
                    alive,
                    bytes_up,
                    bytes_down,
                    if_index,
                    sub_if_index,
                    false,
                )
                .await;
            });
        }
        let (socket, last_active, bytes_up, conn_id) = {
            let f = self.flows.get(&key).unwrap();
            (f.socket.clone(), f.last_active.clone(), f.bytes_up.clone(), f.conn_id)
        };
        match socket.send_to(&job.payload, job.orig_dst).await {
            Ok(_) => {
                last_active.store(now_ms(), Ordering::Relaxed);
                bytes_up.fetch_add(job.payload.len() as u64, Ordering::Relaxed);
                let down = self.flows.get(&key).map(|f| f.bytes_down.load(Ordering::Relaxed)).unwrap_or(0);
                self.shared.conns.set_bytes(conn_id, bytes_up.load(Ordering::Relaxed), down);
            }
            Err(e) => {
                self.shared.logger.warn(format!(
                    "[UDP] 经 OpenVPN 隧道发送至 {} 失败：{}",
                    crate::sys::format_addr(job.orig_dst),
                    e
                ));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn udp_recv_loop(
    socket: Arc<UdpSocket>,
    orig_dst: SocketAddr,
    client: SocketAddr,
    conn_id: u64,
    shared: Arc<RelayShared>,
    out_handle: Arc<WinDivert<NetworkLayer>>,
    last_active: Arc<AtomicU64>,
    alive: Arc<AtomicBool>,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
    if_index: u32,
    sub_if_index: u32,
    socks5_encap: bool,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        if !alive.load(Ordering::Relaxed) {
            break;
        }
        match tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                last_active.store(now_ms(), Ordering::Relaxed);
                if socks5_encap {
                    if let Some((frag, src, payload)) = socks5::decode_udp_packet(&buf[..n]) {
                        if frag != 0 {
                            continue;
                        }
                        if src != orig_dst {
                            continue;
                        }
                        if let Some((pkt, is_v6)) = packet::build_udp_packet(orig_dst, client, payload) {
                            inject_inbound_packet(&out_handle, pkt, is_v6, if_index, sub_if_index);
                            let down = bytes_down.fetch_add(payload.len() as u64, Ordering::Relaxed) + payload.len() as u64;
                            shared.conns.set_bytes(conn_id, bytes_up.load(Ordering::Relaxed), down);
                        }
                    }
                } else {
                    if from != orig_dst || n == 0 {
                        continue;
                    }
                    let payload = &buf[..n];
                    if let Some((pkt, is_v6)) = packet::build_udp_packet(orig_dst, client, payload) {
                        inject_inbound_packet(&out_handle, pkt, is_v6, if_index, sub_if_index);
                        let down = bytes_down.fetch_add(payload.len() as u64, Ordering::Relaxed) + payload.len() as u64;
                        shared.conns.set_bytes(conn_id, bytes_up.load(Ordering::Relaxed), down);
                    }
                }
            }
            Ok(Err(e)) => {
                shared.logger.debug(format!("[UDP] 本地 UDP socket 收包错误：{}", e));
                break;
            }
            Err(_) => {
                let last = last_active.load(Ordering::Relaxed);
                if now_ms().saturating_sub(last) > 60_000 {
                    break;
                }
            }
        }
    }
    shared.conns.set_status(conn_id, "closed");
    alive.store(false, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_domain_cache_remember_lookup_and_overwrite() {
        let cache = SniDomainCache::new();
        let dst: SocketAddr = "199.59.148.202:443".parse().unwrap();
        assert_eq!(cache.lookup(&dst), None);
        cache.remember(dst, "chatgpt.com");
        assert_eq!(cache.lookup(&dst).as_deref(), Some("chatgpt.com"));
        cache.remember(dst, "ws.chatgpt.com");
        assert_eq!(cache.lookup(&dst).as_deref(), Some("ws.chatgpt.com"));
        let other: SocketAddr = "199.59.148.202:8443".parse().unwrap();
        assert_eq!(cache.lookup(&other), None);
    }
}
