//! WinDivert 数据面：TCP 透明重定向（源目交换 + 入向注入本地中转）、UDP 用户态转发、IPv4/IPv6、PID 解析。

pub mod packet;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windivert::prelude::*;
use windivert_sys::address::WINDIVERT_ADDRESS;
use windivert_sys::ChecksumFlags;

use crate::config::ProxyConfig;
use crate::logger::Logger;
use crate::proc_info::ProcessResolver;
use crate::rules::{self, RuleEngine};
use crate::state::{UdpFlowKey, UdpJob};
use crate::sys;

/// NAT 表键：客户端源端口（中转入站连接的 peer 端口与原客户端端口一致）。
pub type TcpNatKey = u16;

#[derive(Clone, Debug)]
pub struct TcpNatEntry {
    pub orig_dst: SocketAddr,
    pub proxy: ProxyConfig,
    pub decided_by: String,
    pub pid: u32,
    pub exe: String,
    pub created_at: Instant,
    pub last_active: Instant,
}

#[derive(Default)]
pub struct TcpNatTable {
    map: HashMap<TcpNatKey, TcpNatEntry>,
}

impl TcpNatTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: TcpNatKey, entry: TcpNatEntry) {
        if self.map.len() >= 4096 {
            if let Some(k) = self.map.iter().min_by_key(|(_, v)| v.last_active).map(|(k, _)| *k) {
                self.map.remove(&k);
            }
        }
        self.map.insert(key, entry);
    }

    pub fn get(&self, key: &TcpNatKey) -> Option<&TcpNatEntry> {
        self.map.get(key)
    }

    pub fn touch(&mut self, key: &TcpNatKey) {
        if let Some(e) = self.map.get_mut(key) {
            e.last_active = Instant::now();
        }
    }

    pub fn remove(&mut self, key: &TcpNatKey) {
        self.map.remove(key);
    }

    pub fn cleanup(&mut self, idle: Duration) -> usize {
        let before = self.map.len();
        self.map.retain(|_, v| v.last_active.elapsed() < idle);
        before - self.map.len()
    }
}

#[derive(Clone, Debug)]
enum UdpDecision {
    Direct,
    Proxy {
        pid: u32,
        exe: String,
        proxy: ProxyConfig,
        matched_by: String,
    },
}

struct UdpCacheEntry {
    generation: (u64, u64),
    decision: UdpDecision,
    at: Instant,
}

struct DataplaneCtx {
    rules: Arc<RuleEngine>,
    resolver: Arc<ProcessResolver>,
    nat: Arc<Mutex<TcpNatTable>>,
    udp_tx: tokio::sync::mpsc::UnboundedSender<UdpJob>,
    own_pid: u32,
    /// 需要始终放行的进程（OpenVPN 子进程等，避免规则误命中导致隧道回环）
    bypass_pids: Arc<Mutex<HashSet<u32>>>,
    tcp4_port: u16,
    tcp6_port: u16,
    logger: Arc<Logger>,
    udp_cache: Mutex<HashMap<UdpFlowKey, UdpCacheEntry>>,
}

impl DataplaneCtx {
    fn is_relay_port(&self, port: u16) -> bool {
        port == self.tcp4_port || port == self.tcp6_port
    }
}

fn lookup_tcp_pid(p: &packet::ParsedPacket) -> Option<u32> {
    match (p.src_ip, p.dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => sys::tcp_owner_pid(s, p.src_port, d, p.dst_port),
        (IpAddr::V6(s), IpAddr::V6(d)) => sys::tcp_owner_pid_v6(s, p.src_port, d, p.dst_port),
        _ => None,
    }
}

fn lookup_udp_pid(p: &packet::ParsedPacket) -> Option<u32> {
    match p.src_ip {
        IpAddr::V4(s) => sys::udp_owner_pid(s, p.src_port),
        IpAddr::V6(s) => sys::udp_owner_pid_v6(s, p.src_port),
    }
}

fn exe_of(ctx: &DataplaneCtx, pid: u32) -> String {
    ctx.resolver
        .basics(pid)
        .and_then(|b| b.exe)
        .unwrap_or_else(|| format!("PID {}", pid))
}

fn decide_udp(ctx: &DataplaneCtx, key: UdpFlowKey, parsed: &packet::ParsedPacket) -> UdpDecision {
    let gen = ctx.rules.generation();
    {
        let cache = ctx.udp_cache.lock().unwrap();
        if let Some(e) = cache.get(&key) {
            if e.generation == gen && e.at.elapsed() < Duration::from_secs(2) {
                return e.decision.clone();
            }
        }
    }
    let decision = (|| -> UdpDecision {
        let pid = match lookup_udp_pid(parsed) {
            Some(p) => p,
            None => return UdpDecision::Direct,
        };
        if pid == ctx.own_pid || ctx.bypass_pids.lock().unwrap().contains(&pid) {
            return UdpDecision::Direct;
        }
        let dec = ctx.rules.decide(pid);
        match dec.proxy {
            Some(proxy) => UdpDecision::Proxy {
                pid,
                exe: exe_of(ctx, pid),
                proxy,
                matched_by: dec.matched_by,
            },
            None => UdpDecision::Direct,
        }
    })();
    {
        let mut cache = ctx.udp_cache.lock().unwrap();
        if cache.len() > 4096 {
            cache.retain(|_, v| v.at.elapsed() < Duration::from_secs(2));
            if cache.len() > 4096 {
                cache.clear();
            }
        }
        cache.insert(
            key,
            UdpCacheEntry {
                generation: gen,
                decision: decision.clone(),
                at: Instant::now(),
            },
        );
    }
    decision
}

/// 环回地址（本机 DNS 服务等）不拦截。
fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// DNS（53 端口）且目标非环回：不因 exempt_lan（内网 DNS 如 192.168.3.1）直接放行，
/// 需按进程命中规则后交给中转经对应代理解析，避免本地 DNS 污染。
fn is_proxied_dns_target(parsed: &packet::ParsedPacket) -> bool {
    parsed.dst_port == 53 && !is_loopback_ip(parsed.dst_ip)
}

/// 客户端发往原目标的报文 → 交换源目 IP、目的端口改为 relay 端口，作为入向包注入本地中转监听。
fn rewrite_client_to_relay(
    handle: &WinDivert<NetworkLayer>,
    pkt: &mut WinDivertPacket<NetworkLayer>,
    parsed: &packet::ParsedPacket,
    relay_port: u16,
) {
    let data = pkt.data.to_mut();
    packet::set_dst_port(data, parsed, relay_port);
    packet::swap_ips(data, parsed);
    {
        let addr: &mut WINDIVERT_ADDRESS = AsMut::<WINDIVERT_ADDRESS>::as_mut(&mut pkt.address);
        addr.set_outbound(false);
        addr.set_loopback(false);
    }
    let _ = pkt.recalculate_checksums(ChecksumFlags::new());
    let _ = handle.send(pkt);
}

/// 本地中转发回“伪原目标”的回包 → 还原源端口、交换 IP，作为入向包注入客户端。
fn rewrite_relay_reply(
    handle: &WinDivert<NetworkLayer>,
    pkt: &mut WinDivertPacket<NetworkLayer>,
    parsed: &packet::ParsedPacket,
    orig_dst: SocketAddr,
) {
    let data = pkt.data.to_mut();
    packet::set_src_port(data, parsed, orig_dst.port());
    packet::swap_ips(data, parsed);
    {
        let addr: &mut WINDIVERT_ADDRESS = AsMut::<WINDIVERT_ADDRESS>::as_mut(&mut pkt.address);
        addr.set_outbound(false);
        addr.set_loopback(false);
    }
    let _ = pkt.recalculate_checksums(ChecksumFlags::new());
    let _ = handle.send(pkt);
}

fn process_out_packet(handle: &WinDivert<NetworkLayer>, pkt: &mut WinDivertPacket<NetworkLayer>, ctx: &DataplaneCtx) {
    let parsed = match packet::parse(&pkt.data) {
        Some(p) => p,
        None => {
            let _ = handle.send(pkt);
            return;
        }
    };
    let l4 = match parsed.l4 {
        Some(l) => l,
        None => {
            let _ = handle.send(pkt);
            return;
        }
    };

    match l4 {
        packet::L4::Tcp => {
            // 1) 本地中转发回客户端的回包（源端口 = relay 端口）
            if ctx.is_relay_port(parsed.src_port) {
                let entry = { ctx.nat.lock().unwrap().get(&parsed.dst_port).cloned() };
                if let Some(e) = entry {
                    rewrite_relay_reply(handle, pkt, &parsed, e.orig_dst);
                }
                // 无对应 NAT 表项：丢弃，避免发往伪目标
                return;
            }

            let key: TcpNatKey = parsed.src_port;
            // 2) 已接管连接的后续包
            let existing = {
                let mut g = ctx.nat.lock().unwrap();
                let matched = g
                    .get(&key)
                    .map(|e| e.orig_dst.ip() == parsed.dst_ip && e.orig_dst.port() == parsed.dst_port)
                    .unwrap_or(false);
                if matched {
                    g.touch(&key);
                    true
                } else {
                    false
                }
            };
            if existing {
                let relay_port = if parsed.is_v6 { ctx.tcp6_port } else { ctx.tcp4_port };
                rewrite_client_to_relay(handle, pkt, &parsed, relay_port);
                return;
            }

            // 3) 新连接（SYN 且非 ACK）做规则判定
            if !packet::is_syn(parsed.tcp_flags) {
                let _ = handle.send(pkt);
                return;
            }
            let cfg = ctx.rules.config();
            let dns_target = is_proxied_dns_target(&parsed);
            if !dns_target && rules::is_exempt_ip(parsed.dst_ip, cfg.exempt_lan) {
                let _ = handle.send(pkt);
                return;
            }
            let pid = match lookup_tcp_pid(&parsed) {
                Some(p) => p,
                None => {
                    let _ = handle.send(pkt);
                    return;
                }
            };
            if pid == ctx.own_pid || ctx.bypass_pids.lock().unwrap().contains(&pid) {
                let _ = handle.send(pkt);
                return;
            }
            let dec = ctx.rules.decide(pid);
            let proxy = match dec.proxy {
                Some(p) => p,
                None => {
                    let _ = handle.send(pkt);
                    return;
                }
            };
            let exe = exe_of(ctx, pid);
            let orig_dst = SocketAddr::new(parsed.dst_ip, parsed.dst_port);
            ctx.logger.info(format!(
                "[TCP] 命中规则：pid={} exe={} 目标={} 代理={} 来源={}",
                pid, exe, crate::sys::format_addr(orig_dst), proxy.name, dec.matched_by
            ));
            {
                let mut g = ctx.nat.lock().unwrap();
                g.insert(
                    key,
                    TcpNatEntry {
                        orig_dst,
                        proxy,
                        decided_by: dec.matched_by,
                        pid,
                        exe,
                        created_at: Instant::now(),
                        last_active: Instant::now(),
                    },
                );
            }
            let relay_port = if parsed.is_v6 { ctx.tcp6_port } else { ctx.tcp4_port };
            rewrite_client_to_relay(handle, pkt, &parsed, relay_port);
        }
        packet::L4::Udp => {
            let cfg = ctx.rules.config();
            let dns_target = is_proxied_dns_target(&parsed);
            if !dns_target && rules::is_exempt_ip(parsed.dst_ip, cfg.exempt_lan) {
                let _ = handle.send(pkt);
                return;
            }
            let key = UdpFlowKey {
                client: SocketAddr::new(parsed.src_ip, parsed.src_port),
                orig_dst: SocketAddr::new(parsed.dst_ip, parsed.dst_port),
            };
            match decide_udp(ctx, key, &parsed) {
                UdpDecision::Direct => {
                    let _ = handle.send(pkt);
                }
                UdpDecision::Proxy {
                    pid,
                    exe,
                    proxy,
                    matched_by,
                } => {
                    // 吞掉原包（不注入回网络），交给 UDP 转发管理器
                    let off = parsed.l4_offset;
                    let payload = if pkt.data.len() >= off + 8 {
                        pkt.data[off + 8..].to_vec()
                    } else {
                        Vec::new()
                    };
                    let job = UdpJob {
                        client: key.client,
                        orig_dst: key.orig_dst,
                        payload,
                        pid,
                        exe,
                        proxy,
                        matched_by,
                        if_index: pkt.address.interface_index(),
                        sub_if_index: pkt.address.subinterface_index(),
                    };
                    let _ = ctx.udp_tx.send(job);
                }
            }
        }
    }
}

fn out_loop(handle: Arc<WinDivert<NetworkLayer>>, ctx: Arc<DataplaneCtx>, stop: Arc<AtomicBool>, logger: Arc<Logger>) {
    let mut buf = vec![0u8; 65535];
    loop {
        match handle.recv(&mut buf) {
            Ok(mut pkt) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                process_out_packet(&handle, &mut pkt, &ctx);
            }
            Err(e) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                logger.warn(format!("[WinDivert] 出向收包错误：{}", e));
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

pub struct Dataplane {
    pub out: Arc<WinDivert<NetworkLayer>>,
    pub out_shutdown: ShutdownHandle,
    threads: Vec<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
}

impl Dataplane {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.out_shutdown.shutdown();
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// 提示前缀：WinDivert 驱动被安全软件拦截或驱动文件缺失/被隔离导致无法打开句柄。
pub const DRIVER_BLOCKED_HINT: &str = "检测到 WinDivert 驱动被安全软件拦截或驱动文件缺失/被隔离";

/// 判断 WinDivertOpen 失败是否由安全软件拦截驱动导致（含杀毒拦截时返回的 1450 资源不足、577 签名校验失败、1275 驱动被阻止、驱动文件缺失 2/3）。
fn is_driver_blocked_error(e: &WinDivertError) -> bool {
    match e {
        WinDivertError::Open(WinDivertOpenError::DriverBlocked)
        | WinDivertError::Open(WinDivertOpenError::InvalidImageHash)
        | WinDivertError::Open(WinDivertOpenError::MissingSYS) => true,
        WinDivertError::OSError(err) => {
            let hr = err.code().0 as u32;
            let win32 = if (hr & 0xFFFF_0000) == 0x8007_0000 { hr & 0xFFFF } else { hr };
            matches!(win32, 2 | 3 | 577 | 1257 | 1275 | 1450)
        }
        _ => false,
    }
}

/// 启动 WinDivert 数据面（在引擎线程内调用）。
#[allow(clippy::too_many_arguments)]
pub fn start_dataplane(
    tcp4_port: u16,
    tcp6_port: u16,
    rules: Arc<RuleEngine>,
    resolver: Arc<ProcessResolver>,
    nat: Arc<Mutex<TcpNatTable>>,
    udp_tx: tokio::sync::mpsc::UnboundedSender<UdpJob>,
    bypass_pids: Arc<Mutex<HashSet<u32>>>,
    logger: Arc<Logger>,
) -> Result<Dataplane, String> {
    // 排除 DHCP（UDP 67/68、DHCPv6 546/547）：TAP 适配器初始化依赖 Windows DHCP 客户端，
    // 这类广播包不能经过 WinDivert 重注入，否则新 TAP 适配器无法获取隧道 IP。
    let out_filter = "outbound and !loopback and (tcp or (udp and udp.SrcPort != 67 and udp.DstPort != 67 and udp.SrcPort != 68 and udp.DstPort != 68 and udp.SrcPort != 546 and udp.DstPort != 546 and udp.SrcPort != 547 and udp.DstPort != 547))";
    let out_handle = WinDivert::network(out_filter, 0, WinDivertFlags::default()).map_err(|e| {
        if is_driver_blocked_error(&e) {
            format!(
                "{}，无法打开出向句柄。请在杀毒软件中解除对 WinDivert64.sys 的拦截或从隔离区恢复，并确认 WinDivert64.sys 与程序在同一目录后重试。（原始错误：{}）",
                DRIVER_BLOCKED_HINT, e
            )
        } else {
            format!("打开 WinDivert 出向句柄失败：{}", e)
        }
    })?;

    let out_shutdown = out_handle.shutdown_handle();
    let out_arc = Arc::new(out_handle);
    let stop = Arc::new(AtomicBool::new(false));

    let ctx = Arc::new(DataplaneCtx {
        rules,
        resolver,
        nat,
        udp_tx,
        own_pid: sys::current_pid(),
        bypass_pids,
        tcp4_port,
        tcp6_port,
        logger: logger.clone(),
        udp_cache: Mutex::new(HashMap::new()),
    });

    let t1 = {
        let h = out_arc.clone();
        let c = ctx.clone();
        let s = stop.clone();
        let l = logger.clone();
        std::thread::Builder::new()
            .name("procproxy-divert-out".into())
            .spawn(move || out_loop(h, c, s, l))
            .map_err(|e| format!("启动收包线程失败：{}", e))?
    };

    Ok(Dataplane {
        out: out_arc,
        out_shutdown,
        threads: vec![t1],
        stop,
    })
}

/// 向本机注入一个入向 UDP 包（源=原始目标，目的=客户端）。
pub fn inject_inbound_packet(
    handle: &WinDivert<NetworkLayer>,
    data: Vec<u8>,
    ipv6: bool,
    if_index: u32,
    sub_if_index: u32,
) {
    unsafe {
        let mut pkt: WinDivertPacket<NetworkLayer> = <WinDivertPacket<NetworkLayer>>::new(data);
        pkt.address.set_interface_index(if_index);
        pkt.address.set_subinterface_index(sub_if_index);
        {
            let addr: &mut WINDIVERT_ADDRESS = AsMut::<WINDIVERT_ADDRESS>::as_mut(&mut pkt.address);
            addr.set_ipv6(ipv6);
            addr.set_outbound(false);
            addr.set_loopback(false);
        }
        let _ = pkt.recalculate_checksums(ChecksumFlags::new());
        let _ = handle.send(&pkt);
    }
}

// 保持 Ipv4Addr/Ipv6Addr 导入被使用（辅助类型）
#[allow(dead_code)]
fn _addr_types() -> (Ipv4Addr, Ipv6Addr) {
    (Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST)
}
