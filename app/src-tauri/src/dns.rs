//! 命中进程 DNS 查询经对应代理解析：UDP/TCP 53 在本地中转被拦截后，把原始 DNS 报文
//! 以 DNS-over-TCP 方式经代理发送到公共 DNS（8.8.8.8 / 1.1.1.1 / 9.9.9.9），避免本地 DNS 污染。
//! OVPN 隧道按域名连接（SNI 还原）时也在隧道内向这些公共 DNS 解析域名。

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::ProxyConfig;
use crate::ovpn::{TunnelInfo, TunnelManager};
use crate::socks5::TargetAddr;

pub const UPSTREAM_DNS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(9, 9, 9, 9),
];

const PER_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(4);

static NEXT_ID: AtomicU16 = AtomicU16::new(0x2000);

fn next_query_id() -> u16 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// 经代理（SOCKS5/HTTP/HTTPS 由代理解析转发；OVPN 走隧道内直连）发送 DNS 查询并返回响应报文。
pub async fn resolve_via_proxy(
    proxy: &ProxyConfig,
    query: &[u8],
    dur: Duration,
    tunnels: &Arc<TunnelManager>,
) -> Result<Vec<u8>, String> {
    if query.len() < 12 {
        return Err("DNS 查询报文过短".into());
    }
    if query.len() > 65535 {
        return Err("DNS 查询报文过长".into());
    }
    // OVPN 按需建隧道耗时可能较长，先等待就绪再进入总超时预算
    if proxy.protocol == "ovpn" {
        tunnels
            .ensure_ready(proxy, Duration::from_secs(16))
            .await
            .map_err(|e| format!("OVPN 隧道未就绪：{}", e))?;
    }
    let deadline = Instant::now() + dur;
    let mut last_err = String::from("无可用上游 DNS");
    for ip in UPSTREAM_DNS {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let step = left.min(PER_UPSTREAM_TIMEOUT);
        let stream = match crate::upstream::connect_through(proxy, TargetAddr::V4(ip, 53), step, tunnels).await {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("连接上游 DNS {} 失败：{}", ip, e);
                continue;
            }
        };
        match exchange_tcp_dns(stream, query, step).await {
            Ok(resp) => return Ok(resp),
            Err(e) => last_err = format!("DNS {} 请求失败：{}", ip, e),
        }
    }
    Err(last_err)
}

/// 在已就绪的 OVPN 隧道内解析域名（A 记录首个地址），供隧道按域名拨号使用。
pub async fn resolve_domain_ovpn(info: &TunnelInfo, host: &str, dur: Duration) -> Result<Ipv4Addr, String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return Err("域名非法".into());
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let query = build_a_query(&host, next_query_id());
    let deadline = Instant::now() + dur;
    let mut last_err = String::from("经隧道解析域名失败");
    for ip in UPSTREAM_DNS {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let step = left.min(PER_UPSTREAM_TIMEOUT);
        let stream = match crate::ovpn::dial_tcp(info, TargetAddr::V4(ip, 53), step).await {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("经隧道连接 DNS {} 失败：{}", ip, e);
                continue;
            }
        };
        match exchange_tcp_dns(stream, &query, step).await {
            Ok(resp) => {
                if let Some(a) = parse_a_response(&resp) {
                    return Ok(a);
                }
                last_err = format!("上游 DNS {} 响应无 A 记录", ip);
            }
            Err(e) => last_err = format!("DNS {} 请求失败：{}", ip, e),
        }
    }
    Err(last_err)
}

async fn exchange_tcp_dns(mut stream: TcpStream, query: &[u8], dur: Duration) -> Result<Vec<u8>, String> {
    let mut msg = Vec::with_capacity(query.len() + 2);
    msg.extend_from_slice(&(query.len() as u16).to_be_bytes());
    msg.extend_from_slice(query);
    match tokio::time::timeout(dur, stream.write_all(&msg)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(format!("发送 DNS 查询失败：{}", e)),
        Err(_) => return Err("发送 DNS 查询超时".into()),
    }
    let mut lb = [0u8; 2];
    match tokio::time::timeout(dur, stream.read_exact(&mut lb)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(format!("读取 DNS 响应长度失败：{}", e)),
        Err(_) => return Err("读取 DNS 响应超时".into()),
    }
    let len = u16::from_be_bytes(lb) as usize;
    if len == 0 {
        return Err("DNS 响应为空".into());
    }
    let mut resp = vec![0u8; len];
    match tokio::time::timeout(dur, stream.read_exact(&mut resp)).await {
        Ok(Ok(_)) => Ok(resp),
        Ok(Err(e)) => Err(format!("读取 DNS 响应失败：{}", e)),
        Err(_) => Err("读取 DNS 响应超时".into()),
    }
}

/// 构造标准 DNS A 查询报文。
pub fn build_a_query(host: &str, id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(32 + host.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR
    for label in host.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        q.push(b.len().min(63) as u8);
        q.extend_from_slice(&b[..b.len().min(63)]);
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    q
}

fn skip_name(msg: &[u8], mut off: usize) -> Option<usize> {
    loop {
        if off >= msg.len() {
            return None;
        }
        let b = msg[off];
        if b == 0 {
            return Some(off + 1);
        }
        if b & 0xC0 == 0xC0 {
            if off + 2 > msg.len() {
                return None;
            }
            return Some(off + 2);
        }
        off += 1 + b as usize;
        if off > msg.len() {
            return None;
        }
    }
}

/// 从 DNS 响应中提取首个 A 记录（IPv4）。
pub fn parse_a_response(resp: &[u8]) -> Option<Ipv4Addr> {
    if resp.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if flags & 0x000F != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_name(resp, off)?;
        if off + 4 > resp.len() {
            return None;
        }
        off += 4;
    }
    for _ in 0..an {
        off = skip_name(resp, off)?;
        if off + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let rclass = u16::from_be_bytes([resp[off + 2], resp[off + 3]]);
        let rdlen = u16::from_be_bytes([resp[off + 8], resp[off + 9]]) as usize;
        off += 10;
        if off + rdlen > resp.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(resp[off], resp[off + 1], resp[off + 2], resp[off + 3]));
        }
        off += rdlen;
    }
    None
}

/// 供日志展示的查询描述，例如 `x.com A`。
pub fn describe_query(query: &[u8]) -> String {
    if query.len() < 12 {
        return "DNS".into();
    }
    let mut off = 12usize;
    let mut labels: Vec<String> = Vec::new();
    while off < query.len() && labels.len() < 20 {
        let len = query[off] as usize;
        off += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || off + len > query.len() {
            return "DNS".into();
        }
        labels.push(String::from_utf8_lossy(&query[off..off + len]).to_string());
        off += len;
    }
    let qtype = if off + 2 <= query.len() {
        u16::from_be_bytes([query[off], query[off + 1]])
    } else {
        0
    };
    let tname = match qtype {
        1 => "A",
        28 => "AAAA",
        5 => "CNAME",
        16 => "TXT",
        65 => "HTTPS",
        64 => "SVCB",
        _ => "",
    };
    let name = labels.join(".");
    let name = if name.is_empty() { "?".to_string() } else { name };
    if tname.is_empty() {
        name
    } else {
        format!("{} {}", name, tname)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_describe_query() {
        let q = build_a_query("x.com", 0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(describe_query(&q), "x.com A");
        assert_eq!(describe_query(&[0u8; 4]), "DNS");
    }

    #[test]
    fn parse_a_response_basic() {
        let mut r = Vec::new();
        r.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        r.extend_from_slice(&[1, b'x', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        r.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 172, 66, 0, 227]);
        assert_eq!(parse_a_response(&r), Some(Ipv4Addr::new(172, 66, 0, 227)));
        r[2] = 0x81;
        r[3] = 0x83; // rcode 3
        assert_eq!(parse_a_response(&r), None);
    }
}
