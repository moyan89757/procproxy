//! SOCKS5 客户端（RFC 1928 / 1929）：握手、用户名密码认证、CONNECT、UDP ASSOCIATE、UDP 头编解码、代理连通性测试。
//! 整个模块在 Tokio 运行时中 async 使用。

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::ProxyConfig;

#[derive(Debug, Clone)]
pub enum Socks5Error {
    Io(String),
    Timeout(&'static str),
    Auth(String),
    Protocol(String),
    Reply(u8, String),
    Http(u16, String),
}

impl fmt::Display for Socks5Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Socks5Error::Io(e) => write!(f, "IO 错误：{}", e),
            Socks5Error::Timeout(stage) => write!(f, "超时（{}）", stage),
            Socks5Error::Auth(e) => write!(f, "认证失败：{}", e),
            Socks5Error::Protocol(e) => write!(f, "协议错误：{}", e),
            Socks5Error::Reply(code, text) => write!(f, "代理拒绝（REP=0x{:02X} {}）", code, text),
            Socks5Error::Http(code, reason) => write!(f, "HTTP 代理拒绝（{} {}）", code, reason),
        }
    }
}

impl std::error::Error for Socks5Error {}

pub fn rep_text(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown reply",
    }
}

#[derive(Clone, Debug)]
pub enum TargetAddr {
    V4(Ipv4Addr, u16),
    V6(Ipv6Addr, u16),
    /// 域名目标：由 SOCKS5/HTTP 代理解析（OVPN 在隧道内解析）
    Domain(String, u16),
}

impl TargetAddr {
    pub fn from_socket(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(a) => TargetAddr::V4(*a.ip(), a.port()),
            SocketAddr::V6(a) => TargetAddr::V6(*a.ip(), a.port()),
        }
    }
    pub fn to_socket(self) -> Option<SocketAddr> {
        match self {
            TargetAddr::V4(ip, p) => Some(SocketAddr::new(IpAddr::V4(ip), p)),
            TargetAddr::V6(ip, p) => Some(SocketAddr::new(IpAddr::V6(ip), p)),
            TargetAddr::Domain(_, _) => None,
        }
    }
}

fn err_io(e: std::io::Error) -> Socks5Error {
    Socks5Error::Io(e.to_string())
}

async fn read_exact_to(stream: &mut TcpStream, buf: &mut [u8], stage: &'static str, dur: Duration) -> Result<(), Socks5Error> {
    match tokio::time::timeout(dur, stream.read_exact(buf)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(err_io(e)),
        Err(_) => Err(Socks5Error::Timeout(stage)),
    }
}

async fn write_all_to(stream: &mut TcpStream, buf: &[u8], stage: &'static str, dur: Duration) -> Result<(), Socks5Error> {
    match tokio::time::timeout(dur, stream.write_all(buf)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(err_io(e)),
        Err(_) => Err(Socks5Error::Timeout(stage)),
    }
}

pub(crate) async fn connect_proxy_tcp(proxy: &ProxyConfig, dur: Duration) -> Result<TcpStream, Socks5Error> {
    let host = proxy.host.trim();
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, proxy.port)]
    } else {
        match tokio::time::timeout(dur, tokio::net::lookup_host((host, proxy.port))).await {
            Ok(Ok(it)) => it.collect(),
            Ok(Err(e)) => return Err(Socks5Error::Io(format!("解析代理主机失败：{}", e))),
            Err(_) => return Err(Socks5Error::Timeout("解析代理主机")),
        }
    };
    if addrs.is_empty() {
        return Err(Socks5Error::Io("代理主机无可用地址".into()));
    }
    let mut last_err = Socks5Error::Io("无法连接代理".into());
    for a in addrs {
        match tokio::time::timeout(dur, TcpStream::connect(a)).await {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Ok(Err(e)) => last_err = Socks5Error::Io(format!("连接代理 {} 失败：{}", a, e)),
            Err(_) => last_err = Socks5Error::Timeout("连接代理"),
        }
    }
    Err(last_err)
}

/// 完成 SOCKS5 握手与认证（不发送请求命令）。返回已认证的连接。
pub async fn handshake(proxy: &ProxyConfig, dur: Duration) -> Result<TcpStream, Socks5Error> {
    let mut stream = connect_proxy_tcp(proxy, dur).await?;
    let use_auth = !proxy.username.is_empty();
    // 配置了用户名密码时只提供 0x02，避免降级；否则只提供 0x00
    let greet: [u8; 3] = if use_auth { [5, 1, 0x02] } else { [5, 1, 0x00] };
    write_all_to(&mut stream, &greet, "发送握手", dur).await?;
    let mut resp = [0u8; 2];
    read_exact_to(&mut stream, &mut resp, "读取握手响应", dur).await?;
    if resp[0] != 5 {
        return Err(Socks5Error::Protocol(format!("握手响应版本非法：{}", resp[0])));
    }
    match resp[1] {
        0x00 => {
            if use_auth {
                // 服务端选了免认证，虽然允许但记录为协议异常（严格模式拒绝以防降级）
                return Err(Socks5Error::Auth("服务端未要求已配置的用户名密码认证".into()));
            }
        }
        0x02 => {
            if !use_auth {
                return Err(Socks5Error::Auth("服务端要求认证但未配置用户名密码".into()));
            }
            let u = proxy.username.as_bytes();
            let p = proxy.password.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(Socks5Error::Auth("用户名或密码过长".into()));
            }
            let mut auth = Vec::with_capacity(3 + u.len() + p.len());
            auth.push(1);
            auth.push(u.len() as u8);
            auth.extend_from_slice(u);
            auth.push(p.len() as u8);
            auth.extend_from_slice(p);
            write_all_to(&mut stream, &auth, "发送认证", dur).await?;
            let mut ar = [0u8; 2];
            read_exact_to(&mut stream, &mut ar, "读取认证响应", dur).await?;
            if ar[0] != 1 || ar[1] != 0 {
                return Err(Socks5Error::Auth(format!("用户名密码被拒绝（status={}）", ar[1])));
            }
        }
        0xFF => return Err(Socks5Error::Auth("代理无可用认证方式".into())),
        other => return Err(Socks5Error::Protocol(format!("未知认证方式：0x{:02X}", other))),
    }
    Ok(stream)
}

async fn read_reply(stream: &mut TcpStream, stage: &'static str, dur: Duration) -> Result<(u8, SocketAddr), Socks5Error> {
    let mut hdr = [0u8; 4];
    read_exact_to(stream, &mut hdr, stage, dur).await?;
    if hdr[0] != 5 {
        return Err(Socks5Error::Protocol(format!("响应版本非法：{}", hdr[0])));
    }
    let rep = hdr[1];
    let atyp = hdr[3];
    let ip: IpAddr = match atyp {
        1 => {
            let mut b = [0u8; 4];
            read_exact_to(stream, &mut b, stage, dur).await?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        4 => {
            let mut b = [0u8; 16];
            read_exact_to(stream, &mut b, stage, dur).await?;
            IpAddr::V6(Ipv6Addr::from(b))
        }
        3 => {
            let mut l = [0u8; 1];
            read_exact_to(stream, &mut l, stage, dur).await?;
            let mut d = vec![0u8; l[0] as usize];
            read_exact_to(stream, &mut d, stage, dur).await?;
            // 域名（一般为 BND 地址；无法直接转 SocketAddr，用 0.0.0.0 占位并交由调用方特殊处理）
            let mut p = [0u8; 2];
            read_exact_to(stream, &mut p, stage, dur).await?;
            let port = u16::from_be_bytes(p);
            // 尝试解析成 IP
            let host = String::from_utf8_lossy(&d).to_string();
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok((rep, SocketAddr::new(ip, port)));
            }
            return Ok((rep, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)));
        }
        _ => return Err(Socks5Error::Protocol(format!("响应 ATYP 非法：{}", atyp))),
    };
    let mut p = [0u8; 2];
    read_exact_to(stream, &mut p, stage, dur).await?;
    let port = u16::from_be_bytes(p);
    Ok((rep, SocketAddr::new(ip, port)))
}

/// 通过代理 CONNECT 到目标（IPv4 用 ATYP=1，IPv6 用 ATYP=4，域名用 ATYP=3 由代理解析）。
pub async fn connect_through(proxy: &ProxyConfig, target: TargetAddr, dur: Duration) -> Result<TcpStream, Socks5Error> {
    let mut stream = handshake(proxy, dur).await?;
    let mut req = Vec::with_capacity(22);
    req.extend_from_slice(&[5, 1, 0]);
    match target {
        TargetAddr::V4(ip, port) => {
            req.push(1);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::V6(ip, port) => {
            req.push(4);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let h = host.trim().trim_end_matches('.');
            let bytes = h.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(Socks5Error::Protocol("目标域名非法或过长".into()));
            }
            req.push(3);
            req.push(bytes.len() as u8);
            req.extend_from_slice(bytes);
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    write_all_to(&mut stream, &req, "发送 CONNECT", dur).await?;
    let (rep, _bnd) = read_reply(&mut stream, "读取 CONNECT 响应", dur).await?;
    if rep != 0 {
        return Err(Socks5Error::Reply(rep, rep_text(rep).to_string()));
    }
    Ok(stream)
}

pub struct UdpAssoc {
    pub control: TcpStream,
    pub relay: SocketAddr,
}

/// 建立 UDP ASSOCIATE；返回控制连接（需保持存活）与代理 UDP 中继地址。
pub async fn udp_associate(proxy: &ProxyConfig, dur: Duration) -> Result<UdpAssoc, Socks5Error> {
    let mut stream = handshake(proxy, dur).await?;
    let req = [5u8, 3, 0, 1, 0, 0, 0, 0, 0, 0];
    write_all_to(&mut stream, &req, "发送 UDP ASSOCIATE", dur).await?;
    let (rep, bnd) = read_reply(&mut stream, "读取 UDP ASSOCIATE 响应", dur).await?;
    if rep != 0 {
        return Err(Socks5Error::Reply(rep, rep_text(rep).to_string()));
    }
    let mut relay = bnd;
    // BND 地址为 0.0.0.0 / :: 时使用代理主机地址
    if relay.ip().is_unspecified() {
        let host = proxy.host.trim();
        let ip: IpAddr = if let Ok(ip) = host.parse() {
            ip
        } else {
            match tokio::time::timeout(dur, tokio::net::lookup_host((host, proxy.port))).await {
                Ok(Ok(it)) => it.map(|a| a.ip()).next().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
            }
        };
        relay = SocketAddr::new(ip, relay.port());
    }
    Ok(UdpAssoc { control: stream, relay })
}

/// 构造 SOCKS5 UDP 请求/响应头 + 载荷。
pub fn encode_udp_packet(dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 22);
    out.extend_from_slice(&[0, 0, 0]); // RSV(2) + FRAG(1)=0
    match dst {
        SocketAddr::V4(a) => {
            out.push(1);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        SocketAddr::V6(a) => {
            out.push(4);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

/// 解析 SOCKS5 UDP 响应报文：返回 (frag, 源地址, 载荷)。
pub fn decode_udp_packet(data: &[u8]) -> Option<(u8, SocketAddr, &[u8])> {
    if data.len() < 4 {
        return None;
    }
    let frag = data[2];
    let atyp = data[3];
    let (addr, off) = match atyp {
        1 => {
            if data.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
            (IpAddr::V4(ip), 8usize)
        }
        4 => {
            if data.len() < 22 {
                return None;
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&data[4..20]);
            (IpAddr::V6(Ipv6Addr::from(b)), 20usize)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([data[off], data[off + 1]]);
    let payload = &data[off + 2..];
    Some((frag, SocketAddr::new(addr, port), payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_packet_codec_v4_v6() {
        let dst: SocketAddr = "1.2.3.4:5353".parse().unwrap();
        let enc = encode_udp_packet(dst, b"abc");
        assert_eq!(&enc[0..4], &[0, 0, 0, 1]);
        assert_eq!(&enc[4..8], &[1, 2, 3, 4]);
        let (frag, src, payload) = decode_udp_packet(&enc).unwrap();
        assert_eq!(frag, 0);
        assert_eq!(src, dst);
        assert_eq!(payload, b"abc");

        let dst6: SocketAddr = "[2001:db8::9]:443".parse().unwrap();
        let enc6 = encode_udp_packet(dst6, b"xyz");
        assert_eq!(enc6[3], 4);
        let (frag6, src6, payload6) = decode_udp_packet(&enc6).unwrap();
        assert_eq!(frag6, 0);
        assert_eq!(src6, dst6);
        assert_eq!(payload6, b"xyz");
        assert!(decode_udp_packet(&[0, 0, 0]).is_none());
        assert!(decode_udp_packet(&[0, 0, 0, 3, 5]).is_none());
    }

    #[test]
    fn rep_text_table() {
        assert!(rep_text(0x07).contains("command not supported"));
        assert!(rep_text(0x08).contains("address type not supported"));
    }
}
