//! 上游代理协议分发：SOCKS5 与 HTTP/HTTPS（HTTP CONNECT 隧道 + Basic 认证），以及出口 IP 测试。

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::ProxyConfig;
use crate::logger::Logger;
use crate::ovpn::{self, TunnelInfo, TunnelManager};
use crate::socks5::{self, Socks5Error, TargetAddr};

pub fn is_http_protocol(protocol: &str) -> bool {
    matches!(protocol, "http" | "https")
}

/// 普通代理协议（socks5 / http / https）的上游连接。
pub async fn connect_via_basic(proxy: &ProxyConfig, target: TargetAddr, dur: Duration) -> Result<TcpStream, Socks5Error> {
    if is_http_protocol(&proxy.protocol) {
        http_connect(proxy, target, dur).await
    } else {
        socks5::connect_through(proxy, target, dur).await
    }
}

/// 按代理协议选择连接方式：socks5 / http(s) 走既有上游（域名交代理端解析）；
/// ovpn 按需建立隧道并从隧道适配器发出，域名目标先在隧道内解析为 IPv4。
pub async fn connect_through(
    proxy: &ProxyConfig,
    target: TargetAddr,
    dur: Duration,
    tunnels: &Arc<TunnelManager>,
) -> Result<TcpStream, Socks5Error> {
    if proxy.protocol == "ovpn" {
        let info = tunnels
            .ensure_ready(proxy, Duration::from_secs(16))
            .await
            .map_err(Socks5Error::Io)?;
        let target = match target {
            TargetAddr::Domain(host, port) => {
                let ip = crate::dns::resolve_domain_ovpn(&info, &host, dur.max(Duration::from_secs(6)))
                    .await
                    .map_err(|e| Socks5Error::Io(format!("隧道内解析域名 '{}' 失败：{}", host, e)))?;
                TargetAddr::V4(ip, port)
            }
            other => other,
        };
        return ovpn::dial_tcp(&info, target, dur).await;
    }
    connect_via_basic(proxy, target, dur).await
}

fn basic_auth_header(proxy: &ProxyConfig) -> Option<String> {
    if proxy.username.is_empty() && proxy.password.is_empty() {
        return None;
    }
    let raw = format!("{}:{}", proxy.username, proxy.password);
    Some(format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
    ))
}

async fn write_all_to(stream: &mut TcpStream, buf: &[u8], stage: &'static str, dur: Duration) -> Result<(), Socks5Error> {
    match tokio::time::timeout(dur, stream.write_all(buf)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(Socks5Error::Io(e.to_string())),
        Err(_) => Err(Socks5Error::Timeout(stage)),
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_status_line(head: &str) -> Result<(u16, String), Socks5Error> {
    let first = head.lines().next().unwrap_or("").trim();
    let mut it = first.split_whitespace();
    let ver = it.next().unwrap_or("");
    if !ver.to_ascii_uppercase().starts_with("HTTP/") {
        return Err(Socks5Error::Protocol(format!("HTTP 代理响应非法：{}", first)));
    }
    let code_s = it
        .next()
        .ok_or_else(|| Socks5Error::Protocol(format!("HTTP 代理响应缺少状态码：{}", first)))?;
    let code: u16 = code_s
        .parse()
        .map_err(|_| Socks5Error::Protocol(format!("HTTP 代理状态码非法：{}", code_s)))?;
    let reason = it.collect::<Vec<_>>().join(" ");
    Ok((code, reason))
}

/// 读取 HTTP 响应头（直到 \r\n\r\n）并解析状态码；头之后的多余字节被丢弃（CONNECT 成功后目标尚未发送数据）。
async fn read_http_status(
    stream: &mut TcpStream,
    stage: &'static str,
    dur: Duration,
) -> Result<(u16, String), Socks5Error> {
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + dur;
    loop {
        if let Some(pos) = find_header_end(&buf) {
            let head = String::from_utf8_lossy(&buf[..pos]);
            return parse_status_line(&head);
        }
        if buf.len() > 16 * 1024 {
            return Err(Socks5Error::Protocol("HTTP 代理响应头过长".into()));
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(Socks5Error::Timeout(stage));
        }
        match tokio::time::timeout(left, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                return Err(Socks5Error::Protocol(
                    "HTTP 代理在返回完整响应前关闭连接".into(),
                ))
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => return Err(Socks5Error::Io(e.to_string())),
            Err(_) => return Err(Socks5Error::Timeout(stage)),
        }
    }
}

/// 通过 HTTP/HTTPS 代理发起 CONNECT 隧道（Basic 认证）。
pub async fn http_connect(proxy: &ProxyConfig, target: TargetAddr, dur: Duration) -> Result<TcpStream, Socks5Error> {
    let mut stream = socks5::connect_proxy_tcp(proxy, dur).await?;
    let authority = match &target {
        TargetAddr::V4(ip, port) => format!("{}:{}", ip, port),
        TargetAddr::V6(ip, port) => format!("[{}]:{}", ip, port),
        TargetAddr::Domain(host, port) => format!("{}:{}", host, port),
    };
    let mut req = format!(
        "CONNECT {0} HTTP/1.1\r\nHost: {0}\r\nUser-Agent: liudu-procproxy/0.1\r\nProxy-Connection: Keep-Alive\r\n",
        authority
    );
    if let Some(auth) = basic_auth_header(proxy) {
        req.push_str(&format!("Proxy-Authorization: {}\r\n", auth));
    }
    req.push_str("\r\n");
    write_all_to(&mut stream, req.as_bytes(), "发送 HTTP CONNECT", dur).await?;
    let (code, reason) = read_http_status(&mut stream, "读取 HTTP CONNECT 响应", dur).await?;
    if !(200..300).contains(&code) {
        if code == 407 {
            return Err(Socks5Error::Auth(format!(
                "HTTP 代理认证失败或被拒绝（407 {}）",
                reason
            )));
        }
        return Err(Socks5Error::Http(code, reason));
    }
    Ok(stream)
}

/// 测试普通代理连通性并返回 (出口 IP, 延迟毫秒)。OVPN 请使用隧道测试。
pub async fn test_proxy(proxy: &ProxyConfig) -> Result<(String, u64), String> {
    if proxy.protocol == "ovpn" {
        return Err("OVPN 代理需通过隧道测试".into());
    }
    if is_http_protocol(&proxy.protocol) {
        test_http_proxy(proxy).await
    } else {
        test_socks5_proxy(proxy).await
    }
}

/// 经已就绪的 OpenVPN 隧道测试出口 IP 与延迟。
pub async fn test_ovpn_with_info(info: &TunnelInfo) -> Result<(String, u64), String> {
    let t0 = Instant::now();
    let dur = Duration::from_secs(8);
    let endpoints: [(&str, u16); 4] = [
        ("api.ipify.org", 80),
        ("ifconfig.me", 80),
        ("ip.3322.net", 80),
        ("myip.ipip.net", 80),
    ];
    let mut last_err = String::from("无可用测试端点");
    for (host, port) in endpoints {
        let addrs: Vec<SocketAddr> = match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, port))).await {
            Ok(Ok(it)) => it.filter(|a| a.is_ipv4()).collect(),
            _ => continue,
        };
        for a in addrs.into_iter().take(2) {
            match ovpn::dial_tcp(info, TargetAddr::from_socket(a), dur).await {
                Ok(mut stream) => {
                    let req = format!(
                        "GET / HTTP/1.0\r\nHost: {}\r\nUser-Agent: liudu-procproxy-test/1.0\r\nConnection: close\r\n\r\n",
                        host
                    );
                    if let Err(e) = write_all_to(&mut stream, req.as_bytes(), "发送测试请求", dur).await {
                        last_err = e.to_string();
                        continue;
                    }
                    match read_response_ip(&mut stream, dur).await {
                        Ok(Some(ip)) => return Ok((ip, t0.elapsed().as_millis() as u64)),
                        Ok(None) => last_err = "测试响应中未找到出口 IP".into(),
                        Err(e) => last_err = e,
                    }
                }
                Err(e) => last_err = e.to_string(),
            }
        }
    }
    Err(last_err)
}

/// 引擎未运行时临时拉起一条 OpenVPN 隧道测试，结束后立即关闭并清理。
pub async fn test_ovpn_standalone(
    proxy: &ProxyConfig,
    ovpn_dir: &Path,
    runtime_root: &Path,
    ui_config_path: &Path,
) -> Result<(String, u64), String> {
    let logger = Logger::new(None, false);
    let mgr = TunnelManager::new(ovpn_dir.to_path_buf(), runtime_root.to_path_buf(), ui_config_path.to_path_buf(), logger);
    mgr.set_active(true);
    let res = async {
        let info = mgr.ensure_ready(proxy, Duration::from_secs(15)).await?;
        test_ovpn_with_info(&info).await
    }
    .await;
    mgr.stop_all();
    res
}

async fn test_socks5_proxy(proxy: &ProxyConfig) -> Result<(String, u64), String> {
    let t0 = Instant::now();
    let dur = Duration::from_secs(8);
    let endpoints: [(&str, u16); 2] = [("api.ipify.org", 80), ("ifconfig.me", 80)];
    let mut last_err = String::from("无可用测试端点");
    for (host, port) in endpoints {
        let addrs: Vec<SocketAddr> = match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, port))).await {
            Ok(Ok(it)) => it.filter(|a| a.is_ipv4()).collect(),
            _ => continue,
        };
        for a in addrs.into_iter().take(2) {
            match connect_via_basic(proxy, TargetAddr::from_socket(a), dur).await {
                Ok(mut stream) => {
                    let req = format!(
                        "GET / HTTP/1.0\r\nHost: {}\r\nUser-Agent: liudu-procproxy-test/1.0\r\nConnection: close\r\n\r\n",
                        host
                    );
                    if let Err(e) = write_all_to(&mut stream, req.as_bytes(), "发送测试请求", dur).await {
                        last_err = e.to_string();
                        continue;
                    }
                    match read_response_ip(&mut stream, dur).await {
                        Ok(Some(ip)) => {
                            let ms = t0.elapsed().as_millis() as u64;
                            return Ok((ip, ms));
                        }
                        Ok(None) => last_err = "测试响应中未找到出口 IP".into(),
                        Err(e) => last_err = e,
                    }
                }
                Err(e) => last_err = e.to_string(),
            }
        }
    }
    Err(last_err)
}

async fn test_http_proxy(proxy: &ProxyConfig) -> Result<(String, u64), String> {
    let t0 = Instant::now();
    let dur = Duration::from_secs(8);
    let endpoints: [&str; 2] = ["api.ipify.org", "ifconfig.me"];
    let mut last_err = String::from("无可用测试端点");
    for host in endpoints {
        // 首选绝对 URI 形式（标准 HTTP 代理请求），失败为状态码错误时回退 CONNECT 隧道
        match http_absolute_get(proxy, host, dur).await {
            Ok(Some(ip)) => return Ok((ip, t0.elapsed().as_millis() as u64)),
            Ok(None) => last_err = "测试响应中未找到出口 IP".into(),
            Err(e) => {
                if !e.starts_with("HTTP 代理返回状态") {
                    last_err = e;
                    continue;
                }
                match http_connect_get(proxy, host, dur).await {
                    Ok(Some(ip)) => return Ok((ip, t0.elapsed().as_millis() as u64)),
                    Ok(None) => last_err = "测试响应中未找到出口 IP".into(),
                    Err(e2) => last_err = e2,
                }
            }
        }
    }
    Err(last_err)
}

async fn http_absolute_get(proxy: &ProxyConfig, host: &str, dur: Duration) -> Result<Option<String>, String> {
    let mut stream = socks5::connect_proxy_tcp(proxy, dur).await.map_err(|e| e.to_string())?;
    let mut req = format!(
        "GET http://{0}/ HTTP/1.1\r\nHost: {0}\r\nUser-Agent: liudu-procproxy-test/1.0\r\nAccept: */*\r\nProxy-Connection: close\r\nConnection: close\r\n",
        host
    );
    if let Some(auth) = basic_auth_header(proxy) {
        req.push_str(&format!("Proxy-Authorization: {}\r\n", auth));
    }
    req.push_str("\r\n");
    write_all_to(&mut stream, req.as_bytes(), "发送测试请求", dur)
        .await
        .map_err(|e| e.to_string())?;
    read_response_ip(&mut stream, dur).await
}

async fn http_connect_get(proxy: &ProxyConfig, host: &str, dur: Duration) -> Result<Option<String>, String> {
    let addrs: Vec<SocketAddr> = match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, 80))).await {
        Ok(Ok(it)) => it.filter(|a| a.is_ipv4()).collect(),
        _ => Vec::new(),
    };
    let mut last = String::from("无法解析测试端点");
    for a in addrs.into_iter().take(2) {
        match connect_via_basic(proxy, TargetAddr::from_socket(a), dur).await {
            Ok(mut stream) => {
                let req = format!(
                    "GET / HTTP/1.0\r\nHost: {}\r\nUser-Agent: liudu-procproxy-test/1.0\r\nConnection: close\r\n\r\n",
                    host
                );
                write_all_to(&mut stream, req.as_bytes(), "发送测试请求", dur)
                    .await
                    .map_err(|e| e.to_string())?;
                return read_response_ip(&mut stream, dur).await;
            }
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

async fn read_response_ip(stream: &mut TcpStream, dur: Duration) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    let read_res = tokio::time::timeout(dur, async {
        let mut tmp = [0u8; 1024];
        loop {
            match stream.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() > 8192 || extract_body_ip(&String::from_utf8_lossy(&buf)).is_some() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
    .await;
    if read_res.is_err() && buf.is_empty() {
        return Err("读取测试响应超时".into());
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    if let Some(code) = first_status_code(&text) {
        if code == 407 {
            return Err("HTTP 代理认证失败或被拒绝（407 Proxy Authentication Required）".into());
        }
        if code >= 400 {
            return Err(format!("HTTP 代理返回状态 {}", code));
        }
    }
    Ok(extract_body_ip(&text))
}

fn first_status_code(text: &str) -> Option<u16> {
    let first = text.lines().next()?.trim();
    let mut it = first.split_whitespace();
    let ver = it.next()?;
    if !ver.to_ascii_uppercase().starts_with("HTTP/") {
        return None;
    }
    it.next()?.parse().ok()
}

fn extract_body_ip(text: &str) -> Option<String> {
    if let Some(pos) = text.find("\r\n\r\n") {
        if let Some(ip) = find_ipv4(&text[pos + 4..]) {
            return Some(ip);
        }
    }
    find_ipv4(text)
}

fn find_ipv4(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let cand = &text[start..i];
            if let Ok(ip) = cand.parse::<Ipv4Addr>() {
                return Some(ip.to_string());
            }
        } else {
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_line_parse() {
        assert_eq!(parse_status_line("HTTP/1.1 200 Connection established\r\nFoo: bar").unwrap(), (200, "Connection established".into()));
        assert_eq!(parse_status_line("HTTP/1.0 407 Proxy Authentication Required\r\n").unwrap(), (407, "Proxy Authentication Required".into()));
        assert!(parse_status_line("SSH-2.0-OpenSSH").is_err());
        assert!(parse_status_line("HTTP/1.1 abc OK").is_err());
    }

    #[test]
    fn body_ip_extract() {
        assert_eq!(extract_body_ip("HTTP/1.1 200 OK\r\nVia: 10.0.0.1\r\n\r\n82.29.131.188"), Some("82.29.131.188".into()));
        assert_eq!(find_ipv4("no ip here"), None);
        assert_eq!(first_status_code("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"), Some(407));
        assert_eq!(first_status_code("82.29.131.188"), None);
    }

    #[test]
    fn basic_auth_encoding() {
        let mut p = ProxyConfig {
            name: "t".into(),
            protocol: "http".into(),
            host: "127.0.0.1".into(),
            port: 8080,
            username: "user".into(),
            password: "pass".into(),
            ovpn_file: None,
        };
        assert_eq!(basic_auth_header(&p).as_deref(), Some("Basic dXNlcjpwYXNz"));
        p.username.clear();
        p.password.clear();
        assert!(basic_auth_header(&p).is_none());
    }
}
