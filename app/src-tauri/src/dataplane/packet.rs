//! IPv4/IPv6 + TCP/UDP 报文解析、字段改写与 UDP 入向包构造。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L4 {
    Tcp,
    Udp,
}

#[derive(Clone, Debug)]
pub struct ParsedPacket {
    pub is_v6: bool,
    pub l4: Option<L4>,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub l4_offset: usize,
}

pub fn parse(data: &[u8]) -> Option<ParsedPacket> {
    if data.is_empty() {
        return None;
    }
    let ver = data[0] >> 4;
    match ver {
        4 => {
            if data.len() < 20 {
                return None;
            }
            let ihl = (data[0] & 0x0f) as usize * 4;
            if ihl < 20 || data.len() < ihl {
                return None;
            }
            let proto = data[9];
            let src = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
            let dst = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
            let (l4, sp, dp, flags) = parse_l4(data, ihl, proto)?;
            Some(ParsedPacket {
                is_v6: false,
                l4,
                src_ip: IpAddr::V4(src),
                dst_ip: IpAddr::V4(dst),
                src_port: sp,
                dst_port: dp,
                tcp_flags: flags,
                l4_offset: ihl,
            })
        }
        6 => {
            if data.len() < 40 {
                return None;
            }
            let next = data[6];
            let mut src_b = [0u8; 16];
            let mut dst_b = [0u8; 16];
            src_b.copy_from_slice(&data[8..24]);
            dst_b.copy_from_slice(&data[24..40]);
            let (l4, sp, dp, flags) = parse_l4(data, 40, next)?;
            Some(ParsedPacket {
                is_v6: true,
                l4,
                src_ip: IpAddr::V6(Ipv6Addr::from(src_b)),
                dst_ip: IpAddr::V6(Ipv6Addr::from(dst_b)),
                src_port: sp,
                dst_port: dp,
                tcp_flags: flags,
                l4_offset: 40,
            })
        }
        _ => None,
    }
}

fn parse_l4(data: &[u8], off: usize, proto: u8) -> Option<(Option<L4>, u16, u16, u8)> {
    match proto {
        6 => {
            if data.len() < off + 14 {
                return None;
            }
            let sp = u16::from_be_bytes([data[off], data[off + 1]]);
            let dp = u16::from_be_bytes([data[off + 2], data[off + 3]]);
            let flags = data[off + 13];
            Some((Some(L4::Tcp), sp, dp, flags))
        }
        17 => {
            if data.len() < off + 8 {
                return None;
            }
            let sp = u16::from_be_bytes([data[off], data[off + 1]]);
            let dp = u16::from_be_bytes([data[off + 2], data[off + 3]]);
            Some((Some(L4::Udp), sp, dp, 0))
        }
        _ => Some((None, 0, 0, 0)),
    }
}

pub fn is_syn(flags: u8) -> bool {
    (flags & 0x02) != 0 && (flags & 0x10) == 0
}

pub fn set_src_port(data: &mut [u8], p: &ParsedPacket, port: u16) {
    if p.l4_offset + 2 <= data.len() {
        data[p.l4_offset..p.l4_offset + 2].copy_from_slice(&port.to_be_bytes());
    }
}

pub fn set_dst_port(data: &mut [u8], p: &ParsedPacket, port: u16) {
    if p.l4_offset + 4 <= data.len() {
        data[p.l4_offset + 2..p.l4_offset + 4].copy_from_slice(&port.to_be_bytes());
    }
}

/// 交换 IPv4/IPv6 头中的源与目的地址。
pub fn swap_ips(data: &mut [u8], p: &ParsedPacket) {
    if p.is_v6 {
        if data.len() < 40 {
            return;
        }
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s.copy_from_slice(&data[8..24]);
        d.copy_from_slice(&data[24..40]);
        data[8..24].copy_from_slice(&d);
        data[24..40].copy_from_slice(&s);
    } else {
        if data.len() < 20 {
            return;
        }
        let mut s = [0u8; 4];
        let mut d = [0u8; 4];
        s.copy_from_slice(&data[12..16]);
        d.copy_from_slice(&data[16..20]);
        data[12..16].copy_from_slice(&d);
        data[16..20].copy_from_slice(&s);
    }
}

pub fn set_dst_v4(data: &mut [u8], p: &ParsedPacket, ip: Ipv4Addr, port: u16) {
    if data.len() < 20 || p.l4_offset + 4 > data.len() {
        return;
    }
    data[16..20].copy_from_slice(&ip.octets());
    data[p.l4_offset + 2..p.l4_offset + 4].copy_from_slice(&port.to_be_bytes());
}

pub fn set_src_v4(data: &mut [u8], p: &ParsedPacket, ip: Ipv4Addr, port: u16) {
    if data.len() < 20 || p.l4_offset + 4 > data.len() {
        return;
    }
    data[12..16].copy_from_slice(&ip.octets());
    data[p.l4_offset..p.l4_offset + 2].copy_from_slice(&port.to_be_bytes());
}

pub fn set_dst_v6(data: &mut [u8], p: &ParsedPacket, ip: Ipv6Addr, port: u16) {
    if data.len() < 40 || p.l4_offset + 4 > data.len() {
        return;
    }
    data[24..40].copy_from_slice(&ip.octets());
    data[p.l4_offset + 2..p.l4_offset + 4].copy_from_slice(&port.to_be_bytes());
}

pub fn set_src_v6(data: &mut [u8], p: &ParsedPacket, ip: Ipv6Addr, port: u16) {
    if data.len() < 40 || p.l4_offset + 4 > data.len() {
        return;
    }
    data[8..24].copy_from_slice(&ip.octets());
    data[p.l4_offset..p.l4_offset + 2].copy_from_slice(&port.to_be_bytes());
}

/// 构造一个 UDP/IP 包（校验和字段留 0，由 WinDivert 校验和辅助函数填充）。
pub fn build_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<(Vec<u8>, bool)> {
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            let total = 20 + 8 + payload.len();
            if total > 65535 {
                return None;
            }
            let mut pkt = vec![0u8; total];
            pkt[0] = 0x45;
            pkt[1] = 0;
            pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            pkt[4..6].copy_from_slice(&0u16.to_be_bytes()); // id
            pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            pkt[8] = 64; // ttl
            pkt[9] = 17; // udp
            pkt[12..16].copy_from_slice(&s.ip().octets());
            pkt[16..20].copy_from_slice(&d.ip().octets());
            let udp = 20;
            pkt[udp..udp + 2].copy_from_slice(&s.port().to_be_bytes());
            pkt[udp + 2..udp + 4].copy_from_slice(&d.port().to_be_bytes());
            pkt[udp + 4..udp + 6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
            pkt[udp + 8..].copy_from_slice(payload);
            Some((pkt, false))
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            let payload_len = 8 + payload.len();
            if payload_len > 65535 {
                return None;
            }
            let total = 40 + payload_len;
            let mut pkt = vec![0u8; total];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
            pkt[6] = 17; // udp
            pkt[7] = 64; // hop limit
            pkt[8..24].copy_from_slice(&s.ip().octets());
            pkt[24..40].copy_from_slice(&d.ip().octets());
            let udp = 40;
            pkt[udp..udp + 2].copy_from_slice(&s.port().to_be_bytes());
            pkt[udp + 2..udp + 4].copy_from_slice(&d.port().to_be_bytes());
            pkt[udp + 4..udp + 6].copy_from_slice(&(payload_len as u16).to_be_bytes());
            pkt[udp + 8..].copy_from_slice(payload);
            Some((pkt, true))
        }
        _ => None,
    }
}

/// 把 IPv4/IPv6 解析为可比较的地址族辅助。
pub fn is_v6(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_tcp_syn() -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&80u16.to_be_bytes());
        pkt[20 + 13] = 0x02; // SYN
        pkt
    }

    #[test]
    fn ipv4_tcp_parse_rewrite_swap() {
        let mut pkt = make_ipv4_tcp_syn();
        let p = parse(&pkt).unwrap();
        assert!(!p.is_v6);
        assert_eq!(p.l4, Some(L4::Tcp));
        assert!(is_syn(p.tcp_flags));
        assert_eq!(p.src_ip, "192.168.1.10".parse::<IpAddr>().unwrap());
        assert_eq!(p.dst_ip, "93.184.216.34".parse::<IpAddr>().unwrap());
        assert_eq!(p.src_port, 12345);
        assert_eq!(p.dst_port, 80);

        set_dst_port(&mut pkt, &p, 5555);
        swap_ips(&mut pkt, &p);
        let p2 = parse(&pkt).unwrap();
        assert_eq!(p2.src_ip, "93.184.216.34".parse::<IpAddr>().unwrap());
        assert_eq!(p2.dst_ip, "192.168.1.10".parse::<IpAddr>().unwrap());
        assert_eq!(p2.src_port, 12345);
        assert_eq!(p2.dst_port, 5555);
    }

    #[test]
    fn ipv6_tcp_parse_swap_and_port_update() {
        let mut pkt = vec![0u8; 60];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
        pkt[6] = 6;
        pkt[7] = 64;
        let s: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let d: Ipv6Addr = "2001:db8::2".parse().unwrap();
        pkt[8..24].copy_from_slice(&s.octets());
        pkt[24..40].copy_from_slice(&d.octets());
        pkt[40..42].copy_from_slice(&22222u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[40 + 13] = 0x02;

        let p = parse(&pkt).unwrap();
        assert!(p.is_v6);
        assert_eq!(p.l4, Some(L4::Tcp));
        assert!(is_syn(p.tcp_flags));
        assert_eq!(p.src_ip, IpAddr::V6(s));
        assert_eq!(p.dst_ip, IpAddr::V6(d));

        set_dst_port(&mut pkt, &p, 6666);
        set_src_port(&mut pkt, &p, 443);
        swap_ips(&mut pkt, &p);
        let p2 = parse(&pkt).unwrap();
        assert_eq!(p2.src_ip, IpAddr::V6(d));
        assert_eq!(p2.dst_ip, IpAddr::V6(s));
        assert_eq!(p2.src_port, 443);
        assert_eq!(p2.dst_port, 6666);
    }

    #[test]
    fn build_udp_packets_v4_v6() {
        let src4: SocketAddr = "1.2.3.4:5353".parse().unwrap();
        let dst4: SocketAddr = "192.168.1.10:50000".parse().unwrap();
        let (pkt4, v6) = build_udp_packet(src4, dst4, b"hello").unwrap();
        assert!(!v6);
        let p = parse(&pkt4).unwrap();
        assert_eq!(p.l4, Some(L4::Udp));
        assert_eq!(p.src_ip, src4.ip());
        assert_eq!(p.dst_ip, dst4.ip());
        assert_eq!(p.src_port, 5353);
        assert_eq!(p.dst_port, 50000);
        assert_eq!(&pkt4[20 + 8..], b"hello");

        let src6: SocketAddr = "[2001:db8::1]:5353".parse().unwrap();
        let dst6: SocketAddr = "[2001:db8::2]:50000".parse().unwrap();
        let (pkt6, v6) = build_udp_packet(src6, dst6, b"hello6").unwrap();
        assert!(v6);
        let p = parse(&pkt6).unwrap();
        assert_eq!(p.l4, Some(L4::Udp));
        assert_eq!(p.src_ip, src6.ip());
        assert_eq!(p.dst_ip, dst6.ip());
        assert_eq!(p.src_port, 5353);
        assert_eq!(p.dst_port, 50000);
        assert_eq!(&pkt6[40 + 8..], b"hello6");
    }
}
