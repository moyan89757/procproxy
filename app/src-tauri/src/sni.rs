//! TLS ClientHello SNI 解析：命中进程访问 HTTPS 时从首包还原域名，供中转经代理按域名连接，
//! 避免本地 DNS 污染导致连接到错误 IP。

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientHelloParse {
    /// 解析得到 SNI 域名（已转小写、去尾部点号）
    Sni(String),
    /// 数据不足，需要继续读取
    NeedMore,
    /// 非 TLS ClientHello 或不含 SNI
    NoSni,
}

const MAX_RECORD_LEN: usize = 16 * 1024 + 2048;

/// 尝试从已读取的首包字节解析 TLS ClientHello 的 server_name（SNI）。
pub fn parse_client_hello_sni(data: &[u8]) -> ClientHelloParse {
    if data.is_empty() {
        return ClientHelloParse::NeedMore;
    }
    // TLS record header: type(1)=handshake 0x16, version(2), length(2)
    if data[0] != 0x16 {
        return ClientHelloParse::NoSni;
    }
    if data.len() < 5 {
        return ClientHelloParse::NeedMore;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if rec_len == 0 || rec_len > MAX_RECORD_LEN {
        return ClientHelloParse::NoSni;
    }
    let rec_end = 5 + rec_len;
    if data.len() < rec_end {
        return ClientHelloParse::NeedMore;
    }
    let hs = &data[5..rec_end];
    // handshake header: type(1)=ClientHello 0x01, length(3)
    if hs.is_empty() {
        return ClientHelloParse::NeedMore;
    }
    if hs[0] != 0x01 {
        return ClientHelloParse::NoSni;
    }
    if hs.len() < 4 {
        return ClientHelloParse::NeedMore;
    }
    let body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    if hs.len() < 4 + body_len {
        return ClientHelloParse::NeedMore;
    }
    let body = &hs[4..4 + body_len];
    let mut p = 0usize;
    // client_version(2) + random(32)
    if body.len() < 34 {
        return ClientHelloParse::NoSni;
    }
    p += 34;
    // session_id
    if p >= body.len() {
        return ClientHelloParse::NoSni;
    }
    let sid_len = body[p] as usize;
    p += 1;
    if p + sid_len > body.len() {
        return ClientHelloParse::NoSni;
    }
    p += sid_len;
    // cipher_suites
    if p + 2 > body.len() {
        return ClientHelloParse::NoSni;
    }
    let cs_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    if p + cs_len > body.len() {
        return ClientHelloParse::NoSni;
    }
    p += cs_len;
    // compression_methods
    if p >= body.len() {
        return ClientHelloParse::NoSni;
    }
    let comp_len = body[p] as usize;
    p += 1;
    if p + comp_len > body.len() {
        return ClientHelloParse::NoSni;
    }
    p += comp_len;
    // extensions
    if p == body.len() {
        return ClientHelloParse::NoSni;
    }
    if p + 2 > body.len() {
        return ClientHelloParse::NoSni;
    }
    let ext_total = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    let ext_end = (p + ext_total).min(body.len());
    while p + 4 <= ext_end {
        let etype = u16::from_be_bytes([body[p], body[p + 1]]);
        let elen = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        p += 4;
        if p + elen > ext_end {
            break;
        }
        if etype == 0 {
            let ext = &body[p..p + elen];
            if ext.len() >= 2 {
                let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                let mut q = 2usize;
                let qend = (2 + list_len).min(ext.len());
                while q + 3 <= qend {
                    let ntype = ext[q];
                    let nlen = u16::from_be_bytes([ext[q + 1], ext[q + 2]]) as usize;
                    q += 3;
                    if q + nlen > qend {
                        break;
                    }
                    if ntype == 0 && nlen > 0 {
                        if let Some(name) = normalize_sni(&ext[q..q + nlen]) {
                            return ClientHelloParse::Sni(name);
                        }
                    }
                    q += nlen;
                }
            }
        }
        p += elen;
    }
    ClientHelloParse::NoSni
}

fn normalize_sni(raw: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(raw)
        .ok()?
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_client_hello(sni: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        let mut ext = Vec::new();
        let name = sni.as_bytes();
        let mut sni_data = Vec::new();
        sni_data.extend_from_slice(&((1 + 2 + name.len()) as u16).to_be_bytes());
        sni_data.push(0);
        sni_data.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(name);
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni_data);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = Vec::new();
        hs.push(0x01);
        let l = body.len();
        hs.push(((l >> 16) & 0xff) as u8);
        hs.push(((l >> 8) & 0xff) as u8);
        hs.push((l & 0xff) as u8);
        hs.extend_from_slice(&body);
        let mut rec = Vec::new();
        rec.push(0x16);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parse_sni_ok_and_partial() {
        let msg = make_client_hello("X.com");
        assert_eq!(parse_client_hello_sni(&msg), ClientHelloParse::Sni("x.com".into()));
        assert_eq!(parse_client_hello_sni(&msg[..10]), ClientHelloParse::NeedMore);
        assert_eq!(parse_client_hello_sni(b"GET / HTTP/1.1"), ClientHelloParse::NoSni);
        assert_eq!(parse_client_hello_sni(&[]), ClientHelloParse::NeedMore);
    }
}
