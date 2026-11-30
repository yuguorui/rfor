//! DNS query sniffer.
//!
//! Extracts the queried domain (QNAME of the first question) from DNS
//! messages so that intercepted DNS traffic can be routed with the regular
//! domain rules (DOMAIN/DOMAIN-SUFFIX/GEOSITE).
//!
//! Only standard queries (QR=0, OPCODE=0) are accepted; responses and
//! other message types are ignored to avoid false positives.
const DNS_HEADER_LEN: usize = 12;
/// Safety limit for compression pointer jumps inside a QNAME.
const MAX_POINTER_JUMPS: usize = 8;

/// Parse a DNS message carried over UDP (raw DNS payload).
pub fn parse_host(packet: &[u8]) -> Option<String> {
    parse_dns_query(packet)
}

/// Parse a DNS message carried over TCP (2-byte big-endian length prefix).
pub fn parse_host_tcp(packet: &[u8]) -> Option<String> {
    if packet.len() < 2 {
        return None;
    }
    let msg_len = u16::from_be_bytes([packet[0], packet[1]]) as usize;
    if msg_len == 0 || msg_len > packet.len() - 2 {
        return None;
    }
    parse_dns_query(&packet[2..2 + msg_len])
}

fn parse_dns_query(msg: &[u8]) -> Option<String> {
    if msg.len() < DNS_HEADER_LEN {
        return None;
    }

    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let is_response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0x0f;
    if is_response || opcode != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount == 0 {
        return None;
    }

    let (name, _) = parse_name(msg, DNS_HEADER_LEN, 0)?;
    if name.is_empty() {
        return None;
    }
    Some(name)
}


/// Build an NXDOMAIN response for a DNS query message (UDP payload).
///
/// The response echoes the query's ID and question section, sets QR/RA and
/// RCODE=3 (NXDOMAIN), and carries no answer/authority/additional records.
/// Returns None if `query` is not a well-formed standard query.
pub fn build_nxdomain_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < DNS_HEADER_LEN {
        return None;
    }

    let flags = u16::from_be_bytes([query[2], query[3]]);
    let is_response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0x0f;
    if is_response || opcode != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    if qdcount == 0 {
        return None;
    }

    // Walk all questions to find the end of the question section.
    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let (_, next) = parse_name(query, pos, 0)?;
        pos = next.checked_add(4)?; // QTYPE + QCLASS
        if pos > query.len() {
            return None;
        }
    }

    let mut resp = Vec::with_capacity(pos);
    resp.extend_from_slice(&query[..pos]);
    // Keep RD and CD from the query; set QR=1, RA=1, RCODE=3 (NXDOMAIN).
    let resp_flags = (flags & 0x0110) | 0x8083;
    resp[2..4].copy_from_slice(&resp_flags.to_be_bytes());
    // ANCOUNT = NSCOUNT = ARCOUNT = 0
    resp[6..12].copy_from_slice(&[0; 6]);
    Some(resp)
}

/// Parse a (possibly compressed) domain name starting at `offset`.
/// Returns the lower-cased domain and the offset right after the name
/// (following the initial encoding, not the pointer target).
fn parse_name(msg: &[u8], offset: usize, jumps: usize) -> Option<(String, usize)> {
    if jumps > MAX_POINTER_JUMPS {
        return None;
    }

    let mut labels: Vec<String> = Vec::new();
    let mut pos = offset;
    let mut next_offset = None;

    loop {
        let len = *msg.get(pos)? as usize;
        match len & 0xc0 {
            0xc0 => {
                // Compression pointer
                let hi = *msg.get(pos + 1)? as usize;
                let ptr = ((len & 0x3f) << 8) | hi;
                if ptr >= msg.len() {
                    return None;
                }
                if next_offset.is_none() {
                    next_offset = Some(pos + 2);
                }
                let (target, _) = parse_name(msg, ptr, jumps + 1)?;
                if !target.is_empty() {
                    labels.push(target);
                }
                break;
            }
            0x00 => {
                if len == 0 {
                    if next_offset.is_none() {
                        next_offset = Some(pos + 1);
                    }
                    break;
                }
                let label = msg.get(pos + 1..pos + 1 + len)?;
                if !label
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return None;
                }
                labels.push(std::str::from_utf8(label).ok()?.to_lowercase());
                pos += 1 + len;
            }
            _ => return None,
        }
    }

    Some((labels.join("."), next_offset?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a standard DNS query for the given domain (A record, IN class).
    fn build_query(domain: &str) -> Vec<u8> {
        let mut msg = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // flags: standard query, RD
            0x00, 0x01, // QDCOUNT
            0x00, 0x00, // ANCOUNT
            0x00, 0x00, // NSCOUNT
            0x00, 0x00, // ARCOUNT
        ];
        for label in domain.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0); // root label
        msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE A, QCLASS IN
        msg
    }


    #[test]
    fn nxdomain_response_echoes_question_and_rejects_invalid() {
        let mut query = build_query("ads.example.com");
        query[0] = 0xab;
        query[1] = 0xcd;
        let resp = build_nxdomain_response(&query).unwrap();
        assert_eq!(&resp[0..2], &[0xab, 0xcd]);
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert!(flags & 0x8000 != 0 && flags & 0x0080 != 0 && flags & 0x0100 != 0);
        assert_eq!(flags & 0x000f, 3);
        assert_eq!(&resp[6..12], &[0; 6]);
        assert_eq!(&resp[12..], &query[12..]);
        assert_eq!(parse_host(&resp), None);
        assert_eq!(build_nxdomain_response(&resp), None);

        assert_eq!(build_nxdomain_response(b""), None);
        assert_eq!(build_nxdomain_response(&[0u8; 5]), None);
        query[5] = 0; // QDCOUNT = 0
        assert_eq!(build_nxdomain_response(&query), None);
    }

    #[test]
    fn parses_udp_tcp_and_compressed_queries_and_rejects_invalid() {
        assert_eq!(
            parse_host(&build_query("www.Example.com")),
            Some("www.example.com".to_string())
        );

        let tcp_msg = build_query("a.b.cn");
        let mut tcp = (tcp_msg.len() as u16).to_be_bytes().to_vec();
        tcp.extend_from_slice(&tcp_msg);
        assert_eq!(parse_host_tcp(&tcp), Some("a.b.cn".to_string()));

        // Compression pointer in second question is tolerated defensively.
        let mut compressed = build_query("www.example.com");
        compressed[5] = 0x02;
        compressed.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_host(&compressed), Some("www.example.com".to_string()));

        assert_eq!(parse_host(b""), None);
        assert_eq!(parse_host(&[0u8; 5]), None);
        assert_eq!(parse_host_tcp(&[0x00]), None);
        assert_eq!(parse_host_tcp(&[0xff, 0xff, 0x00]), None);

        let mut qr_set = build_query("www.example.com");
        qr_set[2] = 0x81;
        assert_eq!(parse_host(&qr_set), None);

        let mut empty_q = build_query("www.example.com");
        empty_q[5] = 0x00;
        assert_eq!(parse_host(&empty_q), None);

        let mut bad_label = build_query("www.example.com");
        bad_label[15] = 0x01;
        assert_eq!(parse_host(&bad_label), None);
    }
}
