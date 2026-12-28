// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SDK
// SPDX-License-Identifier: Apache-2.0

//! # PROXY protocol v2 - the trusted client address on the L4 hop
//!
//! The proxy routes interior sources by L4 passthrough (an opaque TLS
//! pipe) and exterior sources through the L7 bridge. Neither hop conveys
//! the client address to the service, so a service behind the proxy sees
//! the proxy's own address - and rate limiting / audit cannot key on the
//! real client.
//!
//! The proxy prepends a PROXY protocol v2 header to the spliced backend
//! connection (design §3.7 rule 1). The TLS acceptor parses it, but only
//! when the TCP peer is a REGISTERED proxy instance address: a header from
//! any other peer is ignored, so a client cannot choose its own address.
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | 0x0D  | 0x0A  | 0x0D  | 0x0A  | 0x00  | 0x0D  | 0x0A  | 0x51  |
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! | ver|cmd (0x21) | fam|proto (0x11/0x21) |  len (big endian)  |
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! |  src addr ... |  dst addr ... |  src port ... | dst port ... |
//! +-------+-------+-------+-------+-------+-------+-------+-------+
//! ```

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The 12-byte PROXY v2 signature.
pub const PROXY_V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\x00\r\nQUIT\n";

/// The maximum PROXY v2 header length the parser will read (the smallest
/// payload the protocol can carry is 12 bytes; a header beyond this is
/// refused rather than buffered).
pub const MAX_PROXY_V2_HEADER: usize = 216;

/// A parsed PROXY v2 header: who the client was, as the proxy saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyV2Header {
    /// The source (client) address of the original connection.
    pub client: SocketAddr,
    /// The destination address the client connected to (the proxy's
    /// fronting address), as the proxy reported it.
    pub destination: SocketAddr,
}

/// The outcome of parsing a PROXY v2 header from a connection's first
/// bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyV2Parse {
    /// A valid PROXY v2 header with a source address.
    Header(ProxyV2Header),
    /// No PROXY header follows (the bytes are not the signature, or the
    /// header carries no address - LOCAL / UNKNOWN). The caller falls back
    /// to the TCP peer address.
    None,
}

/// Whether `bytes` begins with the PROXY v2 signature.
pub fn has_signature(bytes: &[u8]) -> bool {
    bytes.len() >= PROXY_V2_SIGNATURE.len() && &bytes[..PROXY_V2_SIGNATURE.len()] == PROXY_V2_SIGNATURE
}

/// Parse a PROXY v2 header from `bytes` (the connection's first bytes).
///
/// Returns [`ProxyV2Parse::Header`] for a well-formed IPv4/IPv6 PROXY v2
/// header, [`ProxyV2Parse::None`] when there is no PROXY header (the
/// signature is absent, or the header is a LOCAL/UNKNOWN or non-IP one),
/// and an error string for a truncated or malformed signed header.
///
/// The caller decides whether the peer is allowed to send one at all -
/// this function is pure parsing.
pub fn parse(bytes: &[u8]) -> Result<ProxyV2Parse, String> {
    if !has_signature(bytes) {
        return Ok(ProxyV2Parse::None);
    }
    if bytes.len() < 16 {
        return Err("PROXY v2: header is truncated before its length field".into());
    }
    let ver_cmd = bytes[12];
    // High nibble = version (must be 2); low nibble = command (1 = PROXY,
    // 0 = LOCAL). A LOCAL header carries no usable address.
    if ver_cmd >> 4 != 2 {
        return Err(format!("PROXY v2: unsupported version nibble in 0x{ver_cmd:02x}"));
    }
    let command = ver_cmd & 0x0f;
    let fam_proto = bytes[13];
    let length = u16::from_be_bytes([bytes[14], bytes[15]]) as usize;
    if bytes.len() < 16 + length {
        return Err("PROXY v2: header is truncated before its address block".into());
    }
    if command != 1 {
        // LOCAL (the proxy's own health check): no forwarded address.
        return Ok(ProxyV2Parse::None);
    }
    let block = &bytes[16..16 + length];
    // Address family high nibble: 1 = IPv4, 2 = IPv6; protocol low nibble
    // must be 1 (STREAM) or 2 (DGRAM) - both carry addresses.
    let family = fam_proto >> 4;
    match family {
        1 => {
            // IPv4: 4 src + 4 dst + 2 src port + 2 dst port = 12 bytes.
            if block.len() < 12 {
                return Err("PROXY v2: IPv4 address block is short".into());
            }
            let src = Ipv4Addr::new(block[0], block[1], block[2], block[3]);
            let dst = Ipv4Addr::new(block[4], block[5], block[6], block[7]);
            let sport = u16::from_be_bytes([block[8], block[9]]);
            let dport = u16::from_be_bytes([block[10], block[11]]);
            Ok(ProxyV2Parse::Header(ProxyV2Header {
                client: SocketAddr::new(IpAddr::V4(src), sport),
                destination: SocketAddr::new(IpAddr::V4(dst), dport),
            }))
        }
        2 => {
            // IPv6: 16 src + 16 dst + 2 src port + 2 dst port = 36 bytes.
            if block.len() < 36 {
                return Err("PROXY v2: IPv6 address block is short".into());
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&block[0..16]);
            dst.copy_from_slice(&block[16..32]);
            let sport = u16::from_be_bytes([block[32], block[33]]);
            let dport = u16::from_be_bytes([block[34], block[35]]);
            Ok(ProxyV2Parse::Header(ProxyV2Header {
                client: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src)), sport),
                destination: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst)), dport),
            }))
        }
        _ => {
            // AF_UNSPEC / AF_UNIX: no IP address to report.
            Ok(ProxyV2Parse::None)
        }
    }
}

/// Whether `peer` may send a PROXY v2 header: it must be a registered proxy
/// instance address (design §3.7 rule 1).
///
/// The caller passes the proxy instance addresses it discovered
/// (`ServiceDiscovery::list("sentin8:proxy")`). A header from any other
/// peer is refused, so a direct client cannot choose its own address.
pub fn peer_is_registered_proxy(peer: IpAddr, proxy_ips: &[IpAddr]) -> bool {
    proxy_ips.iter().any(|p| *p == peer)
}

/// The bridge identity whose certificate authorizes a forwarded-address
/// header on the L7 upstream connection (design §3.7 rule 2).
pub const INGRESS_BRIDGE_WORKLOAD: &str = "sentin8-proxy-tls";

/// The forwarded-address header the L7 bridge sends on its
/// certificate-authenticated upstream connection (design §3.7 rule 2). The
/// TLS layer honours it only when the peer certificate is the ingress
/// bridge identity.
pub const HEADER_FORWARDED_ADDRESS: &str = "x-sentin8-forwarded-client-ip";

/// The header the TLS layer injects with the authoritative client address
/// (design §3.7). Always present on a non-health request: a client-supplied
/// copy is stripped first, so the value is always the TLS layer's own.
pub const HEADER_CLIENT_IP: &str = "x-sentin8-client-ip";

/// Decide the authoritative client address for one accepted connection
/// (design §3.7 rules 1-3).
///
/// - A PROXY v2 header from a REGISTERED proxy peer: the header's source
///   address.
/// - Otherwise a forwarded address from a connection whose peer certificate
///   is the ingress bridge identity: that address.
/// - Otherwise: the TCP peer address.
///
/// The `forwarded_addr` is the L7 bridge's address header value and
/// `peer_cert_subject` the handshake's client-certificate subject
/// (`m2m-{workload}`). A forged header from a non-proxy peer never wins.
pub fn resolve_client_address(
    tcp_peer: IpAddr,
    proxy_ips: &[IpAddr],
    proxy_header: Option<&ProxyV2Header>,
    forwarded_addr: Option<IpAddr>,
    peer_cert_subject: Option<&str>,
) -> IpAddr {
    if let Some(h) = proxy_header {
        if peer_is_registered_proxy(tcp_peer, proxy_ips) {
            return h.client.ip();
        }
    }
    if let Some(addr) = forwarded_addr {
        if peer_cert_subject == Some(&format!("m2m-{INGRESS_BRIDGE_WORKLOAD}")) {
            return addr;
        }
    }
    tcp_peer
}

/// The value of the trusted client-address header, or `None` when the
/// header is absent or not a parseable IP literal.
pub fn header_client_ip(header_value: &str) -> Option<IpAddr> {
    let trimmed = header_value.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<IpAddr>().ok()
}

/// Read and CONSUME a PROXY v2 header from an accepted connection, when the
/// TCP peer is a registered proxy instance (design §3.7 rule 1).
///
/// The read is a `peek` on the socket: a connection that is NOT a
/// registered proxy is never altered (its bytes go straight to the TLS
/// handshake). A registered proxy's header bytes are consumed so the handshake
/// starts at the TLS record. A signed-but-malformed header from a registered
/// proxy is an error (the connection is closed).
///
/// Returns `Ok(Some(header))` for a valid PROXY v2 header from a registered
/// proxy, `Ok(None)` when there is no header (or the peer is not a
/// registered proxy), and `Err` for a malformed signed header.
pub async fn read_proxy_v2(
    stream: &mut tokio::net::TcpStream,
    peer: IpAddr,
    proxy_ips: &[IpAddr],
) -> Result<Option<ProxyV2Header>, String> {
    use tokio::io::AsyncReadExt;

    // A non-proxy peer never sends a PROXY header the acceptor honours: the
    // bytes belong to the TLS handshake. Return without touching the stream.
    if !peer_is_registered_proxy(peer, proxy_ips) {
        return Ok(None);
    }
    let mut buf = vec![0u8; MAX_PROXY_V2_HEADER];
    // Peek the first 12 bytes to decide whether a header is present at all.
    let n = stream
        .peek(&mut buf)
        .await
        .map_err(|e| format!("PROXY v2 peek failed: {e}"))?;
    if n == 0 {
        return Ok(None);
    }
    // Only a signature can start a header; a plain TLS ClientHello from a
    // proxy peer (a health probe) must proceed unconsumed.
    if !has_signature(&buf[..n]) {
        return Ok(None);
    }
    let parsed = match parse(&buf[..n])? {
        ProxyV2Parse::Header(h) => h,
        ProxyV2Parse::None => {
            // A LOCAL/UNSPEC header: still consume its declared length so
            // the TLS handshake starts at the record.
            if n < 16 {
                return Err("PROXY v2: LOCAL header truncated".into());
            }
            let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
            let total = 16 + len;
            let mut discard = vec![0u8; total];
            stream
                .read_exact(&mut discard)
                .await
                .map_err(|e| format!("PROXY v2 discard failed: {e}"))?;
            return Ok(None);
        }
    };
    // Consume the full header (16-byte prefix + payload length) so the TLS
    // handshake reads the record next.
    if n < 16 {
        return Err("PROXY v2: header truncated".into());
    }
    let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    let total = 16 + len;
    if total > MAX_PROXY_V2_HEADER {
        return Err(format!(
            "PROXY v2: header length {total} exceeds the {MAX_PROXY_V2_HEADER}-byte bound"
        ));
    }
    let mut discard = vec![0u8; total];
    stream
        .read_exact(&mut discard)
        .await
        .map_err(|e| format!("PROXY v2 consume failed: {e}"))?;
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_header(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(PROXY_V2_SIGNATURE);
        b.push(0x21); // version 2, command PROXY
        b.push(0x11); // AF_INET, STREAM
        b.extend_from_slice(&12u16.to_be_bytes());
        b.extend_from_slice(&src);
        b.extend_from_slice(&dst);
        b.extend_from_slice(&sport.to_be_bytes());
        b.extend_from_slice(&dport.to_be_bytes());
        b
    }

    #[test]
    fn parses_an_ipv4_proxy_header() {
        let header = ipv4_header([203, 0, 113, 7], [10, 0, 0, 1], 54321, 443);
        let parsed = parse(&header).unwrap();
        match parsed {
            ProxyV2Parse::Header(h) => {
                assert_eq!(h.client.ip(), IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
                assert_eq!(h.client.port(), 54321);
                assert_eq!(h.destination.ip(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
                assert_eq!(h.destination.port(), 443);
            }
            ProxyV2Parse::None => panic!("expected a header"),
        }
    }

    #[test]
    fn a_client_hello_without_a_proxy_header_parses_to_none() {
        // A TLS record starts with 0x16 - not the PROXY signature.
        let hello = [0x16u8, 0x03, 0x01, 0x00, 0x2a];
        assert_eq!(parse(&hello).unwrap(), ProxyV2Parse::None);
        assert!(!has_signature(&hello));
    }

    #[test]
    fn a_local_command_carries_no_address() {
        let mut b = Vec::new();
        b.extend_from_slice(PROXY_V2_SIGNATURE);
        b.push(0x20); // version 2, command LOCAL
        b.push(0x00);
        b.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(parse(&b).unwrap(), ProxyV2Parse::None);
    }

    #[test]
    fn a_truncated_header_is_an_error() {
        let mut b = Vec::new();
        b.extend_from_slice(PROXY_V2_SIGNATURE);
        b.push(0x21);
        assert!(parse(&b).is_err(), "truncated before the length field");
        let header = ipv4_header([203, 0, 113, 7], [10, 0, 0, 1], 1, 2);
        assert!(parse(&header[..20]).is_err(), "truncated before the address block");
    }

    #[test]
    fn only_a_registered_proxy_peer_may_send_a_header() {
        let proxies = [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))];
        assert!(peer_is_registered_proxy(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
            &proxies
        ));
        assert!(!peer_is_registered_proxy(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
            &proxies
        ));
        assert!(!peer_is_registered_proxy(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
            &[]
        ));
    }

    #[test]
    fn the_injected_header_parses_only_as_an_ip_literal() {
        assert_eq!(
            header_client_ip(" 203.0.113.7 "),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
        );
        assert_eq!(header_client_ip(""), None);
        assert_eq!(header_client_ip("not-an-ip"), None);
        // A spoofed comma list is not an IP literal.
        assert_eq!(header_client_ip("1.2.3.4, 5.6.7.8"), None);
    }
}
