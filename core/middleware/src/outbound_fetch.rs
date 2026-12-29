// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SDK
// SPDX-License-Identifier: Apache-2.0

//! # outbound_fetch - the egress guard for tenant-supplied URLs
//!
//! A tenant names URLs the platform will fetch on its behalf: a client's
//! `jwks_uri`, `request_uri` or `sector_identifier_uri`, a webhook target,
//! a logout or notification endpoint, an AI provider `base_url`, an app
//! `backend_url`. None of those may turn the platform into a probe of its
//! own network.
//!
//! This module builds the one HTTP client every such fetch rides
//! (design `design/sentin8-security-hardening-design.md` §3.14):
//!
//! - `https` only - a plaintext target is refused before any socket.
//! - Redirects are disabled - a 302 to `http://169.254.169.254/` is not
//!   followed.
//! - The client is size- and time-bounded.
//! - Every address is checked after DNS resolution: loopback, private,
//!   link-local, unique-local and unspecified ranges are refused, so a
//!   hostname that resolves to an interior address cannot be reached.
//! - A target whose host is a LITERAL interior address is refused before
//!   the client is used ([`validate_target`]): the resolver is never
//!   consulted for a numeric host (the connector short-circuits it), so a
//!   resolution-time check alone would not stop `https://127.0.0.1/...`.
//! - [`EGRESS_ALLOW_CIDRS_ENV`] (`SENTIN8_EGRESS_ALLOW_CIDRS`, empty by
//!   default) admits operator-chosen ranges - the conformance rig, whose
//!   test clients live on local addresses, sets it.
//!
//! The address check rides a custom [`reqwest::dns::Resolve`] so the
//! decision is made on the ADDRESS the connection will actually use, not
//! on a pre-flight lookup a rebinding answer could later contradict. A
//! caller that builds a guarded client directly (`guarded_client` /
//! `apply_egress_guard`) must pass every target through [`validate_target`]
//! first - [`fetch_tenant_url`] and [`fetch_with`] do so themselves.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::Client;

/// The operator's egress allow list: comma-separated CIDR ranges
/// (`10.0.0.0/8,192.168.1.0/24`). Empty by default - no interior address
/// is admitted.
pub const EGRESS_ALLOW_CIDRS_ENV: &str = "SENTIN8_EGRESS_ALLOW_CIDRS";

/// The default response size cap: a tenant-supplied document (a JWKS, a
/// request object, a webhook body) is small. One megabyte bounds the
/// memory a hostile answer can make the platform hold.
pub const DEFAULT_MAX_BYTES: usize = 1024 * 1024;

/// The default total-request timeout, matching the platform's bounded-
/// outbound discipline.
pub const DEFAULT_TIMEOUT_SECS: u64 = 10;

/// A refused outbound fetch: the target (or its resolved address) is not
/// reachable by the egress guard.
#[derive(Debug, thiserror::Error)]
pub enum EgressError {
    /// The URL could not be parsed or is not `https`.
    #[error("egress refused: {0}")]
    Scheme(String),
    /// The host resolved to an address the guard refuses.
    #[error("egress refused: {0}")]
    Address(String),
    /// The request itself failed.
    #[error("fetch failed: {0}")]
    Transport(String),
}

/// An IPv4 CIDR range from the allow list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CidrV4 {
    /// Network address.
    base: Ipv4Addr,
    /// Significant prefix bits.
    prefix: u8,
}

impl CidrV4 {
    fn parse(s: &str) -> Option<Self> {
        let (addr, bits) = s.split_once('/')?;
        let base: Ipv4Addr = addr.trim().parse().ok()?;
        let prefix: u8 = bits.trim().parse().ok()?;
        if prefix > 32 {
            return None;
        }
        Some(Self { base, prefix })
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        };
        (u32::from(self.base) & mask) == (u32::from(ip) & mask)
    }
}

/// An IPv6 CIDR range from the allow list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CidrV6 {
    /// Network address.
    base: Ipv6Addr,
    /// Significant prefix bits.
    prefix: u8,
}

impl CidrV6 {
    fn parse(s: &str) -> Option<Self> {
        let (addr, bits) = s.split_once('/')?;
        let base: Ipv6Addr = addr.trim().parse().ok()?;
        let prefix: u8 = bits.trim().parse().ok()?;
        if prefix > 128 {
            return None;
        }
        Some(Self { base, prefix })
    }

    fn contains(&self, ip: Ipv6Addr) -> bool {
        let mask = if self.prefix == 0 {
            0
        } else {
            u128::MAX << (128 - self.prefix)
        };
        (u128::from(self.base) & mask) == (u128::from(ip) & mask)
    }
}

/// The parsed egress allow list.
#[derive(Debug, Clone, Default)]
pub struct AllowList {
    v4: Vec<CidrV4>,
    v6: Vec<CidrV6>,
}

impl AllowList {
    /// Parse a comma-separated CIDR list. An unparsable entry is skipped
    /// (fail-closed: a typo never widens the list).
    fn parse(raw: &str) -> Self {
        let mut list = Self::default();
        for entry in raw.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            if let Some(c) = CidrV4::parse(entry) {
                list.v4.push(c);
            } else if let Some(c) = CidrV6::parse(entry) {
                list.v6.push(c);
            } else {
                tracing::warn!(
                    entry,
                    "outbound-fetch: unparsable {} entry ignored",
                    EGRESS_ALLOW_CIDRS_ENV
                );
            }
        }
        list
    }

    /// The allow list from the environment (empty when unset).
    fn from_env() -> Self {
        let raw = std::env::var(EGRESS_ALLOW_CIDRS_ENV).unwrap_or_default();
        Self::parse(&raw)
    }

    fn admits(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4.iter().any(|c| c.contains(v4)),
            IpAddr::V6(v6) => self.v6.iter().any(|c| c.contains(v6)),
        }
    }
}

/// Whether `ip` is an interior address the egress guard refuses.
///
/// Refused: unspecified (`0.0.0.0` / `::`), loopback, private (RFC 1918 /
/// IPv6 unique-local), link-local (the cloud metadata range), carrier-grade
/// NAT, broadcast, multicast and documentation ranges. An IPv4-mapped IPv6
/// address is judged by its IPv4 form.
pub fn is_forbidden_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(mapped);
            }
            is_forbidden_v6(v6)
        }
    }
}

fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    v4.is_unspecified()
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        // Carrier-grade NAT (RFC 6598) 100.64.0.0/10.
        || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        // "this network" 0.0.0.0/8.
        || v4.octets()[0] == 0
}

fn is_forbidden_v6(v6: Ipv6Addr) -> bool {
    v6.is_unspecified()
        || v6.is_loopback()
        // Unique local fc00::/7.
        || (v6.segments()[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10.
        || (v6.segments()[0] & 0xffc0) == 0xfe80
        || v6.is_multicast()
}

/// Whether the egress guard admits a connection to `host` that resolved to
/// `ip`.
///
/// A PLATFORM-PLANE hostname (`is_fleet_hostname`) is an in-fleet call: the
/// platform owns that zone and serves it from its own addresses, so it is
/// admitted regardless of the address. Any other host is judged by address:
/// a forbidden address needs an explicit allow-list entry.
pub fn admit_resolved(host: &str, fleet_domain: &str, ip: IpAddr, allow: &AllowList) -> bool {
    if sentin8_config::is_fleet_hostname(host, fleet_domain) {
        return true;
    }
    !is_forbidden_address(ip) || allow.admits(ip)
}

/// Whether the egress guard admits a resolved address: a non-interior
/// address, or one the operator's allow list (`SENTIN8_EGRESS_ALLOW_CIDRS`)
/// names.
///
/// The same policy the HTTP egress guard applies, exposed for non-HTTP
/// transports a tenant configures (the SMS TCP AT bridge).
pub fn address_allowed(ip: IpAddr) -> bool {
    !is_forbidden_address(ip) || AllowList::from_env().admits(ip)
}

/// The egress-guarded DNS resolver: every resolved address is checked
/// against the allow list before the connection attempt.
#[derive(Debug, Clone)]
pub struct GuardedResolver {
    allow: AllowList,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow = self.allow.clone();
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0)).await.map_err(
                |e| -> Box<dyn std::error::Error + Send + Sync> {
                    Box::new(std::io::Error::other(format!(
                        "egress guard: cannot resolve {host}: {e}"
                    )))
                },
            )?;
            let fleet_domain = std::env::var("SENTIN8_DOMAIN").unwrap_or_default();
            let mut kept = Vec::new();
            for addr in addrs {
                if !admit_resolved(&host, &fleet_domain, addr.ip(), &allow) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "egress guard: {host} resolved to a forbidden address ({}); \
                             set {EGRESS_ALLOW_CIDRS_ENV} to admit it",
                            addr.ip()
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                kept.push(addr);
            }
            if kept.is_empty() {
                return Err(Box::new(std::io::Error::other(format!(
                    "egress guard: {host} resolved to no addresses"
                )))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(kept.into_iter());
            Ok(iter)
        })
    }
}

/// The egress DNS resolver over the operator's allow list.
///
/// Hand it to `ClientBuilder::dns_resolver` to put the same interior-address
/// refusal on a client that carries its own TLS identity or timeout policy
/// (an mTLS provider client, a streaming client).
pub fn egress_dns_resolver() -> std::sync::Arc<GuardedResolver> {
    std::sync::Arc::new(GuardedResolver {
        allow: AllowList::from_env(),
    })
}

/// Apply the egress guard's transport policy to an existing builder:
/// `https` only, no redirects, and the interior-address DNS refusal.
///
/// The caller's identity, timeouts and streaming posture are preserved -
/// this only clamps what the guard owns.
pub fn apply_egress_guard(
    builder: reqwest::ClientBuilder,
) -> Result<reqwest::ClientBuilder, EgressError> {
    Ok(builder
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(egress_dns_resolver()))
}

/// Validate that `url` is an `https` URL with a host - the pre-flight
/// every tenant-supplied fetch target passes before a client is built.
///
/// A host that is already a literal IP address is judged here, eagerly
/// (hardening §3.22.7): the guarded DNS resolver is never consulted for a
/// numeric host - the connector short-circuits a literal address - so a
/// check that ran only on resolution would let `https://127.0.0.1/...`
/// through. Callers must validate the target before sending; the
/// [`guarded_client`] doc carries the same requirement.
pub fn validate_target(url: &str) -> Result<reqwest::Url, EgressError> {
    validate_target_with(url, &AllowList::from_env())
}

/// [`validate_target`] over an explicit allow list - the shape tests
/// exercise without touching the process environment.
fn validate_target_with(url: &str, allow: &AllowList) -> Result<reqwest::Url, EgressError> {
    let parsed =
        reqwest::Url::parse(url).map_err(|e| EgressError::Scheme(format!("invalid URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(EgressError::Scheme(format!(
            "only https targets are fetched (got scheme '{}')",
            parsed.scheme()
        )));
    }
    let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return Err(EgressError::Scheme("URL has no host".into()));
    };
    admit_literal_host(host, allow)?;
    Ok(parsed)
}

/// Refuse a target whose host is a literal IP address the guard does not
/// admit, unless the allow list names it (hardening §3.22.7).
///
/// The URL parser normalizes every IPv4 notation (dotted quad, decimal,
/// octal, hex) and brackets IPv6, so a literal host is recognised in any
/// spelling. A domain name is not judged here - its addresses are checked
/// after resolution by [`GuardedResolver`]. A literal address is never a
/// fleet hostname, so the fleet exemption does not apply.
fn admit_literal_host(host: &str, allow: &AllowList) -> Result<(), EgressError> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = bare.parse::<IpAddr>() else {
        return Ok(());
    };
    if !is_forbidden_address(ip) || allow.admits(ip) {
        return Ok(());
    }
    Err(EgressError::Address(format!(
        "literal-address target {ip} is a refused (interior) address; \
         set {EGRESS_ALLOW_CIDRS_ENV} to admit it"
    )))
}

/// Build the egress-guarded HTTP client (design §3.14): `https` only, no
/// redirects, size- and time-bounded, interior addresses refused after
/// resolution unless the operator's allow list admits them.
///
/// The client holds no client certificate - it fetches a tenant-supplied
/// external document, not a platform service.
pub fn guarded_client() -> Result<Client, EgressError> {
    guarded_client_with(
        &AllowList::from_env(),
        std::time::Duration::from_secs(DEFAULT_TIMEOUT_SECS),
    )
}

/// [`guarded_client`] over an explicit allow list and timeout - the shape
/// tests exercise.
fn guarded_client_with(
    allow: &AllowList,
    timeout: std::time::Duration,
) -> Result<Client, EgressError> {
    Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(std::sync::Arc::new(GuardedResolver {
            allow: allow.clone(),
        }))
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(timeout)
        .build()
        .map_err(|e| EgressError::Transport(format!("egress client: {e}")))
}

/// Fetch a tenant-supplied URL through the egress guard.
///
/// The target is validated (`https`, host present), the client is the
/// guarded one, and the body is capped at `max_bytes`.
pub async fn fetch_tenant_url(url: &str, max_bytes: usize) -> Result<Vec<u8>, EgressError> {
    validate_target(url)?;
    let client = guarded_client()?;
    fetch_with(&client, url, max_bytes).await
}

/// Fetch through an already-built guarded client (the caller reuses one
/// client across calls).
///
/// The target is validated first so a literal-IP host is refused eagerly
/// (hardening §3.22.7).
pub async fn fetch_with(
    client: &Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, EgressError> {
    validate_target(url)?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| EgressError::Transport(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(EgressError::Transport(format!(
            "target answered {}",
            resp.status()
        )));
    }
    let body = resp
        .bytes()
        .await
        .map_err(|e| EgressError::Transport(format!("read body: {e}")))?;
    if body.len() > max_bytes {
        return Err(EgressError::Transport(format!(
            "response of {} bytes exceeds the {max_bytes}-byte cap",
            body.len()
        )));
    }
    Ok(body.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn interior_addresses_are_refused() {
        for a in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::",
        ] {
            assert!(is_forbidden_address(addr(a)), "{a} must be refused");
        }
    }

    #[test]
    fn public_addresses_are_admitted() {
        for a in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            assert!(!is_forbidden_address(addr(a)), "{a} must be admitted");
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_is_judged_by_its_v4_form() {
        // ::ffff:127.0.0.1 is loopback.
        assert!(is_forbidden_address(addr("::ffff:127.0.0.1")));
        // ::ffff:8.8.8.8 is public.
        assert!(!is_forbidden_address(addr("::ffff:8.8.8.8")));
    }

    #[test]
    fn allow_list_admits_only_its_ranges() {
        let allow = AllowList::parse("10.0.0.0/8,fd00::/8");
        assert!(allow.admits(addr("10.1.2.3")));
        assert!(!allow.admits(addr("192.168.1.1")));
        assert!(allow.admits(addr("fd00::1")));
        assert!(!allow.admits(addr("fe80::1")));
        // An unparsable entry widens nothing.
        let bad = AllowList::parse("not-a-cidr,10.0.0.0/99");
        assert!(!bad.admits(addr("10.1.2.3")));
    }

    #[test]
    fn allow_list_empty_by_default() {
        assert!(AllowList::parse("").v4.is_empty());
        assert!(AllowList::parse("").v6.is_empty());
    }

    #[test]
    fn only_https_targets_are_accepted() {
        assert!(validate_target("https://example.com/jwks").is_ok());
        assert!(validate_target("http://example.com/jwks").is_err());
        assert!(validate_target("file:///etc/passwd").is_err());
        assert!(validate_target("not a url").is_err());
        // A scheme with no authority is refused.
        assert!(validate_target("https://").is_err());
    }

    #[test]
    fn a_literal_interior_address_is_refused_before_connect() {
        // A numeric host never reaches the guarded resolver - the connector
        // short-circuits it - so the target validation itself must refuse it
        // (hardening 3.22.7).
        for url in [
            "https://127.0.0.1/send",
            "https://10.0.0.1/send",
            "https://192.168.1.10/send",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/send",
            "https://0x7f.0.0.1/send",
            "https://2130706433/send",
        ] {
            assert!(
                matches!(validate_target(url), Err(EgressError::Address(_))),
                "{url} must be refused as a literal interior address"
            );
        }
        // A public literal address is admitted - it is not interior.
        assert!(validate_target("https://93.184.216.34/send").is_ok());
    }

    #[test]
    fn an_allow_entry_admits_a_literal_interior_address() {
        let allow = AllowList::parse("127.0.0.0/8");
        assert!(allow.admits(addr("127.0.0.1")));
        assert!(validate_target_with("https://127.0.0.1:9999/send", &allow).is_ok());
        // Without the entry the same literal target is refused.
        assert!(validate_target_with("https://127.0.0.1:9999/send", &AllowList::default()).is_err());
    }

    #[test]
    fn cidr_boundaries() {
        let c = CidrV4::parse("10.0.0.0/8").unwrap();
        assert!(c.contains(Ipv4Addr::new(10, 255, 255, 255)));
        assert!(!c.contains(Ipv4Addr::new(11, 0, 0, 0)));
        let c = CidrV4::parse("192.168.1.0/24").unwrap();
        assert!(c.contains(Ipv4Addr::new(192, 168, 1, 254)));
        assert!(!c.contains(Ipv4Addr::new(192, 168, 2, 1)));
    }

    #[test]
    fn a_fleet_hostname_is_admitted_whatever_its_address() {
        // The platform owns its zone; a platform-plane hostname resolves to
        // the fleet's own private addresses and must still be reachable.
        let empty = AllowList::default();
        assert!(admit_resolved(
            "auth.ops.sys.example.dev",
            "example.dev",
            addr("192.168.2.128"),
            &empty
        ));
        // The same address under a tenant-controlled hostname is refused.
        assert!(!admit_resolved(
            "evil.example.com",
            "example.dev",
            addr("192.168.2.128"),
            &empty
        ));
    }

    #[test]
    fn a_public_target_is_admitted_without_an_allow_entry() {
        let empty = AllowList::default();
        assert!(admit_resolved(
            "example.com",
            "example.dev",
            addr("93.184.216.34"),
            &empty
        ));
    }

    #[test]
    fn an_allow_entry_admits_a_tenant_target_on_that_range() {
        let allow = AllowList::parse("127.0.0.0/8");
        assert!(admit_resolved(
            "localhost.example.test",
            "example.dev",
            addr("127.0.0.1"),
            &allow
        ));
        assert!(!admit_resolved(
            "other.example.test",
            "example.dev",
            addr("10.0.0.1"),
            &allow
        ));
    }
}
