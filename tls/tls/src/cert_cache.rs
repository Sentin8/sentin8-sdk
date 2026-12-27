// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SDK
// SPDX-License-Identifier: Apache-2.0

//! Persisted server-leaf cache (DESIGN §6.5 of the crate README).
//!
//! Minted leaves are caller-custodied artifacts exactly like the workload
//! client pairs in `{state_dir}/secrets/m2m-credentials/`: the resolver persists
//! every successfully minted server leaf to
//! `{SENTIN8_SECRETS_DIR}/tls-certs/{hostname}.crt/.key` (0700 dir / 0600
//! files) and pre-warms from that dir at boot, so a process restart or a
//! dev reset serves every previously-minted hostname with ZERO mint
//! round-trips. The on-demand Acme fetch remains the fallback for
//! genuinely new hostnames.
//!
//! Bounded-disk discipline (applied to disk): the SNI key space
//! is client-controlled, so prewarm loads at most
//! `SENTIN8_TLS_CERT_CACHE_MAX` hostnames (newest-mtime first) and prunes
//! expired pairs on load - a public listener cannot accumulate unbounded
//! files.

use std::path::PathBuf;

/// Default cap on pre-warmed hostnames (see [`tls_cert_cache_max`]).
const DEFAULT_CACHE_MAX: usize = 256;

/// The leaf-cache dir: `{SENTIN8_SECRETS_DIR}/tls-certs/{pq_mode}/{env}/`
/// (PQCA-1: per-mode namespacing - the cache holds leaves minted under the
/// ACTIVE transport posture; a leaf of a different family lives in a
/// different directory and is unreachable by construction. CERTENV-1: the
/// same directory is namespaced by the issuer environment, so a leaf
/// minted against Let's Encrypt staging is unreachable when the process is
/// pointed at production, and vice versa). Mirrors the m2m-credentials
/// derivation (0700 dir holding private keys).
pub fn tls_cert_cache_dir() -> PathBuf {
    let base = PathBuf::from(sentin8_config::secrets_dir()).join("tls-certs");
    PathBuf::from(sentin8_config::tls_cert_cache_dir_mode(
        &base.to_string_lossy(),
    ))
}

/// How many hostnames prewarm may load (newest-mtime first).
pub fn tls_cert_cache_max() -> usize {
    std::env::var("SENTIN8_TLS_CERT_CACHE_MAX")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_CACHE_MAX)
}

/// The dir for PLATFORM-CA leaves - `{base}/{pq_mode}/platform/`.
///
/// CERTENV-1: a cache directory is keyed by WHO SIGNED the leaf, not by
/// whatever upstream the process happens to be configured against.
///
/// The distinction matters because the two leaf kinds have different
/// validity rules:
///
/// - A **platform-CA** leaf is valid under ANY upstream selection. The
///   platform plane (`{label}.ops.sys.{root}`, mTLS workload pairs) is
///   always internal - the exposure map never makes it public - so its
///   leaf does not depend on which public CA is configured. Putting these
///   in a shared dir means flipping `local` -> `staging` does NOT strand
///   every service without a certificate.
/// - An **upstream** leaf IS issuer-scoped: a Let's Encrypt staging chain
///   must never answer when the fleet is pointed at production (and vice
///   versa), so those live under their environment.
///
/// Both properties together give the non-destructive switch: `local`,
/// `staging` and `production` coexist on disk, each reads its own upstream
/// dir plus the shared platform dir, and no certificate is ever deleted to
/// make a switch take effect.
pub fn tls_cert_cache_platform_dir() -> PathBuf {
    let base = PathBuf::from(sentin8_config::secrets_dir()).join("tls-certs");
    PathBuf::from(sentin8_config::tls_cert_cache_dir_mode(
        &base.to_string_lossy(),
    ))
    .parent()
    .map(|p| p.join("platform"))
    .unwrap_or_else(|| base.join("platform"))
}

/// Who signed a cached leaf - the leaf's serving class (README §6.5).
///
/// A platform-CA leaf is eligible only while the hostname's declared
/// exposure is `internal`; an upstream leaf is eligible under either
/// declaration. Both classes may coexist on disk for the same hostname
/// across an exposure flip - nothing is ever deleted to make a flip take
/// effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafClass {
    /// Signed by the platform Intermediate CA (`tls-certs/{pq}/platform/`).
    Platform,
    /// Signed by an upstream public CA (`tls-certs/{pq}/{env}/`).
    Upstream,
}

impl LeafClass {
    /// Whether a leaf of this class may serve a hostname declared with the
    /// given exposure (README §6.5).
    ///
    /// One-directional on purpose: a platform-CA leaf is trusted only by a
    /// fleet that installed the platform root, so it must not answer a
    /// hostname the fleet declared `external` (an unmanaged browser would
    /// see an untrusted issuer). An upstream leaf is publicly trusted, so
    /// it is valid whatever the declaration says - a host that moved back
    /// to `internal` keeps serving the upstream leaf it already has until
    /// it expires.
    pub fn serves(self, exposure: sentin8_tls_contracts::Exposure) -> bool {
        !matches!(
            (self, exposure),
            (
                LeafClass::Platform,
                sentin8_tls_contracts::Exposure::External
            )
        )
    }
}

/// Read one hostname's cached leaf pair, if it is on disk under either the
/// active environment's dir or the shared platform dir.
///
/// The cache is a FLEET-wide directory: every process of every service reads
/// the same `{secrets}/tls-certs/{pq_mode}/{env}` tree. Loading it once at
/// boot therefore means a leaf minted by a SIBLING process is invisible until
/// a restart, and the resolver re-runs the whole Acme fetch (plus its backoff)
/// for a certificate it already has. This reads exactly one pair, so a resolve
/// miss costs two file reads rather than a mint.
///
/// The exposure-gated read is [`read_leaf_for`]; this one is the
/// class-blind read kept for callers that only check disk presence.
pub fn read_leaf(hostname: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let safe = cache_file_stem(hostname);
    for dir in [tls_cert_cache_dir(), tls_cert_cache_platform_dir()] {
        let cert = dir.join(format!("{safe}.crt"));
        let key = dir.join(format!("{safe}.key"));
        if let (Ok(c), Ok(k)) = (std::fs::read(&cert), std::fs::read(&key)) {
            return Some((c, k));
        }
    }
    None
}

/// Read the cached leaf pair for `hostname` only when its class may serve
/// the declared `exposure` (README §6.5).
///
/// Both directories are consulted: an exposure flip leaves the previous
/// class's leaf on disk, so a host that moved `internal -> external` finds
/// its upstream leaf here and a host that moved back finds its platform
/// leaf. A miss means the on-demand path mints the right class.
///
/// The upstream (env-scoped) dir is tried first - it is valid under either
/// declaration - and the shared `platform/` dir only when the exposure
/// still allows a platform-CA leaf.
pub fn read_leaf_for(
    hostname: &str,
    exposure: sentin8_tls_contracts::Exposure,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let safe = cache_file_stem(hostname);
    for (dir, class) in [
        (tls_cert_cache_dir(), LeafClass::Upstream),
        (tls_cert_cache_platform_dir(), LeafClass::Platform),
    ] {
        if !class.serves(exposure) {
            continue;
        }
        let cert = dir.join(format!("{safe}.crt"));
        let key = dir.join(format!("{safe}.key"));
        if let (Ok(c), Ok(k)) = (std::fs::read(&cert), std::fs::read(&key)) {
            return Some((c, k));
        }
    }
    None
}

/// Persist a minted leaf pair under the cache dir (0700/0600).
///
/// Best-effort by design: a read-only or missing cache dir NEVER fails the
/// mint - the in-memory registration already succeeded and the next boot
/// simply re-mints on demand (load-or-mint, never load-only).
///
/// CERTENV-1: the pair goes where its ISSUER says it belongs - a
/// platform-CA leaf into the shared `platform/` dir, an upstream leaf into
/// the active environment's dir. Reading the issuer off the chain that was
/// actually downloaded is the only trustworthy statement of provenance;
/// inferring it from configuration would mis-file a leaf whenever the
/// exposure map and the config disagreed.
pub fn persist_leaf_pair(hostname: &str, cert_pem: &[u8], key_pem: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    let dir = if leaf_is_platform_signed(cert_pem) {
        tls_cert_cache_platform_dir()
    } else {
        tls_cert_cache_dir()
    };
    if std::fs::create_dir_all(&dir).is_err() {
        return; // unwritable cache root - serving continues, next boot re-mints
    }
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    let safe = cache_file_stem(hostname);
    let cert_path = dir.join(format!("{safe}.crt"));
    let key_path = dir.join(format!("{safe}.key"));
    if std::fs::write(&cert_path, cert_pem).is_err() {
        return;
    }
    let _ = std::fs::set_permissions(&cert_path, std::fs::Permissions::from_mode(0o600));
    if std::fs::write(&key_path, key_pem).is_err() {
        let _ = std::fs::remove_file(&cert_path); // never leave a keyless cert pair
        return;
    }
    let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    tracing::debug!(hostname = %hostname, dir = %dir.display(), "sentin8-tls: leaf pair persisted to cache");
}

/// One cached hostname found by [`scan_cache`]: the original hostname, the
/// resolved pair paths, and who signed the leaf (README §6.5).
#[derive(Debug)]
pub struct CachedLeaf {
    /// The served SNI hostname the pair was minted for.
    pub hostname: String,
    /// Cert PEM path (`{hostname}.crt`).
    pub cert_path: PathBuf,
    /// Key PEM path (`{hostname}.key`).
    pub key_path: PathBuf,
    /// Who signed the leaf - the serving class the exposure gate reads.
    pub class: LeafClass,
}

/// Scan the cache dir for candidate pairs, newest-mtime first, capped at
/// [`tls_cert_cache_max`] hostnames, pruning expired pairs.
///
/// Expiry pruning happens HERE (not at add time) so a corrupt or expired
/// pair costs one stat+delete, never a broken serve. Returns the loadable
/// pairs in mtime order; the caller parses + registers them.
///
/// README §6.5: each leaf carries its [`LeafClass`]. Pre-warm registers both
/// classes and the SERVE path picks the eligible one from the hostname's
/// declared exposure - so a stale platform-CA leaf stays on disk (never
/// deleted on an exposure flip) but stops answering an `external` host.
pub fn scan_cache() -> Vec<CachedLeaf> {
    let max = tls_cert_cache_max();

    // (mtime, hostname, cert_path, key_path, class) - collect then sort
    // newest first.
    let mut found: Vec<(std::time::SystemTime, String, PathBuf, PathBuf, LeafClass)> = Vec::new();
    // CERTENV-1: the sharing rule is per-DIRECTORY, not per-leaf.
    //
    //  - the shared `platform/` dir is ALWAYS scanned: those leaves are
    //    signed by the platform CA and are valid under any upstream
    //    setting, so a switch must not strand the platform plane;
    //  - the ACTIVE environment's dir is scanned for upstream leaves: a
    //    staging chain must not answer a production order (or the
    //    reverse), so those stay issuer-scoped.
    //
    // Because both dirs coexist on disk and nothing is ever deleted, an
    // operator can flip `local` <-> `staging` <-> `production` freely.
    let dir = tls_cert_cache_dir();
    let dirs = vec![
        (dir.clone(), LeafClass::Upstream),
        (tls_cert_cache_platform_dir(), LeafClass::Platform),
    ];
    for (dir, class) in dirs {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue, // absent dir is normal (no leaves for this env yet)
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            if ext != "crt" {
                continue;
            }
            let Some(hostname) = path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(uncache_file_stem)
            else {
                continue;
            };
            if hostname.is_empty() {
                continue;
            }
            let key_path = path.with_extension("key");
            if !key_path.is_file() {
                // Keyless cert - corrupt remnant, prune it.
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let Ok((cert_pem, _key_pem)) = read_pair(&path, &key_path) else {
                let _ = std::fs::remove_file(&path);
                let _ = std::fs::remove_file(&key_path);
                continue;
            };
            match pem_first_not_after(&cert_pem) {
                Some(not_after) if not_after > chrono::Utc::now() => {
                    let mtime = entry
                        .metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    found.push((mtime, hostname, path, key_path, class));
                }
                // Expired (or unparsable expiry - treat as expired, fail safe to
                // re-mint): prune the pair so the dir never accumulates dead
                // leaves.
                _ => {
                    let _ = std::fs::remove_file(&path);
                    let _ = std::fs::remove_file(&key_path);
                }
            }
        }
    }
    found.sort_by(|a, b| b.0.cmp(&a.0)); // newest first
    found
        .into_iter()
        .take(max)
        .map(|(_, hostname, cert_path, key_path, class)| CachedLeaf {
            hostname,
            cert_path,
            key_path,
            class,
        })
        .collect()
}

/// Whether a PEM chain's LEAF was signed by the platform CA (CERTENV-1).
///
/// Looks for the marker the CA builder stamps into the intermediate's
/// subject (`OU=Sentin8:ACME`) in the chain's ISSUER block. A marker test,
/// not a signature verification: this runs on the persist path where the
/// only decision is "which directory", and a forged marker could at worst
/// mis-file a leaf - it cannot make a foreign chain verify, because the
/// serving path still verifies against the configured trust roots.
///
/// An unparsable chain, or one with no issuer block, is treated as UPSTREAM:
/// that routes an unknown artifact into the env-scoped dir, the
/// conservative choice (it can never leak into the always-scanned platform
/// dir).
///
/// README §6.5: the resolver also reads it at SERVE time - a platform-CA leaf
/// is served only while the hostname's declared exposure is `internal`.
pub(crate) fn leaf_is_platform_signed(cert_pem: &[u8]) -> bool {
    const MARKER: &str = "Sentin8:ACME";
    use base64::Engine as _;
    let text = String::from_utf8_lossy(cert_pem);

    // Decode the SECOND certificate block (the issuer) and search the DER
    // for the OU marker. A DER IA5String/PrintableString carries its bytes
    // verbatim, so a raw substring search is exact and dependency-free -
    // the same discipline `der_not_after` uses for the validity window.
    let mut b64 = String::new();
    let mut inside = false;
    let mut block = 0usize;
    for line in text.lines() {
        if line.starts_with("-----BEGIN CERTIFICATE-----") {
            inside = true;
            block += 1;
            b64.clear();
            continue;
        }
        if line.starts_with("-----END CERTIFICATE-----") && inside {
            if block == 2 {
                break;
            }
            inside = false;
            continue;
        }
        if inside && block == 2 {
            b64.push_str(line.trim());
        }
    }
    if b64.is_empty() {
        return false;
    }
    let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    der.windows(MARKER.len()).any(|w| w == MARKER.as_bytes())
}

/// Read one `{hostname}.crt` + `{hostname}.key` pair from disk.
fn read_pair(cert_path: &PathBuf, key_path: &PathBuf) -> Result<(Vec<u8>, Vec<u8>), ()> {
    let cert_pem = std::fs::read(cert_path).map_err(|_| ())?;
    let key_pem = std::fs::read(key_path).map_err(|_| ())?;
    Ok((cert_pem, key_pem))
}

/// File-stem form of a hostname (`*` wildcards and `/` are unsafe in
/// filenames): a LEADING `*.` collapses to `_` (the dot goes with it -
/// `*.foo` → `_foo`), interior `*`/`/` → `_`, `..` → `__`.
fn cache_file_stem(hostname: &str) -> String {
    let without_wildcard_dot = hostname
        .strip_prefix("*.")
        .map(|rest| format!("_{rest}"))
        .unwrap_or_else(|| hostname.to_string());
    without_wildcard_dot
        .replace('*', "_")
        .replace('/', "_")
        .replace("..", "__")
}

/// Inverse of [`cache_file_stem`] for the load path: a leading `_` label
/// denormalizes back to `*.` (wildcard parents are stored per tls README
/// §4 as `*.{parent}`). Plain hostnames round-trip unchanged (a hostname
/// whose first label starts with `_` and is stored without a wildcard is
/// indistinguishable - wildcard parents are the only writers of
/// leading-underscore stems today, and a misread plain `_foo.bar` host
/// merely registers a wildcard entry that never matches an SNI).
fn uncache_file_stem(stem: &str) -> String {
    let parts: Vec<&str> = stem.split('.').collect();
    if let Some(first) = parts.first() {
        if let Some(rest) = first.strip_prefix('_') {
            if rest
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            {
                let mut out = format!("*.{rest}");
                for p in &parts[1..] {
                    out.push('.');
                    out.push_str(p);
                }
                return out;
            }
        }
    }
    stem.to_string()
}

/// First leaf-certificate block's NotAfter (DER walk, same minimal
/// discipline as the m2m crate's expiry check - no x509-parser dep).
///
/// Returns `None` when the PEM carries no parsable validity end - callers
/// treat that as expired (fail safe to re-mint).
pub fn pem_first_not_after(cert_pem: &[u8]) -> Option<chrono::DateTime<chrono::Utc>> {
    use base64::Engine as _;
    let text = String::from_utf8_lossy(cert_pem);
    let mut b64 = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with("-----BEGIN CERTIFICATE-----") {
            if inside {
                break; // first (leaf) block complete
            }
            inside = true;
            continue;
        }
        if line.starts_with("-----END CERTIFICATE-----") && inside {
            break;
        }
        if inside {
            b64.push_str(line.trim());
        }
    }
    if b64.is_empty() {
        return None;
    }
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    der_not_after(&der)
}

/// Walk the DER for the validity window's NotAfter (UTCTime `17` YYMMDDHHMMSSZ
/// or GeneralizedTime `18` YYYYMMDDHHMMSSZ - the two forms RFC 5280 permits;
/// Acme's local signing uses UTCTime).
fn der_not_after(der: &[u8]) -> Option<chrono::DateTime<chrono::Utc>> {
    // Locate the SEQUENCE { SEQUENCE { INTEGER serial, SIGALG, Name, Name,
    // Validity { notBefore, notAfter } } } - the validity end is the SECOND
    // time inside the first Certificate SEQUENCE. Minimal scan: find the
    // first `17`/`18` time tag pair at the depth where Validity lives and
    // take the second occurrence.
    let mut times: Vec<(usize, u8, usize)> = Vec::new(); // (offset, tag, content_len)
    let mut i = 0usize;
    while i + 2 < der.len() {
        let tag = der[i];
        if tag == 0x17 || tag == 0x18 {
            // short-form length only (time strings are tiny)
            let len = der[i + 1] as usize;
            if len < 32 && i + 2 + len <= der.len() {
                times.push((i, tag, len));
            }
        }
        i += 1;
    }
    // The leaf's Validity holds exactly two consecutive times (notBefore,
    // notAfter). Take the second of the first adjacent pair.
    for w in times.windows(2) {
        let (a, b) = (w[0], w[1]);
        let adjacent = a.0 + 2 + a.2 == b.0;
        if adjacent {
            let body = &der[b.0 + 2..b.0 + 2 + b.2];
            return parse_asn1_time(b.1, body);
        }
    }
    times
        .first()
        .and_then(|t| parse_asn1_time(t.1, &der[t.0 + 2..t.0 + 2 + t.2]))
}

/// Parse a UTCTime (`17`) or GeneralizedTime (`18`) body.
fn parse_asn1_time(tag: u8, body: &[u8]) -> Option<chrono::DateTime<chrono::Utc>> {
    let s = std::str::from_utf8(body).ok()?;
    let (year, tail): (i32, &str) = if tag == 0x18 {
        (s.get(0..4)?.parse().ok()?, &s[4..])
    } else {
        let yy: i32 = s.get(0..2)?.parse().ok()?;
        // RFC 5280 UTCTime: 00-49 → 20xx, 50-99 → 19xx
        (if yy < 50 { 2000 + yy } else { 1900 + yy }, &s[2..])
    };
    let mo: u32 = tail.get(0..2)?.parse().ok()?;
    let d: u32 = tail.get(2..4)?.parse().ok()?;
    let h: u32 = tail.get(4..6)?.parse().ok()?;
    let mi: u32 = tail.get(6..8)?.parse().ok()?;
    let se: u32 = tail.get(8..10)?.parse().ok()?;
    Some(
        chrono::NaiveDate::from_ymd_opt(year, mo, d)?
            .and_hms_opt(h, mi, se)?
            .and_utc(),
    )
}

#[cfg(test)]
mod tests {
    //! (README §6.5): the persisted leaf cache's load-or-mint
    //! contract - persist → scan → prune → cap - all against a temp dir
    //! (the cache dir is env-derived, so each test pins it).

    use super::*;

    /// Serialize env mutation across the test binary (parallel tests would
    /// race on SENTIN8_SECRETS_DIR otherwise). Process-wide: crypto.rs's
    /// classical tests share THIS mutex - they mutate SENTIN8_TLS_PQ_MODE,
    /// which cert_cache's dir derivation reads (the CI flake class).
    use crate::TEST_ENV_LOCK as ENV_LOCK;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "sentin8-tls-certcache-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn persist_then_scan_round_trips_hostname() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = temp_dir("roundtrip");
        std::env::set_var("SENTIN8_SECRETS_DIR", &dir);
        persist_leaf_pair("dash.ops.sys.local.sentin8.dev", b"cert", b"key");
        assert!(tls_cert_cache_dir()
            .join("dash.ops.sys.local.sentin8.dev.crt")
            .exists());
        assert!(tls_cert_cache_dir()
            .join("dash.ops.sys.local.sentin8.dev.key")
            .exists());
        // .crt without expiry metadata → scan prunes (fail safe to re-mint),
        // so the scan result is empty but the DIR survives the prune.
        let found = scan_cache();
        assert!(
            found.is_empty(),
            "unparsable pairs must be pruned, got {found:?}"
        );
        assert!(!tls_cert_cache_dir()
            .join("dash.ops.sys.local.sentin8.dev.crt")
            .exists());
        let _ = std::fs::remove_dir_all(&dir);
        std::env::remove_var("SENTIN8_SECRETS_DIR");
    }

    /// CERTENV-1: switching issuer environments is NON-DESTRUCTIVE, and a
    /// platform-CA leaf keeps serving across the switch.
    ///
    /// The two properties that matter:
    ///
    /// 1. A platform-signed leaf lives in the shared `platform/` dir and is
    ///    visible under EVERY environment - flipping to staging must not
    ///    strand the platform plane without certificates (that failure
    ///    makes every service reject its own SNI with `access_denied`).
    /// 2. An upstream leaf stays scoped to the env that minted it, and the
    ///    other env's leaves are never disturbed - so switching back finds
    ///    everything intact, with no deletion required at any point.
    #[test]
    fn issuer_switch_keeps_platform_leaves_and_scopes_upstream() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = temp_dir("certenv-switch");
        std::env::set_var("SENTIN8_SECRETS_DIR", &dir);

        // A chain whose ISSUER carries the platform marker -> shared dir.
        let platform_chain = platform_pem_chain();
        // A chain with no marker (a public CA) -> env-scoped.
        let upstream_chain = upstream_pem_chain();

        // Under `local` both kinds land somewhere.
        std::env::set_var("SENTIN8_ACME_FORCE_INTERNAL", "true");
        std::env::remove_var("SENTIN8_ACME_UPSTREAM_DIRECTORY_URL");
        let local_dir = tls_cert_cache_dir();
        persist_leaf_pair("p.local", &platform_chain, b"k");
        persist_leaf_pair("u.local", &upstream_chain, b"k");
        assert!(tls_cert_cache_platform_dir().join("p.local.crt").exists());
        assert!(local_dir.join("u.local.crt").exists());

        // Flip to staging: the platform leaf MUST still be visible (shared
        // dir is always scanned), while the local upstream leaf is not.
        std::env::set_var("SENTIN8_ACME_FORCE_INTERNAL", "false");
        std::env::set_var(
            "SENTIN8_ACME_UPSTREAM_DIRECTORY_URL",
            "https://acme-staging-v02.api.letsencrypt.org/directory",
        );
        let staging_dir = tls_cert_cache_dir();
        assert!(staging_dir.ends_with("staging"), "got {staging_dir:?}");
        assert_ne!(staging_dir, local_dir);
        let platform_path = tls_cert_cache_platform_dir().join("p.local.crt");
        assert!(
            platform_path.exists(),
            "a platform-CA leaf must survive an issuer switch"
        );
        assert!(
            !staging_dir.join("u.local.crt").exists(),
            "an upstream leaf must not be visible under another env"
        );

        // Mint a staging leaf; it lands in staging/, not the shared dir.
        persist_leaf_pair("u.staging", &upstream_chain, b"k");
        assert!(staging_dir.join("u.staging.crt").exists());
        assert!(!tls_cert_cache_platform_dir().join("u.staging.crt").exists());

        // The local upstream leaf and the platform leaf are both untouched.
        assert!(local_dir.join("u.local.crt").exists());
        assert!(platform_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
        std::env::remove_var("SENTIN8_SECRETS_DIR");
        std::env::remove_var("SENTIN8_ACME_FORCE_INTERNAL");
        std::env::remove_var("SENTIN8_ACME_UPSTREAM_DIRECTORY_URL");
    }

    /// A two-block PEM chain whose issuer carries the platform CA marker.
    fn platform_pem_chain() -> Vec<u8> {
        use base64::Engine as _;
        let leaf = base64::engine::general_purpose::STANDARD.encode(b"leaf");
        let issuer =
            base64::engine::general_purpose::STANDARD.encode(b"..OU=Sentin8:ACME,O=Sentin8,C=CA..");
        format!(
            "-----BEGIN CERTIFICATE-----\n{leaf}\n-----END CERTIFICATE-----\n\
             -----BEGIN CERTIFICATE-----\n{issuer}\n-----END CERTIFICATE-----\n"
        )
        .into_bytes()
    }

    /// A two-block PEM chain with no platform marker (a public CA).
    fn upstream_pem_chain() -> Vec<u8> {
        use base64::Engine as _;
        let leaf = base64::engine::general_purpose::STANDARD.encode(b"leaf");
        let issuer = base64::engine::general_purpose::STANDARD.encode(b"..CN=YE1,O=Lets Encrypt..");
        format!(
            "-----BEGIN CERTIFICATE-----\n{leaf}\n-----END CERTIFICATE-----\n\
             -----BEGIN CERTIFICATE-----\n{issuer}\n-----END CERTIFICATE-----\n"
        )
        .into_bytes()
    }

    #[test]
    fn platform_marker_classifies_correctly() {
        assert!(leaf_is_platform_signed(&platform_pem_chain()));
        assert!(!leaf_is_platform_signed(&upstream_pem_chain()));
        // Fail safe: an unknown/single-block chain is treated as upstream.
        assert!(!leaf_is_platform_signed(b"garbage"));
        assert!(!leaf_is_platform_signed(
            b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
        ));
    }

    /// README §6.5: the eligibility rule is one-directional. A platform-CA
    /// leaf must never answer a hostname declared `external` (an unmanaged
    /// browser does not trust the platform root); an upstream leaf is
    /// publicly trusted and stays valid whatever the declaration says.
    #[test]
    fn leaf_class_serves_one_directionally() {
        use sentin8_tls_contracts::Exposure;
        assert!(LeafClass::Platform.serves(Exposure::Internal));
        assert!(!LeafClass::Platform.serves(Exposure::External));
        assert!(LeafClass::Upstream.serves(Exposure::External));
        assert!(LeafClass::Upstream.serves(Exposure::Internal));
    }

    /// README §6.5: a platform-CA leaf minted while the host was internal is
    /// NOT served once the host is declared external, and NOTHING is
    /// deleted - flipping back finds the same file.
    #[test]
    fn exposure_flip_never_deletes_and_reads_the_matching_class() {
        use sentin8_tls_contracts::Exposure;
        let _g = ENV_LOCK.lock().unwrap();
        let dir = temp_dir("flip");
        std::env::set_var("SENTIN8_SECRETS_DIR", &dir);
        std::env::set_var("SENTIN8_ACME_FORCE_INTERNAL", "true");
        std::env::remove_var("SENTIN8_ACME_UPSTREAM_DIRECTORY_URL");

        // Minted internally: the platform pair lands in platform/.
        persist_leaf_pair("app.demo.example", &platform_pem_chain(), b"pkey");
        let platform_cert = tls_cert_cache_platform_dir().join("app.demo.example.crt");
        assert!(platform_cert.exists());

        // Declared external: the platform leaf is no longer eligible and no
        // other class is on disk yet - the on-demand path mints upstream.
        assert!(read_leaf_for("app.demo.example", Exposure::External).is_none());
        // The platform leaf is STILL on disk (nothing deleted on a flip) and
        // still the answer once the declaration flips back.
        assert!(platform_cert.exists());
        let (cert, _key) = read_leaf_for("app.demo.example", Exposure::Internal)
            .expect("platform leaf serves the internal declaration");
        assert_eq!(cert, platform_pem_chain());

        // Now the upstream leaf lands in the active env dir alongside it.
        std::env::set_var("SENTIN8_ACME_FORCE_INTERNAL", "false");
        std::env::set_var(
            "SENTIN8_ACME_UPSTREAM_DIRECTORY_URL",
            "https://acme-v02.api.letsencrypt.org/directory",
        );
        persist_leaf_pair("app.demo.example", &upstream_pem_chain(), b"ukey");
        assert!(
            platform_cert.exists(),
            "the flip must not delete the platform leaf"
        );
        let (cert, _key) = read_leaf_for("app.demo.example", Exposure::External)
            .expect("upstream leaf serves the external declaration");
        assert_eq!(cert, upstream_pem_chain());
        // Both classes still on disk.
        assert!(tls_cert_cache_dir().join("app.demo.example.crt").exists());

        std::env::remove_var("SENTIN8_SECRETS_DIR");
        std::env::remove_var("SENTIN8_ACME_FORCE_INTERNAL");
        std::env::remove_var("SENTIN8_ACME_UPSTREAM_DIRECTORY_URL");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// README §6.5: scan_cache reports each leaf's class so pre-warm can
    /// register both without deleting the ineligible one.
    #[test]
    fn scan_cache_reports_leaf_class() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = temp_dir("classscan");
        std::env::set_var("SENTIN8_SECRETS_DIR", &dir);
        std::env::set_var("SENTIN8_ACME_FORCE_INTERNAL", "true");
        std::env::remove_var("SENTIN8_ACME_UPSTREAM_DIRECTORY_URL");
        // Both fixtures carry a real leaf block whose NotAfter parses from
        // the DER; scan prunes unparsable expiry, so build them from a real
        // rcgen pair with the platform marker swapped into the issuer block.
        let leaf = real_pem_with_issuer("scan.example", b"..OU=Sentin8:ACME..");
        persist_leaf_pair("scan.example", &leaf, b"k");
        let found = scan_cache();
        assert_eq!(found.len(), 1, "expected one scanned leaf, got {found:?}");
        assert_eq!(found[0].class, LeafClass::Platform);
        std::env::remove_var("SENTIN8_SECRETS_DIR");
        std::env::remove_var("SENTIN8_ACME_FORCE_INTERNAL");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Build a valid (unexpired) leaf PEM whose ISSUER block carries `marker`,
    /// so scan_cache's expiry parse succeeds and the class marker is real.
    fn real_pem_with_issuer(_host: &str, marker: &[u8]) -> Vec<u8> {
        use base64::Engine as _;
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["scan.example".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let leaf_block = cert.pem();
        // The self-signed chain has one block; append an issuer block whose
        // DER carries the marker (leaf_is_platform_signed reads block 2).
        let issuer = base64::engine::general_purpose::STANDARD.encode(marker);
        format!("{leaf_block}-----BEGIN CERTIFICATE-----\n{issuer}\n-----END CERTIFICATE-----\n")
            .into_bytes()
    }

    #[test]
    fn stem_mapping_round_trips_wildcard_and_plain() {
        assert_eq!(cache_file_stem("*.foo.example"), "_foo.example");
        assert_eq!(uncache_file_stem("_foo.example"), "*.foo.example");
        assert_eq!(cache_file_stem("a.b.c"), "a.b.c");
        assert_eq!(uncache_file_stem("a.b.c"), "a.b.c");
        // Path-traversal safety: '..' and '/' are neutralized.
        assert_eq!(cache_file_stem("../etc/passwd"), "___etc_passwd");
        // A plain host with a leading-underscore label survives as-is.
        assert_eq!(cache_file_stem("_plain.example"), "_plain.example");
        assert_eq!(uncache_file_stem("_plain.example"), "*.plain.example");
    }

    #[test]
    fn scan_missing_dir_is_cold_start() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = temp_dir("missing");
        std::env::set_var("SENTIN8_SECRETS_DIR", dir.join("nope"));
        assert!(scan_cache().is_empty());
        std::env::remove_var("SENTIN8_SECRETS_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_max_env_is_honored() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = temp_dir("maxenv");
        std::env::set_var("SENTIN8_SECRETS_DIR", &dir);
        std::env::set_var("SENTIN8_TLS_CERT_CACHE_MAX", "1");
        assert_eq!(tls_cert_cache_max(), 1);
        std::env::set_var("SENTIN8_TLS_CERT_CACHE_MAX", "0");
        assert_eq!(
            tls_cert_cache_max(),
            DEFAULT_CACHE_MAX,
            "0/invalid → default"
        );
        std::env::remove_var("SENTIN8_TLS_CERT_CACHE_MAX");
        std::env::remove_var("SENTIN8_SECRETS_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn not_after_parses_real_cert_pem() {
        // Self-signed cert generated at test time via rcgen (the crate's
        // own dep) - no fixture file needed.
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["warm-test.example".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = cert.pem();
        let na = pem_first_not_after(pem.as_bytes());
        assert!(na.is_some(), "real cert PEM must yield a NotAfter");
        assert!(na.unwrap() > chrono::Utc::now());
    }

    #[test]
    fn persist_keyless_cert_never_survives() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = temp_dir("keyless");
        std::env::set_var("SENTIN8_SECRETS_DIR", &dir);
        // Simulate a crash between the two writes: cert present, key absent.
        let d = tls_cert_cache_dir();
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("orphan.example.crt"), b"cert").unwrap();
        let found = scan_cache();
        assert!(found.is_empty(), "keyless pair must be pruned");
        assert!(!d.join("orphan.example.crt").exists());
        std::env::remove_var("SENTIN8_SECRETS_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn der_walk_finds_adjacent_validity_pair() {
        // Hand-built DER fragment: UTCTime notBefore + notAfter adjacent.
        let mut der = vec![0x17u8, 13];
        der.extend_from_slice(b"260101000000Z"); // notBefore 2026-01-01
        der.push(0x17);
        der.push(13);
        der.extend_from_slice(b"260102000000Z"); // notAfter 2026-01-02
        let na = der_not_after(&der).expect("adjacent pair must parse");
        assert_eq!(na.format("%Y-%m-%d").to_string(), "2026-01-02");
        // GeneralizedTime form.
        let mut der = vec![0x18u8, 15];
        der.extend_from_slice(b"20360101000000Z");
        der.push(0x18);
        der.push(15);
        der.extend_from_slice(b"20370101000000Z");
        let na = der_not_after(&der).expect("generalized pair must parse");
        assert_eq!(na.format("%Y-%m-%d").to_string(), "2037-01-01");
    }

    #[test]
    fn der_walk_utctime_1950_1999_window() {
        let mut der = vec![0x17u8, 13];
        der.extend_from_slice(b"510101000000Z"); // 1951-01-01
        der.push(0x17);
        der.push(13);
        der.extend_from_slice(b"990102000000Z"); // 1999-01-02
        let na = der_not_after(&der).expect("pair must parse");
        assert_eq!(na.format("%Y-%m-%d").to_string(), "1999-01-02");
    }
}
