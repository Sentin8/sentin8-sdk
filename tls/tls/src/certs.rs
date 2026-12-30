// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SDK
// SPDX-License-Identifier: Apache-2.0

//! TLS certificate management: `WildcardCertResolver` and ACME client.
//!
//! The resolver supports on-the-fly certificate registration via SNI,
//! with exact-match and wildcard-match lookup. Certificates are
//! requested from Sentin8:Acme.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine;
use parking_lot::RwLock;
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use sentin8_tls_contracts::Exposure;

/// Backoff duration (seconds) before retrying a failed ACME fetch for the
/// same hostname. Prevents infinite retry loops when the ACME server is
/// unreachable - every TLS handshake would otherwise trigger a fresh fetch.
const FETCH_FAILURE_BACKOFF_S: u64 = 30;

/// How long a HANDSHAKE may wait for an in-flight on-demand cert mint.
/// The mint's own bound is 3s connect + 10s total per HTTP hop for a
/// LOCAL order; the observed worst case (Acme queue + issuer issuance)
/// is ~15s. An EXTERNAL order (rig `public` mode) rides the
/// upstream relay: public-CA http-01 validation takes 10-60s end to end,
/// so the wait must cover a full validation cycle. 90s (2x the acme
/// poll window's effective external latency, and 2x the local worst
/// case) keeps both shapes inside one handshake wait; the failure
/// backoff still bounds retry storms independently.
const CERT_FETCH_WAIT_S: u64 = 90;

/// How long a memoized exposure answer is served before a BACKGROUND
/// refresh starts (README §6.5). The memo is never dropped on expiry: a
/// stale answer keeps the gate enforced while the refresh re-resolves the
/// declaration, so a low-traffic hostname still flips on the first
/// handshake after the declaration changes (the host-context TTL alone
/// evicted the answer between handshakes, leaving the gate blind).
const EXPOSURE_MEMO_TTL_S: u64 = 30;

/// A SNI-aware certificate resolver that fetches certs on-the-fly from
/// Acme when an unknown SNI arrives.
///
/// On the first TLS connection for a hostname, `resolve` returns `None`
/// (the handshake fails) but spawns a background task to fetch the cert
/// from Acme. Subsequent connections for the same hostname get the
/// cached cert. This avoids pre-warming all certs at startup - each
/// service only fetches certs for hostnames it actually serves.
pub struct WildcardCertResolver {
    /// hostname → (leaf, class) (exact match, e.g. `www.example.com`). The
    /// class records WHO signed the leaf so the serve path can enforce
    /// exposure eligibility (README §6.5).
    exact: Arc<RwLock<HashMap<String, ServedLeaf>>>,
    /// parent domain → (leaf, class) (wildcard, e.g. `example.com` for
    /// `*.example.com`).
    wildcard: Arc<RwLock<HashMap<String, ServedLeaf>>>,
    /// Acme directory URL (static fallback when discovery has no acme).
    acme_url: String,
    /// Service discovery handle for resolving acme dynamically.
    discovery: Option<sentin8_service_discovery::ServiceDiscovery>,
    /// Hostnames currently being fetched (prevents duplicate concurrent fetches).
    pending: Arc<RwLock<HashMap<String, ()>>>,
    /// Hostnames that recently failed ACME fetch, with the unix timestamp
    /// of the failure. Used to avoid retrying within the backoff window.
    failed: Arc<RwLock<HashMap<String, std::time::Instant>>>,
    /// Fleet-ownership oracle (README §5): the Sys owner API
    /// (`GET /v1/resolve/hostname` via the embedding service's `{dash}-tls`
    /// identity). `None` in tests/standalone resolvers - then only the
    /// zero-I/O `is_builtin_local` / `is_fleet_hostname` predicate gates a
    /// fetch. An on-demand mint is refused for a hostname the fleet does
    /// not own.
    hosts: Option<crate::context::HostContextResolver>,
    /// The fleet's configured root domain (`SENTIN8_DOMAIN` as the
    /// embedding service resolved it). The configured-domain half of the
    /// ownership predicate - an explicit value so the gate does not depend
    /// on the process environment.
    fleet_domain: String,
    /// The embedding service's identity (e.g. `sentin8:auth`). Names the
    /// cert-bound `{dash}-tls` workload whose certificate the Acme fetcher
    /// presents - the caller's identity on the ACME issuance protocol
    /// (design §3.1). Empty in tests and standalone resolvers.
    service_identity: String,
    /// Hostnames whose exposure warm-up task is already running
    /// (README §6.5): bounds one detached lookup per hostname while the
    /// answer is unknown, so a Sys outage cannot spawn a task per
    /// handshake.
    warming: Arc<RwLock<std::collections::HashSet<String>>>,
    /// Memoized exposure per hostname (`README §6.5`): the handshake path
    /// reads it synchronously and never blocks on Sys. An entry is kept
    /// past its TTL (stale-while-revalidate) so the exposure gate keeps
    /// its answer for a low-traffic hostname; a stale entry starts one
    /// detached refresh whose answer replaces the memo.
    exposure: Arc<RwLock<HashMap<String, (Exposure, std::time::Instant)>>>,
}

/// A loaded leaf together with who signed it. The class decides whether
/// the leaf may serve a hostname under its declared exposure.
#[derive(Clone)]
struct ServedLeaf {
    key: Arc<CertifiedKey>,
    class: crate::cert_cache::LeafClass,
}

impl ServedLeaf {
    /// The `CertifiedKey` for this leaf when it may serve `exposure`.
    fn eligible_for(&self, exposure: Exposure) -> Option<Arc<CertifiedKey>> {
        self.class.serves(exposure).then(|| Arc::clone(&self.key))
    }
}

impl std::fmt::Debug for WildcardCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `ServiceDiscovery` and `CertifiedKey` don't impl `Debug`, so report
        // counts instead of the full maps.
        f.debug_struct("WildcardCertResolver")
            .field("exact_count", &self.exact.read().len())
            .field("wildcard_count", &self.wildcard.read().len())
            .field("pending_count", &self.pending.read().len())
            .field("failed_count", &self.failed.read().len())
            .field("acme_url", &self.acme_url)
            .field("has_discovery", &self.discovery.is_some())
            .finish()
    }
}

impl WildcardCertResolver {
    /// Create a new resolver from a map of hostname → (cert_pem, key_pem).
    pub fn new(cert_map: &HashMap<String, (Vec<u8>, Vec<u8>)>) -> Result<Self, String> {
        let resolver = Self {
            exact: Arc::new(RwLock::new(HashMap::new())),
            wildcard: Arc::new(RwLock::new(HashMap::new())),
            acme_url: String::new(),
            discovery: None,
            pending: Arc::new(RwLock::new(HashMap::new())),
            failed: Arc::new(RwLock::new(HashMap::new())),
            hosts: None,
            fleet_domain: sentin8_config::DEFAULT_SENTIN8_DOMAIN.to_string(),
            service_identity: String::new(),
            warming: Arc::new(RwLock::new(std::collections::HashSet::new())),
            exposure: Arc::new(RwLock::new(HashMap::new())),
        };
        for (hostname, (cert_pem, key_pem)) in cert_map {
            resolver.add_cert(hostname, cert_pem, key_pem)?;
        }
        Ok(resolver)
    }

    /// Create an empty resolver (certs fetched on-the-fly from Acme
    /// when a TLS ClientHello arrives with an unknown SNI).
    pub fn empty(
        acme_url: String,
        discovery: Option<sentin8_service_discovery::ServiceDiscovery>,
    ) -> Self {
        Self {
            exact: Arc::new(RwLock::new(HashMap::new())),
            wildcard: Arc::new(RwLock::new(HashMap::new())),
            acme_url,
            discovery,
            pending: Arc::new(RwLock::new(HashMap::new())),
            failed: Arc::new(RwLock::new(HashMap::new())),
            hosts: None,
            warming: Arc::new(RwLock::new(std::collections::HashSet::new())),
            exposure: Arc::new(RwLock::new(HashMap::new())),
            fleet_domain: sentin8_config::DEFAULT_SENTIN8_DOMAIN.to_string(),
            service_identity: String::new(),
        }
    }

    /// Set the embedding service's identity (e.g. `sentin8:auth`). The Acme
    /// fetcher presents that service's `{dash}-tls` certificate - the
    /// caller identity the issuance protocol authenticates (design §3.1).
    pub fn with_service_identity(mut self, identity: impl Into<String>) -> Self {
        self.service_identity = identity.into();
        self
    }

    /// Set the fleet root domain the on-demand mint gate compares against
    /// (README §5). The embedding service passes its configured
    /// `SENTIN8_DOMAIN` so the gate never depends on the process
    /// environment.
    pub fn with_fleet_domain(mut self, domain: impl Into<String>) -> Self {
        self.fleet_domain = domain.into();
        self
    }

    /// Attach the fleet-ownership oracle (README §5). Without
    /// it only the zero-I/O built-in-local / configured-domain predicate
    /// gates an on-demand mint; with it a tenant or app hostname that
    /// the Sys owner API resolves is also eligible.
    pub fn with_hosts(mut self, hosts: crate::context::HostContextResolver) -> Self {
        self.hosts = Some(hosts);
        self
    }

    /// The service-discovery snapshot handle: the TLS accept loop
    /// reads the registered proxy instance addresses from it to decide
    /// whether a connection's PROXY v2 header is honoured.
    pub fn discovery_handle(&self) -> Option<sentin8_service_discovery::ServiceDiscovery> {
        self.discovery.clone()
    }

    /// Register a certificate on-the-fly. Wildcard hostnames (`*.foo`)
    /// are stored by parent domain (`foo`).
    pub fn add_cert(&self, hostname: &str, cert_pem: &[u8], key_pem: &[u8]) -> Result<(), String> {
        let mut cert_reader = std::io::BufReader::new(cert_pem);
        let cert_chain: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls_pemfile::certs(&mut cert_reader)
                .filter_map(|r| r.ok())
                .collect();

        let mut key_reader = std::io::BufReader::new(key_pem);
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| format!("parse private key for {hostname}: {e}"))?
            .ok_or_else(|| format!("no private key for {hostname}"))?;

        let signing_key = rustls::crypto::CryptoProvider::get_default()
            .ok_or_else(|| format!("no crypto provider installed for {hostname}"))?
            .key_provider
            .load_private_key(key)
            .map_err(|e| format!("unsupported key type for {hostname}: {e}"))?;

        let certified_key = Arc::new(CertifiedKey::new(cert_chain, signing_key));
        // README §6.5: the class comes from WHO signed the leaf, so the serve
        // path can refuse a platform-CA leaf for a hostname declared
        // external. A platform leaf never replaces an already-loaded
        // upstream leaf: the upstream one is valid under either exposure.
        let class = if crate::cert_cache::leaf_is_platform_signed(cert_pem) {
            crate::cert_cache::LeafClass::Platform
        } else {
            crate::cert_cache::LeafClass::Upstream
        };
        let served = ServedLeaf {
            key: certified_key,
            class,
        };

        if let Some(parent) = hostname.strip_prefix("*.") {
            tracing::info!("Wildcard SNI cert registered for *.{parent}");
            let mut map = self.wildcard.write();
            if class == crate::cert_cache::LeafClass::Platform
                && map
                    .get(parent)
                    .is_some_and(|e| e.class == crate::cert_cache::LeafClass::Upstream)
            {
                return Ok(());
            }
            map.insert(parent.to_string(), served);
        } else {
            tracing::info!("SNI cert registered for {hostname}");
            let mut map = self.exact.write();
            if class == crate::cert_cache::LeafClass::Platform
                && map
                    .get(hostname)
                    .is_some_and(|e| e.class == crate::cert_cache::LeafClass::Upstream)
            {
                return Ok(());
            }
            map.insert(hostname.to_string(), served);
        }
        Ok(())
    }

    /// The exposure known for `hostname` without any I/O (README §6.5):
    /// the resolver's own memo first (never dropped, stale-while-revalidate),
    /// then the host-context cache (a request to the hostname may already
    /// have resolved it). `None` only when nothing is known yet.
    ///
    /// The answer is the exposure the fleet OPERATES under: the declared
    /// value collapsed through the force-internal override
    /// (`sentin8_config::acme_force_internal`). ACME signs an order with
    /// the same collapse, so on a box with no outbound ACME path the
    /// platform-CA leaf the issuer just minted stays eligible instead of
    /// being refused by a declaration that can no longer be satisfied.
    fn known_exposure(&self, hostname: &str) -> Option<Exposure> {
        self.hosts.as_ref()?;
        let force_internal = sentin8_config::acme_force_internal();
        let memo = self.exposure.read().get(hostname).copied();
        if let Some((exposure, at)) = memo {
            if at.elapsed().as_secs() >= EXPOSURE_MEMO_TTL_S {
                self.warm_exposure(hostname);
            }
            return Some(exposure.effective(force_internal));
        }
        let cached = self.hosts.as_ref()?.cached_exposure(hostname)?;
        self.exposure
            .write()
            .insert(hostname.to_string(), (cached, std::time::Instant::now()));
        Some(cached.effective(force_internal))
    }

    /// Kick a DETACHED exposure lookup for `hostname` (README §6.5). Runs on
    /// the blocking pool for the same reason the cert fetch does
    /// (README §6): the handshake path must not block a runtime worker
    /// on a network call. Bounded to one task per hostname while a lookup
    /// is in flight, so a Sys outage cannot spawn a task per handshake.
    fn warm_exposure(&self, hostname: &str) {
        let Some(hosts) = self.hosts.clone() else {
            return;
        };
        if tokio::runtime::Handle::try_current().is_err() {
            return; // no runtime (test / sync caller) - no detached lookup
        }
        if !self.warming.write().insert(hostname.to_string()) {
            return; // a lookup is already in flight for this hostname
        }
        let warming = self.warming.clone();
        let exposure = self.exposure.clone();
        let host = hostname.to_string();
        tokio::task::spawn_blocking(move || {
            let resolved = match tokio::runtime::Handle::try_current() {
                Ok(handle) => handle.block_on(hosts.resolve_exposure(&host)),
                Err(_) => None,
            };
            if let Some(exp) = resolved {
                exposure
                    .write()
                    .insert(host.clone(), (exp, std::time::Instant::now()));
            }
            warming.write().remove(&host);
        });
    }

    /// The exact-match cert to serve, honouring the exposure gate.
    ///
    /// A leaf that is present but ineligible for the declared exposure is
    /// logged once per handshake: an `access_denied` with no diagnostic
    /// hides a signer/server disagreement behind a silent TLS failure.
    fn exact_for(&self, hostname: &str, exposure: Option<Exposure>) -> Option<Arc<CertifiedKey>> {
        let guard = self.exact.read();
        let leaf = guard.get(hostname)?;
        match exposure {
            Some(e) => {
                let key = leaf.eligible_for(e);
                if key.is_none() {
                    tracing::warn!(
                        hostname,
                        declared_exposure = e.as_str(),
                        leaf_class = ?leaf.class,
                        "sentin8-tls: cached leaf ineligible for the declared exposure - refusing the handshake"
                    );
                }
                key
            }
            None => Some(Arc::clone(&leaf.key)),
        }
    }

    /// The wildcard cert to serve, honouring the exposure gate.
    fn wildcard_for(
        &self,
        hostname: &str,
        exposure: Option<Exposure>,
    ) -> Option<Arc<CertifiedKey>> {
        let parts: Vec<&str> = hostname.split('.').collect();
        if parts.len() < 2 {
            return None;
        }
        let parent = parts[1..].join(".");
        let guard = self.wildcard.read();
        let leaf = guard.get(&parent)?;
        match exposure {
            Some(e) => {
                let key = leaf.eligible_for(e);
                if key.is_none() {
                    tracing::warn!(
                        hostname,
                        declared_exposure = e.as_str(),
                        leaf_class = ?leaf.class,
                        "sentin8-tls: cached wildcard leaf ineligible for the declared exposure - refusing the handshake"
                    );
                }
                key
            }
            None => Some(Arc::clone(&leaf.key)),
        }
    }

    /// Check if a cert is already loaded for the hostname (exact or wildcard).
    pub fn has_cert(&self, hostname: &str) -> bool {
        if self.exact.read().contains_key(hostname) {
            return true;
        }
        let parts: Vec<&str> = hostname.split('.').collect();
        if parts.len() >= 2 {
            let parent = parts[1..].join(".");
            if self.wildcard.read().contains_key(&parent) {
                return true;
            }
        }
        false
    }
}

impl ResolvesServerCert for WildcardCertResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello) -> Option<Arc<CertifiedKey>> {
        let sni: &str = client_hello.server_name()?;

        // README §6.5: the hostname's declared exposure decides WHICH cached
        // leaf is eligible - a platform-CA leaf must not answer a hostname
        // the fleet declared `external` (an unmanaged browser does not trust
        // the platform root). Unknown exposure serves what is cached and
        // starts a detached lookup, so the next handshake enforces; nothing
        // is deleted on a flip (the other class's leaf stays on disk).
        let exposure = self.known_exposure(sni);
        if exposure.is_none() {
            self.warm_exposure(sni);
        }

        // 1. Exact match.
        if let Some(key) = self.exact_for(sni, exposure) {
            return Some(key);
        }

        // 1b. The persisted leaf cache is SHARED by every service in the
        // fleet (one directory per pq-mode/env), but each process loaded it
        // once at boot. So a certificate minted by ANOTHER service - the MTA
        // warming the tenant's mail host, or a sibling instance of this one -
        // was invisible here until a restart, and this process re-ran the
        // whole Acme fetch (and its 30 s backoff) for a leaf already on disk.
        // Re-read just this hostname's pair on a miss; the scan is two file
        // reads, far cheaper than a mint, and the boot scan's cap still bounds
        // memory because `add_cert` inserts into the same capped map.
        // Unknown exposure keeps the class-blind read (availability first:
        // the next handshake, after the warm task lands, enforces). A known
        // exposure reads only the class it allows.
        let adopted = match exposure {
            Some(e) => crate::cert_cache::read_leaf_for(sni, e),
            None => crate::cert_cache::read_leaf(sni),
        };
        if let Some((cert_pem, key_pem)) = adopted {
            if self.add_cert(sni, &cert_pem, &key_pem).is_ok() {
                tracing::info!(
                    hostname = %sni,
                    "sentin8-tls: adopted cert from the shared leaf cache"
                );
                if let Some(key) = self.exact_for(sni, exposure) {
                    return Some(key);
                }
            }
        }

        // 2. Wildcard match: strip the first label and check the parent domain.
        if let Some(key) = self.wildcard_for(sni, exposure) {
            return Some(key);
        }

        // 3. No match - install an on-demand fetch from Acme (tls README §6
        //    "the cert fetch is owned by a DETACHED task, not the
        //    handshake"). The first handshake for an unknown SNI returns
        //    `None` immediately (the client's retry loop covers the initial
        //    reset); the DETACHED fetch survives peer aborts so follow-up
        //    handshakes find the landed cert.
        //
        //    If a fetch is already in progress for this hostname, wait for
        //    it to complete instead of spawning a duplicate.
        //
        //    If a recent fetch failed (within the backoff window), return
        //    None immediately to avoid an infinite retry loop on every
        //    TLS handshake.
        let acme_endpoint = match self.resolve_acme_endpoint() {
            Some(ep) => ep,
            None => {
                tracing::warn!(
                    hostname = %sni,
                    "sentin8-tls: ACME not resolved via service discovery - skipping cert fetch"
                );
                return None;
            }
        };
        {
            // Negative cache: skip fetch if the hostname recently failed.
            let backoff = std::time::Duration::from_secs(FETCH_FAILURE_BACKOFF_S);
            if let Some(fail_time) = self.failed.read().get(sni).copied() {
                if fail_time.elapsed() < backoff {
                    tracing::trace!(
                        hostname = %sni,
                        "sentin8-tls: cert fetch on backoff (recent failure), skipping"
                    );
                    return None;
                }
            }

            // Check if a fetch is already in progress - if so, wait for it.
            let already_pending = self.pending.read().contains_key(sni);
            if already_pending {
                // Poll until the pending fetch completes (up to 15s).
                let hostname = sni.to_string();
                let exact = self.exact.clone();
                let pending = self.pending.clone();
                let failed = self.failed.clone();
                let deadline =
                    std::time::Instant::now() + std::time::Duration::from_secs(CERT_FETCH_WAIT_S);
                while std::time::Instant::now() < deadline {
                    if let Some(key) = exact.read().get(&hostname).and_then(|leaf| match exposure {
                        Some(e) => leaf.eligible_for(e),
                        None => Some(Arc::clone(&leaf.key)),
                    }) {
                        return Some(key);
                    }
                    // The owner of the pending entry already reported failure
                    // and re-armed the backoff - fail fast within the window
                    // instead of a 15 s silent wait (tls README §6).
                    if failed.read().contains_key(&hostname) {
                        return None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                // Timed out waiting - the owner may have failed mid-flight
                // WITHOUT removing its pending marker (aborted future); reach
                // the negative cache from here too, so the NEXT handshake
                // re-triggers a real fetch (post-backoff) instead of eating
                // another 15 s dead wait (tls README §6 "waiters never
                // starve the negative cache").
                pending.write().remove(&hostname);
                failed
                    .write()
                    .insert(hostname.clone(), std::time::Instant::now());
                tracing::warn!(hostname = %sni, "sentin8-tls: timed out waiting for in-progress cert fetch");
                return None;
            }

            // No fetch in progress - arm the fetch as a DETACHED task on the
            // BLOCKING pool (observed live 2026-11-01). It
            // must NOT run inline on the handshake task: when the peer
            // resets mid-handshake, the handshake future is dropped and an
            // inline fetch dies with it (Acme receives new-account then
            // silence, the pending marker leaks, and backoff plus
            // client-gave-up suppress re-issuance for minutes - tls README
            // §6 "the cert fetch is owned by a DETACHED task").
            //
            // It must ALSO not be `tokio::spawn`-ed. resolve()
            // runs inside the per-connection handshake task ON A RUNTIME
            // WORKER; a plain tokio::spawn lands the fetch in that SAME
            // worker's LIFO slot, which is worker-private (not stealable).
            // The FIRST-TOUCH HOLD below then parks the same worker in its
            // std::thread::sleep poll - the armed fetch is never polled
            // until the hold expires. Observed live: EVERY first-touch
            // mint took exactly CERT_FETCH_WAIT_S from spawn to the first
            // Acme request (the mint itself is ~100 ms), and five
            // concurrent DCR retries (ebank install in example e2e
            // globalSetup) parked five sentin8:auth workers for 45 s each
            // until the proxy's registry view lapsed ("no Active
            // instances") and POST /v1/app/setup 500ed. spawn_blocking
            // queues on the UNPROTECTED blocking-pool queue instead: any
            // blocking thread can take it, the fetch runs concurrently
            // with the hold, the mint lands inside the wait, and the
            // handshake completes with the cert.
            //
            // The result handling (parse, register, persist, negative-cache
            // arming, pending clear) rides INSIDE the same blocking task:
            // spawning it separately as a tokio::spawn would put the
            // registry insert into the parking worker's LIFO slot and
            // re-starve the waiter for the full hold window.
            self.pending.write().insert(sni.to_string(), ());
            let hostname = sni.to_string();
            let acme_url = acme_endpoint.0.clone();
            let acme_sni = acme_endpoint.1.clone();
            let acme_addr = acme_endpoint.2;
            let exact = self.exact.clone();
            let pending = self.pending.clone();
            let failed = self.failed.clone();
            let hosts = self.hosts.clone();
            let fleet_domain = self.fleet_domain.clone();
            let service_identity = self.service_identity.clone();
            let backoff = std::time::Duration::from_secs(FETCH_FAILURE_BACKOFF_S);

            tracing::info!(hostname = %hostname, "sentin8-tls: fetching cert on-demand");
            let fetch_hostname = hostname.clone();
            tokio::task::spawn_blocking(move || {
                // The detached fetch inherits hard per-request deadlines from
                // `request_cert_from_acme` (3 s connect / 10 s total) - a
                // hung Acme cannot hold a worker thread.
                let fetched = tokio::runtime::Handle::current().block_on(async move {
                    // Fleet-ownership gate (README §5): the SNI
                    // is client-controlled, so an undeclared name must never
                    // cause an Acme order. Refused BEFORE any Acme round trip.
                    if !mint_allowed(hosts.as_ref(), &fleet_domain, &fetch_hostname).await {
                        return Err(MintFailure::NotOwned);
                    }
                    request_cert_from_acme(
                        &acme_url,
                        &acme_sni,
                        acme_addr,
                        &fetch_hostname,
                        &service_identity,
                    )
                    .await
                    .map_err(MintFailure::Acme)
                });
                match fetched {
                    Ok((cert_pem, key_pem)) => {
                        match parse_certified_key(
                            &hostname,
                            cert_pem.as_slice(),
                            key_pem.as_slice(),
                        ) {
                            Ok(ck) => {
                                let class = if crate::cert_cache::leaf_is_platform_signed(
                                    cert_pem.as_slice(),
                                ) {
                                    crate::cert_cache::LeafClass::Platform
                                } else {
                                    crate::cert_cache::LeafClass::Upstream
                                };
                                exact.write().insert(
                                    hostname.clone(),
                                    ServedLeaf {
                                        key: Arc::new(ck),
                                        class,
                                    },
                                );
                                failed.write().remove(&hostname);
                                // (README §6.5): persist the minted pair
                                // so the NEXT process boot pre-warms this
                                // hostname with zero mint round-trips.
                                // Best-effort by contract - an unwritable cache
                                // dir never fails the in-memory registration.
                                crate::cert_cache::persist_leaf_pair(
                                    &hostname, &cert_pem, &key_pem,
                                );
                                tracing::info!(hostname = %hostname, "sentin8-tls: cert registered on-demand");
                            }
                            Err(e) => {
                                tracing::warn!(hostname = %hostname, error = %e, "sentin8-tls: parse cert failed");
                                let mut failed = failed.write();
                                // The backoff is an eviction bound, not only a
                                // retry gate: prune entries older than the
                                // backoff before storing the new one - the SNI
                                // key space is client-controlled and must never
                                // accumulate unpruned for the process lifetime
                                // (tls README §5,).
                                let now = std::time::Instant::now();
                                failed.retain(|_, fail_time| {
                                    now.duration_since(*fail_time) < backoff
                                });
                                failed.insert(hostname.clone(), now);
                            }
                        }
                    }
                    Err(MintFailure::NotOwned) => {
                        // Ownership refusal is permanent and cheap to
                        // recompute - do NOT arm the negative cache (it is
                        // sized for ACME failures, not for arbitrary SNIs).
                        tracing::warn!(
                            hostname = %hostname,
                            "sentin8-tls: refusing on-demand mint - hostname is not a fleet hostname"
                        );
                    }
                    Err(MintFailure::Acme(e)) => {
                        tracing::warn!(hostname = %hostname, error = %e, "sentin8-tls: ACME cert request failed");
                        let mut failed = failed.write();
                        // Same eviction bound as the failure branch above
                        // (tls README §5,).
                        let now = std::time::Instant::now();
                        failed.retain(|_, fail_time| now.duration_since(*fail_time) < backoff);
                        failed.insert(hostname.clone(), now);
                    }
                }
                // Ownership ends here in EVERY branch - a detached task that
                // exits without clearing `pending` would latch the entry and
                // make every follow-up handshake eat the dead wait
                // (tls README §6 "waiters never starve the negative cache").
                pending.write().remove(&hostname);
            });

            // FIRST-TOUCH HOLD (tls README §6): the spawning handshake does
            // not reject - it waits for the fetch it just armed (same poll
            // loop as the already-pending branch). A no-retry client (the
            // OIDF suite's Java client, single-shot HTTP fetches) otherwise
            // receives access_denied for the ~100 ms the fetch takes and
            // reports a spurious failure - every conformance run after a
            // service restart tripped this. The wait shares the same
            // negative-cache exit as the pending branch (failure → None,
            // next handshake re-arms post-backoff).
            let hostname = sni.to_string();
            let exact = self.exact.clone();
            let failed = self.failed.clone();
            let deadline =
                std::time::Instant::now() + std::time::Duration::from_secs(CERT_FETCH_WAIT_S);
            while std::time::Instant::now() < deadline {
                if let Some(key) = exact.read().get(&hostname).and_then(|leaf| match exposure {
                    Some(e) => leaf.eligible_for(e),
                    None => Some(Arc::clone(&leaf.key)),
                }) {
                    return Some(key);
                }
                if failed.read().contains_key(&hostname) {
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            return None;
        }
    }
}

/// Why an on-demand mint did not produce a leaf.
enum MintFailure {
    /// The hostname is not a fleet hostname (an arbitrary SNI). Refused
    /// before any Acme round trip; the negative cache is NOT armed.
    NotOwned,
    /// The Acme order/validation itself failed (network, ACME error).
    Acme(String),
}

/// Whether an on-demand mint for `hostname` is allowed (README §5): the
/// name must be a fleet hostname. The zero-I/O
/// `is_builtin_local` / `is_fleet_hostname` predicate runs first; a name
/// inside the configured `fleet_domain` namespace passes immediately.
/// A hostname outside it (e.g. a custom org/app domain, or an arbitrary
/// external SNI) is eligible only when the Sys owner API resolves it
/// (`hosts`). No oracle ⇒ only the predicate; a foreign name is refused.
async fn mint_allowed(
    hosts: Option<&crate::context::HostContextResolver>,
    fleet_domain: &str,
    hostname: &str,
) -> bool {
    if sentin8_config::is_builtin_local(hostname)
        || sentin8_config::is_fleet_hostname(hostname, fleet_domain)
    {
        return true;
    }
    match hosts {
        Some(resolver) => resolver.resolve(hostname).await.is_some(),
        None => false,
    }
}

/// Parse a PEM cert + key into a rustls CertifiedKey.
fn parse_certified_key(
    hostname: &str,
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<CertifiedKey, String> {
    let mut cert_reader = std::io::BufReader::new(cert_pem);
    let cert_chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader)
            .filter_map(|r| r.ok())
            .collect();

    let mut key_reader = std::io::BufReader::new(key_pem);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("parse private key for {hostname}: {e}"))?
        .ok_or_else(|| format!("no private key for {hostname}"))?;

    let signing_key = rustls::crypto::CryptoProvider::get_default()
        .ok_or_else(|| format!("no crypto provider installed for {hostname}"))?
        .key_provider
        .load_private_key(key)
        .map_err(|e| format!("unsupported key type for {hostname}: {e}"))?;

    Ok(CertifiedKey::new(cert_chain, signing_key))
}

impl WildcardCertResolver {
    /// Resolve the ACME directory URL from service discovery.
    /// Returns `None` if ACME is not yet Active in the registry - fail fast
    /// rather than falling back to a static URL that may be stale.
    ///
    /// Returns `(directory_url, sni_host, socket_addr)` so the caller can
    /// build a reqwest client with `.resolve(&sni_host, socket_addr)` -
    /// this pins the IP while sending the correct SNI hostname, which is
    /// required because the ACME server's `WildcardCertResolver` can only
    /// find its bootstrap cert by SNI hostname, not by raw IP.
    fn resolve_acme_endpoint(&self) -> Option<(String, String, std::net::SocketAddr)> {
        // Discovery first: it carries the live IP:port, which is the only way to
        // pin the connection to a specific ACME instance.
        //
        // When discovery has no healthy `sentin8:acme` - a boot race, or a
        // registry that has not yet observed the instance - the CONFIGURED
        // `acme_url` is the fallback. It exists on this struct precisely for that
        // case, and ignoring it left a service unable to mint a cert whenever
        // discovery lagged, with the failure surfacing only as "ACME not resolved
        // via service discovery".
        let discovered = self
            .discovery
            .as_ref()
            .and_then(|d| d.resolve_instance("sentin8:acme"));
        let Some(inst) = discovered else {
            return self.acme_endpoint_from_config();
        };
        let socket_addr = std::net::SocketAddr::from((
            inst.local_ip
                .parse::<std::net::IpAddr>()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            inst.local_port,
        ));
        let sentin8_domain =
            std::env::var("SENTIN8_DOMAIN").unwrap_or_else(|_| "local.sentin8.dev".to_string());
        let sni_host = format!("acme.ops.sys.{sentin8_domain}");
        // ADDRESSING: a platform hostname URL NEVER carries a port - the
        // name implies 443 through the Proxy. The real backend port rides
        // the pinned SocketAddr (below) and reqwest applies it because the
        // URL has no explicit port (`explicit_port == false` => the
        // resolved address keeps its own port).
        let url = acme_directory_url(&sni_host);
        tracing::info!(url = %url, sni = %sni_host, ip = %inst.local_ip, port = inst.local_port, "sentin8-tls: resolved ACME endpoint from service discovery");
        Some((url, sni_host, socket_addr))
    }

    /// Build the ACME endpoint from the configured `acme_url` alone.
    ///
    /// Used when service discovery has no healthy ACME instance. The host is
    /// resolved to an IP so the pin still applies; the port comes from the URL.
    fn acme_endpoint_from_config(&self) -> Option<(String, String, std::net::SocketAddr)> {
        let url = self.acme_url.trim().trim_end_matches('/').to_string();
        if url.is_empty() {
            return None;
        }
        let parsed = reqwest::Url::parse(&url).ok()?;
        let configured_host = parsed.host_str()?.to_string();

        // The SNI must be ACME's DNS NAME, not an IP. The configured URL usually
        // carries the raw orchestrator IP (`https://192.168.x.y:8002/...`), and
        // the ACME server picks its bootstrap certificate by SNI hostname - an IP
        // SNI matches nothing and the handshake fails. Derive the name from
        // SENTIN8_DOMAIN, which is how every other ACME reference in the fleet
        // is built.
        let sentin8_domain =
            std::env::var("SENTIN8_DOMAIN").unwrap_or_else(|_| "local.sentin8.dev".to_string());
        let host_is_ip = configured_host.parse::<std::net::IpAddr>().is_ok();
        let host = if host_is_ip {
            format!("acme.ops.sys.{sentin8_domain}")
        } else {
            configured_host.clone()
        };

        // Port: an explicit one in the configured URL wins; a PORTLESS
        // configured URL means "ACMEC behind the Proxy on 443", so the
        // backend port comes from the captain-assigned var instead of
        // being guessed as 443.
        let port = match parsed.port() {
            Some(p) => p,
            None => std::env::var("SENTIN8_ACME_PORT")
                .ok()
                .and_then(|p| p.trim().parse().ok())
                .unwrap_or_else(sentin8_config::port_pool_low),
        };

        // Pin to the configured IP when it is one; otherwise resolve the name.
        let ip = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            ip
        } else if host_is_ip {
            configured_host.parse::<std::net::IpAddr>().ok()?
        } else {
            std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
                .ok()
                .and_then(|mut it| it.next())
                .map(|sa| sa.ip())?
        };

        // ADDRESSING: the emitted URL is ALWAYS portless. A platform
        // hostname URL never carries a port - the port lives on the pinned
        // SocketAddr, which reqwest applies because the URL has none.
        let path = if parsed.path().is_empty() {
            "/acme/directory"
        } else {
            parsed.path()
        };
        let url = format!("https://{host}{path}");

        let socket_addr = std::net::SocketAddr::new(ip, port);
        tracing::info!(
            url = %url,
            sni = %host,
            %ip,
            port,
            "sentin8-tls: resolved ACME endpoint from CONFIGURED url (discovery had no healthy instance)"
        );
        Some((url, host, socket_addr))
    }
}

/// Request a certificate from Acme for the given domain.
///
/// Full ACME (RFC 8555) client flow. Returns `(cert_pem, key_pem)`.
///
/// Parent path of the ACME directory URL, for the sibling endpoints.
///
/// The directory lives at `{base}/acme/directory`, and `new-account` /
/// `new-order` are siblings of `directory`, not children of it. Appending
/// `/../new-account` to the directory URL produces
/// `/acme/directory/../new-account`, which RFC 3986 clients may or may not
/// normalise before sending - and a server that routes on the literal path
/// answers 404. Deriving the parent explicitly removes the ambiguity.
fn acme_sibling_url(acme_directory_url: &str) -> &str {
    let trimmed = acme_directory_url.trim_end_matches('/');
    let Some((parent, _)) = trimmed.rsplit_once('/') else {
        return trimmed;
    };
    // A bare origin (`https://host`) splits at the scheme's own slash and would
    // yield `https:`. Anything with no path left after the authority degrades to
    // the input rather than to a broken URL.
    if parent.ends_with(":/") || parent.ends_with(':') {
        return trimmed;
    }
    parent
}

/// The ACME directory URL for a platform hostname.
///
/// ADDRESSING RULE (repo-wide, non-negotiable): a platform hostname URL
/// never carries a port. `https://{host}/acme/directory` means "port 443
/// through the Proxy", which routes by SNI. The backend port belongs to
/// the pinned `SocketAddr`, never to the URL.
fn acme_directory_url(sni_host: &str) -> String {
    format!("https://{sni_host}/acme/directory")
}

/// `acme_directory_url` - the directory URL with the SNI hostname
/// (e.g. `https://acme.ops.sys.local.sentin8.dev/acme/directory`).
/// `sni_host` - the SNI hostname for the ACME server (same as in the URL).
/// `socket_addr` - the pinned IP:port to connect to (overrides DNS).
/// `domain` - the domain to issue a cert for.
pub async fn request_cert_from_acme(
    acme_directory_url: &str,
    sni_host: &str,
    socket_addr: std::net::SocketAddr,
    domain: &str,
    service_identity: &str,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    tracing::info!(domain, "sentin8-tls: requesting certificate from Acme");

    // reqwest keys the override on the DOMAIN ONLY, and its own docs are
    // explicit: "Ports in the URL itself will always be used instead of the port
    // in the overridden addr." So the domain registered here must be the bare
    // hostname - never `host:port`, which would match nothing and send the
    // request to system DNS. Inside the fleet that DNS cannot resolve
    // `acme.ops.sys.{domain}`, and the failure surfaces as a bare
    // "error sending request" with no hint that the pin never applied.
    let pinned_domain = match sni_host.rsplit_once(':') {
        Some((host, _)) if !host.is_empty() => host,
        _ => sni_host,
    };
    let mut builder = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(3))
        .timeout(std::time::Duration::from_secs(10))
        .resolve(pinned_domain, socket_addr);
    // (design §3.1): issuance is a certificate-authenticated internal
    // protocol. The caller's identity is its `{dash}-tls` workload client
    // certificate - the same identity every other platform call uses. Acme
    // verifies it at the TLS layer and injects the
    // `X-Sentin8-Client-Cert-Subject` header the issuance gate reads.
    if !service_identity.is_empty() {
        let workload = format!(
            "{}-tls",
            sentin8_config::service_dash_form(service_identity)
        );
        let ca_path = sentin8_m2m::platform_ca_path();
        match sentin8_m2m::ensure_workload_certificate(
            &sentin8_config::Sentin8Config::from_env().sentin8_auth_issuer(),
            &workload,
            &ca_path,
        )
        .await
        {
            Ok(cert) => {
                let ca_pem =
                    std::fs::read(&cert.ca_cert_path).map_err(|e| format!("read CA cert: {e}"))?;
                let ca_obj = reqwest::Certificate::from_pem(&ca_pem)
                    .map_err(|e| format!("parse CA cert: {e}"))?;
                let mut identity_pem = cert.cert_pem.as_bytes().to_vec();
                identity_pem.extend_from_slice(cert.key_pem.as_bytes());
                let identity = reqwest::Identity::from_pem(&identity_pem)
                    .map_err(|e| format!("build issuance identity: {e}"))?;
                builder = builder.add_root_certificate(ca_obj).identity(identity);
            }
            Err(e) => {
                // Fail-closed: an issuance without the workload identity is
                // a 401 at Acme. Surface the mint failure rather than an
                // opaque handshake rejection.
                return Err(format!(
                    "issuance identity for '{workload}' unavailable: {e}"
                ));
            }
        }
    }
    let client = builder
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    // Helper: send a request and parse JSON, including the response body
    // text in the error message when the status is not success.
    async fn send_json(
        client: &reqwest::Client,
        method: reqwest::Method,
        url: &str,
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        let mut req = client
            .request(method, url)
            .header("Content-Type", "application/jose+json");
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.map_err(|e| {
            // reqwest's Display is a single opaque line; its Debug carries the
            // cause (`is_dns`, `is_connect`, `is_tls`, ...). Every earlier
            // diagnosis of an ACME fetch failure guessed wrong because Display
            // hid that, so log both plus the structured predicates.
            format!(
                "request to {url} failed: {e} | debug={e:?} | connect={} request={} body={} timeout={}",
                e.is_connect(),
                e.is_request(),
                e.is_body(),
                e.is_timeout(),
            )
        })?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| format!("read body from {url}: {e}"))?;
        if !status.is_success() {
            return Err(format!(
                "{url} returned {status}: {}",
                if text.len() > 200 {
                    &text[..200]
                } else {
                    &text
                }
            ));
        }
        serde_json::from_str(&text).map_err(|e| {
            format!("parse JSON from {url}: {e} (body: {})", {
                let t: String = text.chars().take(200).collect();
                t
            })
        })
    }

    // 1. New order. The workload certificate IS the account (design §3.1) -
    //    there is no account registration step.
    let order_url = format!("{}/new-order", acme_sibling_url(acme_directory_url));
    let order_resp = send_json(
        &client,
        reqwest::Method::POST,
        &order_url,
        Some(serde_json::json!({
            "identifiers": [{"type": "dns", "value": domain}],
        })),
    )
    .await?;

    let authz_url = order_resp
        .get("authorizations")
        .and_then(|a| a.as_array())
        .and_then(|a| a.first())
        .and_then(|a| a.as_str())
        .ok_or("new-order: missing authorizations")?;

    let finalize_url = order_resp
        .get("finalize")
        .and_then(|f| f.as_str())
        .ok_or("new-order: missing finalize URL")?;

    // 3. Get authorization + challenge
    let authz_resp = send_json(&client, reqwest::Method::GET, authz_url, None).await?;

    let challenge_url = authz_resp
        .get("challenges")
        .and_then(|c| c.as_array())
        .and_then(|c| c.first())
        .and_then(|c| c.get("url"))
        .and_then(|u| u.as_str())
        .ok_or("authz: missing challenge URL")?;

    // 4. Notify challenge ready (Acme short-circuits local domains to valid)
    send_json(
        &client,
        reqwest::Method::POST,
        challenge_url,
        Some(serde_json::json!({})),
    )
    .await?;

    // 5. Finalize with a placeholder CSR.
    // Acme decodes the CSR with URL_SAFE_NO_PAD, so we must encode
    // with the same alphabet. The CSR content is a placeholder -
    // acme generates its own key via rcgen and ignores the CSR DER.
    let csr_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!(
        "-----BEGIN CERTIFICATE REQUEST-----\n{domain}\n-----END CERTIFICATE REQUEST-----"
    ));
    let finalize_resp = send_json(
        &client,
        reqwest::Method::POST,
        finalize_url,
        Some(serde_json::json!({"csr": csr_b64})),
    )
    .await?;

    let cert_url = finalize_resp
        .get("certificate")
        .and_then(|c| c.as_str())
        .ok_or("finalize: missing certificate URL")?;

    // 6. Download the certificate. Acme's `GET /acme/cert/{id}` returns a
    //    combined PEM (cert chain followed by the private key) for locally-
    //    signed domains - see `acme::acme::get_cert`. Split it into
    //    separate cert and key buffers.
    let download = client
        .get(cert_url)
        .send()
        .await
        .map_err(|e| format!("cert download failed: {e}"))?;
    let status = download.status();
    let combined = download
        .text()
        .await
        .map_err(|e| format!("cert body parse failed: {e}"))?;
    let (cert_pem, key_pem) = parse_cert_download(cert_url, status, &combined)?;
    tracing::info!(domain, "sentin8-tls: certificate obtained from Acme");
    Ok((cert_pem, key_pem))
}

/// Turn one certificate-download answer into `(cert_pem, key_pem)`.
///
/// The status MUST be checked before the body is parsed: a refused download
/// (403 "belongs to another workload", 404 unknown certificate) answers a JSON
/// problem document, not a PEM. Parsing it reported "combined PEM: no private
/// key block found", which hid the real refusal and sent the on-demand
/// resolver round the retry loop again (live incident 2026-12-28: an upstream
/// leaf whose metadata omitted the workload was refused on every download and
/// the host burned its issuance budget).
fn parse_cert_download(
    cert_url: &str,
    status: reqwest::StatusCode,
    body: &str,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    if !status.is_success() {
        let detail: String = body.chars().take(200).collect();
        return Err(format!(
            "cert download from {cert_url} failed: {status}: {detail}"
        ));
    }
    split_combined_pem(body)
}

/// Split a combined PEM (cert chain + private key) returned by Acme's
/// certificate-download endpoint into separate `(cert_pem, key_pem)` buffers.
///
/// We locate the first private-key block and split there: everything before
/// it is the certificate chain, from there on is the key. The original bytes
/// are preserved (no DER re-encoding).
fn split_combined_pem(combined: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    const KEY_MARKERS: [&str; 3] = [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
    ];
    let key_start = KEY_MARKERS
        .iter()
        .find_map(|m| combined.find(m))
        .ok_or_else(|| "combined PEM: no private key block found".to_string())?;
    let cert_pem = combined[..key_start].bytes().collect::<Vec<u8>>();
    let key_pem = combined[key_start..].bytes().collect::<Vec<u8>>();
    Ok((cert_pem, key_pem))
}

#[cfg(test)]
mod cert_download_tests {
    use super::parse_cert_download;

    const COMBINED: &str = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nREVG\n-----END PRIVATE KEY-----\n";

    #[test]
    fn combined_pem_splits_into_chain_and_key() {
        let (cert, key) =
            parse_cert_download("https://acme/cert/1", reqwest::StatusCode::OK, COMBINED)
                .expect("combined PEM splits");
        assert!(String::from_utf8_lossy(&cert).contains("BEGIN CERTIFICATE"));
        assert!(String::from_utf8_lossy(&key).contains("BEGIN PRIVATE KEY"));
    }

    /// A refused download is a non-2xx with a JSON problem body. It must be
    /// reported as the HTTP refusal it is - never as "no private key block
    /// found" (which hid the refusal and drove the retry loop).
    #[test]
    fn refused_download_reports_the_http_status_not_a_pem_error() {
        let body = r#"{"detail":"this resource belongs to another workload"}"#;
        let err = parse_cert_download("https://acme/cert/1", reqwest::StatusCode::FORBIDDEN, body)
            .expect_err("403 must be an error");
        assert!(
            err.contains("403"),
            "the refusal must name the HTTP status: {err}"
        );
        assert!(
            err.contains("belongs to another workload"),
            "the refusal must carry the problem detail: {err}"
        );
        assert!(
            !err.contains("no private key block"),
            "a refused download must never be reported as a malformed PEM: {err}"
        );
    }

    #[test]
    fn not_found_download_reports_404() {
        let err = parse_cert_download("https://acme/cert/9", reqwest::StatusCode::NOT_FOUND, "{}")
            .expect_err("404 must be an error");
        assert!(err.contains("404"), "status reported: {err}");
    }
}

#[cfg(test)]
mod acme_url_tests {
    use super::acme_sibling_url;

    #[test]
    fn sibling_is_the_parent_path() {
        // A server routing on the literal path would 404 the `/../` form.
        assert_eq!(
            acme_sibling_url("https://acme.ops.sys.example.dev:8002/acme/directory"),
            "https://acme.ops.sys.example.dev:8002/acme"
        );
    }

    #[test]
    fn trailing_slash_is_ignored() {
        assert_eq!(
            acme_sibling_url("https://acme.example.dev/acme/directory/"),
            "https://acme.example.dev/acme"
        );
    }

    #[test]
    fn a_bare_origin_degrades_to_itself() {
        // Defensive: an unexpected shape must not produce an empty URL.
        assert_eq!(
            acme_sibling_url("https://acme.example.dev"),
            "https://acme.example.dev"
        );
    }
}

#[cfg(test)]
mod addressing_rule_tests {
    use super::acme_directory_url;

    /// ADDRESSING RULE: a platform hostname URL never carries a port.
    ///
    /// Regression for the live failure where every service built
    /// `https://acme.ops.sys.{domain}:8002/acme/directory` and reported
    /// "cannot reach acme". The port belongs to the pinned SocketAddr.
    #[test]
    fn acme_directory_url_is_portless() {
        assert_eq!(
            acme_directory_url("acme.ops.sys.local.sentin8.dev"),
            "https://acme.ops.sys.local.sentin8.dev/acme/directory"
        );
    }

    #[test]
    fn acme_directory_url_never_contains_a_port() {
        let url = acme_directory_url("acme.ops.sys.oidf.sentin8.dev");
        let after_scheme = url.trim_start_matches("https://");
        let authority = after_scheme.split('/').next().unwrap_or_default();
        assert!(
            !authority.contains(':'),
            "authority must have no port separator: {authority}"
        );
    }
}

#[cfg(test)]
mod resolve_key_tests {
    /// The domain handed to reqwest's `.resolve()` must be the bare hostname.
    ///
    /// reqwest 0.12 documents: "Ports in the URL itself will always be used
    /// instead of the port in the overridden addr." Registering `host:port`
    /// therefore matches nothing and the override silently never applies - the
    /// request goes to system DNS, which cannot resolve a fleet service name.
    fn pinned_domain(sni_host: &str) -> &str {
        match sni_host.rsplit_once(':') {
            Some((host, _)) if !host.is_empty() => host,
            _ => sni_host,
        }
    }

    #[test]
    fn a_host_port_sni_yields_the_bare_host() {
        assert_eq!(
            pinned_domain("acme.ops.sys.example.dev:8002"),
            "acme.ops.sys.example.dev"
        );
    }

    #[test]
    fn a_bare_host_is_unchanged() {
        assert_eq!(
            pinned_domain("acme.ops.sys.example.dev"),
            "acme.ops.sys.example.dev"
        );
    }

    #[test]
    fn a_scheme_only_string_does_not_become_empty() {
        // Defensive: an odd input must never produce an empty domain, which
        // would register an override for "" and match every request.
        assert_eq!(pinned_domain(":8002"), ":8002");
    }
}

#[cfg(test)]
mod mint_gate_tests {
    use super::mint_allowed;

    /// README §5: the SNI is client-controlled, so an on-demand
    /// mint must be refused for a hostname the fleet does not own. With no
    /// Sys oracle (standalone/test resolver) only the zero-I/O predicate
    /// gates: the configured fleet root and the built-in local forms pass.
    #[tokio::test]
    async fn fleet_root_is_minted() {
        assert!(mint_allowed(None, "local.sentin8.dev", "auth.ops.sys.local.sentin8.dev").await);
        assert!(mint_allowed(None, "oidf.sentin8.dev", "bff.demo.oidf.sentin8.dev").await);
        assert!(mint_allowed(None, "local.sentin8.dev", "api.local").await);
        assert!(mint_allowed(None, "local.sentin8.dev", "localhost").await);
    }

    /// The live incident: an arbitrary external SNI must never cause an
    /// Acme order.
    #[tokio::test]
    async fn foreign_hostname_is_refused() {
        assert!(!mint_allowed(None, "local.sentin8.dev", "ramamo.com").await);
        assert!(!mint_allowed(None, "local.sentin8.dev", "www.ramamo.com").await);
        assert!(!mint_allowed(None, "oidf.sentin8.dev", "www.ramamo.com").await);
        // A stale campaign root is foreign when the fleet moved on.
        assert!(!mint_allowed(None, "local.sentin8.dev", "auth.ops.sys.oidf.sentin8.dev").await);
    }

    /// A resolver built by the builder carries the service's configured
    /// domain; the default constructor falls back to the platform default.
    #[test]
    fn resolver_carries_its_fleet_domain() {
        let default = super::WildcardCertResolver::empty(String::new(), None);
        assert_eq!(default.fleet_domain, sentin8_config::DEFAULT_SENTIN8_DOMAIN);
        let custom = super::WildcardCertResolver::empty(String::new(), None)
            .with_fleet_domain("oidf.sentin8.dev");
        assert_eq!(custom.fleet_domain, "oidf.sentin8.dev");
    }
}

#[cfg(test)]
mod exposure_gate_tests {
    //! README §6.5: a cached platform-CA leaf must not answer a hostname the
    //! fleet declared `external`. The class is stored with each leaf, so the
    //! serve path can refuse the ineligible one without deleting anything.

    use super::{ServedLeaf, WildcardCertResolver};
    use crate::cert_cache::LeafClass;
    use sentin8_tls_contracts::Exposure;

    #[test]
    fn platform_leaf_is_ineligible_for_external_and_eligible_for_internal() {
        let leaf = ServedLeaf {
            key: dummy_key(),
            class: LeafClass::Platform,
        };
        assert!(leaf.eligible_for(Exposure::Internal).is_some());
        assert!(leaf.eligible_for(Exposure::External).is_none());
    }

    #[test]
    fn upstream_leaf_serves_every_exposure() {
        let leaf = ServedLeaf {
            key: dummy_key(),
            class: LeafClass::Upstream,
        };
        assert!(leaf.eligible_for(Exposure::External).is_some());
        assert!(leaf.eligible_for(Exposure::Internal).is_some());
    }

    /// A dummy CertifiedKey backed by a throwaway rcgen pair.
    fn dummy_key() -> std::sync::Arc<rustls::sign::CertifiedKey> {
        crate::crypto::install_platform_provider();
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["gate.example".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let ck = super::parse_certified_key(
            "gate.example",
            cert.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
        )
        .expect("parse throwaway key");
        std::sync::Arc::new(ck)
    }

    /// The exact_for gate is a pure function of (leaf class, exposure).
    #[test]
    fn exact_for_refuses_platform_leaf_under_external_exposure() {
        crate::crypto::install_platform_provider();
        let r = WildcardCertResolver::empty(String::new(), None);
        r.exact.write().insert(
            "app.demo.example".to_string(),
            ServedLeaf {
                key: dummy_key(),
                class: LeafClass::Platform,
            },
        );
        assert!(r
            .exact_for("app.demo.example", Some(Exposure::External))
            .is_none());
        assert!(r
            .exact_for("app.demo.example", Some(Exposure::Internal))
            .is_some());
        // Unknown exposure keeps the cached leaf (availability first).
        assert!(r.exact_for("app.demo.example", None).is_some());
    }

    /// The wildcard gate behaves identically.
    #[test]
    fn wildcard_for_refuses_platform_leaf_under_external_exposure() {
        crate::crypto::install_platform_provider();
        let r = WildcardCertResolver::empty(String::new(), None);
        r.wildcard.write().insert(
            "demo.example".to_string(),
            ServedLeaf {
                key: dummy_key(),
                class: LeafClass::Platform,
            },
        );
        assert!(r
            .wildcard_for("app.demo.example", Some(Exposure::External))
            .is_none());
        assert!(r
            .wildcard_for("app.demo.example", Some(Exposure::Internal))
            .is_some());
    }

    /// A platform-CA leaf never replaces an already-loaded upstream leaf:
    /// the upstream one is valid under either declaration.
    #[test]
    fn platform_leaf_does_not_displace_an_upstream_leaf() {
        crate::crypto::install_platform_provider();
        let r = WildcardCertResolver::empty(String::new(), None);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["up.example".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let leaf_pem = cert.pem();
        let key_pem = key.serialize_pem();
        // Register an upstream-class leaf first (issuer block has no marker).
        let upstream = format!(
            "{leaf_pem}-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD.encode(b"..CN=YE1..")
            }
        );
        r.add_cert("up.example", upstream.as_bytes(), key_pem.as_bytes())
            .unwrap();
        assert_eq!(
            r.exact.read().get("up.example").unwrap().class,
            LeafClass::Upstream
        );
        // Now a platform-CA leaf for the same host (fake marker) must not win.
        let platform = format!(
            "{leaf_pem}-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD.encode(b"..OU=Sentin8:ACME..")
            }
        );
        // The upstream leaf is already there and platform must not displace it.
        r.add_cert("up.example", platform.as_bytes(), key_pem.as_bytes())
            .unwrap();
        assert_eq!(
            r.exact.read().get("up.example").unwrap().class,
            LeafClass::Upstream,
            "a platform leaf must never displace an already-loaded upstream leaf"
        );
    }

    /// README §6.5: the exposure memo keeps the answer across the
    /// host-context TTL - a stale entry still serves its class (so the gate
    /// stays enforced for a low-traffic hostname) and schedules a refresh
    /// instead of going blind. Without the memo `known_exposure` returned
    /// `None` on every handshake > 30 s apart and the platform leaf won.
    #[test]
    fn exposure_memo_serves_its_answer_past_the_ttl() {
        let _g = crate::TEST_ENV_LOCK.lock().unwrap();
        std::env::remove_var("SENTIN8_ACME_FORCE_INTERNAL");
        let r = WildcardCertResolver::empty(String::new(), None).with_hosts(
            crate::context::HostContextResolver::new(
                crate::cache::MappingCache::new(),
                "sentin8:test",
            ),
        );
        // Seed the memo as a resolved external answer stamped 60 s ago.
        r.exposure.write().insert(
            "auth.demo.example".to_string(),
            (
                Exposure::External,
                std::time::Instant::now() - std::time::Duration::from_secs(60),
            ),
        );
        let known = r.known_exposure("auth.demo.example");
        assert_eq!(
            known,
            Some(Exposure::External),
            "a stale memo entry must keep the gate enforced"
        );
        // A platform leaf for that host is still refused.
        assert!(r
            .exact
            .write()
            .insert(
                "auth.demo.example".to_string(),
                ServedLeaf {
                    key: dummy_key(),
                    class: LeafClass::Platform,
                },
            )
            .is_none());
        assert!(r.exact_for("auth.demo.example", known).is_none());
    }

    /// Force-internal pins every name to the platform CA, and the resolver
    /// serves under that same effective exposure: the platform leaf ACME
    /// just minted stays eligible instead of being refused by a declared
    /// `external` that can no longer be satisfied (the signer and the
    /// server would otherwise disagree and every handshake would fail).
    #[test]
    fn force_internal_keeps_the_platform_leaf_eligible() {
        let _g = crate::TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var("SENTIN8_ACME_FORCE_INTERNAL", "true");
        let r = WildcardCertResolver::empty(String::new(), None).with_hosts(
            crate::context::HostContextResolver::new(
                crate::cache::MappingCache::new(),
                "sentin8:test",
            ),
        );
        r.exposure.write().insert(
            "app.demo.example".to_string(),
            (Exposure::External, std::time::Instant::now()),
        );
        r.exact.write().insert(
            "app.demo.example".to_string(),
            ServedLeaf {
                key: dummy_key(),
                class: LeafClass::Platform,
            },
        );
        let known = r.known_exposure("app.demo.example");
        assert_eq!(
            known,
            Some(Exposure::Internal),
            "force-internal collapses the declared external"
        );
        assert!(
            r.exact_for("app.demo.example", known).is_some(),
            "the platform leaf ACME minted must serve the host it was minted for"
        );
        std::env::remove_var("SENTIN8_ACME_FORCE_INTERNAL");
    }
}
