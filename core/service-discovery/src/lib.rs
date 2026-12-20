// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SDK
// SPDX-License-Identifier: Apache-2.0

//! Sentin8 Service Discovery - resolve service backends from the Captain
//! Valkey registry with automatic reconnection and load-aware selection.
//!
//! ## Architecture
//!
//! The discovery client subscribes to the `captain:changed` Valkey pub/sub
//! channel. On every notification (or on a 30s safety poll), it scans all
//! `captain:svc:*` hashes and builds an in-memory map of
//! `service_type → Vec<ServiceInstance>`. Only `Active` instances with
//! a fresh health check (within 30s) are included.
//!
//! ## Instance selection
//!
//! `resolve(service_type)` returns the best instance:
//!   1. Prefer instances on the same machine (`local_ip` matches
//!      `SENTIN8_CAPTAIN_LOCAL_IP`). Loopback is faster than cross-subnet.
//!   2. Among same-machine instances (or if none on this machine, among
//!      all instances), pick the one with the lowest load score:
//!      `load = cpu_avg_1m * 0.5 + memory_avg_1m * 0.3 + latency_avg_1m_ms * 0.2`.
//!      This balances CPU, memory, and latency.
//!
//! ## Automatic reconnection
//!
//! When an instance's port changes (e.g. after a rolling upgrade), the
//! discovery client picks it up on the next Valkey notification. The
//! caller gets the new URL - no restart needed.
//!
//! ## Refresh failure semantics
//!
//! A registry scan that FAILS (Valkey connection error, KEYS/HGETALL
//! error) must never degrade the discovery view: `refresh` KEEPS the
//! previous map and logs the error. Replacing the map with an empty
//! one on a transient Valkey blip would make every service vanish
//! fleet-wide (callers see "ACME not resolved"-style outages) until
//! the next successful scan - observed live when a Valkey error during
//! an ACME self-heal window wiped auth's discovery map and stranded
//! on-demand TLS cert fetches. An intentionally empty registry is
//! indistinguishable from a failed scan at the KEYS layer, so the
//! empty result is treated as suspect too: an empty scan result is
//! REJECTED when the previous map is non-empty (the platform never
//! runs with zero registered services), and accepted only when the
//! previous map was already empty.
//!
//! ## Usage
//!
//! ```text
//! use sentin8_service_discovery::ServiceDiscovery;
//!
//! let discovery = ServiceDiscovery::spawn("valkey://localhost:6379/1".into(), "127.0.0.1".into());
//!
//! // Resolve a service backend URL
//! if let Some(url) = discovery.resolve("auth") {
//!     let resp = reqwest::get(format!("{url}/v1/health")).await?;
//! }
//! ```

#![deny(missing_docs)]

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde::Deserialize;

/// The Valkey pub/sub channel for service registry changes.
const SENTIN8_CAPTAIN_CHANGED_CHANNEL: &str = "captain:changed";
/// Glob matching one hash per service type: `captain:svc:{service_type}`.
const SENTIN8_CAPTAIN_SVC_GLOB: &str = "captain:svc:*";
/// Hash-key prefix for one service type's registry hash ('s
/// targeted refresh builds `{prefix}{service_type}` from the notification
/// payload).
const SENTIN8_CAPTAIN_SVC_PREFIX: &str = "captain:svc:";
/// A service instance is considered live if its `last_health_check` is
/// within this many seconds of `now`.
const HEALTH_FRESHNESS_S: i64 = 30;
/// Safety poll interval (catches missed pub/sub notifications).
///
/// MUST stay below `HEALTH_FRESHNESS_S`: the poll is the only guaranteed
/// full refresh in an idle fleet (no `captain:changed` notifications),
/// and `is_healthy()` rejects entries whose in-memory
/// `last_health_check` is older than the freshness window. A poll at or
/// above the window makes every entry expire between refreshes -
/// resolution then fails fleet-wide for up to a full poll period
/// (live failure: tenant-host cert fetches stranded with "ACME not
/// resolved via service discovery" while the registry row was fresh).
const SAFETY_POLL_S: u64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshAction {
    None,
    Targeted,
    Full,
}

fn refresh_action(changed: Option<&str>, refresh_due: bool) -> RefreshAction {
    match (changed, refresh_due) {
        (Some(_), true) => RefreshAction::Full,
        (Some("alert"), false) => RefreshAction::Full,
        (Some(_), false) => RefreshAction::Targeted,
        (None, true) => RefreshAction::Full,
        (None, false) => RefreshAction::None,
    }
}

/// One service instance as stored in Valkey.
#[derive(Debug, Clone, Deserialize)]
pub struct ServiceInstance {
    /// Registry key (`{ip}:{port}`).
    pub key: String,
    /// The service type this instance serves (e.g. `auth`).
    pub service_type: String,
    /// The machine IP the instance listens on.
    pub local_ip: String,
    /// The bound TLS port.
    pub local_port: u16,
    /// Process id of the instance.
    pub pid: u32,
    /// Captain start-order priority tier.
    pub start_priority: i16,
    /// 1-minute CPU average percentage.
    pub cpu_avg_1m: f32,
    /// 1-minute memory average percentage.
    pub memory_avg_1m: f32,
    /// 1-minute average response latency in milliseconds.
    pub latency_avg_1m_ms: f32,
    /// Unix timestamp of the last captain health probe (`None` = not yet probed).
    pub last_health_check: Option<i64>,
    /// Lifecycle status (only `Active` instances are resolvable).
    pub status: String,
    /// Restart count since registration.
    pub restarts: i32,
    /// Unix timestamp when the instance started.
    pub started_at: Option<i64>,
    /// Service version reported at registration.
    #[serde(default)]
    pub version: String,
    /// Cumulative error count reported by the instance.
    #[serde(default)]
    pub errors: i64,
    /// Cumulative warning count reported by the instance.
    #[serde(default)]
    pub warnings: i64,
}

impl ServiceInstance {
    /// Build the backend URL for this instance.
    ///
    /// Returns `https://` - all Sentin8 services terminate TLS directly.
    /// The Sentin8 Root CA (served by acme at `/v1/ca/root.crt`) must be
    /// installed in the OS trust store so `rustls-tls-native-roots` trusts it.
    pub fn url(&self) -> String {
        format!("https://{}:{}", self.local_ip, self.local_port)
    }

    /// Compute a load score - lower is better.
    /// Weighted: 50% CPU, 30% memory, 20% latency (normalized to 0-100).
    /// A local-machine bonus is applied at selection time, not here.
    pub fn load_score(&self) -> f32 {
        let cpu = self.cpu_avg_1m.min(100.0);
        let mem = self.memory_avg_1m.min(100.0);
        let lat = self.latency_avg_1m_ms.min(2000.0) / 20.0; // 2000ms → 100
        cpu * 0.5 + mem * 0.3 + lat * 0.2
    }

    /// Compute a selection score - lower is better. Applies a local
    /// bonus (score reduction) for instances on the same machine,
    /// but a very busy local instance can still lose to a less busy
    /// remote one.
    pub fn selection_score(&self, my_ip: &str) -> f32 {
        let base = self.load_score();
        if self.local_ip == my_ip {
            // Local instances get a 20-point bonus. This means a local
            // instance with load 80 wins over a remote with load 60
            // (80 - 20 = 60, tie), but loses to a remote with load 50.
            (base - 20.0).max(0.0)
        } else {
            base
        }
    }

    /// Is the health check fresh (within HEALTH_FRESHNESS_S seconds)?
    /// An Active instance with no health check yet is considered healthy
    /// (it just became Active and the monitor hasn't probed it yet).
    pub fn is_healthy(&self) -> bool {
        if self.status != "Active" {
            return false;
        }
        match self.last_health_check {
            Some(ts) => {
                let now = chrono::Utc::now().timestamp();
                now - ts < HEALTH_FRESHNESS_S
            }
            None => true, // Active but not yet probed - give it the benefit of the doubt
        }
    }
}

/// Shared service discovery handle. Clone cheaply (backed by `Arc`).
#[derive(Clone)]
pub struct ServiceDiscovery {
    inner: Arc<RwLock<HashMap<String, Vec<ServiceInstance>>>>,
    local_ip: String,
}

impl ServiceDiscovery {
    /// Spawn the discovery background task. Returns immediately.
    /// The task subscribes to Valkey pub/sub and maintains the in-memory
    /// map. `valkey_url` is the Captain Valkey URL, `local_ip` is this
    /// machine's IP (for same-machine preference). `workload` is the
    /// CALLING SERVICE's identity - the certificate it presents over
    /// the TLS plane (the CN maps to its enroll-provisioned ACL user;
    /// group DESIGN.md §3.1).
    pub fn spawn(valkey_url: String, local_ip: String, workload: String) -> Self {
        let inner = Arc::new(RwLock::new(HashMap::new()));
        let discovery = Self {
            inner: inner.clone(),
            local_ip: local_ip.clone(),
        };

        tokio::spawn(async move {
            // Certificate identity via Valkey GLIDE (group DESIGN.md §3.1):
            // one shared command client (scan + instance reads) and a
            // SEPARATE pubsub-enabled client for the change channel -
            // each heals independently in glide-core.
            let client = match sentin8_middleware::valkey_client(&valkey_url, &workload).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(error = ?e, "service-discovery: failed to create Valkey client");
                    return;
                }
            };

            // Seed: initial scan before subscribing.
            refresh(&client, &inner).await;
            tracing::info!("service-discovery: initial scan complete");

            // Pub/sub loop with safety poll.
            //
            // PUBSUB-HANG-1: the change-notification listener runs as a
            // DETACHED task that posts change payloads through a bounded
            // channel; the main loop selects on the channel + the safety
            // timer. A GLIDE pubsub call that never completes (observed
            // live: `subscribe()` on a pubsub-enabled RESP3 connection
            // awaits forever, freezing the whole refresh loop and letting
            // every entry age past the 30s freshness window - fleet-wide
            // "ACME not resolved via service discovery" strandings) can
            // only stall the accelerator, never the guaranteed refresh.
            let safety = Duration::from_secs(SAFETY_POLL_S);
            let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(64);
            {
                let valkey_url = valkey_url.clone();
                let workload = workload.clone();
                let safety_t = safety;
                tokio::spawn(async move {
                    loop {
                        let pubsub_client = match sentin8_middleware::valkey_client_pubsub(
                            &valkey_url,
                            &workload,
                        )
                        .await
                        {
                            Ok(c) => c,
                            Err(e) => {
                                tracing::warn!(error = %e, "service-discovery: failed to create pubsub client");
                                tokio::time::sleep(safety_t).await;
                                continue;
                            }
                        };

                        use glide::PubSubCommands as _;
                        if let Err(e) = pubsub_client
                            .subscribe(&[SENTIN8_CAPTAIN_CHANGED_CHANNEL])
                            .await
                        {
                            tracing::warn!(error = %e, "service-discovery: subscribe failed");
                            tokio::time::sleep(safety_t).await;
                            continue;
                        }

                        // Message loop - ONE subscription, many
                        // `captain:changed` notifications. The subscription
                        // is rebuilt only on a terminal stream end
                        // (connection closed, Valkey restart); a
                        // per-message client teardown churned a GLIDE
                        // connect + drop for every registry notification
                        // captain publishes.
                        loop {
                            match pubsub_client.get_pubsub_message().await {
                                Ok(msg) => {
                                    let changed = String::from_utf8_lossy(&msg.payload).to_string();
                                    if tx.send(changed).await.is_err() {
                                        return; // receiver dropped - shut down
                                    }
                                }
                                Err(_) => {
                                    // Pub/sub channel ended (Valkey restart,
                                    // idle eviction, network blip). Rebuild
                                    // the client + subscription.
                                    tracing::warn!(
                                        "service-discovery: pubsub stream ended - reconnecting"
                                    );
                                    tokio::time::sleep(Duration::from_millis(500)).await;
                                    break;
                                }
                            }
                        }
                    }
                });
            }

            // POLL-STARVE-1: the safety deadline is a TIME-BASED DUE
            // CHECK, not a select arm that resets on every message. A
            // select arm with `sleep(safety)` RESTARTS on each loop
            // entry, and `captain:changed` is chatty under load (the
            // monitor's health/version/api-calls upserts publish per
            // instance) - the message arm completed every few seconds,
            // the timer arm never fired, and only the message's NAMED
            // type refreshed while every OTHER type's last_health_check
            // aged past the 30s freshness window - services silently
            // vanished from resolution fleet-wide ("ACME not resolved
            // via service discovery" strandings; reproduced with a
            // 30s-resolution liveness probe). With the due check, a
            // message burst still coalesces into targeted refreshes,
            // and a full refresh is GUARANTEED every SAFETY_POLL_S
            // regardless of message cadence.
            let mut last_refresh = Instant::now();
            loop {
                let mut changed: Option<String> = None;
                // Drain-pending: coalesce a burst into one refresh.
                tokio::select! {
                    maybe_changed = rx.recv() => {
                        changed = match maybe_changed {
                            Some(c) => Some(c),
                            None => {
                                // Listener task died (receiver dropped) -
                                // sleep, then the due check forces a full
                                // refresh below.
                                tokio::time::sleep(Duration::from_millis(500)).await;
                                None
                            }
                        };
                    }
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
                let refresh_due = last_refresh.elapsed() >= safety;

                // A message payload names the service type that changed.
                // Timer-only wakeups perform no registry read until the
                // safety deadline; otherwise every idle service performs a
                // full scan twice per second.
                match (
                    refresh_action(changed.as_deref(), refresh_due),
                    changed.as_deref(),
                ) {
                    (RefreshAction::Targeted, Some(service_type)) => {
                        refresh_one(&client, &inner, service_type).await;
                    }
                    (RefreshAction::Full, _) => {
                        refresh(&client, &inner).await;
                        last_refresh = Instant::now();
                    }
                    (RefreshAction::None, _) | (RefreshAction::Targeted, None) => {}
                }
            }
        });
        discovery
    }

    /// Resolve the best instance for a service type.
    /// Returns the backend URL (`https://{ip}:{port}`) or `None` if no
    /// healthy (Active + fresh health check) instance is available.
    ///
    /// Selection: pick the instance with the lowest selection score.
    /// Same-machine instances get a 20-point bonus, but a very busy
    /// local instance loses to a less busy remote one.
    pub fn resolve(&self, service_type: &str) -> Option<String> {
        let map = self.inner.read().ok()?;
        let instances = map.get(service_type)?;
        let healthy: Vec<&ServiceInstance> = instances.iter().filter(|i| i.is_healthy()).collect();
        if healthy.is_empty() {
            return None;
        }
        let best = healthy.iter().min_by(|a, b| {
            a.selection_score(&self.local_ip)
                .partial_cmp(&b.selection_score(&self.local_ip))
                .unwrap_or(std::cmp::Ordering::Equal)
        })?;
        Some(best.url())
    }

    /// Resolve the best instance, returning the full `ServiceInstance`.
    pub fn resolve_instance(&self, service_type: &str) -> Option<ServiceInstance> {
        let map = self.inner.read().ok()?;
        let instances = map.get(service_type)?;
        let healthy: Vec<&ServiceInstance> = instances.iter().filter(|i| i.is_healthy()).collect();
        if healthy.is_empty() {
            return None;
        }
        let best = healthy.iter().min_by(|a, b| {
            a.selection_score(&self.local_ip)
                .partial_cmp(&b.selection_score(&self.local_ip))
                .unwrap_or(std::cmp::Ordering::Equal)
        })?;
        Some((*best).clone())
    }

    /// List all known instances for a service type (including unhealthy).
    pub fn list(&self, service_type: &str) -> Vec<ServiceInstance> {
        self.inner
            .read()
            .ok()
            .and_then(|m| m.get(service_type).cloned())
            .unwrap_or_default()
    }

    /// Get all service types known to the registry.
    pub fn service_types(&self) -> Vec<String> {
        self.inner
            .read()
            .ok()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }
}

/// Scan all `captain:svc:*` hashes from Valkey, parse the JSON blobs, and
/// update the in-memory map. Only `Active` instances with fresh health
/// checks are kept.
/// Total instances across a discovery map (the suspect-empty guard's
/// input).
fn total_instances(map: &HashMap<String, Vec<ServiceInstance>>) -> usize {
    map.values().map(|v| v.len()).sum()
}

/// The suspect-empty decision (refresh failure semantics): an empty
/// scan result is accepted ONLY when the previous view was already
/// empty - a non-empty view going empty means the scan failed or was
/// partitioned, and the previous map must be kept.
fn should_reject_empty_scan(scan_empty: bool, previous_empty: bool) -> bool {
    scan_empty && !previous_empty
}

async fn refresh(
    client: &glide::GlideClient,
    inner: &Arc<RwLock<HashMap<String, Vec<ServiceInstance>>>>,
) {
    use glide::AsyncCommands as _;
    let keys: Vec<String> = match client.keys(SENTIN8_CAPTAIN_SVC_GLOB).await {
        Ok(k) => k,
        Err(e) => {
            // Refresh-failure semantics: a failed scan KEEPS the
            // previous map. Wiping it on a transient Valkey error would
            // make every service vanish from discovery fleet-wide
            // (the live incident: auth's map wiped during an ACME
            // self-heal window stranded on-demand cert fetches).
            tracing::error!(error = ?e, "service-discovery: scan failed - keeping previous view");
            return;
        }
    };

    let mut new_map: HashMap<String, Vec<ServiceInstance>> = HashMap::new();

    for key in keys {
        let entries: Vec<(String, String)> = match client.hgetall(&key).await {
            Ok(e) => e,
            Err(err) => {
                // One unreadable hash must not wipe the whole view
                // either - skip the hash, keep scanning the rest.
                tracing::error!(key = %key, error = ?err, "service-discovery: hash read failed - skipping hash");
                continue;
            }
        };
        for (_field, json) in entries {
            if let Ok(inst) = serde_json::from_str::<ServiceInstance>(&json) {
                new_map
                    .entry(inst.service_type.clone())
                    .or_default()
                    .push(inst);
            }
        }
    }

    // An EMPTY scan result is suspect: the platform never runs with
    // zero registered services, and an empty KEYS result is
    // indistinguishable from a partitioned/expired scan. Reject it
    // when the previous map is non-empty; accept only when the map
    // was already empty (a genuinely fresh boot with nothing
    // registered yet).
    let was_empty = inner
        .read()
        .map(|m| total_instances(&m) == 0)
        .unwrap_or(true);
    let now_empty = total_instances(&new_map) == 0;
    if should_reject_empty_scan(now_empty, was_empty) {
        tracing::error!(
            "service-discovery: scan returned zero instances - keeping previous view (suspect)"
        );
        return;
    }

    // Sort each service type's instances by load score for quick access.
    for instances in new_map.values_mut() {
        instances.sort_by(|a, b| {
            a.load_score()
                .partial_cmp(&b.load_score())
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    }

    let mut map = inner.write().unwrap();
    let count: usize = new_map.values().map(|v| v.len()).sum();
    *map = new_map;
    tracing::debug!(total_instances = count, "service-discovery: refreshed");
}

/// Refresh ONE service type's instances from its registry hash - the
/// targeted path. `captain: changed` messages name the changed
/// service type in the payload, so a notification for a single type costs
/// one HGETALL (not a full KEYS + 63-HGETALL scan). Unknown types insert an
/// empty list (the type's hash vanished - every instance stopped), matching
/// the full scan's behavior for missing keys.
async fn refresh_one(
    client: &glide::GlideClient,
    inner: &Arc<RwLock<HashMap<String, Vec<ServiceInstance>>>>,
    service_type: &str,
) {
    use glide::AsyncCommands as _;
    let key = format!("{SENTIN8_CAPTAIN_SVC_PREFIX}{service_type}");
    let entries: Vec<(String, String)> = match client.hgetall(&key).await {
        Ok(e) => e,
        Err(err) => {
            // Same failure semantics as the full scan: a failed read
            // KEEPS the current view for this type - a transient
            // Valkey error must not unregister a live service type.
            tracing::error!(service_type = %service_type, error = ?err, "service-discovery: targeted refresh failed - keeping previous view");
            return;
        }
    };
    let mut fresh: Vec<ServiceInstance> = Vec::new();
    for (_field, json) in entries {
        if let Ok(inst) = serde_json::from_str::<ServiceInstance>(&json) {
            fresh.push(inst);
        }
    }
    fresh.sort_by(|a, b| {
        a.load_score()
            .partial_cmp(&b.load_score())
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut map = inner.write().unwrap();
    map.insert(service_type.to_string(), fresh);
}

// Pure-seam tests: load-score math, local-machine bonus, health
// freshness, URL building, and resolve() selection over a pre-seeded map.
// The Valkey-driven spawn loop is covered by the integration test suite
// against the platform Valkey.

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn inst(
        service_type: &str,
        ip: &str,
        port: u16,
        status: &str,
        cpu: f32,
        mem: f32,
        latency_ms: f32,
        health_check_age_s: Option<i64>,
    ) -> ServiceInstance {
        let now = chrono::Utc::now().timestamp();
        ServiceInstance {
            key: format!("{ip}:{port}"),
            service_type: service_type.into(),
            local_ip: ip.into(),
            local_port: port,
            pid: 1234,
            start_priority: 40,
            cpu_avg_1m: cpu,
            memory_avg_1m: mem,
            latency_avg_1m_ms: latency_ms,
            last_health_check: health_check_age_s.map(|age| now - age),
            status: status.into(),
            restarts: 0,
            started_at: Some(now),
            version: "0.1.0".into(),
            errors: 0,
            warnings: 0,
        }
    }

    fn discovery_with(instances: Vec<ServiceInstance>, local_ip: &str) -> ServiceDiscovery {
        let mut map: HashMap<String, Vec<ServiceInstance>> = HashMap::new();
        for i in instances {
            map.entry(i.service_type.clone()).or_default().push(i);
        }
        ServiceDiscovery {
            inner: Arc::new(RwLock::new(map)),
            local_ip: local_ip.into(),
        }
    }

    #[test]
    fn refresh_action_skips_timer_only_wakeup() {
        assert_eq!(refresh_action(None, false), RefreshAction::None);
        assert_eq!(refresh_action(None, true), RefreshAction::Full);
        assert_eq!(refresh_action(Some("auth"), false), RefreshAction::Targeted);
        assert_eq!(refresh_action(Some("auth"), true), RefreshAction::Full);
        assert_eq!(refresh_action(Some("alert"), false), RefreshAction::Full);
    }

    #[test]
    fn url_is_https_ip_port() {
        let i = inst("auth", "10.0.0.5", 3101, "Active", 0.0, 0.0, 0.0, Some(5));
        assert_eq!(i.url(), "https://10.0.0.5:3101");
    }

    #[test]
    fn empty_scan_rejected_when_view_nonempty() {
        // A populated view must NEVER go empty from one scan result -
        // that is the fleet-wide wipe signature.
        assert!(should_reject_empty_scan(true, false));
        // A populated view stays for a non-empty scan.
        assert!(!should_reject_empty_scan(false, false));
        // An already-empty view may legitimately stay empty (fresh boot
        // with nothing registered yet).
        assert!(!should_reject_empty_scan(true, true));
        assert!(!should_reject_empty_scan(false, true));
    }

    #[test]
    fn total_counts_across_types() {
        let a = inst("auth", "10.0.0.5", 3101, "Active", 0.0, 0.0, 0.0, Some(5));
        let b = inst("bus", "10.0.0.5", 3102, "Active", 0.0, 0.0, 0.0, Some(5));
        let mut map: HashMap<String, Vec<ServiceInstance>> = HashMap::new();
        map.entry(a.service_type.clone()).or_default().push(a);
        map.entry(b.service_type.clone()).or_default().push(b);
        assert_eq!(total_instances(&map), 2);
        map.clear();
        assert_eq!(total_instances(&map), 0);
    }

    #[test]
    fn load_score_weights_cpu_mem_latency() {
        // load = cpu*0.5 + mem*0.3 + (latency/20)*0.2
        let i = inst(
            "auth",
            "10.0.0.5",
            3101,
            "Active",
            40.0,
            20.0,
            500.0,
            Some(5),
        );
        let expected = 40.0 * 0.5 + 20.0 * 0.3 + (500.0 / 20.0) * 0.2;
        assert!((i.load_score() - expected).abs() < 1e-4);
    }

    #[test]
    fn load_score_is_clamped() {
        // CPU/mem clamp at 100, latency clamps at 2000ms (→100).
        let i = inst(
            "auth",
            "10.0.0.5",
            3101,
            "Active",
            500.0,
            900.0,
            9999.0,
            Some(5),
        );
        assert!((i.load_score() - 100.0).abs() < 1e-4);
    }

    #[test]
    fn local_instance_gets_20_point_bonus() {
        let i = inst("auth", "10.0.0.5", 3101, "Active", 80.0, 0.0, 0.0, Some(5));
        let base = i.load_score(); // 40
        assert!((i.selection_score("10.0.0.5") - (base - 20.0)).abs() < 1e-4);
        assert!((i.selection_score("10.9.9.9") - base).abs() < 1e-4);
    }

    #[test]
    fn very_busy_local_loses_to_idle_remote() {
        // Remote wins iff remote_load < local_load − 20 (strict min with the
        // local bonus). A fully-saturated local (cpu+mem+latency all clamped
        // → load 100, selection 80) loses to an idle remote (cpu only →
        // load 50). Pins the documented invariant: "a very busy local
        // instance loses to a less busy remote one".
        let local = inst(
            "auth",
            "10.0.0.5",
            3101,
            "Active",
            100.0,
            100.0,
            2000.0,
            Some(5),
        );
        let remote = inst("auth", "10.0.1.5", 3101, "Active", 50.0, 0.0, 0.0, Some(5));
        let expected = remote.url();
        let d = discovery_with(vec![local.clone(), remote.clone()], "10.0.0.5");
        assert_eq!(d.resolve("auth").unwrap(), expected);
    }

    #[test]
    fn local_bonus_breaks_score_tie() {
        // Equal load scores → the local instance wins (20-point bonus).
        let local = inst("auth", "10.0.0.5", 3101, "Active", 50.0, 0.0, 0.0, Some(5));
        let remote = inst("auth", "10.0.1.5", 3101, "Active", 50.0, 0.0, 0.0, Some(5));
        let expected = local.url();
        let d = discovery_with(vec![remote.clone(), local.clone()], "10.0.0.5");
        assert_eq!(d.resolve("auth").unwrap(), expected);
    }

    #[test]
    fn healthy_local_wins_over_remote() {
        let local = inst("auth", "10.0.0.5", 3101, "Active", 30.0, 0.0, 0.0, Some(5));
        let remote = inst("auth", "10.0.1.5", 3101, "Active", 30.0, 0.0, 0.0, Some(5));
        let d = discovery_with(vec![remote, local], "10.0.0.5");
        assert_eq!(d.resolve("auth").unwrap(), "https://10.0.0.5:3101");
    }

    #[test]
    fn non_active_instances_excluded() {
        let starting = inst("auth", "10.0.0.5", 3101, "Starting", 0.0, 0.0, 0.0, Some(1));
        let active = inst(
            "auth",
            "10.0.0.6",
            3102,
            "Active",
            90.0,
            90.0,
            1999.0,
            Some(5),
        );
        let expected = active.url();
        let d = discovery_with(vec![starting, active], "10.0.0.5");
        assert_eq!(d.resolve("auth").unwrap(), expected);
    }

    #[test]
    fn stale_health_check_excluded() {
        // 31s-old health check is beyond HEALTH_FRESHNESS_S (30).
        let stale = inst("auth", "10.0.0.5", 3101, "Active", 0.0, 0.0, 0.0, Some(31));
        let d = discovery_with(vec![stale], "10.0.0.5");
        assert!(d.resolve("auth").is_none());
    }

    #[test]
    fn active_without_health_check_is_healthy() {
        // Active but not yet probed - benefit of the doubt.
        let fresh = inst("auth", "10.0.0.5", 3101, "Active", 0.0, 0.0, 0.0, None);
        assert!(fresh.is_healthy());
    }

    #[test]
    fn unknown_service_returns_none() {
        let d = discovery_with(vec![], "10.0.0.5");
        assert!(d.resolve("nope").is_none());
        assert!(d.resolve_instance("nope").is_none());
        assert!(d.list("nope").is_empty());
        assert!(d.service_types().is_empty());
    }

    #[test]
    fn service_types_lists_known_services() {
        let d = discovery_with(
            vec![
                inst("auth", "10.0.0.5", 3101, "Active", 0.0, 0.0, 0.0, Some(1)),
                inst("bff", "10.0.0.6", 3102, "Active", 0.0, 0.0, 0.0, Some(1)),
            ],
            "10.0.0.5",
        );
        let mut types = d.service_types();
        types.sort();
        assert_eq!(types, vec!["auth".to_string(), "bff".to_string()]);
        assert_eq!(d.list("auth").len(), 1);
    }
}
