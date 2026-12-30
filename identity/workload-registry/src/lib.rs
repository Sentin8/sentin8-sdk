// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SDK
// SPDX-License-Identifier: Apache-2.0

//! # sentin8-workload-registry
//!
//! The token-free M2M **authorization record** (, auth DESIGN
//! §4.3f): the enroll-published registry map that replaces the M2M token's
//! `scope`/`vertical`/`service_type` claims on the platform plane.
//!
//! `sentin8-cli vertical enroll` - which already provisions
//! `auth.m2m_scope_grants` and the `captain:*` Valkey keys - additionally
//! publishes the `m2m:workloads` hash: workload CN →
//! `{vertical, service_type, scopes[], enabled}` (JSON per field). Every
//! service boot-loads the map into an in-process `OnceLock` cache and
//! refreshes it on a TTL - the platform's mandated pattern (owner data is
//! seeded on cold start / cache refresh, NEVER read on the request path).
//!
//! Authentication is the TLS client certificate (`sentin8-tls` CA-verifies
//! the `CN=m2m-{workload}` leaf and injects the identity headers); THIS
//! crate answers the authorization half: "what may this workload do".
//!
//! Revocation: enroll (or the admin surface) sets `enabled=false`; every
//! service observes it on its next TTL refresh and refuses the workload.
//! A cache file persisted under `{state_dir}/cache` covers a Valkey outage
//! at boot (fail-open for ENROLLED workloads from the last known map,
//! fail-closed for everything else).

#![deny(missing_docs)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;

/// The Valkey hash key holding the platform workload registry map.
pub const WORKLOADS_KEY: &str = "m2m:workloads";

/// The Valkey SET of declared workload names - the bootstrap-mint pinning
/// set : Acme's bootstrap-enrollment channel accepts client-cert
/// mints only for declared workloads (permissive on a miss so a Valkey
/// outage cannot wedge first births).
pub const DECLARED_KEY: &str = "m2m:declared";

/// Refresh interval for the boot-loaded map (the platform's TTL-cache
/// pattern; a revocation lands within this window).
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Client-side failure surface of the registry map.
#[derive(Debug, Error)]
pub enum RegistryError {
    /// Valkey could not be reached and no usable cache file exists.
    #[error("workload registry unreachable: {0}")]
    Unreachable(String),
    /// A map entry could not be decoded (corrupt publish - enroll owns
    /// the write; a corrupt entry is skipped at load).
    #[error("workload registry decode error: {0}")]
    Decode(String),
}

/// One workload's authorization record - the enroll-published form of
/// `auth.m2m_scope_grants`' row for the token-free plane.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkloadRecord {
    /// The vertical this workload belongs to (- Bus's event-ownership
    /// gate: a workload may not produce another vertical's events).
    pub vertical: String,
    /// The service_type the workload performs work FOR (- Sys's
    /// tenant-snapshot scoped discovery).
    pub service_type: String,
    /// The closed scope set this workload may exercise (Shield input).
    ///
    /// One workload name can be granted by several services: the platform
    /// `sentin8:cron` workload fires every service's
    /// `POST {internalPath}/schedules/run`, so each service that serves a
    /// schedule route grants it the scope that route checks. This is the
    /// UNION of their grants, materialized at publish time so consumers keep
    /// reading one flat set.
    pub scopes: Vec<String>,
    /// The revocation flag - `false` refuses every call within the TTL.
    pub enabled: bool,
    /// The scope set each contributing service declared, keyed by its
    /// `service_type`. One workload can be granted by several services, so
    /// the record has to remember who granted what: a replacing write left
    /// only the last-enrolled service's scope, and a sibling's re-enroll
    /// must update ITS OWN grant without dropping the others. `scopes` is
    /// always the union of these values.
    #[serde(default)]
    pub granted_by: std::collections::BTreeMap<String, Vec<String>>,
}

/// The boot-loaded registry map. Cheap to clone (wraps `Arc`).
///
/// # Examples
///
/// ```no_run
/// # async fn demo() -> Result<(), sentin8_workload_registry::RegistryError> {
/// let map = sentin8_workload_registry::WorkloadMap::boot_load("sentin8:bus").await?;
/// // Request-path reads are in-memory (no I/O on the hot path):
/// let scopes = map.scopes("db-audit").await;
/// assert!(scopes.is_empty() || !scopes.is_empty()); // shape demo
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct WorkloadMap {
    inner: Arc<RwLock<HashMap<String, WorkloadRecord>>>,
}

impl WorkloadMap {
    /// Boot-load the map from Valkey (falling back to the persisted cache
    /// file on an outage) and spawn the TTL refresh loop. Called ONCE per
    /// process at boot - the request path reads the in-memory snapshot.
    ///
    /// `workload` is the CALLING SERVICE's workload name: the Valkey
    /// plane authenticates by certificate (the CN maps to the ACL user
    /// of the same name - group DESIGN.md §3.1), so the map fetch presents
    /// the caller's own m2m pair. Every workload user holds READ rights on
    /// `m2m:workloads` - only the enroll-side `m2m-registry-writer`
    /// identity may write it.
    ///
    /// # Errors
    /// [`RegistryError::Unreachable`] when Valkey cannot be reached AND no
    /// cache file exists (nothing to serve - fail-closed: callers refuse
    /// workload traffic).
    pub async fn boot_load(workload: &str) -> Result<Self, RegistryError> {
        let map = Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        };
        let loaded = load_map(workload).await;
        let client = match loaded {
            Ok((client, entries)) => {
                *map.inner.write().await = entries.clone();
                persist_cache_file(&entries);
                Some(client)
            }
            Err(e) => {
                // Outage at boot: fall back to the persisted cache file.
                let cached = load_cache_file();
                match cached {
                    Some(entries) if !entries.is_empty() => {
                        tracing::warn!(
                            error = %e,
                            count = entries.len(),
                            "workload-registry: Valkey unreachable at boot - serving the persisted cache snapshot"
                        );
                        *map.inner.write().await = entries;
                    }
                    _ => return Err(RegistryError::Unreachable(e.to_string())),
                }
                None
            }
        };
        map.spawn_refresh(workload.to_string(), client);
        Ok(map)
    }

    /// The fail-open boot path for callers that must NOT abort when the
    /// map is unreachable (e.g. a service whose bearer path still serves
    /// users): an EMPTY snapshot with the TTL refresh loop attached -
    /// certificate-workload calls fail-closed (no map rows) until a
    /// refresh succeeds, and the refresh loop heals the map within the
    /// TTL. Prefer [`Self::boot_load`] and handle the error explicitly
    /// where a missing map should abort boot.
    pub fn boot_load_empty(workload: &str) -> Self {
        let map = Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        };
        map.spawn_refresh(workload.to_string(), None);
        map
    }

    /// Look up a workload's authorization record (request-path read -
    /// in-memory, no I/O).
    pub async fn get(&self, workload: &str) -> Option<WorkloadRecord> {
        self.inner.read().await.get(workload).cloned()
    }

    /// The scopes Shield evaluates for a workload (empty for unknown /
    /// disabled workloads - fail-closed: an unenrolled identity exercises
    /// nothing).
    pub async fn scopes(&self, workload: &str) -> Vec<String> {
        match self.get(workload).await {
            Some(rec) if rec.enabled => rec.scopes,
            _ => Vec::new(),
        }
    }

    /// The vertical claim source for Bus's event-ownership gate.
    /// `None` for unknown/disabled workloads (produce refuses them).
    pub async fn vertical(&self, workload: &str) -> Option<String> {
        match self.get(workload).await {
            Some(rec) if rec.enabled => Some(rec.vertical),
            _ => None,
        }
    }

    /// Spawn the TTL refresh loop (one background task per process). The
    /// workload identity is moved into the loop - the refresh presents the
    /// same certificate as the boot fetch.
    fn spawn_refresh(&self, workload: String, mut client: Option<glide::GlideClient>) {
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(REFRESH_INTERVAL).await;
                let loaded = match client.as_ref() {
                    Some(existing) => fetch_map(existing).await,
                    None => match load_map(&workload).await {
                        Ok((connected, entries)) => {
                            client = Some(connected);
                            Ok(entries)
                        }
                        Err(e) => Err(e),
                    },
                };
                client = retain_client_after_read(client, loaded.is_ok());
                match loaded {
                    Ok(entries) => {
                        persist_cache_file(&entries);
                        *inner.write().await = entries;
                    }
                    Err(e) => {
                        // Transient outage - keep serving the snapshot; the
                        // next tick reconnects and retries. NEVER fail-open
                        // to empty or rebuild the TLS client on every tick.
                        tracing::debug!(error = %e, "workload-registry refresh failed - keeping snapshot");
                    }
                }
            }
        });
    }
}

/// The map's WRITER workload name - the enroll/admin-side identity. Its
/// certificate (minted by `make infra-tls`, held by the operator's CLI) maps
/// to the sole ACL user with write rights on `m2m:workloads`/`m2m:declared`.
pub const WRITER_WORKLOAD: &str = "valkey-registry-writer";

fn retain_client_after_read<T>(client: Option<T>, read_succeeded: bool) -> Option<T> {
    if read_succeeded {
        client
    } else {
        None
    }
}

async fn load_map(
    workload: &str,
) -> Result<(glide::GlideClient, HashMap<String, WorkloadRecord>), RegistryError> {
    let url = sentin8_config::Sentin8Config::valkey_url_from_env();
    let client = sentin8_middleware::valkey_client(&url, workload)
        .await
        .map_err(|e| RegistryError::Unreachable(e.to_string()))?;
    let entries = fetch_map(&client).await?;
    Ok((client, entries))
}

/// Fetch the whole map from an existing Valkey client (one HGETALL on the
/// boot/refresh path - never per-request).
async fn fetch_map(
    client: &glide::GlideClient,
) -> Result<HashMap<String, WorkloadRecord>, RegistryError> {
    use glide::AsyncCommands as _;
    let raw: HashMap<String, String> = client
        .hgetall(WORKLOADS_KEY)
        .await
        .map_err(|e| RegistryError::Unreachable(e.to_string()))?;
    let mut out = HashMap::with_capacity(raw.len());
    for (workload, json) in raw {
        match serde_json::from_str::<WorkloadRecord>(&json) {
            Ok(rec) => {
                out.insert(workload, rec);
            }
            Err(e) => {
                // Corrupt field - skip it (fail-closed for that workload).
                tracing::warn!(error = %e, workload, "workload-registry: corrupt entry skipped");
            }
        }
    }
    Ok(out)
}

/// Persist the map snapshot under `{state_dir}/cache` - the boot-time
/// Valkey outage fallback. Best-effort: a write failure only removes the
/// outage fallback (the in-memory map still serves).
fn persist_cache_file(entries: &HashMap<String, WorkloadRecord>) {
    let dir = sentin8_config::cache_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = std::path::Path::new(&dir).join("workload-registry.json");
    if let Ok(json) = serde_json::to_string(entries) {
        if let Err(e) = std::fs::write(&path, json) {
            tracing::debug!(error = %e, path = %path.display(), "workload-registry cache write failed");
        }
    }
}

/// Load the persisted snapshot (boot-time Valkey outage fallback).
fn load_cache_file() -> Option<HashMap<String, WorkloadRecord>> {
    let path = std::path::Path::new(&sentin8_config::cache_dir()).join("workload-registry.json");
    let json = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&json).ok()
}

// ── Publish helpers (the enroll/CLI side - the map's owner) ──────────

/// The union of every contributing service's granted scopes, in a stable
/// order (the services are sorted by `service_type`, and each one's scopes
/// keep their declared order).
///
/// The record's `scopes` is always this union: consumers read one flat set
/// and never need to know which service granted a scope.
fn union_of_grants(grants: &std::collections::BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for scopes in grants.values() {
        for scope in scopes {
            if !out.contains(scope) {
                out.push(scope.clone());
            }
        }
    }
    out
}

/// Publish one SERVICE's map entries (the enroll path: delete the
/// service's stale fields first - entries whose `service_type` matches -
/// then publish the fresh set + declared set; idempotent, whole-state per
/// service). Keyed per SERVICE, not per vertical: a vertical owns many
/// services (platform = every service under `sentin8`), and a
/// vertical-keyed sweep would delete sibling services' entries on every
/// pass.
///
/// # Errors
/// [`RegistryError::Unreachable`] when Valkey cannot be reached - enroll
/// aborts loudly (the map is the authorization record; a silent skip
/// would leave services serving stale authorization).
pub async fn publish_service(
    valkey_url: &str,
    entries: &[(String, WorkloadRecord)],
) -> Result<(), RegistryError> {
    // The map's WRITER identity (group DESIGN.md §3.1): the enroll-side
    // `m2m-registry-writer` pair is the ONLY identity holding write rights
    // on `m2m:workloads`/`m2m:declared` - the token-free authorization
    // record is not writable by any service. The CLI loads the same
    // infra-admin material `make infra-tls` minted.
    let client = sentin8_middleware::valkey_client(valkey_url, WRITER_WORKLOAD)
        .await
        .map_err(|e| RegistryError::Unreachable(e.to_string()))?;
    use glide::AsyncCommands as _;

    // The SERVICE's stale fields must go (a workload re-enrolled away or
    // deleted must not linger) - but ONLY this service's: match on the
    // record's `service_type`, never on `vertical` (siblings share it).
    //
    // A record that several services contributed to (`granted_by` has more
    // than this service) is NOT stale: it is a shared workload such as the
    // platform Cron's `sentin8:cron`, and deleting it would drop every
    // sibling's granted scope. Only a record this service solely owns and no
    // longer declares is removed.
    let service_type = entries.first().map(|(_, r)| r.service_type.clone());
    if let Some(service_type) = &service_type {
        let declared: Vec<&str> = entries.iter().map(|(w, _)| w.as_str()).collect();
        let existing: HashMap<String, String> = client
            .hgetall(WORKLOADS_KEY)
            .await
            .map_err(|e| RegistryError::Unreachable(e.to_string()))?;
        for (workload, json) in existing {
            if declared.contains(&workload.as_str()) {
                continue;
            }
            if let Ok(rec) = serde_json::from_str::<WorkloadRecord>(&json) {
                let solely_owned = rec.granted_by.is_empty()
                    || (rec.granted_by.len() == 1
                        && rec.granted_by.keys().next().map(String::as_str) == Some(service_type));
                if &rec.service_type == service_type && solely_owned {
                    let _: Result<usize, _> = client.hdel(WORKLOADS_KEY, &workload).await;
                    let _: Result<usize, _> = client.srem(DECLARED_KEY, &workload).await;
                }
            }
        }
    }
    for (workload, rec) in entries {
        // One workload name can be granted by SEVERAL services: the platform
        // Cron workload `sentin8:cron` fires every service's
        // `POST {internalPath}/schedules/run`, so each service that serves
        // one grants it the scope its schedule route checks, and cron itself
        // grants it its own produce scope. The hash holds ONE record per
        // workload, so the scopes are the UNION of every publisher's - a
        // replacing write left only the last-enrolled service's scope, and
        // every earlier service's schedule fire answered
        // `403 forbidden by policy`.
        let mut rec = rec.clone();
        let mut owners: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        if let Some(existing_json) = client
            .hget::<_, _, Option<String>>(WORKLOADS_KEY, workload)
            .await
            .map_err(|e| RegistryError::Unreachable(e.to_string()))?
        {
            if let Ok(existing) = serde_json::from_str::<WorkloadRecord>(&existing_json) {
                owners = existing.granted_by.clone();
                // An older record carries no per-service map: its flat scopes
                // belong to the service that wrote it. Seeding the map with
                // that one entry keeps the merge from dropping them, and the
                // next publish carries the breakdown forward.
                if owners.is_empty() && !existing.scopes.is_empty() {
                    owners.insert(existing.service_type.clone(), existing.scopes.clone());
                }
                // A revoked workload stays revoked: an enroll must not
                // silently re-enable what an operator disabled.
                rec.enabled = rec.enabled && existing.enabled;
            }
        }
        // This service's declared set replaces its own previous grant; every
        // other service's grant is kept as it was.
        owners.insert(rec.service_type.clone(), rec.scopes.clone());
        rec.scopes = union_of_grants(&owners);
        rec.granted_by = owners;

        let json = serde_json::to_string(&rec).map_err(|e| RegistryError::Decode(e.to_string()))?;
        let _: Result<usize, _> = client.hset(WORKLOADS_KEY, workload, &json).await;
        let _: Result<usize, _> = client.sadd(DECLARED_KEY, workload).await;
    }
    Ok(())
}

/// Set a workload's `enabled` flag (the revocation surface - admin
/// disable / re-enable; observed by services within the TTL).
///
/// # Errors
/// [`RegistryError::Unreachable`] when Valkey cannot be reached.
pub async fn set_enabled(
    valkey_url: &str,
    workload: &str,
    enabled: bool,
) -> Result<(), RegistryError> {
    // Admin-side revocation presents the same WRITER identity as enroll -
    // the only one that may touch the map.
    let client = sentin8_middleware::valkey_client(valkey_url, WRITER_WORKLOAD)
        .await
        .map_err(|e| RegistryError::Unreachable(e.to_string()))?;
    use glide::AsyncCommands as _;
    let json: Option<String> = client
        .hget(WORKLOADS_KEY, workload)
        .await
        .map_err(|e| RegistryError::Unreachable(e.to_string()))?;
    let Some(json) = json else {
        return Err(RegistryError::Decode(format!(
            "workload '{workload}' has no registry entry"
        )));
    };
    let mut rec: WorkloadRecord =
        serde_json::from_str(&json).map_err(|e| RegistryError::Decode(e.to_string()))?;
    rec.enabled = enabled;
    let updated = serde_json::to_string(&rec).map_err(|e| RegistryError::Decode(e.to_string()))?;
    let _: Result<usize, _> = client.hset(WORKLOADS_KEY, workload, &updated).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successful_refresh_retains_client_and_failure_invalidates_it() {
        let client = std::rc::Rc::new(7_u8);
        let retained = retain_client_after_read(Some(std::rc::Rc::clone(&client)), true);
        assert!(std::rc::Rc::ptr_eq(&client, &retained.unwrap()));
        assert!(retain_client_after_read(Some(std::rc::Rc::clone(&client)), false).is_none());
    }

    #[test]
    fn record_round_trips() {
        let rec = WorkloadRecord {
            vertical: "sentin8".into(),
            service_type: "sentin8:db".into(),
            scopes: vec!["sentin8:bus:produce".into()],
            enabled: true,
            granted_by: std::collections::BTreeMap::from([(
                "sentin8:db".to_string(),
                vec!["sentin8:bus:produce".to_string()],
            )]),
        };
        let json = serde_json::to_string(&rec).unwrap();
        let back: WorkloadRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(rec, back);
    }

    #[test]
    fn one_workload_granted_by_several_services_keeps_every_scope() {
        // The platform Cron workload fires every service's internal
        // schedule route, so several services each grant it a scope. The
        // record is one per workload, so the union must keep them all - a
        // replace left only the last-enrolled service's scope.
        let mut grants: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        grants.insert(
            "alpha:payments".into(),
            vec!["alpha:payments:instructions:write".into()],
        );
        grants.insert(
            "alpha:lending".into(),
            vec!["alpha:lending:schedules:write".into()],
        );
        grants.insert("sentin8:cron".into(), vec!["sentin8:bus:produce".into()]);
        let union = union_of_grants(&grants);
        assert_eq!(union.len(), 3);
        assert!(union.contains(&"alpha:payments:instructions:write".to_string()));
        assert!(union.contains(&"alpha:lending:schedules:write".to_string()));
        assert!(union.contains(&"sentin8:bus:produce".to_string()));
    }

    #[test]
    fn a_re_enrolled_service_replaces_only_its_own_grant() {
        let mut grants: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        grants.insert(
            "alpha:ledger".into(),
            vec!["alpha:ledger:schedules:write".into()],
        );
        grants.insert(
            "alpha:lending".into(),
            vec!["alpha:lending:schedules:write".into()],
        );
        // One service re-enrolls with a different scope: only its own entry
        // changes, its siblings' grants are untouched.
        grants.insert(
            "alpha:ledger".into(),
            vec!["alpha:ledger:schedules:read".into()],
        );
        let union = union_of_grants(&grants);
        assert!(union.contains(&"alpha:lending:schedules:write".to_string()));
        assert!(union.contains(&"alpha:ledger:schedules:read".to_string()));
        assert!(!union.contains(&"alpha:ledger:schedules:write".to_string()));
    }

    #[test]
    fn a_record_without_the_grant_map_still_parses() {
        // An older record carries only the flat scope set; the map defaults
        // to empty and publish seeds it from that service's own scopes.
        let json =
            r#"{"vertical":"sentin8","service_type":"sentin8:db","scopes":["a"],"enabled":true}"#;
        let rec: WorkloadRecord = serde_json::from_str(json).unwrap();
        assert!(rec.granted_by.is_empty());
        assert_eq!(rec.scopes, vec!["a".to_string()]);
    }

    #[test]
    fn keys_are_stable_contract() {
        // The wire contract - enroll publishes, services consume; renaming
        // either breaks the fleet.
        assert_eq!(WORKLOADS_KEY, "m2m:workloads");
        assert_eq!(DECLARED_KEY, "m2m:declared");
        assert_eq!(EXPOSURE_KEY, "tls:exposure");
    }

    #[test]
    fn exposure_parse_is_fail_safe() {
        assert_eq!(Exposure::parse("external"), Exposure::External);
        assert_eq!(Exposure::parse("EXTERNAL"), Exposure::External);
        assert_eq!(Exposure::parse(" external "), Exposure::External);
        // Anything unrecognized is internal - a typo must never enable a
        // public-CA order.
        assert_eq!(Exposure::parse("internal"), Exposure::Internal);
        assert_eq!(Exposure::parse("pubic"), Exposure::Internal);
        assert_eq!(Exposure::parse(""), Exposure::Internal);
    }

    #[test]
    fn exposure_as_str_round_trips() {
        assert_eq!(Exposure::External.as_str(), "external");
        assert_eq!(Exposure::Internal.as_str(), "internal");
        assert_eq!(
            Exposure::parse(Exposure::External.as_str()),
            Exposure::External
        );
        assert_eq!(
            Exposure::parse(Exposure::Internal.as_str()),
            Exposure::Internal
        );
    }

    /// The matching rules are the load-bearing part (DESIGN §4.1): an exact
    /// hostname beats a zone entry, the most specific zone wins, and an
    /// undeclared hostname is internal.
    #[tokio::test]
    async fn exposure_matching_rules() {
        let map = ExposureMap {
            inner: Arc::new(RwLock::new(HashMap::from([
                ("dash.ops.sys.example.com".to_string(), Exposure::External),
                ("*.ops.sys.example.com".to_string(), Exposure::Internal),
                ("*.prod.ibank.example.com".to_string(), Exposure::External),
                (
                    "bff.staging.ibank.example.com".to_string(),
                    Exposure::Internal,
                ),
            ]))),
        };

        // Exact beats zone: the explicit dash exception wins over the
        // internal platform-plane zone.
        assert_eq!(
            map.classify("dash.ops.sys.example.com").await,
            Exposure::External
        );
        // Zone applies to the rest of the platform plane.
        assert_eq!(
            map.classify("bus.ops.sys.example.com").await,
            Exposure::Internal
        );
        // Zone covers one-or-more labels beneath it.
        assert_eq!(
            map.classify("auth.prod.ibank.example.com").await,
            Exposure::External
        );
        // Exact beats the enclosing zone.
        assert_eq!(
            map.classify("bff.staging.ibank.example.com").await,
            Exposure::Internal
        );
        // Undeclared ⇒ internal (fail-safe).
        assert_eq!(map.classify("nobody.example.org").await, Exposure::Internal);
        // Case and trailing dot are normalized.
        assert_eq!(
            map.classify("DASH.OPS.SYS.EXAMPLE.COM.").await,
            Exposure::External
        );
    }

    /// The force-internal override collapses a declared external onto the
    /// platform CA, so the signer and the server cannot disagree about
    /// which CA signs the name.
    #[test]
    fn exposure_effective_collapses_under_force_internal() {
        assert_eq!(Exposure::External.effective(true), Exposure::Internal);
        assert_eq!(Exposure::External.effective(false), Exposure::External);
        assert_eq!(Exposure::Internal.effective(true), Exposure::Internal);
        assert_eq!(Exposure::Internal.effective(false), Exposure::Internal);
    }
}

// ── Certificate exposure map ─────────────────────────
//
// The second enroll-published map: which hostnames may be served by a
// PUBLIC CA. Same pattern as `m2m:workloads` - enroll-side writer
// identity, boot-loaded snapshot, TTL refresh, no database access in the
// consumer. Design: sentin8-acme DESIGN §4.1b.

/// The Valkey hash key holding the certificate exposure map.
///
/// Field = an exact hostname (`dash.ops.sys.example.com`) or a
/// `*.{zone}` entry; value = [`EXPOSURE_EXTERNAL`]. Absence means
/// internal (signed by the platform CA) - the fail-safe default.
pub const EXPOSURE_KEY: &str = "tls:exposure";

/// The value marking a hostname as publicly signed.
pub const EXPOSURE_EXTERNAL: &str = "external";

/// Certificate exposure of one hostname - who may serve its TLS leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    /// The platform Intermediate CA signs it; HTTP-01 short-circuits.
    /// The default for everything undeclared.
    Internal,
    /// An upstream public CA signs it - the hostname is reachable by an
    /// unmanaged browser.
    External,
}

impl Exposure {
    /// Stable lowercase name, as published in the map.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Internal => "internal",
            Self::External => "external",
        }
    }

    /// Parse a published value; anything unrecognized is Internal
    /// (fail-safe: an unknown value never enables a public CA order).
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            EXPOSURE_EXTERNAL => Self::External,
            _ => Self::Internal,
        }
    }

    /// The exposure the fleet OPERATES under, given the force-internal
    /// override (`sentin8_config::acme_force_internal`).
    ///
    /// `SENTIN8_ACME_FORCE_INTERNAL=true` pins every name to the platform
    /// CA: the box has no outbound ACME path, so a declared `external`
    /// leaf is unsatisfiable. Every component that answers "which CA signs
    /// this name" - the acme order path, the Sys owner answer, the TLS
    /// leaf gate - derives its answer through this function, so the signer
    /// and the server can never disagree about what will be served.
    pub fn effective(self, force_internal: bool) -> Self {
        if force_internal {
            Self::Internal
        } else {
            self
        }
    }
}

/// The boot-loaded exposure map. Cheap to clone (wraps `Arc`).
///
/// Matching rules (DESIGN §4.1):
/// 1. an exact hostname entry wins;
/// 2. otherwise the most specific `*.{zone}` entry that covers it;
/// 3. no entry means [`Exposure::Internal`].
#[derive(Clone)]
pub struct ExposureMap {
    inner: Arc<RwLock<HashMap<String, Exposure>>>,
}

impl ExposureMap {
    /// Boot-load the map from Valkey (falling back to the persisted cache
    /// file on an outage) and spawn the TTL refresh loop.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Unreachable`] when Valkey is unreachable AND no
    /// cache file exists. Callers that must boot regardless should use
    /// [`Self::boot_load_empty`] - an empty map classifies everything
    /// internal, which is the fail-safe behaviour.
    pub async fn boot_load(workload: &str) -> Result<Self, RegistryError> {
        let map = Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        };
        let client = match load_exposure_map(workload).await {
            Ok((client, entries)) => {
                *map.inner.write().await = entries.clone();
                persist_exposure_cache(&entries);
                Some(client)
            }
            Err(e) => {
                match load_exposure_cache() {
                    Some(entries) if !entries.is_empty() => {
                        tracing::warn!(
                            error = %e,
                            count = entries.len(),
                            "exposure: Valkey unreachable at boot - serving the persisted snapshot"
                        );
                        *map.inner.write().await = entries;
                    }
                    _ => return Err(RegistryError::Unreachable(e.to_string())),
                }
                None
            }
        };
        map.spawn_refresh(workload.to_string(), client);
        Ok(map)
    }

    /// The fail-open boot path: an empty map that classifies everything
    /// internal until the refresh loop heals it.
    pub fn boot_load_empty(workload: &str) -> Self {
        let map = Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        };
        map.spawn_refresh(workload.to_string(), None);
        map
    }

    /// Classify one hostname (request-path read - in-memory, no I/O).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use sentin8_workload_registry::{Exposure, ExposureMap};
    ///
    /// # async fn demo() {
    /// let map = ExposureMap::boot_load_empty("sentin8:acme");
    /// // Nothing declared: everything is platform-CA signed.
    /// assert_eq!(map.classify("bus.ops.sys.example.com").await, Exposure::Internal);
    /// # }
    /// ```
    pub async fn classify(&self, hostname: &str) -> Exposure {
        let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        let guard = self.inner.read().await;

        // 1. Exact hostname.
        if let Some(e) = guard.get(&host) {
            return *e;
        }
        // 2. Most specific `*.{zone}`: try the longest suffix first by
        //    stripping one leading label at a time.
        let mut rest = host.as_str();
        while let Some((_, parent)) = rest.split_once('.') {
            let key = format!("*.{parent}");
            if let Some(e) = guard.get(&key) {
                return *e;
            }
            rest = parent;
        }
        // 3. Undeclared ⇒ internal (fail-safe).
        Exposure::Internal
    }

    /// Number of declared entries (operational visibility).
    pub async fn len(&self) -> usize {
        self.inner.read().await.len()
    }

    fn spawn_refresh(&self, workload: String, mut client: Option<glide::GlideClient>) {
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(REFRESH_INTERVAL);
            ticker.tick().await; // the first tick fires immediately - skip it
            loop {
                ticker.tick().await;
                let loaded = match client.as_ref() {
                    Some(existing) => fetch_exposure_map(existing).await,
                    None => match load_exposure_map(&workload).await {
                        Ok((connected, entries)) => {
                            client = Some(connected);
                            Ok(entries)
                        }
                        Err(e) => Err(e),
                    },
                };
                client = retain_client_after_read(client, loaded.is_ok());
                match loaded {
                    Ok(entries) => {
                        *inner.write().await = entries;
                    }
                    Err(_) => {}
                }
            }
        });
    }
}

async fn load_exposure_map(
    workload: &str,
) -> Result<(glide::GlideClient, HashMap<String, Exposure>), RegistryError> {
    let url = sentin8_config::Sentin8Config::valkey_url_from_env();
    let client = sentin8_middleware::valkey_client(&url, workload)
        .await
        .map_err(|e| RegistryError::Unreachable(e.to_string()))?;
    let entries = fetch_exposure_map(&client).await?;
    Ok((client, entries))
}

/// Read the exposure hash from an existing Valkey client.
async fn fetch_exposure_map(
    client: &glide::GlideClient,
) -> Result<HashMap<String, Exposure>, RegistryError> {
    use glide::AsyncCommands as _;
    let raw: HashMap<String, String> = client
        .hgetall(EXPOSURE_KEY)
        .await
        .map_err(|e| RegistryError::Unreachable(e.to_string()))?;
    Ok(raw
        .into_iter()
        .map(|(host, value)| (host.to_ascii_lowercase(), Exposure::parse(&value)))
        .collect())
}

/// Persist the snapshot for a boot-time Valkey outage (best-effort).
fn persist_exposure_cache(entries: &HashMap<String, Exposure>) {
    let dir = sentin8_config::cache_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = std::path::Path::new(&dir).join("tls-exposure.json");
    if let Ok(json) = serde_json::to_string(entries) {
        if let Err(e) = std::fs::write(&path, json) {
            tracing::debug!(error = %e, path = %path.display(), "exposure cache write failed");
        }
    }
}

fn load_exposure_cache() -> Option<HashMap<String, Exposure>> {
    let path = std::path::Path::new(&sentin8_config::cache_dir()).join("tls-exposure.json");
    let json = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&json).ok()
}

/// Publish one owner's exposure entries (the enroll / app-create path).
///
/// `owner` scopes the delete: every entry previously published under that
/// owner is removed first, so a re-publish converges instead of
/// accumulating. Idempotent, whole-state per owner.
///
/// # Errors
///
/// [`RegistryError::Unreachable`] when Valkey cannot be reached - enroll
/// aborts loudly (the map decides public trust; a silent skip could leave
/// a stale `external` entry).
pub async fn publish_exposure(
    valkey_url: &str,
    owner: &str,
    entries: &[(String, Exposure)],
) -> Result<(), RegistryError> {
    let client = sentin8_middleware::valkey_client(valkey_url, WRITER_WORKLOAD)
        .await
        .map_err(|e| RegistryError::Unreachable(e.to_string()))?;
    use glide::AsyncCommands as _;

    // Owner ledger: which hostnames this owner published last time.
    let ledger_key = format!("{EXPOSURE_KEY}:owners");
    let previous: Option<String> = client
        .hget(&ledger_key, owner)
        .await
        .map_err(|e| RegistryError::Unreachable(e.to_string()))?;
    if let Some(json) = previous {
        if let Ok(hosts) = serde_json::from_str::<Vec<String>>(&json) {
            for host in hosts {
                let _: Result<usize, _> = client.hdel(EXPOSURE_KEY, &host).await;
            }
        }
    }

    let mut published = Vec::with_capacity(entries.len());
    for (host, exposure) in entries {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if exposure == &Exposure::Internal {
            // Absence is the internal marker - never store it.
            continue;
        }
        let _: Result<usize, _> = client.hset(EXPOSURE_KEY, &host, EXPOSURE_EXTERNAL).await;
        published.push(host);
    }
    if let Ok(json) = serde_json::to_string(&published) {
        let _: Result<usize, _> = client.hset(&ledger_key, owner, &json).await;
    }
    Ok(())
}
