// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SDK
// SPDX-License-Identifier: Apache-2.0

//! # sentin8-registration
//!
//! Shared service self-registration structs and the `--print-registration`
//! print helper. Every Sentin8 service (platform + verticals) exposes its
//! registration data - service info, admin scopes, error codes, admin UI,
//! SQL migrations, PostgreSQL OAuth role mappings, OpenAPI spec - via a
//! `--print-registration` flag. This crate is the **single definition** of
//! those structs and the section-matching logic; services only supply data.
//!
//! ## Usage (in a service's `registration.rs`)
//!
//! ```text
//! use sentin8_registration::{print_registration, PgRole, Registration};
//!
//! const PG_ROLES: &[PgRole] = &[
//!     PgRole { scope: "ledger:read,ledger:write", role: "example_ledger_service", bypass_rls: false },
//! ];
//!
//! pub fn print(section: Option<String>) -> anyhow::Result<()> {
//!     let reg = Registration {
//!         service_type: "example-ledger",
//!         // ... data-only fields ...
//!     };
//!     print_registration(section, &reg, || serde_json::to_value(MyOpenApi::openapi()))
//! }
//! ```
//!
//! ## Sections
//!
//! | `--section=`    | Output                                    |
//! |-----------------|-------------------------------------------|
//! | *(none)/`all`   | Full `Registration` object                 |
//! | `service`       | `ServiceInfo`                              |
//! | `admin_scopes`  | `AdminScope` array (tuple or typed style)  |
//! | `error_codes`   | `ErrorCode` array                          |
//! | `admin_ui`      | `Option<AdminUi>`                          |
//! | `consent`       | `Consent`                                  |
//! | `sql`           | `SqlMigration` array                       |
//! | `pg_roles`      | `PgRole` array                             |
//! | `policies`      | `PolicySetDecl` array (default Shield sets) |
//! | `relations`     | `RelationDecl` array (ReBAC tuples)        |
//! | `audit_findings`| `AuditFinding` array                       |
//! | `service_actions`| `ServiceActionEntry` array                |
//! | `openapi`       | OpenAPI spec (from the `openapi()` closure)|
//!
//! The registration output feeds `sentin8-cli vertical init/enroll`, which
//! provisions platform and vertical rows from it - the CLI holds no
//! per-service knowledge of its own.

#![deny(missing_docs)]

use serde::Serialize;
use serde_json::Value;

// ── Structs ──────────────────────────────────────────────────────────────

/// One admin-UI page exposed by the service (`GET /v1/admin/ui/{route}`).
#[derive(Debug, Serialize)]
pub struct AdminUiPage {
    /// URL route of the page (e.g. `"buckets"`).
    pub route: &'static str,
    /// Sidebar label.
    pub label: &'static str,
    /// SDUI definition endpoint (`GET /v1/admin/ui/{page}`).
    pub ui_endpoint: &'static str,
    /// Data endpoint the page reads (POST alias for update/delete).
    pub data_endpoint: &'static str,
    /// Material Icons code point (hex string), e.g. `"0xe062"`.
    pub icon: &'static str,
}

/// The service's admin UI definition - consumed by Sentin8:Dash to build the
/// dynamic sidebar (SDUI rendering host; `architecture-principles.md` §4.15).
#[derive(Debug, Serialize)]
pub struct AdminUi {
    /// Sidebar section label.
    pub label: &'static str,
    /// Material Icons code point (hex string).
    pub icon: &'static str,
    /// The feature/service flag this admin UI is gated on.
    pub service_flag: &'static str,
    /// The service's admin pages, in sidebar order.
    pub pages: &'static [AdminUiPage],
}

/// Minimal service identity - the `--section=service` output.
#[derive(Debug, Serialize)]
pub struct ServiceInfo {
    /// Canonical colon service identity.
    pub service_type: &'static str,
    /// Hostname label used in the derived domain.
    pub subdomain: &'static str,
    /// Liveness probe path.
    pub health_path: &'static str,
    /// Where the OpenAPI spec is served.
    pub openapi_url: &'static str,
}

/// Consent surface (`--section=consent`).
#[derive(Debug, Serialize)]
pub struct Consent {
    /// Consent provider declarations.
    pub consent_providers: &'static [Value],
    /// Consent flow declarations.
    pub consent_flows: &'static [Value],
}

/// One SQL migration the service applies during enrollment.
#[derive(Debug, Serialize, Clone)]
pub struct SqlMigration {
    /// Ordered version.
    pub version: i32,
    /// Migration name.
    pub name: &'static str,
    /// Raw SQL text.
    pub sql: &'static str,
}

/// A PostgreSQL role this service connects as, on the certificate-identity
/// plane (group DESIGN.md §3.2).
///
/// Emitted by `--section=pg_roles`; `sentin8-cli vertical init/enroll`
/// creates the PASSWORDLESS role and writes the `pgm` identity-map row
/// binding the service's workload CN (`m2m-{service_type}`) to it - the
/// TLS handshake's `cert` auth resolves the connection. Registration-
/// driven: a future vertical's roles bind with zero platform knowledge
/// of the vertical (§4.14 parity with the Valkey ACL provisioning).
#[derive(Debug, Serialize, Clone)]
pub struct PgRole {
    /// Comma-separated scopes the role's grants serve (provenance for
    /// the registration audit; the connection itself is certified).
    pub scope: &'static str,
    /// PostgreSQL role name (e.g. `"example_ledger_service"`). Roles are
    /// cluster-wide; grants live in [`PgRole::database`] only.
    pub role: &'static str,
    /// Whether the role gets `BYPASSRLS`. No role on the cluster may
    /// bypass RLS; enrollment rejects `true`. The field is retained for
    /// schema compatibility; every service declares `false`.
    pub bypass_rls: bool,
    /// The vertical database this role's grants + scope-map row live in:
    /// `"sentin8"` for platform
    /// services, `"{vertical}"` for vertical services. Empty means the
    /// platform default (`sentin8`) - kept for older registrations that
    /// have not been regenerated.
    #[serde(default)]
    pub database: &'static str,
    /// Explicitly declared intra-database cross-schema reads this service
    /// needs (e.g. payments' holder-scope RLS reading `ledger.customers`).
    /// Enrollment applies exactly these grants - never blanket schema-wide
    /// grants. Empty for services that own all their reads.
    #[serde(default)]
    pub cross_schema_grants: &'static [CrossSchemaGrant],
}

/// One cross-schema read grant declared by a service's [`PgRole`].
/// Applied by `sentin8-cli vertical init/enroll` inside the role's declared
/// database. Grants are SELECT-only by design - cross-schema writes go
/// through the owning service's API or the bus, never direct table DML.
#[derive(Debug, Serialize, Clone)]
pub struct CrossSchemaGrant {
    /// Schema holding the table (e.g. `"ledger"`).
    pub schema: &'static str,
    /// Table the grant targets (e.g. `"customers"`).
    pub table: &'static str,
    /// Privilege - `"SELECT"` only in the current vocabulary.
    pub privilege: &'static str,
}

/// An admin scope in either the platform tuple style or the vertical typed
/// style. `#[serde(untagged)]` keeps both historical output shapes stable:
/// platform services serialize as `["scope", "scope"]` pairs, verticals as
/// `{"role": ..., "scope": ...}` objects.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum AdminScope {
    /// Platform tuple style: `("sentin8:sys:admin", "sentin8:sys:admin")`.
    Tuple(&'static str, &'static str),
    /// Vertical typed style: `{ role, scope }`.
    Typed {
        /// Role the scope is granted to.
        role: &'static str,
        /// The scope string.
        scope: &'static str,
    },
}

/// An error code the service can emit (`--section=error_codes`).
#[derive(Debug, Serialize, Clone)]
pub struct ErrorCode {
    /// The Rust enum variant name.
    pub enum_name: &'static str,
    /// The stable wire error code string.
    pub error_code: &'static str,
    /// The canonical HTTP status.
    pub status_code: i32,
}

/// One default declarative Shield policy set the service seeds at enrollment.
/// Upserted into `policy_sets` (`origin='platform'`; tenant-authored
/// rows are never touched). The CLI validates the Shield text at enroll time.
#[derive(Debug, Serialize, Clone)]
pub struct PolicySetDecl {
    /// Policy set name (unique per service/env).
    pub policy_set_name: &'static str,
    /// Human-readable description.
    #[serde(default)]
    pub description: &'static str,
    /// Shield policy text - one policy per statement.
    pub policies: &'static str,
    /// Optional Shield schema (strict validation for tenant-visible sets).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<&'static str>,
    /// Seed mode. Platform sets ship `enforced` - there are no shadow
    /// platform sets and no scope-check fallback. `shadow` is for
    /// tenant-authored authoring and the emergency one-UPDATE rollback
    /// lever only.
    #[serde(default = "default_mode")]
    pub mode: &'static str,
    /// Whether the set is enabled when seeded.
    #[serde(default = "default_true")]
    pub default_enabled: bool,
}

#[allow(dead_code)] // serde default fn - used only when the field is omitted
fn default_mode() -> &'static str {
    "enforced"
}

#[allow(dead_code)] // reserved for future optional-flag decls
fn default_true() -> bool {
    true
}

/// One ReBAC relation tuple the service seeds at enrollment.
/// Upserted into `policy_relations` (`origin='platform'`). Entity
/// types are Shield type names - case-sensitive, PascalCase by convention
/// (`Group`, `Folder`); the engine canonicalizes lowercase authoring forms.
#[derive(Debug, Serialize, Clone)]
pub struct RelationDecl {
    /// Subject entity type (Shield type name, PascalCase convention).
    pub subject_type: &'static str,
    /// Subject entity id.
    pub subject_id: &'static str,
    /// Relation name, e.g. `owner` | `member` | `parent` | `viewer`.
    pub relation: &'static str,
    /// Object entity type.
    pub object_type: &'static str,
    /// Object entity id.
    pub object_id: &'static str,
}

/// Declarative event→work binding (AGENTS.md "event-driven execution").
/// Registered at enroll time; the platform never hardcodes a vertical's
/// triggers. `target.kind` is `func` | `flow` | `cron` | `direct`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EventTriggerDecl {
    /// Event type to match, e.g. `example:ledger:posting:committed`.
    pub event_type: &'static str,
    /// Target binding: `{"kind": "flow", "logic_id": "..."}` |
    /// `{"kind": "func", "module_id": "...", "hook": "..."}` |
    /// `{"kind": "cron", "schedule_type": "..."}` |
    /// `{"kind": "direct"}` (the owning service consumes the stream itself).
    pub target: serde_json::Value,
    /// Consumer group that drains the matched stream.
    pub consumer_group: &'static str,
    /// Retry policy: `{"max_retries": 3, "backoff": "exponential"}`.
    #[serde(default)]
    pub retry: serde_json::Value,
}

impl EventTriggerDecl {
    /// The target binding `kind` (`func`|`flow`|`cron`|`direct`).
    pub fn target_kind(&self) -> &'static str {
        // Static strings: kind is a compile-time field for common kinds.
        match self.target.get("kind").and_then(|v| v.as_str()) {
            Some("func") => "func",
            Some("flow") => "flow",
            Some("cron") => "cron",
            _ => "direct",
        }
    }
}

/// A recurring internal schedule a service declares for Cron to own
/// (SDD §2.4). The service makes no boot-time cron registration call -
/// `sentin8-cli vertical enroll` reads the `schedules` registration
/// section and upserts `cron.schedules` rows; cron's ticker fires the
/// schedule against the service's own proxy-back endpoint.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScheduleDecl {
    /// Stable schedule identifier - the cron `schedule_type` and the
    /// enroll idempotency key (unique per (env, domain)).
    pub schedule_type: &'static str,
    /// Cron expression (5-field, cron's parser).
    pub cron_expression: &'static str,
    /// IANA zone the expression's wall-clock fields match (`UTC` keeps
    /// the default behavior).
    pub timezone: &'static str,
    /// Where cron proxy-calls this service on fire - a JSON object literal
    /// as a string (`{"internalPath": "…"}`); the CLI resolves `baseUrl` from
    /// the platform domain at enroll time and parses this fragment into
    /// cron's `target_config`. A string (not `serde_json::Value`) so the
    /// declaration is a compile-time `const` like every other registration
    /// slice.
    ///
    /// **`internalPath` is the PREFIX cron appends `/schedules/run` to, not
    /// the full route.** Cron posts to `{baseUrl}{internalPath}/schedules/run`
    /// with a body of `{schedule_id, schedule_type, env_id, correlation_id,
    /// idempotency_key}`; `target_config` itself is never sent. So a service
    /// that serves `POST /v1/internal/schedules/run` declares
    /// `{"internalPath": "/v1/internal"}` - declaring the full route here
    /// doubles the suffix and the fire lands on a 404. The service's handler
    /// dispatches on the `schedule_type` in the body to its own sweep.
    pub target_config: &'static str,
    /// Mechanical retry cap before the schedule lands in cron's DLQ.
    pub max_retries: u32,
}

/// An audit finding surfaced by the service (`--section=audit_findings`).
#[derive(Debug, Serialize, Clone)]
pub struct AuditFinding {
    /// The condition to check.
    pub finding: &'static str,
    /// The expected state / remediation.
    pub recommendation: &'static str,
}

/// A cross-service action the service exposes (`--section=service_actions`).
#[derive(Debug, Serialize, Clone)]
pub struct ServiceActionEntry {
    /// Action name (e.g. `"produce"`).
    pub action: &'static str,
    /// The owning service identity.
    pub service_type: &'static str,
    /// The service-type key used to derive the platform domain.
    pub platform_domain_key: &'static str,
    /// HTTP method.
    pub method: &'static str,
    /// Endpoint path.
    pub endpoint: &'static str,
    /// Required scope.
    pub scope: &'static str,
}

/// Expand an action endpoint template against caller-supplied path
/// parameters.
///
/// A declared `endpoint` may name path parameters with braces
/// (`/v1/cases/{id}/conclude`), exactly like the route it targets. Every
/// consumer that turns a `service_actions` row into a URL (the BFF's
/// `/bff/action/{action}` proxy and Sentin8:AI's `http_action` tool
/// dispatch) MUST run this first: a template sent verbatim is not a valid
/// path segment, so the owning service answers with a route-miss instead
/// of running the action.
///
/// # Semantics
///
/// - `{name}` is replaced by the string form of `params[name]`.
/// - A placeholder with no matching param is an error, not a silent empty
///   string. Dropping it would yield `/v1/cases//conclude` and an
///   ambiguous route match - the action would appear to work while
///   addressing something the caller never named.
/// - Values are percent-encoded for the path segment set, so an id
///   containing `/`, `?`, or `#` cannot restructure the URL.
/// - A param the template does not mention is ignored (callers routinely
///   pass the full argument object).
/// - An endpoint with no placeholders is returned unchanged.
///
/// # Errors
/// The missing parameter names, comma-joined, for a caller that wants to
/// report which input it needs.
pub fn expand_endpoint(
    endpoint: &str,
    params: &serde_json::Map<String, Value>,
) -> Result<String, String> {
    let mut out = String::with_capacity(endpoint.len());
    let mut rest = endpoint;
    let mut missing: Vec<&str> = Vec::new();
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            // Unbalanced brace: keep it literal rather than mangling the path.
            out.push_str(&rest[open..]);
            return Ok(out);
        };
        let name = &after[..close];
        match params.get(name) {
            Some(v) => out.push_str(&encode_segment(&value_as_str(v))),
            None => missing.push(name),
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    if missing.is_empty() {
        Ok(out)
    } else {
        missing.sort_unstable();
        missing.dedup();
        Err(missing.join(", "))
    }
}

/// The string form of a JSON scalar for path interpolation. Objects and
/// arrays have no meaningful segment representation, so they degrade to
/// JSON text rather than to nothing.
fn value_as_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Percent-encode a value for use inside ONE path segment (RFC 3986
/// `pchar` plus `/` excluded). Unreserved characters pass through so ids
/// stay readable in logs.
fn encode_segment(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
            );
        if keep {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

/// An M2M workload DCR scope grant (`--section=m2m_grants`). One row per
/// workload the service registers with Sentin8:Auth via DCR (RFC 7591):
/// its own identity, the Shield hot-reload consumer (`{service_type}-policy`),
/// and the stat emitter (`{short}-policy`). `vertical enroll` upserts these
/// into `auth.m2m_scope_grants` so the fail-closed DCR gate admits the
/// registration. Scope values must use the
/// full vocabulary form (`sentin8:bus:consume`, never bare
/// `bus:consume`) - the gate's superset check and the bus Shield
/// scope-mirror both require the prefixed spelling.
#[derive(Debug, Serialize, Clone)]
pub struct M2mGrant {
    /// DCR `client_name` (cert-less identity path). Use the colon
    /// service_type for the service's own client and for
    /// `policy_bus_client` (`{service_type}-policy`); use the short form
    /// for the stat emitter (`{short}-policy`), mirroring
    /// `stat_emit::build_client`'s derivation.
    pub workload: &'static str,
    /// The closed scope set this workload may request at registration.
    pub scopes: &'static [&'static str],
}

/// The suffix cron appends to a schedule's `internalPath`.
///
/// Cron posts to `{baseUrl}{internalPath}/schedules/run`. A declaration
/// whose `internalPath` already ends with that suffix - or names a route that
/// cron will never call - is the one mistake that makes every fire of the
/// schedule land on a 404 while looking correctly declared, so it is
/// refused here, at the one place every service's declaration passes through.
pub const CRON_RUN_SUFFIX: &str = "/schedules/run";

/// Reject a schedule declaration that cron cannot call as written.
///
/// Returns the schedules unchanged when every one declares a bare prefix.
/// Fails with a message naming the schedule and the path it declared, so the
/// fix is a one-line edit at the declaration rather than a debugging session
/// in cron's job table.
pub fn check_schedules(schedules: &[ScheduleDecl]) -> anyhow::Result<&[ScheduleDecl]> {
    for schedule in schedules {
        let fragment: serde_json::Value =
            serde_json::from_str(schedule.target_config).map_err(|e| {
                anyhow::anyhow!(
                    "schedule `{}` declares a target_config that is not JSON: {e}",
                    schedule.schedule_type
                )
            })?;
        let Some(path) = fragment.get("internalPath").and_then(|v| v.as_str()) else {
            // Absent is legal: cron defaults the prefix to `/v1/internal`.
            continue;
        };
        if path.ends_with(CRON_RUN_SUFFIX) {
            anyhow::bail!(
                "schedule `{}` declares internalPath `{path}`, but cron appends \
                 `{CRON_RUN_SUFFIX}` itself and would post to `{path}{CRON_RUN_SUFFIX}`. \
                 Declare the prefix instead: strip `{CRON_RUN_SUFFIX}`.",
                schedule.schedule_type
            );
        }
        if path.trim_end_matches('/').ends_with("/trigger") {
            anyhow::bail!(
                "schedule `{}` declares internalPath `{path}`, but cron posts to \
                 `{{internalPath}}{CRON_RUN_SUFFIX}` and never to a `/trigger` route. \
                 Serve `POST {path}{CRON_RUN_SUFFIX}` and declare `{path}`.",
                schedule.schedule_type
            );
        }
    }
    Ok(schedules)
}

/// The full registration object - the `--print-registration` (no section)
/// output. Services construct this with their own data; the shared
/// [`print_registration`] helper handles section dispatch + JSON emission.
#[derive(Debug, Serialize)]
pub struct Registration {
    /// Canonical colon service identity.
    pub service_type: &'static str,
    /// Hostname label for the service (e.g. `sentin8-func` → `func`).
    /// Defaults to the service_type minus a leading `sentin8-` prefix when
    /// not explicitly set - matching the platform registry.
    pub subdomain: &'static str,
    /// Certificate exposure of this service's hostname (acme DESIGN §4.1b).
    ///
    /// `"external"` declares that an unmanaged browser reaches this
    /// service, so its leaf must be signed by a public CA; `"internal"`
    /// keeps it on the platform CA. Published at enroll to the
    /// `tls:exposure` map - acme never infers this from the hostname.
    ///
    /// The FIELD default is still `"internal"` (absence is fail-safe), but
    /// every `service-registration.json` in the tree now declares it
    /// EXPLICITLY. The omission was a silent trap: enrollment publishes the
    /// declaration for the platform plane AND for `{label}.{env}.{org}` in
    /// every org/env that exists, so an accidental `external` puts a
    /// fleet-internal name in front of a public CA - and because the
    /// self-describing path (`--print-registration`) does not emit the
    /// field, an omitted value used to be indistinguishable from
    /// "undeclared on purpose". Stating `internal` makes the
    /// platform-plane boundary auditable at the point someone would be
    /// tempted to flip it.
    #[serde(skip_serializing_if = "str_is_empty")]
    pub exposure: &'static str,
    /// Liveness probe path.
    pub health_path: &'static str,
    /// Admin scopes the service's admin UI/actions require.
    pub admin_scopes: &'static [AdminScope],
    /// Error codes the service can emit.
    pub error_codes: &'static [ErrorCode],
    /// Consent provider declarations.
    pub consent_providers: &'static [Value],
    /// Consent flow declarations.
    pub consent_flows: &'static [Value],
    /// The service's admin UI definition, when it has one.
    pub admin_ui: Option<AdminUi>,
    /// SQL migrations applied at enrollment.
    pub sql_migrations: Vec<SqlMigration>,
    /// PostgreSQL OAuth scope→role mappings.
    pub pg_roles: &'static [PgRole],
    /// Default declarative policy sets. Empty slice =
    /// the service declares none (its actions then deny until an env admin
    /// authors a set).
    #[serde(skip_serializing_if = "slice_is_empty::<PolicySetDecl>")]
    pub policies: &'static [PolicySetDecl],
    /// Default ReBAC relation tuples.
    #[serde(skip_serializing_if = "slice_is_empty::<RelationDecl>")]
    pub relations: &'static [RelationDecl],
    /// Declarative event→function bindings.
    #[serde(skip_serializing_if = "slice_is_empty::<EventTriggerDecl>")]
    pub event_triggers: &'static [EventTriggerDecl],
    /// Recurring internal schedules owned by cron but declared by this
    /// service (SDD §2.4) - provisioned at enroll, never registered
    /// via boot-time cross-service calls.
    #[serde(skip_serializing_if = "slice_is_empty::<ScheduleDecl>")]
    pub schedules: &'static [ScheduleDecl],
    /// Security-audit findings the service declares.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_findings: Option<&'static [AuditFinding]>,
    /// Cross-service actions the service exposes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_actions: Option<&'static [ServiceActionEntry]>,
    /// M2M DCR scope grants. `None` = no grants declared (the
    /// service registers no M2M workloads - unusual; every shell service
    /// has at least the `-policy` pair).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub m2m_grants: Option<&'static [M2mGrant]>,
    /// Where the OpenAPI spec is served.
    pub openapi_url: &'static str,
    /// Serialized at print time via the `openapi` closure (utoipa).
    #[serde(skip_serializing)]
    pub openapi: fn() -> Value,
}

// ── Print helper ───────────────────────────────────────────────────────

/// `skip_serializing_if` helper for optional static slices (services that
/// declare no policies/relations omit the key entirely).
fn slice_is_empty<T>(s: &[T]) -> bool {
    s.is_empty()
}

/// `skip_serializing_if` helper for the optional `exposure` declaration -
/// an internal service omits the key entirely.
fn str_is_empty(s: &&'static str) -> bool {
    s.is_empty()
}

/// Print the registration JSON for the requested `section` to stdout.
///
/// Called from each service's `registration::print(section)`. The `openapi`
/// closure serializes the service's utoipa spec lazily (only for the `all`
/// and `openapi` sections).
pub fn print_registration(
    section: Option<String>,
    reg: &Registration,
    openapi: fn() -> Value,
) -> anyhow::Result<()> {
    // The utoipa dump for the `openapi`/`all` sections walks the full typed
    // schema graph (deep SDUI widget trees); that recursion exceeds the
    // default main-thread stack, so the spec generation alone runs on a
    // dedicated large-stack thread. `openapi` is a plain fn pointer (+Send).
    let openapi_json = |spec: fn() -> Value| -> anyhow::Result<Value> {
        std::thread::Builder::new()
            .stack_size(256 * 1024 * 1024)
            .spawn(spec)
            .map_err(|e| anyhow::anyhow!("spec thread spawn failed: {e}"))?
            .join()
            .map_err(|_| anyhow::anyhow!("openapi schema generation panicked (stack?)"))
    };
    let json = match section.as_deref() {
        None | Some("all") => {
            let mut value = serde_json::to_value(reg)?;
            if let Some(obj) = value.as_object_mut() {
                obj.insert("openapi_spec".to_string(), openapi_json(openapi)?);
            }
            value
        }
        Some("service") => serde_json::to_value(ServiceInfo {
            service_type: reg.service_type,
            subdomain: reg.subdomain,
            health_path: reg.health_path,
            openapi_url: reg.openapi_url,
        })?,
        Some("admin_scopes") => serde_json::to_value(reg.admin_scopes)?,
        Some("error_codes") => serde_json::to_value(reg.error_codes)?,
        Some("admin_ui") => serde_json::to_value(&reg.admin_ui)?,
        Some("consent") => serde_json::to_value(Consent {
            consent_providers: reg.consent_providers,
            consent_flows: reg.consent_flows,
        })?,
        Some("sql") => serde_json::to_value(&reg.sql_migrations)?,
        Some("pg_roles") => serde_json::to_value(reg.pg_roles)?,
        Some("policies") => serde_json::to_value(reg.policies)?,
        Some("relations") => serde_json::to_value(reg.relations)?,
        Some("event_triggers") => serde_json::to_value(reg.event_triggers)?,
        Some("schedules") => serde_json::to_value(check_schedules(reg.schedules)?)?,
        Some("audit_findings") => serde_json::to_value(reg.audit_findings.unwrap_or(&[]))?,
        Some("service_actions") => serde_json::to_value(reg.service_actions.unwrap_or(&[]))?,
        Some("m2m_grants") => serde_json::to_value(reg.m2m_grants.unwrap_or(&[]))?,
        Some("openapi") => openapi_json(openapi)?,
        Some(other) => anyhow::bail!("unknown section: {other}"),
    };
    println!("{}", serde_json::to_string_pretty(&json)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PG: &[PgRole] = &[PgRole {
        scope: "test:read",
        role: "test_service",
        bypass_rls: false,
        database: "sentin8",
        cross_schema_grants: &[],
    }];

    const POLICIES: &[PolicySetDecl] = &[PolicySetDecl {
        policy_set_name: "role-mirror",
        description: "test permits",
        policies:
            "permit(principal, action, resource) when { principal.roles.contains(\"test:admin\") };",
        schema: None,
        mode: "enforced",
        default_enabled: true,
    }];

    const RELATIONS: &[RelationDecl] = &[RelationDecl {
        subject_type: "group",
        subject_id: "fx-ops",
        relation: "member",
        object_type: "folder",
        object_id: "accounts-fx",
    }];

    fn sample() -> Registration {
        Registration {
            service_type: "test-svc",
            subdomain: "test-svc",
            exposure: "",
            health_path: "/v1/health",
            admin_scopes: &[AdminScope::Tuple("test:admin", "test:admin")],
            error_codes: &[],
            consent_providers: &[],
            consent_flows: &[],
            admin_ui: None,
            sql_migrations: vec![],
            pg_roles: PG,
            policies: POLICIES,
            relations: RELATIONS,
            event_triggers: &[],
            schedules: &[],
            audit_findings: None,
            service_actions: None,
            m2m_grants: None,
            openapi_url: "/openapi.json",
            openapi: || serde_json::json!({"openapi": "3.1.0"}),
        }
    }

    #[test]
    fn pg_roles_section() {
        let out = print_registration(Some("pg_roles".into()), &sample(), || Value::Null);
        // print_registration writes to stdout; here just assert it succeeded.
        assert!(out.is_ok());
    }

    #[test]
    fn policies_section_serializes_declarations() {
        let reg = sample();
        let v = serde_json::to_value(reg.policies).unwrap();
        let arr = v.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["policy_set_name"], "role-mirror");
        assert_eq!(arr[0]["default_enabled"], serde_json::json!(true));
        assert!(arr[0].get("schema").is_none(), "None schema is omitted");
    }

    #[test]
    fn relations_section_serializes_tuples() {
        let v = serde_json::to_value(RELATIONS).unwrap();
        let arr = v.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["relation"], "member");
        assert_eq!(arr[0]["object_type"], "folder");
    }

    #[test]
    fn empty_slices_omit_keys() {
        let mut reg = sample();
        reg.policies = &[];
        reg.relations = &[];
        let v = serde_json::to_value(&reg).unwrap();
        assert!(
            v.get("policies").is_none(),
            "empty policies must be omitted"
        );
        assert!(
            v.get("relations").is_none(),
            "empty relations must be omitted"
        );
    }

    #[test]
    fn unknown_section_bails() {
        let out = print_registration(Some("nope".into()), &sample(), || Value::Null);
        assert!(out.is_err());
    }

    fn params(pairs: &[(&str, Value)]) -> serde_json::Map<String, Value> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect()
    }

    #[test]
    fn expand_endpoint_substitutes_a_path_parameter() {
        let p = params(&[("id", Value::String("a1b2".into()))]);
        assert_eq!(
            expand_endpoint("/v1/cases/{id}/conclude", &p).unwrap(),
            "/v1/cases/a1b2/conclude"
        );
    }

    #[test]
    fn expand_endpoint_leaves_a_literal_endpoint_alone() {
        assert_eq!(
            expand_endpoint("/v1/trial-balance", &params(&[])).unwrap(),
            "/v1/trial-balance"
        );
    }

    #[test]
    fn expand_endpoint_reports_every_missing_parameter() {
        let err = expand_endpoint("/v1/{a}/x/{b}", &params(&[])).unwrap_err();
        assert_eq!(err, "a, b");
    }

    #[test]
    fn expand_endpoint_encodes_segment_breakers() {
        // A value containing `/`, `?`, or a space must not restructure the URL
        // into a different path or inject a query string.
        let p = params(&[("id", Value::String("a/b?c d".into()))]);
        assert_eq!(
            expand_endpoint("/v1/cases/{id}", &p).unwrap(),
            "/v1/cases/a%2Fb%3Fc%20d"
        );
    }

    #[test]
    fn expand_endpoint_ignores_extra_params() {
        let p = params(&[
            ("id", Value::String("x".into())),
            ("report_kind", Value::String("str".into())),
        ]);
        assert_eq!(
            expand_endpoint("/v1/cases/{id}/conclude", &p).unwrap(),
            "/v1/cases/x/conclude"
        );
    }

    #[test]
    fn expand_endpoint_renders_non_string_scalars() {
        let p = params(&[("n", Value::from(42))]);
        assert_eq!(expand_endpoint("/v1/x/{n}", &p).unwrap(), "/v1/x/42");
    }

    #[test]
    fn expand_endpoint_keeps_an_unbalanced_brace_literal() {
        // A malformed template must not panic or truncate the path.
        assert_eq!(
            expand_endpoint("/v1/x/{id", &params(&[])).unwrap(),
            "/v1/x/{id"
        );
    }

    // Cron internalPath guard ------------------------------------

    fn schedule(internal_path: &'static str) -> ScheduleDecl {
        ScheduleDecl {
            schedule_type: "test_schedule",
            cron_expression: "0 3 * * *",
            timezone: "UTC",
            target_config: internal_path,
            max_retries: 3,
        }
    }

    /// The form every correctly-firing service in the tree declares.
    #[test]
    fn a_bare_prefix_is_the_correct_declaration() {
        assert!(check_schedules(&[schedule(r#"{"internalPath": "/v1/internal"}"#)]).is_ok());
    }

    /// Cron defaults the prefix when the fragment omits it, so that is legal.
    #[test]
    fn an_absent_internal_path_is_legal() {
        assert!(check_schedules(&[schedule(r#"{"scheduleType": "x"}"#)]).is_ok());
    }

    /// The doubled form: sign, refdata and gateway declare this today, and
    /// every one of their fires lands on a route that does not exist.
    #[test]
    fn a_full_run_route_in_the_prefix_is_refused() {
        let err = check_schedules(&[schedule(
            r#"{"internalPath": "/v1/internal/schedules/run"}"#,
        )])
        .unwrap_err()
        .to_string();
        assert!(err.contains("test_schedule"), "names the schedule: {err}");
        assert!(err.contains("/schedules/run/schedules/run"), "{err}");
    }

    /// The form payments declares: a route cron never calls.
    #[test]
    fn a_trigger_route_is_refused() {
        let err = check_schedules(&[schedule(
            r#"{"internalPath": "/v1/internal/schedules/trigger"}"#,
        )])
        .unwrap_err()
        .to_string();
        assert!(err.contains("never to a `/trigger` route"), "{err}");
    }

    /// The guard reads every schedule, not only the first.
    #[test]
    fn every_schedule_is_checked() {
        let list = [
            schedule(r#"{"internalPath": "/v1/internal"}"#),
            schedule(r#"{"internalPath": "/v1/internal/schedules/run"}"#),
        ];
        let err = check_schedules(&list).unwrap_err().to_string();
        assert!(err.contains("test_schedule"), "{err}");
    }
}
