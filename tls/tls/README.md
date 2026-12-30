# Design Doc: sentin8-tls (Per-Service TLS Termination Library)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](../../../LICENSE)
[![Docs](https://img.shields.io/badge/docs-read-3aa757.svg)](https://sentin8.dev/docs/sdk/facade)
[![Website](https://img.shields.io/badge/website-sentin8.dev-1a73e8.svg)](https://sentin8.dev/docs/sdk/facade)

## 1. Summary

`sentin8-tls` is the platform library that every backend service links to
terminate post-quantum TLS **in-process**, resolve the request hostname to a
tenant/service context, and inject `X-Sentin8-*` context headers into every
request before it reaches a handler. It also provides the raw-TCP listener
used by non-HTTP protocols (SMTP, IMAP, POP3, ManageSieve, LMTP) for
STARTTLS and implicit-TLS operation.

## 2. Motivation

- **No central TLS-terminating proxy as a trust boundary.** Sentin8:Proxy is
  an L4 SNI router only; each service owns its own certificate and terminates
  TLS itself. Compromising the ingress does not yield plaintext traffic or a
  single pool of private keys.
- **Edge tenant context.** Every request must arrive at a handler already
  carrying `env_id`, `service`, and `app_id` context headers that the service
  did **not** have to resolve itself - and that a client cannot forge
  (client-supplied `X-Sentin8-*` headers are stripped first).
- **Post-quantum by default.** ML-KEM-768 key exchange with no classical
  fallback, per the platform TLS policy.
- **Zero-touch certificates.** Services must not ship static certs; certs are
  issued on demand from Sentin8:Acme at first handshake for a hostname.
- **Restart-transparent certificates.** A minted leaf must outlive the
  process: the first browser touch after any restart/reset must answer
  instantly, not stall behind a full Acme order round-trip (the 45 s
  first-touch stall class,).

## 3. Architecture & High-Level Design

```mermaid
graph TD
    A[Client] --> B[Sentin8:Proxy - L4 SNI router]
    B --> C[Service TLS listener - TlsListener / RawTcpListener]
    C --> D[WildcardCertResolver - exact + wildcard match, on-demand ACME fetch]
    C --> E[context_middleware]
    E --> E1[Strip client X-Sentin8-* headers]
    E --> E2[HostContextResolver - cache, then DB deduction]
    E --> E3[Inject X-Sentin8-* headers + client-cert headers]
    E --> F[axum Router - service handlers]
```

Components:

- **`Sentin8Tls` (builder entry point).** One handle per service process.
  Built from `Sentin8TlsConfig`; owns the mapping cache, the cert resolver,
  and the host-context resolver. `serve()` blocks until shutdown; in
  `TlsMode::Off` it degrades to plain HTTP for local development.
- **`WildcardCertResolver`** - implements `rustls::ResolvesServerCert`.
  Serves exact-match and wildcard (`*.parent`) certificates from memory;
  on an unknown SNI it fetches the certificate from Sentin8:Acme
  synchronously (blocking the handshake, see §5), caches it in memory, and
  persists it to the leaf cache dir (§7) so the next process boot pre-warms
  it without a mint.
- **`HostContextResolver` + `MappingCache`** - hostname → `Mapping`
  resolution. The cache is an in-memory layer consulted first; the
  authoritative path is Sentin8:Sys's owner API
  (`GET /v1/resolve/hostname`,) presented with the embedding
  service's cert-bound `{dash}-tls` M2M workload - the library holds NO
  SQL pool, so no service (platform or vertical) gains platform-database
  access by embedding it. **Tenant-plane entries are TTL-bounded**
  (§6): a Sys-resolved mapping is served from the cache
  for at most `SENTIN8_TLS_HOST_CONTEXT_TTL_SECONDS` (default 30 s)
  before the next request re-resolves - a first touch that raced an env
  provisioning (TLS warm-up before the env row existed) cannot poison
  the tenant's context for the process lifetime. PLATFORM-plane static
  entries (`{label}.ops.sys.{domain}`, resolved with zero lookups by
  construction) are exempt: their constants are compile-time-stable and
  TTL-evicting them would only add churn. The TTL is the BOUNDED-STALE
  compromise: invalidation events (the bus `identity:updated` sweep)
  remain the fleet-wide channel, but a resolver that never re-checks
  would make every env creation, custom-domain attach, or app-instance
  registration invisible until a service restart.
- **`context_middleware`** - axum layer performing the strip → resolve →
  inject pipeline (§6).
- **`TlsListener` / `RawTcpListener`** - TLS accept loops: axum-oriented
  (`serve`), optional-mTLS (`bind_with_client_auth`), and
  STARTTLS/implicit-TLS for non-HTTP protocols (`tcp.rs`).
- **Crypto provider** (`crypto.rs`) - rustls provider built on Graviola
  (memory-safe, ML-KEM-768 capable), keyed off `SENTIN8_TLS_PQ_MODE`:

  | Mode         | Key exchange               | TLS versions | Use case                    |
  |--------------|----------------------------|--------------|-----------------------------|
  | `exclusive`  | X25519MLKEM768 only        | TLS 1.3      | **Internal-plane default** - full PQ |
  | `hybrid`     | X25519MLKEM768 + classical | TLS 1.3      | **Edge-plane default** - classical fallback |

  There is no `classical` transport mode: ML-KEM is always offered and
  TLS is 1.3 only. `hybrid` is the only classical-compatible posture (it
  keeps a classical key-exchange fallback for unmanaged browsers); a
  TLS 1.2-only client is not served.

  **The mode is transport-only.** `SENTIN8_TLS_PQ_MODE` selects the
  key-exchange groups and TLS versions of a listener; it does NOT select
  the certificate signature family. A leaf's family is a property of the
  PLANE (sentin8-acme DESIGN §4.1d): internal leaves are always
  ML-DSA-65-signed (PQ family), browser-reached names are ECDSA (edge
  family), in every mode. A `classical` fleet therefore still serves
  PQ-signed internal leaves over TLS 1.2/1.3 classical key exchange - the
  leaf's signature family and the handshake's KEX family are independent,
  and both installers carry the PQ verification graft (`pq_verify.rs`) in
  every mode, so a PQ-signed chain verifies wherever it is trusted. The
  transport mode no longer drives the JWT signing family either (auth
  DESIGN §9a.9a).

  **Per-plane defaults: internal `exclusive`, edge `hybrid`.** With
  `SENTIN8_TLS_PQ_MODE` unset, a listener resolves its plane default:
  `sentin8_config::pq_mode_for(TlsPlane::Internal)` is `exclusive`
  (X25519MLKEM768 only), `pq_mode_for(TlsPlane::Edge)` is `hybrid`
  (X25519MLKEM768 with the classical fallback). The listener derives its
  plane from the service identity (`tls_plane_for_service`: the
  browser-reached services `sentin8:auth`, `bff`, `web`, `app`, `dash` are
  `Edge`; every other identity is `Internal`). `sentin8_pq_provider_for` /
  `sentin8_tls_versions_for` and the `TlsListener::bind*_for_plane`
  variants select the provider for a plane; the proxy's edge acceptor calls
  them with `TlsPlane::Edge`. An explicit `SENTIN8_TLS_PQ_MODE` (`hybrid` or
  `exclusive`) overrides both plane defaults; the retired `classical` word
  falls back to the plane default.

  **Two installers, two postures.** `install_platform_provider()` is
  SERVER-shaped and mode-keyed: it matches the fleet it runs inside, and a
  service process always has the mode from its environment. It is the
  WRONG choice for a client that dials a fleet it did not start in -
  `config::pq_mode()` falls back to `exclusive` when the variable is
  unset, so a CLI with no environment offered ML-KEM-only key exchange
  against a `classical` fleet and every handshake failed with
  `alert 40 (handshake_failure)` while `openssl s_client` (which offers
  everything) reached the same host instantly. `install_client_provider()`
  is CLIENT-shaped and env-free: it offers the SUPERSET (X25519MLKEM768
  first, every classical group behind it), so the same binary negotiates
  with a fleet in any mode. The PQ verification graft is present in both,
  so a PQ-signed chain verifies wherever it is trusted; an untrusted
  anchor still fails closed.

## 4. Key Traits and Data Structures

- **`Sentin8Tls`** - the process-level handle. Exposes
  `tls_listener(addr)` (axum TLS, optional mTLS when
  `SENTIN8_TLS_CLIENT_CA_PEM` is set), `raw_tcp_listener(addr)`
  (STARTTLS/implicit TLS), `host_context_resolver()` (for wiring
  `context_middleware`), and `serve(addr, app, …)`.
- **`WildcardCertResolver: ResolvesServerCert`** - SNI-aware cert source with
  in-flight dedup (`pending`) and a failure backoff cache (`failed`).
- **`TlsStreamExt`** - extension trait over the accepted TLS stream exposing
  `peer_cert_der()`: the client leaf certificate from an optional-mTLS
  handshake, consumed for the client-cert context headers.
- **`HostContextResolver`** - cache-first, Sys-owner-API-fallback hostname
  resolver producing a `Mapping` (database-free).
- **`Mapping`** (in `tls-contracts`) - the resolved context: `hostname`,
  `service`, `org_id`, `env_id`, optional `application_id` +
  `backend_url` (app-instance hostnames; `backend_url` is developer-provided
  metadata stored with the app listing, never a hardcoded slug→URL map).
- **`PeerClientCert`** - request extension placed by the accept loop carrying
  the mTLS peer certificate DER into `context_middleware`.
- **`TlsInfo`** - negotiated protocol version, cipher suite, and peer chain
  for `Received:`-header fragments and DANE TLSA verification input.
- **`TlsConfigBuilder`** (`config.rs`) - builds the `rustls::ClientConfig`
  the SDK's outbound clients (mTLS service calls, auth fetches) present:
  the CA chain, the `{leaf}-tls` client pair, and the PQ-aware provider.
- **`MlDsa65SigningKey` / `PqKeyProvider`** (`pq_sign.rs`) - ML-DSA-65
  handshake signing: the wrapper probes a PKCS#8 blob for the ML-DSA-65
  OID and resolves it to the in-process signer; classical keys fall through
  to the wrapped (graviola) provider unchanged.
- **`MlDsa65Verify` / `SlhDsaSha2_128sVerify`** (`pq_verify.rs`) -
  the in-process ML-DSA-65 / SLH-DSA-SHA2-128s `SignatureVerificationAlgorithm`
  impls. Graviola ships classical verification only; these extend its
  `WebPkiSupportedAlgorithms` (the `sentin8_pq_provider()` assembly merges
  them + the `SignatureScheme::ML_DSA_65` mapping) so the entire
  rustls plane - leaf cert chain validation, handshake
  `CertificateVerify`, and the `WebPkiServerVerifier`/
  `WebPkiClientVerifier` paths reqwest, the acceptor, and glide build -
  verifies PQ-signed certificates with no C in the verification path.
  The sqlx PostgreSQL transport is native-tls (system OpenSSL 3.5.x,
  PQ-capable on its own, outside the rustls process default - group
  DESIGN.md §3.2).
- **`Sentin8TlsConfig` / `TlsMode`** - env-derived configuration
  (`SENTIN8_TLS_MODE`, `SENTIN8_TLS_CLIENT_CA_PEM`, `SENTIN8_DOMAIN`,
  `SENTIN8_ACME_DIRECTORY_URL` / `SENTIN8_ACME_PORT`,
  `SENTIN8_TLS_SERVICE_IDENTITY`).

## 5. Rationale, Trade-offs, and Alternatives

- **Synchronous on-demand ACME fetch (blocking the handshake).** Rejected
  alternatives: (a) pre-warming all certs at startup - services would fetch
  certs for hostnames they never serve and startup would depend on Acme
  being Active; (b) returning `None` on first use and fetching in the
  background - the first connection for every hostname would be reset, and
  clients retry only by accident. The synchronous fetch gives
  "first handshake succeeds, eventually": an unknown SNI blocks up to the
  fetch, and concurrent handshakes for the same hostname wait on the
  in-flight fetch instead of duplicating it.
- **Failure backoff (30 s) on ACME fetches.** Without a negative cache, an
  unreachable Acme turns every TLS handshake into a fresh ACME round trip -
  an unbounded retry amplification. Failures are cached per hostname and
  retried after the backoff window; entries older than the backoff are
  pruned on insert so the per-SNI negative cache stays bounded
  (the SNI key space is client-controlled and must never accumulate
  unpruned for the process lifetime).
- **Only a fleet-owned hostname triggers an on-demand mint.**
  The SNI is client-controlled, so an undeclared name reaching a listener
  must not cause an Acme order. A name is eligible when it is a built-in
  local form, a hostname inside the service's configured `SENTIN8_DOMAIN`
  root (which covers the platform plane and every tenant hostname under
  it), or a custom org/app hostname the Sys owner API resolves
  (`GET /v1/resolve/hostname`). Anything else returns `None` (handshake
  refused) with no Acme round trip, and no negative-cache entry is
  consumed for it. The gate reuses the embedding service's `{service}-tls`
  identity and the same Sys answer the host-context resolver caches, so an
  env or app created after boot resolves within one TTL. A leaf already in
  the resolver is served from memory and never re-fetched.
- **Optional client auth with `allow_unauthenticated`.** Client
  certificate-binding (RFC 8705 `cnf`) must not break public clients
  (browsers, CLI sign-in). The listener *requests* a client cert and
  verifies it against the Acme Root CA when presented; anonymous handshakes
  are accepted and simply carry no peer-cert headers.
- **`PeerClientCert` as middleware state, not an `Extension` extractor.**
  The per-connection peer cert is captured once in the accept loop and
  promoted into request extensions by an infallible `State`-extractor
  middleware. An `Extension` extractor would 500 any nested router that
  predates the layer; `State` extraction cannot fail.
- **`connect_lazy` + pool cap 3.** The resolver needs at most one
  connection for deduction queries. An eagerly connected, default-sized pool
  across every service instance exhausts PostgreSQL connections and delays
  startup past the captain health-probe window. `connect_lazy` defers the
  connection until first use so the TLS listener binds immediately.
- **Domain-pattern deduction over a persisted hostname table.** Hostname →
  service mapping is derived from the uniform domain hierarchy
  (`{service}.{env}.{org}`, `bff.{app}.{env}.{org}`, …) with a suffix walk
  over registered org domains. A dedicated hostname table would be a second
  source of truth to keep consistent with org/env/app lifecycle events.
- **Cache consulted before deduction.** The `MappingCache` allows a service
  (or test) to pin explicit hostnames ahead of DB deduction; misses fall
  through to the authoritative DB path.

## 6.5 The persisted leaf cache

Minted server leaves persist to `{SENTIN8_SECRETS_DIR}/tls-certs/`
(`{hostname}.crt` + `{hostname}.key`, 0700 dir / 0600 files - the same
credential-custody discipline as the m2m workload pairs in
`{state_dir}/secrets/m2m-credentials/`; the caller-custody half of Acme's
`client_cert.issue` contract, applied to server leaves).

```mermaid
flowchart TD
    BOOT["process boot"] --> SCAN["scan tls-certs/ dir"]
    SCAN --> LOAD{"pair unexpired?"}
    LOAD -->|yes| ADD["add_cert → exact/wildcard map"]
    LOAD -->|no| DEL["delete expired pair (prune)"]
    ADD --> SERVE["handshakes served with zero mint"]
    SERVE --> MISS{"unknown SNI?"}
    MISS -->|yes| MINT["on-demand Acme fetch (§5 unchanged)"]
    MINT --> PERSIST["persist pair to tls-certs/ (0600)"]
    PERSIST --> SERVE
```

- **Load-or-mint, never load-only.** Expired, corrupt, or missing pairs
  never break serving: prewarm skips (and prunes) them, and the on-demand
  path re-mints exactly as before the cache existed.
- **Revocation posture (dev trade-off, documented).** A persisted leaf is
  honored until its natural expiry; an Acme-side revoke does not reach the
  file cache. The production posture (revocation list consulted at load
  time) is the scale-out path via a Sentin8:Storage-backed cache - it is
  deliberately NOT wired now because it would add an Acme/Storage
  dependency to the boot path (runtime dependency discipline: prewarm is a
  local disk read only).
- **Bounded disk cache (discipline on disk).** The SNI key space
  is client-controlled; prewarm loads at most `SENTIN8_TLS_CERT_CACHE_MAX`
  hostnames (default 256, newest-mtime first) and deletes expired pairs on
  load, so a public listener cannot accumulate unbounded files.
- **A leaf serves only the exposure class it was minted for.**
  Each cached leaf carries its class - `platform` (platform-CA signed) or
  `upstream` (public CA signed) - and the serve path compares it with the
  hostname's effective exposure, carried on the `Mapping` the host-context
  resolver already fetches from Sys (`GET /v1/resolve/hostname`). A
  platform-CA leaf is never served for a hostname whose effective exposure
  is `external` (an unmanaged browser does not trust the platform root); an
  upstream leaf is publicly trusted and serves either declaration. The
  effective exposure is the declared value collapsed through the
  force-internal override (`Exposure::effective`,
  `SENTIN8_ACME_FORCE_INTERNAL`): on a box with no outbound ACME path every
  name is signed by the platform CA, so the platform leaf ACME just minted
  stays eligible. The collapse is shared with ACME's order classification
  and the Sys owner answer, so the signer and the server cannot disagree.
  **The signature family is the plane's, not the mode's** (acme DESIGN
  §4.1d). An internal hostname's leaf is ML-DSA-65-signed (PQ family) in
  every `SENTIN8_TLS_PQ_MODE`; a browser-reached name (the platform-plane
  browser set, tenant `auth`/`bff`, app instances, and every `external`
  name) is ECDSA (edge family). The resolver is family-blind on purpose -
  it verifies whatever leaf ACME signed - and the family is chosen once by
  ACME's `family_for`, so the signer and the server cannot disagree.

  **Nothing is deleted on an exposure flip:** the ineligible leaf stays on
  disk, so flipping back finds it immediately, and the on-demand path mints
  the other class into its own directory (`platform/` vs `{env}/`). An
  unknown exposure serves what is cached and starts a detached lookup; the
  next handshake enforces. An ineligible leaf is logged at warn with its
  class and the exposure it was compared against - an `access_denied` with
  no diagnostic would hide a signer/server disagreement. The answer is
  memoized in the resolver with a 30 s stale-while-revalidate TTL: a stale
  entry keeps the gate enforced (it is never dropped) while one detached
  lookup re-resolves the declaration. The host-context cache TTL alone is
  not enough - it evicted the answer between handshakes, which left a
  low-traffic hostname on the platform leaf after its declaration flipped.

## 6. Internal Implementation & Invariants (Private Design)

- **Tenant-plane cache entries expire.** Every
  Sys-resolved mapping is stored with an insert timestamp
  (`MappingCache::set_at`) and `get` refuses entries older than the TTL
  (`SENTIN8_TLS_HOST_CONTEXT_TTL_SECONDS`, default 30 s, `0` = never
  expires for tests). The refused entry is deleted (lazy eviction - a
  stale entry never resurrects). The `context_middleware` miss path
  then re-resolves through Sys and re-caches, so an env created AFTER a
  service's first touch of its hostname is picked up within one TTL
  window without a restart. The platform-plane static pattern
  (`static_platform_mapping`) bypasses the cache entirely when its entry
  has aged out - the pattern itself is the source of truth (the system
  org/env are constants), so an expired platform entry is re-derived,
  not re-fetched. Boot-order safety is unchanged: the pattern needs no
  network, and a tenant miss whose Sys call fails keeps returning `None`
  (never a placeholder env) - see the Sys-side fail-closed contract
  (`sentin8-sys/DESIGN.md` §8).
- **The platform label map is a cache; an unknown label falls through.**
  `platform_service_for_label` answers from
  `SENTIN8_TLS_PLATFORM_LABELS` (captain-propagated per process) and then
  from the CLOSED core-platform leaf table
  (`sentin8_config::core_platform_service_for_label`), and `None`
  otherwise. It never fabricates an identity for a label it does not know.
  The map is boot-time state; a vertical enrolled after a service started
  is in the map ONLY on that service's next start, so the miss path MUST
  be the live owner API (step 3). Returning a synthesized
  `sentin8-{label}` here shadowed that path: `lend8-accounts.ops.sys…`
  resolved to the invented `sentin8:lend8:accounts`, acme's entitlement
  check compared it against the caller's `lend8-accounts-tls` identity and
  refused the order 403, and the only cure looked like restarting the
  fleet - when the registration contract is precisely that nothing running
  restarts. Closed table, miss to Sys, no restart ever. Invariant:
  `sentin8-tls` `context.rs` tests
  `unknown_label_does_not_fabricate_a_service` and
  `unknown_ops_label_is_not_a_static_mapping`, and the config crate's
  `core_platform_leaves_are_closed`.
- **Transaction-local tenant context.** `sentin8_set_tenant_context()` uses
  `set_config(..., true)` - the context evaporates at statement commit. The
  resolver opens ONE transaction, sets the SYSTEM tenant context on it, runs
  every deduction query on that same connection inside the transaction, then
  rolls back (read-only). Issuing any lookup on a pooled connection outside
  the transaction silently returns 0 rows under RLS.
- **Strip-before-inject trust model.** All `X-Sentin8-*` headers are stripped
  from client requests before any injection. The only legitimate source of
  client-cert headers is the `PeerClientCert` extension placed by the local
  TLS accept loop.
- **Repeated header lines are load-bearing.** The strip →
  inject pipeline rebuilds the header map with `append()` for every
  preserved header - a request may lawfully carry REPEATED header lines
  (the two-line `DPoP` proof shape is the RFC 9449 §4.1 forged-request
  negative the OIDF suite drives: the recipient MUST reject it with
  400/401, which requires the handler to SEE both lines). `insert()`
  collapses duplicates to the last value, silently blessing the forged
  shape as one valid proof (the live-found HAIP conformance gap: the
  credential endpoint answered 200). The proxy hop preserves the same
  contract (`sentin8-proxy` appends + logs a multi-DPoP warning) - the
  whole path suite → proxy → TLS middleware → handler is
  duplicate-transparent.
- **Health-endpoint bypass.** Captain health probes hit the service directly
  on `IP:port`, where the `Host` header is not a registered domain. Requests
  to `/health` / `/v1/health` skip host resolution (correlation ID only);
  without the bypass the middleware would 421 and the captain would kill
  healthy instances.
- **ACME endpoint resolution.** The Acme directory URL is resolved through
  service discovery (`sentin8:acme`); the HTTP client pins the discovered
  IP with `.resolve(sni_host, addr)` so the request carries the correct SNI
  - Acme's own TLS resolver can only find its bootstrap cert by hostname.
  No static fallback URL: if Acme is not yet Active, resolution fails fast.
- **Combined PEM split.** Acme's cert-download endpoint returns a combined
  PEM (cert chain followed by the private key) for locally-signed domains.
  The split locates the first private-key block and preserves original
  bytes - no DER re-encoding. The download's HTTP status is checked BEFORE
  the body is parsed: a refused download (403 "belongs to another
  workload", 404) answers a JSON problem document, not a PEM, and parsing
  it once reported "no private key block found" - hiding the refusal and
  re-driving the on-demand resolver's retry loop (live incident
  2026-12-28, platform backlog ACMT-1). The fetcher now reports the HTTP
  status and the problem detail.
- **Bootstrap certificates.** Services that must serve TLS before any ACME
  fetch is possible (Sentin8:Acme itself) register pre-issued certs via
  `Sentin8TlsBuilder::bootstrap_cert()`.
- **CN extraction is best-effort.** `X-Sentin8-Client-Cert-Thumbprint`
  (base64url SHA-256 of the DER, `x5t#S256`) is the security-relevant value
  validated by Sentin8:Auth; subject/issuer CNs are extracted by a minimal
  TLV scan (no full X.509 parser) and may be absent.
- **`block_in_place` requirement.** The on-demand cert fetch bridges the
  sync `ResolvesServerCert::resolve` into async ACME via
  `spawn_blocking` + `Handle::block_on`; services must run the
  multi-threaded tokio runtime (the shell default).
- **Bounded inbound connections.** The serve path sets an HTTP/1 header
  read timeout (with a `TokioTimer` - hyper's timeout needs a timer) so a
  connected-but-silent peer cannot hold its per-connection task and buffers
  forever; every platform transport is request/response or SSE-with-frames,
  so reaping silent connections never breaks a live stream. The TLS
  handshake runs inside the per-connection task: a stalled handshake delays
  one task, never the accept loop (unaccepted backlog, not service-wide
  stall). Both bounds are what keep idle services flat in RSS and fd count
  under keep-alive pools (BFF, captain probes) that hold connections
  indefinitely.
- **Waiters never starve the negative cache.** Handshakes racing an
  in-flight ACME fetch poll the cert map for up to 45 s; when the fetch
  eventually fails (transient Acme / proxy cold-start), a waiter that
  timed out must ALSO record the failure in the `failed` negative cache
  and clear `pending` - a waiter that exits without recording leaves
  `pending` stuck (the waiter before it owns the entry) and every
  subsequent handshake eats the full dead wait + `None` until a lucky
  post-backoff retry lands, turning one transient ACME hiccup into a
  ~3 min service-wide TLS outage for that hostname (observed: BFF→fdx
  502s across a whole e2e flow, recovery only via a later handshake).
- **The armed fetch must never park on the runtime.**
  `resolve()` runs inside the per-connection handshake task on a runtime
  worker. A `tokio::spawn`-ed fetch lands in the SAME worker's LIFO slot
  (worker-private, not stealable), and the first-touch hold's inline
  `std::thread::sleep`-poll then parks that worker - the armed fetch
  is not polled until the hold expires. Observed live: EVERY first-touch
  mint stalled exactly the 45 s hold window (mint itself ~100 ms), and
  five concurrent DCR retries parked five auth workers long enough for
  the proxy to see "no Active instances" for sentin8:auth and a example e2e
  globalSetup app install to 500. The fix is placement: the fetch (with
  its result handling - parse, register, persist, negative-cache arming,
  `pending` clear) runs as ONE `spawn_blocking` + `Handle::block_on`
  task on the BLOCKING pool, so it executes concurrently with the inline
  hold loops; the mint lands inside the wait and the handshake completes
  with the cert.
- **The cert fetch is owned by a DETACHED task, not the handshake.**
  `resolve()` runs inside the per-connection handshake task - when the
  peer resets (client gave up, probe timeout), the handshake future is
  dropped and a fetch spawned inline dies WITH it: Acme receives
  `new-account` and then silence (the order flow never completes), the
  `pending` marker leaks until a waiter timeout clears it, and every
  retry re-enters via the 30 s negative-cache gate - one peer abort
  suppresses cert issuance for that hostname for minutes (observed:
  `example-ca.prod.{org}` fetched at 02:15:42, no `new-order` ever
  arrived, recovery only at 02:18:56 when an unrelated handshake
  re-triggered the fetch → BFF→fdx 502 across the whole consent flow).
  The owner task must therefore be `tokio::spawn`-ed DETACHED: it
  survives the handshake abort, always clears/certifies `pending` and
  records `failed` on error, and waiters poll the maps against a hard
  deadline. `resolve()` itself never blocks on the Acme round trip -
  the SPAWNING handshake arms the fetch, then polls the same wait loop
  (FIRST-TOUCH HOLD, up to 45 s): a no-retry client (the OIDF suite's
  Java client, single-shot fetches) previously received `access_denied`
  for the ~100 ms the fetch takes and reported a spurious failure after
  every service restart. On failure the handshake returns `None`
  (next handshake re-arms post-backoff); concurrent handshakes use the
  already-pending branch unchanged.

## 7. Unresolved Questions / Future Designs

- **Leaf revocation propagation (follow-up): ** the persisted leaf
  cache honors a leaf until natural expiry; a Storage-backed cache with a
  revocation list consulted at load time is the production posture seam.
- The mapping-notify channel configuration exists but no LISTEN/NOTIFY loop
  consumes it; prefer the MemBus path (proxy lifecycle changes already ride
  it).
- DANE TLSA verification stays at consumers: the crate supplies raw chain
  material; a `DaneVerifier` helper is the seam.
- `TlsMode::Acme` is exercised via the acme service's upstream mode (DNS-01
  scoped, per-service clients) - the integration seam is the mode's config
  surface.
- **Client-certificate revocation (filed): ** the optional
  client-auth verifier trusts any Acme-CA chain to expiry - no CRL/OCSP
  feed exists. A stolen workload certificate remains handshake-valid until
  its natural expiry (revocation today = the `m2m:workloads` registry
  map's `enabled` flag, observed by services within their cache TTL).
  Target: Acme publishes a signed CRL; the `WebPkiClientVerifier` path
  consumes it.

### Token-free platform M2M identity

The optional-client-auth + header-injection surface is not just the
RFC 8705 `cnf` feed - for platform service→service calls it is **the entire
authentication** (auth DESIGN §4.3f): a caller presents its
`CN=m2m-{workload}` certificate in the handshake, this crate CA-verifies it
and injects `X-Sentin8-Client-Cert-Subject`/`-Thumbprint`, and the
receiving service trusts them exactly as it trusts `X-Sentin8-Env-Id`. No
M2M JWT exists on that path. The trust model is unchanged in kind -
strip-before-inject, single legitimate source (the `PeerClientCert`
extension from the local accept loop), CA verification before injection -
it simply becomes load-bearing for authorization inputs (the receiving
service resolves the CN against the boot-loaded `m2m:workloads` registry
map). Public clients (browsers, CLI sign-in) keep the
`allow_unauthenticated` behavior; human-facing JWT flows are untouched.

---

**Architecture & Design:** sentin8:tls and its underlying concepts were designed by [Hamid Jahanzad](https://www.linkedin.com/in/hamidjahanzad/).
