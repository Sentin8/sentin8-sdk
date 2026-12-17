# Design Doc: sentin8-build-info (Compile-Time Build Identity)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](../../../LICENSE)
[![Docs](https://img.shields.io/badge/docs/read-3aa757.svg)](https://sentin8.dev/docs/sdk/facade)
[![Website](https://img.shields.io/badge/website-sentin8.dev-1a73e8.svg)](https://sentin8.dev/docs/sdk/facade)

## 1. Summary

`sentin8-build-info` exposes the compile-time identity of a Sentin8
binary: the **build hash** (source revision stamp), the **service
version** (`{CARGO_PKG_VERSION}+{git short hash}`), and the **build
profile** (`"release"` / `"debug"`, rendered by callers as a `.d`
postfix on debug builds). Every Sentin8 service surfaces the identity
in its startup banner and `/v1/health` payload so operators can verify
WHICH binary runs - per instance, per profile.

## 2. Motivation

- Operators and support tooling need to know **what is running**, not just
  what is deployed: rolling upgrades mean different instances of the same
  service can run different builds simultaneously, and a dev fleet's
  debug binary must be distinguishable from a release binary of the same
  commit at a glance.
- A bare `0.1.0` tells the operator nothing about WHICH source state is
  running; the git short hash pins the version to a commit in the owning
  repository.
- The identity must exist in *every* build environment (packaged .deb,
  local debug builds, CI) without requiring a git checkout or network
  access at build time - the *build system* (group Makefile, packaging
  rules) resolves the stamp, the crate never shells out to `git`.

## 3. Architecture & High-Level Design

```mermaid
graph TD
    A[Group Makefile / packaging build] -->|"inline env-prefix on the cargo line: SENTIN8_GIT_SHA + SENTIN8_BUILD_PROFILE"| C["option_env! in THIS crate (compile-time constant)"]
    B[Local / CI ad-hoc build] -->|unset| D["fallback: hash = version, profile = debug_assertions cfg"]
    C --> E["build_hash() → &'static str"]
    D --> E
    C --> V["version() → {CARGO_PKG_VERSION}+{git_sha} (or bare version when unstamped)"]
    D --> V
    C --> P["build_profile() → release | debug"]
    D --> P
    E --> L["LEAF dependents ONLY: each service binary, cli, captain"]
    V --> L
    P --> L
    L -->|"identity injected as a value"| S["sentin8-shell health/banner renderer"]
    L --> F[Startup banners, /health payloads, diagnostics]
    S --> F
    P --> G["callers render id() + profile postfix (debug → suffix '.d')"]
```

### The stamp is read by LEAVES, never by the shared plane

The identity is a **compile-time constant of the crate that is compiled
per repository** - and the dependency direction is what makes that
affordable. Two rules hold the design together:

1. **This crate reads the stamp at compile time.** `option_env!` is the
   correct mechanism: the value is fixed in the artifact, so a process
   spawned by the captain cannot be re-described by its supervisor's
   environment. A runtime read would do exactly that - the captain's
   variables would describe every service it launches - which is why the
   identity is not resolved at startup.
2. **Nothing shared depends on this crate.** The shared plane
   (`sentin8-shell`, re-exported by the facade to every service) must not
   depend on `sentin8-build-info`; it receives the identity as a value.
   This crate is a direct dependency of the **leaf** crates that are
   compiled once per repository - each service binary, the CLI, the
   captain.

Why the direction matters, stated as the property it buys: cargo
fingerprints an `option_env!` read as an undefined input of the crate
that expands it. When the read lives behind a shared crate, one
repository's hash recompiles that shared crate **and every crate above
it**, and leaves the superseded artifacts on disk beside the new ones -
the failure mode this design removes. When the read lives in a leaf
crate, a different hash recompiles only that leaf, and the shared
artifacts it links against stay valid and single.

| Approach | Consequence |
|---|---|
| `option_env!` inside the shared plane (`sentin8-shell`) | Each repository's hash recompiles the shared plane and every dependent service; superseded artifacts accumulate per repository. |
| Runtime `std::env::var` | No fingerprint churn, but a captain-spawned process reports the **captain's** environment, not the build that produced it. |
| Build script emitting a generated constant | No help: cargo fingerprints build-script output too, so a changed stamp still recompiles the crate and its whole dependent chain, with the same duplicate artifacts. It also adds a per-crate script the tree does not otherwise carry. |
| **`option_env!` in a leaf-only dependency** | A changed hash recompiles the leaf alone. Shared artifacts are built once and reused; the identity stays compile-time and immutable. |

The profile is the one part that needs no stamp at all: it is the
`debug_assertions` cfg the cargo profile itself bakes into the binary.

**Delivery shape.** The stamps ride the SAME shell line as the cargo
command - a single-space env-prefix like
`SENTIN8_GIT_SHA=$$(git rev-parse --short HEAD) $(CARGO) build …`. Make
runs each recipe LINE in its own shell, so any `export …` line issued
before the cargo line evaporates before cargo starts. The shell-side
`$$()` substitution (not make's `$(shell)`) keeps the resolution working
inside recipe loops. The hash resolves via PLAIN `git rev-parse` from the
shell's cwd - the prefix expands AFTER the recipe's `cd` into the repo
being built, so a repo-relative `git -C {repo}` would resolve from INSIDE
the repo and miss; the empty stamp is treated as unstamped by
`version()`, and the CLI banner renders `unknown`, never a blank.

Every cargo invocation through a group Makefile - builds, `test`, and the
`cargo run` control paths (`start`/`stop`/`status`/`enroll`) - carries
the prefix. A stamped build followed by an unstamped `cargo run` would
rebuild the leaf back to an unstamped identity (a flip-flop); because the
read now sits in a leaf crate, that flip-flop costs one leaf rebuild
rather than the shared plane. Ad-hoc builds outside the Makefiles are
unstamped by design (bare-version fallback).

Stamp resolution orders:

1. **Build hash**: `SENTIN8_BUILD_HASH` env var - set by the packaging
   build from the package version + timestamp (or manually for
   reproducible builds); fallback `CARGO_PKG_VERSION`.
2. **Git short hash**: `SENTIN8_GIT_SHA` env var - set by the group
   Makefile targets (`git rev-parse --short HEAD` of the repo being
   built) and by the packaging build; fallback: omitted from the
   rendered version.
3. **Build profile**: `SENTIN8_BUILD_PROFILE` env var (`release` /
   `debug`) - set by the group Makefile targets to match the active
   cargo profile; fallback: the `debug_assertions` cfg (the
   compile-time signal the binary itself carries into its profile).

**Both stamps are compile-time reads.** `SENTIN8_GIT_SHA` resolves through
`option_env!`, so the value is baked into the artifact and immutable for
the lifetime of the process - a service cannot report a revision other
than the one it was compiled from, whatever environment its supervisor
exports. The cost of that choice is that cargo fingerprints the variable
as a crate input, which is precisely why this crate is a **leaf-only**
dependency (see §5): a read behind the shared plane would recompile the
shared plane per repository.

**Scope of the stamp.** `SENTIN8_GIT_SHA` is per-repository, so it must
be a direct dependency of the crates compiled once per repository (each
service binary, the CLI, the captain) and never of a crate shared between
repositories. `SENTIN8_BUILD_HASH` is a packaging-run value with no
per-repository variance; it can be consumed anywhere.

## 4. Key Traits and Data Structures

- **`build_hash() -> &'static str`** - a `const fn`, so the value can be
  used in `const` contexts (static startup banners, embedded payload
  fields) as well as runtime expressions.
- **`version() -> &'static str`** - the full service identity:
  `{CARGO_PKG_VERSION}+{SENTIN8_GIT_SHA}` when the stamp is present,
  bare `{CARGO_PKG_VERSION}` otherwise. Also a `const fn`.
- **`build_profile() -> &'static str`** - `"release"` or `"debug"`; a
  `const fn`.
- **`id() -> String`** - `{version()}` plus the debug marker: an empty
  postfix on release, `".d"` on debug (`"0.3.0+5f3a9c1.d"`). The one
  call site for banners and health payloads; allocates (not a `const
  fn`) but is evaluated once per banner/health hit.

## 5. Rationale, Trade-offs, and Alternatives

- **`option_env!` over a runtime environment read.** Both avoid a build
  script, and a runtime read would equally avoid fingerprint churn - but
  it reports the **spawning process's** environment rather than the
  build's. A captain-launched service inherits the captain's variables,
  so the binary would describe its supervisor, not its own source state.
  A compile-time read cannot be re-described at runtime, which is the
  whole point of the identity.
- **Leaf-only dependency over a shared-plane read.** This is the decision
  that makes the compile-time read affordable. Cargo treats a crate's
  environment reads as its own inputs, so a read behind a shared crate
  makes EVERY repository's hash an input of that shared crate: switching
  between repositories recompiles the shared plane and the services above
  it, and leaves the superseded artifacts on disk. Placing the read in a
  crate that only leaves depend on confines the rebuild to the leaf that
  actually owns the revision.
- **A build script is rejected, not merely unnecessary.** A build script
  that emitted the hash as a generated constant would move the value into
  a file, but cargo fingerprints build-script output exactly as it
  fingerprints an environment read: a changed stamp still recompiles the
  crate and its entire dependent chain, with the same duplicate
  artifacts. It also introduces a per-crate build script the tree does
  not otherwise carry. The generated-constant approach therefore buys
  nothing here.
- **Version fallback over error.** `env!("CARGO_PKG_VERSION")` guarantees
  a non-empty, meaningful identity in every environment without failing
  compilation; a hard error would break all ad-hoc builds.
- **`debug_assertions` cfg as the profile fallback.** An ad-hoc `cargo
  build` outside the Makefile still reports the correct profile because
  the flag is baked into the binary by the cargo profile itself - no
  coordination with the build system required. An explicitly stamped
  `SENTIN8_BUILD_PROFILE` stays the primary (a cross-profile cached
  artifact still carries its own honest signal).
- **`.d` rendered by callers, not baked into `version()`.** The version
  string stays a pure `{version}+{hash}` identity (parseable, sortable);
  the profile marker is a *display* concern of the banner/health
  renderer. Baking it in would make the CLI's `{version}.{build_hash}`
  collapse logic and any semver-ish parsing see the marker as part of
  the version.
- **`const fn` over lazy static.** The value is known at compile time by
  construction; a runtime initializer adds nothing but cost.

## 6. Internal Implementation & Invariants (Private Design)

- **Invariants:**
  - `build_hash()` and `version()` never return an empty string.
  - Both values are stable for the lifetime of the process (compile-time
    constants).
  - When `SENTIN8_BUILD_HASH` is unset at compile time, the build hash
    equals `CARGO_PKG_VERSION`.
  - When `SENTIN8_GIT_SHA` is unset at compile time, `version()` equals
    `CARGO_PKG_VERSION` exactly (no dangling `+`).
  - `build_profile()` is exactly one of `"release"` / `"debug"` in every
    build.
  - `id()` ends with `.d` **iff** the build profile is `debug`.
  - **Dependency invariant:** no crate shared between repositories
    depends on this crate. Violating it does not break correctness; it
    reintroduces per-repository recompilation of the shared plane, which
    is the cost this design exists to remove.
- **No runtime dependency** on environment, filesystem, or git - once
  compiled, the identity is fixed.

## 7. Unresolved Questions / Future Designs

- None currently.

---

**Architecture & Design:** sentin8:build-info and its underlying concepts were designed by [Hamid Jahanzad](https://www.linkedin.com/in/hamidjahanzad/).
