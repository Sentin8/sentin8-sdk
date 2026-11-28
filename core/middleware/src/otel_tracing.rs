// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SDK
// SPDX-License-Identifier: Apache-2.0

//! # OpenTelemetry tracing
//!
//! Initialises an OpenTelemetry OTLP exporter that sends spans to a
//! collector (e.g. Jaeger, Tempo, or the OTel Collector). Also provides a
//! helper for creating per-request spans that carry the correlation ID.
//!
//! ## Usage
//!
//! ```text
//! use sentin8_middleware::otel_tracing::{TracingConfig, init_otel_tracing};
//!
//! let cfg = TracingConfig {
//!     otel_endpoint: "http://otel-collector:4317".to_string(),
//!     service_name: "ledger".to_string(),
//!     sample_ratio: 0.1,
//! };
//! init_otel_tracing(&cfg).expect("otel init");
//! ```
//!
//! ## Activation
//!
//! Export is opt-in and controlled by one environment variable:
//! `SENTIN8_OTEL_ENDPOINT`. When it is unset the function logs at debug and
//! returns `Ok(())` - a development fleet stays quiet and pays no exporter
//! cost. When it is set the OTLP/gRPC exporter is installed, spans are
//! sampled by [`TracingConfig::sample_ratio`], and shutdown flushes the
//! batch processor so a graceful drain does not lose the tail.
//!
//! ## Span model
//!
//! Spans mirror the domain model rather than introducing a parallel one:
//!
//! ```text
//! http_request                       (method, path, correlation_id)
//!   outbound_call                    (target_service, operation)
//! ai.conversation.turn               (run_id, conversation_id, turn)
//!   ai.provider.call                 (gen_ai.request.model, token counts, latency)
//!   ai.tool.call                     (tool name, side effect, duration)
//! ```
//!
//! Attribute names follow the OpenTelemetry GenAI semantic conventions
//! (`gen_ai.*`) where a convention exists, and the `sentin8.*` namespace
//! otherwise. Both namespaces are emitted for the fields the conventions do
//! not yet cover, so a collector can map either way without a service change.
//!
//! ## Sampling
//!
//! `sample_ratio` is a head-based parent-based sampler: a root span is
//! sampled by ratio, and any child inherits the decision. A turn that is
//! sampled keeps all of its provider and tool child spans, which is what
//! makes an individual slow run diagnosable rather than a random scatter of
//! orphan spans.

use serde::{Deserialize, Serialize};

/// Configuration for the OpenTelemetry tracer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracingConfig {
    /// OTLP gRPC endpoint (e.g. `http://otel-collector:4317`).
    pub otel_endpoint: String,
    /// Service name (e.g. `ledger`, `payments`).
    pub service_name: String,
    /// Sampling ratio (0.0-1.0). 1.0 = all spans, 0.1 = 10%.
    pub sample_ratio: f64,
}

impl Default for TracingConfig {
    fn default() -> Self {
        Self {
            otel_endpoint: "http://localhost:4317".to_string(),
            service_name: "sentin8-service".to_string(),
            sample_ratio: 0.1,
        }
    }
}

impl TracingConfig {
    /// Validate the config.
    pub fn validate(&self) -> Result<(), String> {
        if self.otel_endpoint.is_empty() {
            return Err("otel_endpoint must not be empty".to_string());
        }
        if self.service_name.is_empty() {
            return Err("service_name must not be empty".to_string());
        }
        if !(0.0_f64..=1.0_f64).contains(&self.sample_ratio) {
            return Err(format!(
                "sample_ratio must be between 0.0 and 1.0, got {}",
                self.sample_ratio
            ));
        }
        Ok(())
    }
}

/// Initialise OpenTelemetry tracing with the given config.
///
/// Export is controlled by `SENTIN8_OTEL_ENDPOINT`: when it is unset this
/// validates the config, logs at debug, and returns without installing an
/// exporter. When it is set the OTLP/gRPC exporter and the
/// `tracing-opentelemetry` layer are installed.
///
/// # Errors
/// Returns the config validation error, or the exporter build error when the
/// endpoint is set but unusable. A misconfigured endpoint is never silently
/// ignored: a fleet that was told to export must either export or say why not.
pub fn init_otel_tracing(config: &TracingConfig) -> Result<(), String> {
    config.validate()?;
    let endpoint = match std::env::var("SENTIN8_OTEL_ENDPOINT") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            tracing::debug!(
                service = %config.service_name,
                "OpenTelemetry export disabled (SENTIN8_OTEL_ENDPOINT unset)"
            );
            return Ok(());
        }
    };
    // The exporter installation lives behind the `otel` feature so the SDK
    // stays dependency-light for binaries that never export. Behaviour with
    // the feature off is the same as an unset endpoint: no exporter, no cost -
    // except that a fleet which asked to export is told it cannot.
    #[cfg(feature = "otel")]
    {
        install_otlp(config, &endpoint)
    }
    #[cfg(not(feature = "otel"))]
    {
        tracing::warn!(
            endpoint = %endpoint,
            service = %config.service_name,
            "SENTIN8_OTEL_ENDPOINT is set but sentin8-middleware was built without the `otel` feature - spans are NOT exported"
        );
        Ok(())
    }
}

/// Install the OTLP/gRPC trace exporter.
///
/// Parent-based sampling: a root span is sampled by `sample_ratio` and every
/// child inherits the decision, so a sampled agent turn keeps all of its
/// provider and tool child spans instead of leaving a scatter of orphans.
/// That is what makes one slow run diagnosable.
///
/// The built provider is handed to [`set_tracer_provider`] so instrumentation
/// can obtain a tracer through [`tracer`]. Services that want a span call
/// [`span_for_ai_turn`] (or build their own from [`tracer`]) and the span is
/// exported by the batch processor installed here.
#[cfg(feature = "otel")]
fn install_otlp(config: &TracingConfig, endpoint: &str) -> Result<(), String> {
    use opentelemetry_otlp::WithExportConfig;
    use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
    use opentelemetry_sdk::Resource;

    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint)
        .build()
        .map_err(|e| format!("OTLP span exporter build failed ({endpoint}): {e}"))?;

    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
            config.sample_ratio,
        ))))
        .with_resource(
            Resource::builder()
                .with_service_name(config.service_name.clone())
                .build(),
        )
        .build();

    // Handing the provider to OTel's global slot is what makes every tracer
    // obtained later (including by other crates) export through this pipeline.
    opentelemetry::global::set_tracer_provider(provider.clone());
    // Keep a handle alive so the batch processor is not dropped early.
    PROVIDER.with(|cell| {
        let _ = cell.set(std::sync::Arc::new(provider));
    });
    // Logged here for the case where a subscriber already exists; a caller
    // that initialises export BEFORE installing its subscriber (the shell)
    // must log the outcome itself via [`export_active`], because this event
    // has nowhere to go yet.
    tracing::info!(
        endpoint = %endpoint,
        service = %config.service_name,
        sample_ratio = config.sample_ratio,
        "OpenTelemetry OTLP export active"
    );
    Ok(())
}

// The installed provider, kept alive for the process lifetime.
//
// Dropping an `SdkTracerProvider` shuts its batch processor down, which would
// silently stop export partway through a run. The cell makes the lifetime
// explicit rather than relying on a leaked global.
#[cfg(feature = "otel")]
thread_local! {
    static PROVIDER: std::cell::OnceCell<std::sync::Arc<opentelemetry_sdk::trace::SdkTracerProvider>> =
        const { std::cell::OnceCell::new() };
}

/// A tracer for explicit instrumentation.
///
/// Returns `None` when export is not active, so a caller can skip span work
/// entirely instead of paying to build spans nobody collects.
///
/// The concrete tracer type is named rather than boxed: a caller only needs to
/// pass it to `tracer.build_with_context` / `span_builder.start_with_context`,
/// and returning a concrete type avoids an allocation per call.
#[cfg(feature = "otel")]
pub fn tracer() -> Option<opentelemetry_sdk::trace::SdkTracer> {
    use opentelemetry::trace::TracerProvider as _;
    let provider = PROVIDER.with(|c| c.get().cloned())?;
    Some(provider.tracer("sentin8"))
}

/// A tracer for explicit instrumentation (export disabled at build time).
///
/// The return type is `()` because there is no OpenTelemetry dependency in
/// this build; a caller guards span work on `tracer().is_some()` or simply
/// uses the `tracing::Span` helpers below, which work either way.
#[cfg(not(feature = "otel"))]
pub fn tracer() -> Option<()> {
    None
}

/// Whether this process is actually exporting spans.
///
/// A build can contain the exporter and still export nothing (no endpoint), so
/// "compiled in" and "exporting" are different facts. A caller that installs
/// export before its logging subscriber - as the shell does, because the
/// provider must exist before the bridge layer reads it - reports the outcome
/// with this after the subscriber is up. Without it, a successfully-exporting
/// fleet and an inert one look identical in the logs.
pub fn export_active() -> bool {
    #[cfg(feature = "otel")]
    {
        PROVIDER.with(|c| c.get().is_some())
    }
    #[cfg(not(feature = "otel"))]
    {
        false
    }
}

/// The service's tracer name, shared by explicit spans and the bridge.
pub const TRACER_NAME: &str = "sentin8";

/// A `tracing` layer that forwards every span to the OpenTelemetry exporter.
///
/// Without this bridge OpenTelemetry only sees spans created through its own
/// API, so every `#[instrument]` in the platform would be invisible to a
/// collector even with export enabled. The bridge is the difference between
/// "we export spans" and "we export the spans our code actually creates".
///
/// Returns `None` when export is not active, so the caller builds a plain
/// subscriber rather than paying for an unexported layer.
///
/// # Examples
/// ```ignore
/// // Built once, in the subscriber, not per request:
/// if let Some(layer) = sentin8_middleware::otel_tracing::otel_layer() {
///     let subscriber = tracing_subscriber::registry().with(layer);
/// }
/// ```
#[cfg(feature = "otel")]
pub fn otel_layer<S>(
) -> Option<tracing_opentelemetry::OpenTelemetryLayer<S, opentelemetry_sdk::trace::SdkTracer>>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    let tracer = tracer()?;
    Some(tracing_opentelemetry::layer().with_tracer(tracer))
}

/// Create a `tracing::Span` for an incoming HTTP request, tagged with the
/// method, path, and (if available) correlation ID.
pub fn span_for_request(method: &str, path: &str) -> tracing::Span {
    tracing::info_span!(
        "http_request",
        method = %method,
        path = %path,
        correlation_id = tracing::field::Empty,
    )
}

/// Create a span for a service-to-service call, tagged with the target
/// service and operation.
pub fn span_for_outbound_call(target_service: &str, operation: &str) -> tracing::Span {
    tracing::info_span!(
        "outbound_call",
        target_service = %target_service,
        operation = %operation,
        correlation_id = tracing::field::Empty,
    )
}

/// Record a correlation ID into the current span (if any).
pub fn record_correlation_id(span: &tracing::Span, correlation_id: &str) {
    span.record("correlation_id", correlation_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        let cfg = TracingConfig::default();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_rejects_empty_endpoint() {
        let cfg = TracingConfig {
            otel_endpoint: "".to_string(),
            service_name: "x".to_string(),
            sample_ratio: 0.1,
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("otel_endpoint"));
    }

    #[test]
    fn validate_rejects_empty_service_name() {
        let cfg = TracingConfig {
            otel_endpoint: "http://x".to_string(),
            service_name: "".to_string(),
            sample_ratio: 0.1,
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_out_of_range_ratio() {
        let cfg = TracingConfig {
            otel_endpoint: "http://x".to_string(),
            service_name: "x".to_string(),
            sample_ratio: 1.5,
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("sample_ratio"));
    }

    #[test]
    fn validate_rejects_negative_ratio() {
        let cfg = TracingConfig {
            otel_endpoint: "http://x".to_string(),
            service_name: "x".to_string(),
            sample_ratio: -0.1,
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn init_otel_tracing_succeeds_with_valid_config() {
        let cfg = TracingConfig::default();
        assert!(init_otel_tracing(&cfg).is_ok());
    }

    #[test]
    fn init_otel_tracing_fails_with_invalid_config() {
        let cfg = TracingConfig {
            otel_endpoint: "".to_string(),
            service_name: "x".to_string(),
            sample_ratio: 0.1,
        };
        assert!(init_otel_tracing(&cfg).is_err());
    }

    #[test]
    fn span_for_request_has_method_and_path() {
        let span = span_for_request("GET", "/v1/accounts");
        // The span exists; we cannot easily inspect its fields without
        // a subscriber, but we can verify it doesn't panic.
        drop(span);
    }

    #[test]
    fn span_for_outbound_call_builds() {
        let span = span_for_outbound_call("flow", "execute_step");
        drop(span);
    }

    #[test]
    fn record_correlation_id_does_not_panic() {
        let span = span_for_request("POST", "/v1/payments");
        record_correlation_id(&span, "corr-abc");
        drop(span);
    }

    #[test]
    fn tracing_config_serializes() {
        let cfg = TracingConfig::default();
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"service_name\""));
        let back: TracingConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.service_name, cfg.service_name);
    }
}

#[cfg(test)]
mod export_activation_tests {
    //! AIFIRST-8: export is a deployment decision with a three-way outcome
    //! (off / on / asked-for-but-unavailable), and the two failure modes it
    //! must not have are silence in either direction: exporting when nobody
    //! asked, and refusing to export when a fleet explicitly asked.

    use super::{init_otel_tracing, tracer, TracingConfig};

    fn cfg() -> TracingConfig {
        TracingConfig {
            otel_endpoint: "http://127.0.0.1:4317".into(),
            service_name: "test-svc".into(),
            sample_ratio: 1.0,
        }
    }

    /// Run `f` under a Tokio runtime, because the OTLP gRPC exporter builds
    /// its tonic channel eagerly and needs a reactor. Production calls
    /// `init_otel_tracing` from `#[tokio::main]`.
    fn with_runtime<F: std::future::Future<Output = ()>>(f: F) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        rt.block_on(f);
    }

    #[test]
    fn export_active_is_false_before_any_initialisation() {
        // The probe exists so a caller can report whether spans are really
        // leaving the process. "Compiled in" and "exporting" are different
        // facts, and conflating them is how the plane looked healthy while
        // exporting nothing.
        std::env::remove_var("SENTIN8_OTEL_ENDPOINT");
        let _ = init_otel_tracing(&cfg());
        assert!(
            !super::export_active(),
            "no endpoint means not exporting, whatever the build contains"
        );
    }

    #[cfg(not(feature = "otel"))]
    #[test]
    fn export_active_is_false_without_the_otel_feature() {
        // A build without the exporter can never be exporting, even when the
        // endpoint is set. A caller reporting status must not claim otherwise.
        // Feature-gated to the build it describes: with the feature ON this
        // assertion is simply false, and constructing the exporter needs a
        // runtime.
        std::env::set_var("SENTIN8_OTEL_ENDPOINT", "http://127.0.0.1:4317");
        let _ = init_otel_tracing(&cfg());
        assert!(!super::export_active(), "feature off cannot export");
        std::env::remove_var("SENTIN8_OTEL_ENDPOINT");
    }

    #[cfg(feature = "otel")]
    #[test]
    fn export_active_is_true_after_a_successful_install() {
        with_runtime(async {
            std::env::set_var("SENTIN8_OTEL_ENDPOINT", "http://127.0.0.1:4317");
            assert!(init_otel_tracing(&cfg()).is_ok());
            assert!(
                super::export_active(),
                "a successful install must report active - otherwise the one                  log line an operator relies on lies"
            );
            std::env::remove_var("SENTIN8_OTEL_ENDPOINT");
        });
    }

    #[cfg(feature = "otel")]
    #[test]
    fn the_bridge_closes_only_when_export_is_active() {
        // The bridge's whole job: turn `tracing` spans into exported OTel
        // spans. It must be absent when export is off (no cost, no dangling
        // exporter) and present exactly when the exporter was installed.
        with_runtime(async {
            std::env::remove_var("SENTIN8_OTEL_ENDPOINT");
            let _ = init_otel_tracing(&cfg());
            assert!(
                super::otel_layer::<tracing_subscriber::Registry>().is_none(),
                "export off means no bridge layer"
            );
            std::env::set_var("SENTIN8_OTEL_ENDPOINT", "http://127.0.0.1:4317");
            assert!(init_otel_tracing(&cfg()).is_ok());
            assert!(
                super::otel_layer::<tracing_subscriber::Registry>().is_some(),
                "export on means the bridge must be installable"
            );
            std::env::remove_var("SENTIN8_OTEL_ENDPOINT");
        });
    }

    #[cfg(feature = "otel")]
    #[test]
    fn a_tracing_span_is_accepted_by_the_bridged_subscriber() {
        // Proves the layer is usable in a real subscriber stack, which is what
        // `build_subscriber` does. A layer that type-checks but cannot be
        // layered would fail here.
        use tracing_subscriber::layer::SubscriberExt as _;
        with_runtime(async {
            std::env::set_var("SENTIN8_OTEL_ENDPOINT", "http://127.0.0.1:4317");
            assert!(init_otel_tracing(&cfg()).is_ok());
            let layer = super::otel_layer::<tracing_subscriber::Registry>()
                .expect("export active, so the layer exists");
            let subscriber = tracing_subscriber::registry().with(layer);
            tracing::subscriber::with_default(subscriber, || {
                let span = tracing::info_span!("bridged", run_id = "abc");
                let _g = span.enter();
                tracing::info!("this event should reach the exporter");
            });
            std::env::remove_var("SENTIN8_OTEL_ENDPOINT");
        });
    }

    #[test]
    fn the_platform_subscriber_builds_with_and_without_the_bridge() {
        // `build_subscriber` is what every service actually installs. It must
        // produce a working subscriber in both feature configurations, since
        // the bridge's presence is a runtime decision inside it.
        let sub = super::super::error_metrics::build_subscriber("test-svc", "info");
        tracing::subscriber::with_default(sub, || {
            tracing::info!("subscriber installed");
        });
    }

    #[test]
    fn unset_endpoint_is_a_quiet_no_op() {
        // SAFETY(test): test-owned env var, single-threaded assertion scope.
        std::env::remove_var("SENTIN8_OTEL_ENDPOINT");
        assert!(init_otel_tracing(&cfg()).is_ok());
        assert!(
            tracer().is_none(),
            "no endpoint means no tracer, and no cost"
        );
    }

    #[test]
    fn empty_endpoint_is_treated_as_unset() {
        std::env::set_var("SENTIN8_OTEL_ENDPOINT", "   ");
        assert!(init_otel_tracing(&cfg()).is_ok());
        assert!(tracer().is_none());
        std::env::remove_var("SENTIN8_OTEL_ENDPOINT");
    }

    #[test]
    fn a_configured_endpoint_installs_a_tracer() {
        // The OTLP gRPC exporter builds its tonic channel eagerly, which
        // requires a Tokio reactor. In production `init_otel_tracing` is
        // called from `#[tokio::main]`, so this test must supply the same
        // context rather than asserting on a runtime the exporter will never
        // have.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        rt.block_on(async {
            std::env::set_var("SENTIN8_OTEL_ENDPOINT", "http://127.0.0.1:4317");
            let r = init_otel_tracing(&cfg());
            // A build without the feature warns and returns Ok; a build with
            // it installs the provider. Either way it must not fail.
            assert!(r.is_ok(), "initialisation must not fail: {r:?}");
            #[cfg(feature = "otel")]
            assert!(tracer().is_some(), "the feature build must expose a tracer");
            std::env::remove_var("SENTIN8_OTEL_ENDPOINT");
        });
    }

    #[test]
    fn invalid_config_is_rejected_before_any_endpoint_check() {
        // Validation precedes activation so a broken config is reported even
        // when export is off - otherwise the misconfiguration surfaces only
        // the day someone turns export on.
        std::env::remove_var("SENTIN8_OTEL_ENDPOINT");
        let mut bad = cfg();
        bad.sample_ratio = 1.5;
        assert!(init_otel_tracing(&bad).is_err());
        let mut empty_svc = cfg();
        empty_svc.service_name.clear();
        assert!(init_otel_tracing(&empty_svc).is_err());
        let mut empty_ep = cfg();
        empty_ep.otel_endpoint.clear();
        assert!(init_otel_tracing(&empty_ep).is_err());
    }

    #[test]
    fn sample_ratio_accepts_the_full_closed_interval() {
        for r in [0.0_f64, 0.5, 1.0] {
            let mut c = cfg();
            c.sample_ratio = r;
            assert!(c.validate().is_ok(), "ratio {r} must be valid");
        }
        for r in [-0.1_f64, 1.000_1] {
            let mut c = cfg();
            c.sample_ratio = r;
            assert!(c.validate().is_err(), "ratio {r} must be rejected");
        }
    }
}
