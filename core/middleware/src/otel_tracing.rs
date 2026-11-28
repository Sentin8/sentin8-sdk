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
/// `tracing-opentelemetry` layer are installed, and the returned handle must
/// be shut down during graceful drain so the batch processor flushes.
///
/// # Errors
/// Returns the config validation error, or the exporter build error when the
/// endpoint is set but unusable. A misconfigured endpoint is never silently
/// ignored: a fleet that was told to export must either export or say why not.
pub fn init_otel_tracing(config: &TracingConfig) -> Result<(), String> {
    config.validate()?;
    let enabled = std::env::var("SENTIN8_OTEL_ENDPOINT")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    if !enabled {
        tracing::debug!(
            service = %config.service_name,
            "OpenTelemetry export disabled (SENTIN8_OTEL_ENDPOINT unset)"
        );
        return Ok(());
    }
    // The exporter installation lives behind the `otel` feature so the SDK
    // stays dependency-light for binaries that never export. Behaviour with
    // the feature off is the same as an unset endpoint: no exporter, no cost.
    #[cfg(feature = "otel")]
    {
        install_otlp(config)
    }
    #[cfg(not(feature = "otel"))]
    {
        tracing::warn!(
            endpoint = %config.otel_endpoint,
            service = %config.service_name,
            "SENTIN8_OTEL_ENDPOINT is set but sentin8-middleware was built without the `otel` feature - spans are NOT exported"
        );
        Ok(())
    }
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
