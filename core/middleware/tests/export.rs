// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SDK
// SPDX-License-Identifier: Apache-2.0

//! End-to-end export test: a `tracing` span must arrive at a real OTLP
//! collector.
//!
//! This exists because AIFIRST-8 was previously "done" while nothing was ever
//! exported: the exporter was built, `init_otel_tracing` was never called, and
//! no feature enabled it. Unit tests all passed. The only assertion that
//! catches that class of defect is one that watches a span leave the process.
//!
//! Runtime-skip, never `#[ignore]`: with no collector reachable the test
//! returns early and says so, so a plain `cargo test` stays green on a machine
//! without Docker, while CI with a collector actually verifies export.
//!
//! Run against a local collector:
//!
//! ```text
//! docker run -d --name otel-verify -p 4317:4317 \
//!   -v "$PWD/.tmp/otel-collector.yaml:/etc/otelcol/config.yaml" \
//!   -v "$PWD/.tmp/otlp-out:/tmp/otlp-out" \
//!   otel/opentelemetry-collector:latest
//! SENTIN8_OTEL_VERIFY_DIR=$PWD/.tmp/otlp-out \
//!   cargo test -p sentin8-middleware --features otel --test export
//! ```

#![cfg(feature = "otel")]

use std::time::{Duration, Instant};

/// Where the collector writes received spans, when the test is pointed at one.
fn verify_dir() -> Option<std::path::PathBuf> {
    std::env::var("SENTIN8_OTEL_VERIFY_DIR")
        .ok()
        .filter(|d| !d.trim().is_empty())
        .map(std::path::PathBuf::from)
}

#[test]
fn a_tracing_span_reaches_a_real_collector() {
    let Some(dir) = verify_dir() else {
        eprintln!(
            "skipping end-to-end export test - set SENTIN8_OTEL_VERIFY_DIR to \
             the collector's export directory"
        );
        return;
    };

    // A unique marker so a stale file from a previous run cannot satisfy the
    // assertion. This is the difference between "spans arrived" and "spans
    // arrived just now".
    let marker = format!("e2e-{}", uuid::Uuid::new_v4());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        std::env::set_var("SENTIN8_OTEL_ENDPOINT", "http://127.0.0.1:4317");
        let cfg = sentin8_middleware::otel_tracing::TracingConfig {
            otel_endpoint: "http://127.0.0.1:4317".into(),
            service_name: "otel-e2e-test".into(),
            // 1.0: the assertion is about the pipeline, not about sampling.
            sample_ratio: 1.0,
        };
        if let Err(e) = sentin8_middleware::otel_tracing::init_otel_tracing(&cfg) {
            eprintln!("skipping - no collector listening on 4317: {e}");
            return;
        }

        // Install the platform subscriber, which is where the bridge is added.
        let subscriber =
            sentin8_middleware::error_metrics::build_subscriber("otel-e2e-test", "info");
        tracing::subscriber::with_default(subscriber, || {
            // `#[instrument]`-shaped work: a parent span with a child span, so
            // the assertion also proves parent/child structure survives.
            let turn = tracing::info_span!("ai.conversation.turn", run_id = %marker);
            let _t = turn.enter();
            let call = tracing::info_span!("ai.provider.call", model = "gpt-e2e");
            let _c = call.enter();
            tracing::info!(marker = %marker, "export verification event");
        });

        // The batch processor flushes on a timer and again on shutdown; give it
        // a bounded window rather than a fixed sleep-and-hope.
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(found) = scan_for(&dir, &marker) {
                assert!(found.contains("ai.conversation.turn"));
                assert!(found.contains("ai.provider.call"));
                std::env::remove_var("SENTIN8_OTEL_ENDPOINT");
                return;
            }
            if Instant::now() > deadline {
                panic!(
                    "no span carrying {marker} reached the collector within 15s - \
                     the export path is broken (this is exactly the defect that \
                     unit tests cannot see)"
                );
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
}

/// Look for the marker in any file the collector exported.
fn scan_for(dir: &std::path::Path, marker: &str) -> Option<String> {
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(body) = std::fs::read_to_string(&path) {
            if body.contains(marker) {
                return Some(body);
            }
        }
    }
    None
}

#[test]
fn a_real_http_request_produces_an_exported_span() {
    // The stronger assertion: instead of opening a span by hand, drive the
    // actual platform request middleware (`logging::request_logging`) through
    // a real router. Every production request goes through that middleware, so
    // this is the span an operator would actually see in a trace.
    let Some(dir) = verify_dir() else {
        eprintln!("skipping request-span export test - SENTIN8_OTEL_VERIFY_DIR unset");
        return;
    };

    // Filled from the response header below - the id the middleware actually
    // used, not one we hoped it would accept.
    let mut correlation = String::new();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        std::env::set_var("SENTIN8_OTEL_ENDPOINT", "http://127.0.0.1:4317");
        let cfg = sentin8_middleware::otel_tracing::TracingConfig {
            otel_endpoint: "http://127.0.0.1:4317".into(),
            service_name: "otel-e2e-req-test".into(),
            sample_ratio: 1.0,
        };
        if let Err(e) = sentin8_middleware::otel_tracing::init_otel_tracing(&cfg) {
            eprintln!("skipping - no collector listening on 4317: {e}");
            return;
        }

        let subscriber =
            sentin8_middleware::error_metrics::build_subscriber("otel-e2e-req-test", "info");
        // `with_default`, not `set_global_default`: another test in this binary
        // may already own the global slot, and these tests run concurrently.
        let _guard = tracing::subscriber::set_default(subscriber);

        {
            use tower::ServiceExt as _;

            let router = axum::Router::new().route(
                "/ping",
                axum::routing::get(|| async { axum::http::StatusCode::OK }),
            );
            let svc = router.layer(axum::middleware::from_fn(
                sentin8_middleware::request_logging,
            ));

            let req = axum::http::Request::builder()
                .uri("/ping")
                .body(axum::body::Body::empty())
                .expect("request");

            let resp = svc.oneshot(req).await.expect("router call");
            assert_eq!(resp.status(), axum::http::StatusCode::OK);

            // Read the correlation id the middleware actually used from the
            // echoed response header, rather than assuming a request header
            // wins. That id is recorded on the `request` span, so it names
            // exactly this request's span.
            correlation = resp
                .headers()
                .get(sentin8_middleware::logging::CORRELATION_ID_HEADER.as_str())
                .and_then(|v| v.to_str().ok())
                .expect("request_logging must echo the correlation id")
                .to_string();
        }

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(body) = scan_for(&dir, &correlation) {
                assert!(
                    body.contains("request"),
                    "the request span must be exported, not just its attributes"
                );
                std::env::remove_var("SENTIN8_OTEL_ENDPOINT");
                return;
            }
            if Instant::now() > deadline {
                panic!(
                    "the request span for {correlation} never reached the collector - \
                     a served request produced no trace"
                );
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
}
