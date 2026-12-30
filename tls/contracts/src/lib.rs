// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SDK
// SPDX-License-Identifier: Apache-2.0

//! # tls-contracts
//!
//! Rust types and OpenAPI contract for TLS hostname resolution - the
//! `Mapping` type produced by host-context resolution and consumed as
//! `X-Sentin8-*` request headers by every backend service.

#![deny(missing_docs)]

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Certificate exposure of a hostname: who may serve its TLS leaf
/// (`sentin8-tls` README §6.5). The fleet declares it, the domain map records it, and the
/// TLS resolver reads it to decide whether a cached platform-CA leaf is
/// still eligible for the hostname.
///
/// The default is [`Exposure::Internal`]: an unknown or absent declaration
/// never enables a public-CA order (the fail-safe direction).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    /// The platform CA signs the leaf; HTTP-01 short-circuits.
    #[default]
    Internal,
    /// An upstream public CA signs the leaf - the hostname is reachable
    /// by an unmanaged browser.
    External,
}

impl Exposure {
    /// Stable lowercase name, as carried on the wire.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Internal => "internal",
            Self::External => "external",
        }
    }

    /// Parse a wire value; anything unrecognized is [`Exposure::Internal`]
    /// (fail-safe: an unknown value never enables a public CA order).
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "external" => Self::External,
            _ => Self::Internal,
        }
    }

    /// The exposure the fleet OPERATES under, given the force-internal
    /// override (`SENTIN8_ACME_FORCE_INTERNAL`).
    ///
    /// The override pins every name to the platform CA: the box has no
    /// outbound ACME path, so a declared `external` leaf is unsatisfiable.
    /// ACME signs with the same collapse (its order path records the
    /// effective value), so the leaf the issuer mints stays eligible for
    /// the hostname it was minted for.
    pub fn effective(self, force_internal: bool) -> Self {
        if force_internal {
            Self::Internal
        } else {
            self
        }
    }
}

/// A hostname → service + tenant mapping. Deduced at runtime by the
/// domain resolver from `sys.organizations`, `sys.environments`,
/// and `sys.app_instances` - no `domains` table needed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mapping {
    /// Synthetic identity of this mapping (freshly generated per deduction).
    pub id: Uuid,
    /// The resolved hostname (without port).
    pub hostname: String,
    /// The backend service identifier serving this hostname.
    pub service: String,
    /// The organization the hostname belongs to.
    pub org_id: Uuid,
    /// The environment the hostname belongs to (RLS tenant context).
    pub env_id: Uuid,
    /// The app instance bound to this hostname, when it is an app frontend
    /// or app BFF hostname (platform service hostnames carry `None`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_id: Option<Uuid>,
    /// Developer-provided backend URL for app hostnames (app metadata).
    pub backend_url: Option<String>,
    /// Certificate exposure the fleet declared for this hostname
    /// (`sentin8-tls` README §6.5). Absent on an older answer means [`Exposure::Internal`],
    /// the fail-safe default.
    #[serde(default)]
    pub exposure: Exposure,
    /// Creation timestamp of the deduction record.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Last update timestamp of the deduction record.
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

impl PartialEq for Mapping {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.hostname == other.hostname
            && self.service == other.service
            && self.org_id == other.org_id
            && self.env_id == other.env_id
            && self.application_id == other.application_id
            && self.backend_url == other.backend_url
            && self.exposure == other.exposure
        // Timestamps may differ at sub-second precision across a wire
        // hop; equality is identity+mapping content only.
    }
}

// Serde roundtrip tests pinning the wire contract.

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(s: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(s)
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    fn sample() -> Mapping {
        Mapping {
            id: uuid::Uuid::new_v4(),
            hostname: "auth.ops.sys.example.com".into(),
            service: "auth".into(),
            org_id: uuid::Uuid::new_v4(),
            env_id: uuid::Uuid::new_v4(),
            application_id: None,
            backend_url: None,
            exposure: Exposure::Internal,
            created_at: utc("2026-01-01T00:00:00Z"),
            updated_at: utc("2026-01-01T00:00:00Z"),
        }
    }

    #[test]
    fn mapping_roundtrip() {
        let m = sample();
        let v = serde_json::to_value(&m).unwrap();
        assert_eq!(v["hostname"], "auth.ops.sys.example.com");
        let back: Mapping = serde_json::from_value(v).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn mapping_optional_fields_omitted_when_none() {
        let m = sample();
        let v = serde_json::to_value(&m).unwrap();
        // application_id has skip_serializing_if - absent when None.
        assert!(v.get("application_id").is_none());
        // backend_url has NO skip attr - None serializes as null (wire
        // contract pinned here; services always emit the field).
        assert!(v.get("backend_url").is_some_and(|x| x.is_null()));
        let back: Mapping = serde_json::from_value(v).unwrap();
        assert!(back.application_id.is_none());
        assert!(back.backend_url.is_none());
    }

    #[test]
    fn mapping_app_backend_shape_roundtrip() {
        // App-hostname mapping: application_id + backend_url set -
        // backend_url is developer-provided metadata.
        let mut m = sample();
        m.application_id = Some(uuid::Uuid::new_v4());
        m.backend_url = Some("https://ebank-backend.example.com".into());
        let v = serde_json::to_value(&m).unwrap();
        assert!(v.get("application_id").is_some());
        assert_eq!(v["backend_url"], "https://ebank-backend.example.com");
        let back: Mapping = serde_json::from_value(v).unwrap();
        assert_eq!(back, m);
    }

    /// The exposure rides the mapping wire contract, and an
    /// answer from an older peer that omits it decodes as the fail-safe
    /// `Internal`.
    #[test]
    fn mapping_exposure_roundtrip_and_default() {
        let mut m = sample();
        m.exposure = Exposure::External;
        let v = serde_json::to_value(&m).unwrap();
        assert_eq!(v["exposure"], "external");
        let back: Mapping = serde_json::from_value(v).unwrap();
        assert_eq!(back.exposure, Exposure::External);
        assert_eq!(back, m);

        let mut bare = serde_json::to_value(sample()).unwrap();
        bare.as_object_mut().unwrap().remove("exposure");
        let back: Mapping = serde_json::from_value(bare).unwrap();
        assert_eq!(back.exposure, Exposure::Internal);
    }

    #[test]
    fn exposure_parse_is_fail_safe() {
        assert_eq!(Exposure::parse("external"), Exposure::External);
        assert_eq!(Exposure::parse(" EXTERNAL "), Exposure::External);
        assert_eq!(Exposure::parse("internal"), Exposure::Internal);
        assert_eq!(Exposure::parse(""), Exposure::Internal);
        assert_eq!(Exposure::parse("nonsense"), Exposure::Internal);
        assert_eq!(Exposure::default(), Exposure::Internal);
        assert_eq!(Exposure::External.as_str(), "external");
        assert_eq!(Exposure::Internal.as_str(), "internal");
    }

    /// The force-internal override pins every name to the platform CA: a
    /// declared `external` is unsatisfiable on a box with no outbound ACME
    /// path, so the effective exposure the resolver serves under is
    /// `Internal`. Off the override the declaration stands.
    #[test]
    fn exposure_effective_honours_force_internal() {
        assert_eq!(
            Exposure::External.effective(true),
            Exposure::Internal,
            "force-internal collapses a declared external onto the platform CA"
        );
        assert_eq!(Exposure::External.effective(false), Exposure::External);
        assert_eq!(Exposure::Internal.effective(true), Exposure::Internal);
        assert_eq!(Exposure::Internal.effective(false), Exposure::Internal);
    }
}
