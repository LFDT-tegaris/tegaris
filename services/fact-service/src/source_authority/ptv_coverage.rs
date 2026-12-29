//! Detached canonicality proof. The signed predecessor pins every unchanged
//! occurrence to an already verified chain. Never infer coverage from height.
use super::ptv_admission::PtvSourcePin;
use super::*;
use pc_facts_core::ptv_index::PtvCoverage;
use std::{collections::BTreeMap, path::Path};
use tokio::time::Instant;

pub(crate) struct CoverageObservation {
    pin: PtvSourcePin,
    pub(crate) expires: u64,
    pub(crate) claims: PtvCoverage,
}
impl CoverageObservation {
    pub(crate) fn require_same_source(&self, source: &AuthorizedPtvPublication) -> Result<()> {
        if self.pin != PtvSourcePin::capture(source)? || now_ns()? / 1_000_000 >= self.expires {
            return Err(SourceAuthorityError::Changed);
        }
        Ok(())
    }
}
impl AuthorizedPtvPublication {
    pub(crate) async fn observe_coverage(
        mut self,
        anchors: &BTreeMap<u64, String>,
        providers: &openpc_multi_rpc::provider_connection::ConnectionRegistry,
        directory: &Path,
    ) -> Result<CoverageObservation> {
        self.confirm_live().await?;
        let pin = PtvSourcePin::capture(&self)?;
        let expires = self.expires_at_ms;
        let until = self.source.valid_until_ns;
        self.close().await?;
        let profile = &pin.profile;
        if profile.version != 2
            || pin.providers.len() < usize::from(profile.finality.required_observations)
        {
            return Err(SourceAuthorityError::Binding);
        }
        let now = now_ns()?;
        let deadline = Instant::now()
            + Duration::from_nanos(
                until
                    .checked_sub(now)
                    .ok_or(SourceAuthorityError::Expired)?,
            );
        let scope = (
            Uuid::parse_str(&pin.scope.participant_id)
                .map_err(|_| SourceAuthorityError::Binding)?,
            Uuid::parse_str(&pin.scope.privacy_domain_id)
                .map_err(|_| SourceAuthorityError::Binding)?,
        );
        let mut evidence = Vec::new();
        let mut confirmed = None;
        for provider in &pin.providers {
            let snapshot = super::provider::prepare_provider(
                provider, scope, directory, providers, deadline, true, None,
            )
            .await?;
            let connection = snapshot
                .capture_lease()
                .map_err(|_| SourceAuthorityError::Binding)?;
            let (digest, head) = openpc_multi_rpc::ptv_observation::observe_ptv_coverage(
                &connection,
                pin.scope.chain_id,
                &profile.genesis_digest,
                anchors,
                profile.finality.confirmations,
                deadline,
                &|| {
                    snapshot
                        .require_current()
                        .map_err(|_| pc_runtime_types::RuntimeError::GenerationMismatch)
                },
            )
            .await
            .map_err(|_| SourceAuthorityError::Binding)?;
            if confirmed.as_ref().is_some_and(|prior| prior != &head) {
                return Err(SourceAuthorityError::Changed);
            }
            confirmed = Some(head);
            evidence.push((&provider.artifact_digest, digest));
        }
        if now_ns()? >= until {
            return Err(SourceAuthorityError::Expired);
        }
        let (anchor_height, anchor_hash) = anchors
            .last_key_value()
            .map(|(n, h)| (*n, h.clone()))
            .unwrap_or((0, pin.scope.genesis_hash.clone()));
        let claims = PtvCoverage {
            pages: Vec::new(),
            entry_count: 0,
            observed_at_ms: now / 1_000_000,
            anchor_height,
            anchor_hash,
            profile_digest: format!(
                "sha256:{}",
                Digest::of(
                    profile
                        .to_cbor()
                        .map_err(|_| SourceAuthorityError::Binding)?
                )
                .as_str()
            ),
            evidence_digest: format!(
                "sha256:{}",
                Digest::of(pc_policy_core::pc_cbor_1(&evidence)).as_str()
            ),
        };
        Ok(CoverageObservation {
            pin,
            expires,
            claims,
        })
    }
}
