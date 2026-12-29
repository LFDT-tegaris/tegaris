//! Broker-source governance and the independent Fact producer retain live
//! Control custody. Evidence freshness is distinct from the operation deadline.
use super::*;
use crate::workload_authority::{AuthenticatedFactWorkload, FactIdentityTrust};
use openpc_multi_rpc::journal::PtvCandidatePin;
use pc_facts_core::ptv_index::PtvIndexScope;
use pc_policy_core::ptv::PtvFactAdmissionProfile;

pub struct AuthorizedPtvPublication {
    pub(crate) source: CurrentFactSource,
    pub(crate) configuration_input_id: String,
    pub(crate) scope: PtvIndexScope,
    pub(crate) profile: PtvFactAdmissionProfile,
    pub(crate) source_digest: String,
    pub(crate) expires_at_ms: u64,
    pub(crate) authority: crate::workload_authority::FactWorkloadAdmission,
}
impl AuthorizedPtvPublication {
    pub async fn confirm_live(&mut self) -> Result<()> {
        self.source.confirm_live().await
    }
    pub fn scope(&self) -> &PtvIndexScope {
        &self.scope
    }
    pub async fn close(self) -> Result<()> {
        self.source.close().await
    }
}
impl FactSourceAuthority {
    /// Authentication must precede this transaction: Identity publication takes
    /// the same Participant fence. Never call Identity while holding it.
    pub(crate) async fn acquire_ptv(
        &self,
        scope: &CandidateReadScope,
        profile_id: &str,
        pin: &PtvCandidatePin,
        authentication: AuthenticatedFactWorkload,
        trust: &FactIdentityTrust,
    ) -> Result<AuthorizedPtvPublication> {
        if pin.participant_id != scope.participant.to_string()
            || pin.privacy_domain_id != scope.privacy.to_string()
        {
            return Err(SourceAuthorityError::Binding);
        }
        let mut transaction = self.pool.begin().await?;
        if let Err(error) = ptv_queries::begin_source(&mut transaction, scope).await {
            transaction.rollback().await?;
            return Err(error);
        }
        let input =
            ptv_queries::lock_profile_input(&mut transaction, profile_id, &pin.runtime_target_id)
                .await?;
        let id: String = input.try_get("input_id")?;
        openpc_indexer_adapter::control_materialization::authorize_input(&mut transaction, &id)
            .await
            .map_err(|_| SourceAuthorityError::Binding)?;
        let bytes = ptv_queries::read_profile_configuration(&mut transaction, &id).await?;
        let expected: Vec<u8> = input.try_get("configuration_digest")?;
        let configuration_digest = Digest::of(&bytes);
        if expected != decode_digest_bytes(&configuration_digest)? {
            return Err(SourceAuthorityError::Binding);
        }
        let configuration = decode_active_invocation_configuration(&bytes, &configuration_digest)
            .map_err(|_| SourceAuthorityError::Binding)?;
        let profile = PtvFactAdmissionProfile::resolve(&configuration, profile_id)
            .map_err(|_| SourceAuthorityError::Binding)?;
        if profile.participant_id != pin.participant_id
            || profile.privacy_domain_id != pin.privacy_domain_id
            || profile.runtime_target_id != pin.runtime_target_id
            || profile.fact_producer_workload_id != authentication.workload_id()
        {
            return Err(SourceAuthorityError::Binding);
        }
        let credential_until = authentication.credential_valid_until_ms()?;
        let mut trust_until = credential_until;
        let mut providers = Vec::new();
        for selected in &profile.providers {
            let expected = format!("sha256:{}", selected.provider_profile_digest.as_str());
            let artifact = configuration
                .resource_artifacts
                .iter()
                .find(|artifact| {
                    artifact.artifact_kind == ConfigurationArtifactKind::ProviderProfile
                        && artifact.artifact_id == selected.provider_profile_id
                })
                .ok_or(SourceAuthorityError::Binding)?;
            openpc_multi_rpc::qualify_provider_profile(&artifact.payload_cbor, &expected)
                .map_err(|_| SourceAuthorityError::Binding)?;
            let (until, secret) = ptv_queries::lock_provider(
                &mut transaction,
                &selected.provider_profile_id,
                &expected,
            )
            .await?;
            trust_until = trust_until.min(until / 1_000_000);
            providers.push(CurrentFactProvider {
                provider_id: selected.provider_profile_id.clone(),
                artifact_digest: selected.provider_profile_digest.clone(),
                profile_cbor: artifact.payload_cbor.clone(),
                endpoint_secret_ref: secret,
            });
        }
        let now = now_ns()?;
        let expires_at_ms = (now / 1_000_000)
            .checked_add(profile.maximum_staleness_ms)
            .ok_or(SourceAuthorityError::Expired)?
            .min(trust_until);
        let operation_until = now
            .checked_add(30_000_000_000)
            .ok_or(SourceAuthorityError::Expired)?
            .min(
                trust_until
                    .checked_mul(1_000_000)
                    .ok_or(SourceAuthorityError::Expired)?,
            );
        let mut source = CurrentFactSource {
            transaction,
            configuration,
            providers,
            valid_until_ns: operation_until,
            publication_digest: decode_digest_bytes(&configuration_digest)?,
            participant: scope.participant,
            privacy: scope.privacy,
            genesis_hash: format!("0x{}", profile.genesis_digest.as_str()),
        };
        let ptv_scope = PtvIndexScope {
            participant_id: pin.participant_id.clone(),
            privacy_domain_id: pin.privacy_domain_id.clone(),
            runtime_target_id: pin.runtime_target_id.clone(),
            chain_id: profile
                .chain_id
                .parse()
                .map_err(|_| SourceAuthorityError::Binding)?,
            genesis_hash: source.genesis_hash.clone(),
        };
        ptv_scope
            .validate()
            .map_err(|_| SourceAuthorityError::Binding)?;
        let state = ptv_queries::lock_target(&mut source.transaction, &ptv_scope).await?;
        use pc_runtime_types::TargetState;
        if !matches!(
            state,
            TargetState::Discovered
                | TargetState::Staging
                | TargetState::Prepared
                | TargetState::XdsPending
                | TargetState::XdsAckedNotActive
                | TargetState::Activating
                | TargetState::ActiveMatched
                // Publication is source truth, not permission to serve. A
                // failed activation still needs fresh input for its recovery.
                | TargetState::Failed
        ) {
            return Err(SourceAuthorityError::Binding);
        }
        let authority = source
            .authorize_candidate(
                authentication,
                trust,
                &format!("urn:openpc:resource:{}", ptv_scope.runtime_target_id),
            )
            .await?;
        let source_digest = crate::signing::shard::digest_text(&pc_facts_core::sha256(
            &crate::state_value::canonical(&serde_json::json!({
                "purpose":"openpc:ptv-publication-source:v1", "scope":ptv_scope,
                "sourceAgentKeyDigest":Digest::of(&pin.agent_public_key),
                "profile":profile,"profileDigest":Digest::of(profile.to_cbor().map_err(|_|SourceAuthorityError::Binding)?),
                "configurationDigest":configuration_digest,"permissionSourceDigest":authority.permission_source_digest,
                "platformAuthorityEpoch":authority.platform_authority_epoch,
                "participantAuthorityEnvelopeId":authority.participant_authority_envelope_id,"delegationEpoch":authority.delegation_epoch
            })).map_err(|_|SourceAuthorityError::Binding)?));
        source.confirm_live().await?;
        if expires_at_ms <= now_ns()? / 1_000_000 {
            return Err(SourceAuthorityError::Expired);
        }
        Ok(AuthorizedPtvPublication {
            source,
            configuration_input_id: id,
            scope: ptv_scope,
            profile,
            source_digest,
            expires_at_ms,
            authority,
        })
    }
}
fn decode_digest_bytes(value: &Digest) -> Result<Vec<u8>> {
    value
        .as_str()
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .ok_or(SourceAuthorityError::Binding)
        })
        .collect()
}
