use super::*;
use crate::source_authority::ObservedPtvAdmission;
use pc_facts_core::{
    CanonicalFactIdentity, FactCompletenessScope, FactGapState, FactLifecycleState, FactRecord,
    PTV_FACT_SCHEMA_ID, fact_timestamp_from_ms,
};
pub(super) fn record(
    observed: &ObservedPtvAdmission,
    source: &AuthorizedPtvPublication,
    validated: &ValidatedAdmission,
    allocation: &super::super::identity::FactIdentityAllocation,
    signer: &PurposeBoundFactSigner,
) -> Result<FactRecord, FactStoreError> {
    let authority = &source.authority;
    let identity = CanonicalFactIdentity {
        fact_id: format!("urn:openpc:fact:{}", allocation.fact_id),
        fact_profile_id: format!("urn:openpc:fact-profile:{}", source.profile.profile_id),
        fact_semantic_version: pc_runtime_types::ptv_fact_schema::PTV_SCHEMA_VERSION.into(),
        fact_schema_id: PTV_FACT_SCHEMA_ID,
        fact_schema_version: pc_runtime_types::ptv_fact_schema::PTV_SCHEMA_VERSION.into(),
        fact_schema_digest: crate::signing::shard::digest_text(&*PTV_SCHEMA_DIGEST_V2),
        typed_subject: observed.subject.clone(),
        typed_object: observed.object.clone(),
        participant_id: format!("urn:openpc:participant:{}", source.scope.participant_id),
        privacy_domain_id: Some(format!(
            "urn:openpc:privacy-domain:{}",
            source.scope.privacy_domain_id
        )),
        platform_authority_epoch: authority
            .platform_authority_epoch
            .parse()
            .map_err(|_| FactStoreError::Lifecycle)?,
        participant_authority_envelope_id: format!(
            "urn:openpc:authority-envelope:{}",
            authority.participant_authority_envelope_id
        ),
        delegation_epoch: authority
            .delegation_epoch
            .parse()
            .map_err(|_| FactStoreError::Lifecycle)?,
        chain_anchor: observed.anchor.clone(),
        canonical_generation: allocation.generation,
        admission_policy_version: pc_facts_core::FACT_SCHEMA_VERSION_V1.into(),
        admission_policy_digest: crate::signing::shard::digest_text(&pc_facts_core::sha256(
            &source
                .profile
                .to_cbor()
                .map_err(|_| FactStoreError::Lifecycle)?,
        )),
        local_signing_key_id: signer.record_key_id()?,
        local_fact_digest: String::new(),
        fact_status: FactLifecycleState::Admitted,
    }
    .with_derived_digest()?;
    Ok(FactRecord {
        identity,
        value: observed.object.clone(),
        not_before: fact_timestamp_from_ms(validated.observed_at_ms())?,
        expires_at: fact_timestamp_from_ms(validated.fresh_until_ms())?,
        max_age_ms: observed.expires_at_ms - observed.observed_at_ms,
        completeness_scope: FactCompletenessScope {
            partition_id: format!(
                "urn:openpc:candidate-partition:{}",
                observed.fact_candidate_id
            ),
            range_start: observed.anchor.block_height,
            range_end: observed.anchor.block_height,
            record_count: 1,
            checkpoint_id: format!("urn:openpc:fact-checkpoint:{}", observed.fact_candidate_id),
            checkpoint_digest: crate::signing::shard::digest_text(&pc_facts_core::sha256(
                observed.candidate.original_cose(),
            )),
        },
        gap_state: FactGapState::Complete,
        source_digest: source.source_digest.clone(),
        derivation_digest: crate::signing::shard::digest_text(validated.payload_digest()),
        provenance_digest: crate::signing::shard::digest_text(validated.provenance_digest()),
        predecessor_digest: allocation
            .predecessor_digest
            .as_ref()
            .map(|v| crate::signing::shard::digest_text(v)),
        relationship_predecessor_digest: None,
        relationship_candidate_cose: None,
        snapshot_root: String::new(),
        delta_sequence: allocation.sequence,
        replacement_generation: None,
        reorg_replacement_of: None,
        admitted_at: allocation.admitted_at.clone(),
        finalized_at: None,
    }
    .with_single_entry_root()?)
}
