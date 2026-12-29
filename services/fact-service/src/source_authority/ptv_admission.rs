//! Current admission custody is reacquired after detached observation. Captured
//! inputs and historical Broker audience never substitute for current authority.
use super::*;
use openpc_multi_rpc::journal::VerifiedPtvJournalCandidate;
use pc_facts_core::{FactChainAnchor, FactObject, FactSubject, ptv_index::PtvIndexScope};
use pc_policy_core::ptv::PtvFactAdmissionProfile;
use tokio::time::Instant;

/// Stable governing pins. Identity may publish a new snapshot containing the
/// same authority; snapshot IDs and assertion issuance times are not pins.
#[derive(PartialEq)]
pub(super) struct PtvSourcePin {
    configuration_input_id: String,
    pub scope: PtvIndexScope,
    pub profile: PtvFactAdmissionProfile,
    pub source_digest: String,
    pub configuration_digest: Digest,
    pub configuration_source_digest: Vec<u8>,
    pub providers: Vec<CurrentFactProvider>,
    authority_digest: Digest,
}
impl PtvSourcePin {
    pub(super) fn capture(source: &AuthorizedPtvPublication) -> Result<Self> {
        let a = &source.authority;
        let authority = crate::state_value::canonical(&serde_json::json!({
            "participantId":a.participant_id,"privacyDomainId":a.privacy_domain_id,
            "principalId":a.principal_id,"credentialId":a.credential_id,"resourceId":a.resource_id,
            "participantEpoch":a.participant_epoch,"principalEpoch":a.principal_epoch,
            "workloadEpoch":a.workload_epoch,"platformContextId":a.platform_context_id,
            "platformAuthorityEpoch":a.platform_authority_epoch,
            "participantAuthorityEnvelopeId":a.participant_authority_envelope_id,
            "delegationEpoch":a.delegation_epoch,"permissionSourceDigest":a.permission_source_digest,
        })).map_err(|_|SourceAuthorityError::Binding)?;
        Ok(Self {
            configuration_input_id: source.configuration_input_id.clone(),
            scope: source.scope.clone(),
            profile: source.profile.clone(),
            source_digest: source.source_digest.clone(),
            configuration_digest: Digest::of(pc_policy_core::pc_cbor_1(
                &source.source.configuration,
            )),
            configuration_source_digest: source.source.publication_digest.clone(),
            providers: source.source.providers.clone(),
            authority_digest: Digest::of(authority),
        })
    }
}

pub(crate) struct ObservedPtvAdmission {
    pub(super) source_pin: PtvSourcePin,
    pub(crate) predecessor_digest: Option<String>,
    pub(super) operation_deadline: Instant,
    pub(super) valid_until_ns: u64,
    pub fact_candidate_id: String,
    pub candidate: VerifiedPtvJournalCandidate,
    pub subject: FactSubject,
    pub object: FactObject,
    pub anchor: FactChainAnchor,
    pub payload: Vec<u8>,
    pub provenance: Vec<u8>,
    pub observed_at_ms: u64,
    pub expires_at_ms: u64,
    pub first_use_valid_until_ms: Option<u64>,
    pub finality_anchor: [u8; 32],
}
impl ObservedPtvAdmission {
    pub(crate) fn operation_deadline(&self) -> Instant {
        self.operation_deadline
    }
    pub(crate) fn assert_fresh(&self) -> Result<()> {
        let now = now_ns()?;
        if Instant::now() >= self.operation_deadline
            || now >= self.valid_until_ns
            || now / 1_000_000 >= self.expires_at_ms
            || self.expires_at_ms <= self.observed_at_ms
            || self
                .first_use_valid_until_ms
                .is_some_and(|until| now / 1_000_000 >= until)
        {
            return Err(SourceAuthorityError::Expired);
        }
        Ok(())
    }
}

impl AuthorizedPtvPublication {
    pub(crate) async fn prepare_candidate(
        self,
        candidate: VerifiedPtvJournalCandidate,
    ) -> Result<PreparedPtvObservation> {
        let mut source = self;
        source.confirm_live().await?;
        source.validate_candidate_mapping(&candidate).await?;
        let plan = source.prepare_observation(candidate, None)?;
        source.close().await?;
        plan.assert_fresh()?;
        Ok(plan)
    }
    pub(crate) async fn prepare_retained(
        mut self,
        retained: Vec<crate::store::RetainedPtvSource>,
    ) -> Result<Vec<PreparedPtvObservation>> {
        self.confirm_live().await?;
        let plans = retained
            .into_iter()
            .map(|item| {
                let (candidate, predecessor, id) = item.into_parts();
                self.prepare_observation(candidate, Some((predecessor, id)))
            })
            .collect::<Result<Vec<_>>>()?;
        self.close().await?;
        Ok(plans)
    }
    fn prepare_observation(
        &self,
        candidate: VerifiedPtvJournalCandidate,
        retained: Option<(String, String)>,
    ) -> Result<PreparedPtvObservation> {
        let remaining = self
            .source
            .valid_until_ns
            .checked_sub(now_ns()?)
            .ok_or(SourceAuthorityError::Expired)?;
        let operation_deadline = Instant::now() + Duration::from_nanos(remaining);
        let plan = PreparedPtvObservation {
            pin: PtvSourcePin::capture(self)?,
            candidate,
            retained,
            expires_at_ms: self.expires_at_ms,
            valid_until_ns: self.source.valid_until_ns,
            operation_deadline,
            observation_deadline: operation_deadline.min(Instant::now() + Duration::from_secs(20)),
        };
        Ok(plan)
    }
    pub(crate) async fn revalidate_observation(
        &mut self,
        observed: &mut ObservedPtvAdmission,
    ) -> Result<()> {
        observed.assert_fresh()?;
        self.confirm_live().await?;
        if observed.source_pin != PtvSourcePin::capture(self)? {
            return Err(SourceAuthorityError::Changed);
        }
        if observed.predecessor_digest.is_none() {
            self.validate_candidate_mapping(&observed.candidate).await?;
        }
        self.source.valid_until_ns = self.source.valid_until_ns.min(observed.valid_until_ns);
        observed.expires_at_ms = observed.expires_at_ms.min(self.expires_at_ms);
        observed.assert_fresh()?;
        self.confirm_live().await
    }
    async fn validate_candidate_mapping(
        &mut self,
        candidate: &VerifiedPtvJournalCandidate,
    ) -> Result<()> {
        let projection = candidate.projection();
        let admission = &projection.admission;
        let ptv = admission
            .ptv
            .as_ref()
            .ok_or(SourceAuthorityError::Binding)?;
        // A signed source cannot choose a new interpretation. First
        // admission compares unchanged governed rules against the exact qualified
        // provider bindings acquired from current configuration; refreshes
        // instead retain the already admitted immutable original Fact.
        let mapping = &ptv.contract_source;
        let configured = super::ptv_queries::lock_original_method(
            &mut self.source.transaction,
            &self.scope,
            mapping,
            &admission.policy_generation_digest,
        )
        .await?;
        let chain = admission
            .chain
            .as_ref()
            .ok_or(SourceAuthorityError::Binding)?;
        if !super::ptv_binding::admission_rules_match(&configured.fact_profile, &self.profile)
            || configured.binding_revision != mapping.runtime_binding_revision
            || configured.method_revision != mapping.contract_method_policy_revision
            || configured.recipient_policy != ptv.recipient_policy
            || configured.chain_id != self.scope.chain_id.to_string()
            || configured.network_id != chain.network_id
            || format!("0x{}", configured.genesis_digest.as_str()) != self.scope.genesis_hash
            || pc_policy_core::wallet_rpc::wallet_address(
                &configured.contract_address.to_ascii_lowercase(),
            )
            .ok()
                != Some(mapping.contract_address)
            || configured.abi_digest != mapping.abi_digest
            || configured.canonical_signature != mapping.canonical_signature
            || configured.selector.to_ascii_lowercase()
                != format!(
                    "0x{}",
                    mapping
                        .selector
                        .iter()
                        .map(|v| format!("{v:02x}"))
                        .collect::<String>()
                )
        {
            return Err(SourceAuthorityError::Binding);
        }
        Ok(())
    }
}
