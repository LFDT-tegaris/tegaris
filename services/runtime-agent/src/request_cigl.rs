//! CIGL belongs to the captured installation, workload and provider route. Its
//! minimized decision joins the existing preflight/PDS/Broker evidence chain.
use super::*;
use openpc_multi_rpc::cigl::{
    authorization::{SignedMethodContext, evaluate_signed_method_profile},
    observer::{ObservationScope, observe_signed},
};
use pc_policy_core::cigl::program::{
    CurrentStateEvidence, StateValueReference, state::AnchoredStateValueV1,
};

type ReadInputs = (Option<(Digest, pc_policy_core::cigl::TraceLimits)>, u64);

fn read_inputs(
    captured: &CapturedRequestLease<'_>,
    request: &RuntimeRequest,
    purpose: ReadObservationPurpose,
) -> RuntimeResult<ReadInputs> {
    if request.method != "eth_call"
        || request.class != pc_runtime_types::RequestClass::Read
        || request.visibility.is_some()
        || request.deployment.is_some()
    {
        return Err(RuntimeError::Denied);
    }
    let rejected = |stage, error: &RuntimeError| {
        if purpose == ReadObservationPurpose::Analysis {
            eprintln!(
                "{}",
                serde_json::json!({"event":"cigl_analysis_rejected","stage":stage,"pcCode":error.pc_code()})
            );
        }
    };
    let subjects = captured
        .authorize_invocation()
        .inspect_err(|error| rejected("identity_authority", error))?;
    let facts = match purpose {
        ReadObservationPurpose::Analysis => captured.acquire_analysis_facts()?,
        ReadObservationPurpose::Serving => captured.acquire_required_facts()?,
    };
    let trace = match purpose {
        ReadObservationPurpose::Analysis => Some(
            captured
                .analysis_observation_context()
                .inspect_err(|error| rejected("settings", error))?,
        ),
        ReadObservationPurpose::Serving => captured.selected_cigl_profile()?.map(|profile| {
            (
                profile.grants().profile_digest.clone(),
                profile.definition().limits,
            )
        }),
    };
    pc_policy_core::invocation::evaluate_invocation(
        request.invocation.as_ref().ok_or(RuntimeError::Denied)?,
        captured.selected_policy()?,
        &subjects.authorization,
        &pc_policy_core::invocation::InvocationEvaluation {
            request_method: &request.method,
            request_class: request.class,
            request_digest: &request.request_digest,
            active_policy_generation: &captured.state().active().capsule().policy_bundle_digest,
            now_ms: wall_clock_ns()? / 1_000_000,
        },
    )
    .inspect_err(|error| rejected("root_policy", error))?;
    let until = facts
        .snapshots()
        .iter()
        .try_fold(subjects.valid_until_ns, |until, snapshot| {
            let fresh = u64::try_from(snapshot.fresh_until_ms)
                .ok()
                .and_then(|ms| ms.checked_mul(1_000_000))
                .ok_or(RuntimeError::ExpiredAuthorization)?;
            Ok::<_, RuntimeError>(until.min(fresh))
        })?;
    facts
        .revalidate()
        .map_err(|_| RuntimeError::GenerationMismatch)?;
    Ok((trace, until))
}

impl CapturedTargetRequest {
    pub(super) fn read_observation_inputs(
        &self,
        purpose: ReadObservationPurpose,
    ) -> RuntimeResult<ReadInputs> {
        read_inputs(&self.acquire()?, self.decoded().request(), purpose)
    }
}

struct CapturedStateEvidence<'a> {
    facts: &'a crate::fact_lease::FactLease,
    anchor: &'a VerifiedChainAnchor,
    participant: &'a str,
    privacy: &'a str,
}
impl CurrentStateEvidence for CapturedStateEvidence<'_> {
    fn read(
        &self,
        reference: &StateValueReference,
    ) -> RuntimeResult<pc_policy_core::invocation::ArgumentValue> {
        let snapshot = self
            .facts
            .snapshots()
            .iter()
            .find(|snapshot| snapshot.candidate_id == reference.fact.candidate_id)
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let digest = reference
            .fact
            .parsed_digest()
            .map_err(|_| RuntimeError::InvalidDigest)?;
        if snapshot.participant_id != self.participant
            || snapshot.privacy_domain_id != self.privacy
            || snapshot.generation_id != reference.fact.generation_id
            || snapshot
                .fact_digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
                != digest.as_str()
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        let value = self
            .facts
            .value(&reference.fact.candidate_id)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let anchor = self.anchor.anchor();
        AnchoredStateValueV1::read_at_anchor(
            value.payload(),
            anchor.chain_id,
            anchor.block_number,
            &anchor.block_hash,
            value.finality_anchor(),
        )
    }
}

impl CapturedRequestRoute {
    pub(super) fn record_read_commit(
        &self,
        decision: &pc_runtime_types::RuntimeDecision,
        witness: Option<&Digest>,
    ) -> RuntimeResult<()> {
        if self.read_cigl.is_none() {
            return Ok(());
        }
        if self.read_purpose != Some(ReadObservationPurpose::Serving)
            || decision.effect != pc_runtime_types::DecisionEffect::AllowForward
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let witness = witness.ok_or(RuntimeError::InvalidAuthorization)?;
        let mut committed = self
            .committed_read_witness
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        if committed.is_some() {
            return Err(RuntimeError::InvalidAuthorization);
        }
        *committed = Some(ReadDecisionWitness {
            decision_id: decision.decision_id.clone(),
            decision_digest: decision.decision_digest.clone(),
            decision_input_digest: decision.decision_input_digest.clone(),
            witness_digest: witness.clone(),
        });
        Ok(())
    }

    pub(super) fn validate_read_commit(
        &self,
        witness: Option<&Digest>,
        decision: Option<&pc_runtime_types::RuntimeDecision>,
    ) -> RuntimeResult<()> {
        use crate::decision_evidence::DecisionEvidenceStatus;
        if self.read_cigl.is_none() {
            return Ok(());
        }
        // Do not nest the route marker and durable evidence locks. PDS commits
        // evidence before installing this marker under its owner fence.
        let bound = self
            .committed_read_witness
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?
            .as_ref()
            .cloned()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        bound.validate_binding(witness, decision)?;
        let (id, evidence) = self
            .request
            .evidence()
            .read_for_trace(self.request.trace().as_str())?
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if id != bound.decision_id
            || evidence.request_digest != self.request.decoded().request().request_digest
            || wall_clock_ns()? >= evidence.valid_until_ns
            || !matches!(evidence.status, DecisionEvidenceStatus::Committed {
                effect:pc_runtime_types::DecisionEffect::AllowForward, decision_digest, decision_input_digest, ..
            } if decision_digest == bound.decision_digest && decision_input_digest == bound.decision_input_digest)
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(())
    }

    pub(super) fn revalidate_read_observation(
        &self,
        purpose: ReadObservationPurpose,
    ) -> RuntimeResult<()> {
        if self.read_purpose != Some(purpose) {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let captured = self.acquire()?;
        let (trace, until) = read_inputs(&captured, self.request.decoded().request(), purpose)?;
        let (source, _) = trace.ok_or(RuntimeError::Denied)?;
        if self.read_source_digest.as_ref() != Some(&source) || wall_clock_ns()? >= until {
            return Err(RuntimeError::GenerationMismatch);
        }
        self.validate_state(captured.state())
    }

    pub(super) fn analyze_observed_read_method(
        &self,
    ) -> RuntimeResult<openpc_multi_rpc::cigl::analysis::ObservedReadMethodAnalysis> {
        use openpc_multi_rpc::cigl::{
            analysis::{AnalysisSources, analyze_read_method},
            authorization::ReadMethodContext,
        };
        if self.read_purpose != Some(ReadObservationPurpose::Analysis) {
            return Err(RuntimeError::Denied);
        }
        let captured = self.acquire()?;
        let facts = captured.acquire_analysis_facts()?;
        let (source, _) = captured.analysis_observation_context()?;
        let root = captured
            .selected_policy()?
            .configured_identity()?
            .contract_method_policy_id();
        let observation = self
            .read_cigl
            .as_ref()
            .ok_or(RuntimeError::ResponseWithheld)?;
        let subjects = captured.authorize_invocation()?;
        let (configuration_bytes, policy_bytes) = captured.analysis_source_bytes()?;
        let configuration_digest = Digest::of(configuration_bytes);
        let policy_artifact_digest = Digest::of(policy_bytes);
        let route_digest = self.evidence.witness_set.material().semantic_digest()?;
        analyze_read_method(
            observation,
            &AnalysisSources {
                configuration_bytes,
                policy_bytes,
                root_contract_method_policy_id: root,
                observation_context_digest: &source,
            },
            &subjects,
            &ReadMethodContext {
                connection: self
                    .evidence
                    .connection
                    .record()
                    .map_err(|_| RuntimeError::GenerationMismatch)?,
                request: self.request.decoded().request(),
                anchor: &self.evidence.anchor,
                configuration_digest: &configuration_digest,
                policy_artifact_digest: &policy_artifact_digest,
                policy_generation_digest: &captured.state().active().capsule().policy_bundle_digest,
                route_witness_set_digest: &route_digest,
                grant_restrictions: None,
            },
            &|| {
                captured.authorize_invocation()?;
                facts
                    .revalidate()
                    .map_err(|_| RuntimeError::GenerationMismatch)?;
                self.validate_state(captured.state())
            },
        )
    }

    pub(super) fn validate_read_cigl(
        &self,
        captured: &CapturedRequestLease<'_>,
        facts: &crate::fact_lease::FactLease,
    ) -> RuntimeResult<Option<Digest>> {
        use openpc_multi_rpc::cigl::authorization::{
            ReadMethodContext, evaluate_read_method_profile,
        };
        if self.read_purpose == Some(ReadObservationPurpose::Analysis) {
            return Err(RuntimeError::Denied);
        }
        let Some(profile) = captured.selected_cigl_profile()? else {
            return if self.read_cigl.is_none() && self.read_purpose.is_none() {
                Ok(None)
            } else {
                Err(RuntimeError::GenerationMismatch)
            };
        };
        if self.read_purpose != Some(ReadObservationPurpose::Serving) {
            return Err(RuntimeError::Denied);
        }
        let observation = self
            .read_cigl
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let subjects = captured.authorize_invocation()?;
        let (configuration_digest, policy_artifact_digest) = profile.source_digests();
        let route_digest = self.evidence.witness_set.material().semantic_digest()?;
        let state = CapturedStateEvidence {
            facts,
            anchor: &self.evidence.anchor,
            participant: &subjects.authorization.facts().participant_id,
            privacy: &subjects.authorization.facts().privacy_domain_id,
        };
        let scoped_subjects = |method: &pc_policy_core::invocation::ValidatedInvocationPolicy| {
            captured.human_read_method_authorization(method, &subjects)
        };
        let deny_keys = captured.state().active().emergency_deny_keys();
        let base_activation = deny_keys
            .iter()
            .any(|key| key.starts_with(pc_policy_core::cigl::grants::READ_RESTRICTION_SCOPE_PREFIX))
            .then(|| captured.base_activation_digest())
            .transpose()?;
        let decision = evaluate_read_method_profile(
            observation,
            profile,
            &subjects,
            &state,
            &ReadMethodContext {
                connection: self
                    .evidence
                    .connection
                    .record()
                    .map_err(|_| RuntimeError::GenerationMismatch)?,
                request: self.request.decoded().request(),
                anchor: &self.evidence.anchor,
                configuration_digest,
                policy_artifact_digest,
                policy_generation_digest: &captured.state().active().capsule().policy_bundle_digest,
                route_witness_set_digest: &route_digest,
                grant_restrictions: base_activation.as_ref().map(|base_activation| {
                    pc_policy_core::cigl::grants::GrantRestrictions {
                        base_activation,
                        deny_keys,
                    }
                }),
            },
            matches!(
                &subjects.identity,
                openpc_pds::ActorIdentityBindings::HumanWallet(_)
            )
            .then_some(&scoped_subjects as &dyn Fn(&_) -> _),
            &|| {
                captured.authorize_invocation()?;
                facts
                    .revalidate()
                    .map_err(|_| RuntimeError::GenerationMismatch)?;
                self.validate_state(captured.state())
            },
        )?;
        pc_runtime_types::canonical_bytes(&(
            "openpc:eth-call-preflight:v1",
            observation.context().digest()?,
            observation.digest()?,
            decision.digest()?,
        ))
        .map(Digest::of)
        .map(Some)
    }

    pub(crate) fn provider_request_body(
        &self,
        anchor: &VerifiedChainAnchor,
        captured: &CapturedRequestLease<'_>,
    ) -> RuntimeResult<Vec<u8>> {
        if self.read_purpose == Some(ReadObservationPurpose::Analysis) {
            return Err(RuntimeError::Denied);
        }
        if matches!(&self.request.decoded().request().visibility,
            Some(read) if matches!(read.query, pc_runtime_types::VisibilityReadQuery::Events {
                operation: pc_runtime_types::event::EventOperation::Read, .. }))
        {
            let resource = pc_policy_core::visibility_policy::read_resource(
                &captured.state().visibility_resources,
                self.request.decoded().request(),
            )?;
            let binding = resource
                .contract_binding
                .as_ref()
                .ok_or(RuntimeError::InvalidAuthorization)?;
            let original = openpc_multi_rpc::parse_strict_json(self.request.decoded().body(), 16)
                .map_err(|_| RuntimeError::InvalidInput)?;
            let query =
                pc_policy_core::event_stream::query::EventLogQuery::parse(&original["params"][0])?;
            if !query.selector.matches_address(&binding.contract_address) {
                return Err(RuntimeError::InvalidAuthorization);
            }
            let bytes = self.request.decoded().hash_pinned_provider_body(anchor)?;
            let mut outbound = openpc_multi_rpc::parse_strict_json(&bytes, 16)
                .map_err(|_| RuntimeError::InvalidInput)?;
            // Only the prepared provider body is narrowed. Identity continues
            // verifying the immutable original signed body for every child.
            outbound["params"][0]["address"] =
                serde_json::Value::String(binding.contract_address.clone());
            return openpc_multi_rpc::rfc8785_canonical_bytes(&outbound)
                .map_err(|_| RuntimeError::InvalidInput);
        }
        match &self.read_cigl {
            Some(observation) => self
                .request
                .decoded()
                .unsigned_provider_body(observation.context(), anchor),
            None => self.request.decoded().hash_pinned_provider_body(anchor),
        }
    }

    pub(crate) async fn confirm_read_response_anchor(&self) -> RuntimeResult<()> {
        let Some(observation) = &self.read_cigl else {
            return Ok(());
        };
        if self.read_purpose != Some(ReadObservationPurpose::Serving) {
            return Err(RuntimeError::Denied);
        }
        let source = self
            .read_source_digest
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let route = self.evidence.witness_set.material().semantic_digest()?;
        let proof = observation
            .check_response_canonicality(
                &self.evidence.connection,
                self.request.decoded().request(),
                &self.evidence.anchor,
                &ObservationScope {
                    profile_digest: source,
                    route_witness_set_digest: &route,
                },
                &|| self.revalidate_dispatch(),
            )
            .await?;
        let mut admitted = self
            .read_response_anchor
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        if admitted.is_some() {
            return Err(RuntimeError::InvalidAuthorization);
        }
        *admitted = Some(proof);
        Ok(())
    }

    pub(super) fn read_release_custody(
        &self,
        body: &[u8],
        authorization: &crate::identity_state::WorkloadAuthorization,
        facts: &crate::fact_lease::FactLease,
    ) -> RuntimeResult<Digest> {
        let observation = self
            .read_cigl
            .as_ref()
            .ok_or(RuntimeError::ResponseWithheld)?;
        let sources: Vec<_> = facts
            .snapshots()
            .iter()
            .map(|snapshot| {
                (
                    &snapshot.candidate_id,
                    &snapshot.generation_id,
                    &snapshot.fact_digest,
                    snapshot.fresh_until_ms,
                )
            })
            .collect();
        let response_anchor_digest = self
            .read_response_anchor
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?
            .as_ref()
            .ok_or(RuntimeError::ResponseWithheld)?
            .digest()?;
        pc_runtime_types::canonical_bytes(&(
            "openpc:eth-call-filtered-release:v1",
            Digest::of(body),
            &self.request.decoded().request().request_digest,
            observation.digest()?,
            response_anchor_digest,
            // acquire() already checked current authority and exact non-PTV
            // components. Bind both passes to this request's original capture.
            self.request.captured_capsule_digest(),
            authorization.authorization.facts(),
            sources,
        ))
        .map(Digest::of)
    }

    pub(super) fn cigl_post_mine_expectation(
        &self,
        captured: &CapturedRequestLease<'_>,
    ) -> RuntimeResult<Option<openpc_multi_rpc::cigl::reconciliation::PostMineExpectation>> {
        if !captured.cigl_post_mine_required()? {
            return Ok(None);
        }
        let profile = captured
            .selected_cigl_profile()?
            .ok_or(RuntimeError::Denied)?;
        let observation = self
            .cigl_preflight
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let transaction = self
            .request
            .decoded()
            .signed_transaction()
            .ok_or(RuntimeError::Denied)?;
        openpc_multi_rpc::cigl::reconciliation::PostMineExpectation::capture(
            transaction,
            observation.trace().inspection(),
            profile.grants().profile_digest.clone(),
        )
        .map(Some)
    }
    /// Non-granting inspection of this exact captured request. The control
    /// analysis job still owns public authorization, durable storage and review;
    /// this entry cannot accept client frame paths or activate a profile.
    pub(super) fn analyze_observed_method(
        &self,
    ) -> RuntimeResult<openpc_multi_rpc::cigl::analysis::ObservedMethodAnalysis> {
        use openpc_multi_rpc::cigl::analysis::{AnalysisSources, analyze_signed_method};
        let captured = self.acquire()?;
        let facts = captured.acquire_analysis_facts()?;
        let (observation_context_digest, _) = captured.analysis_observation_context()?;
        let root = captured
            .selected_policy()?
            .configured_identity()?
            .contract_method_policy_id();
        let observation = self
            .cigl_preflight
            .as_ref()
            .ok_or(RuntimeError::ResponseWithheld)?;
        let subjects = captured.authorize_invocation()?;
        let (configuration_bytes, policy_bytes) = captured.analysis_source_bytes()?;
        let configuration_digest = Digest::of(configuration_bytes);
        let policy_artifact_digest = Digest::of(policy_bytes);
        let route_digest = self.evidence.witness_set.material().semantic_digest()?;
        let context = SignedMethodContext {
            grant_restrictions: None,
            connection: self
                .evidence
                .connection
                .record()
                .map_err(|_| RuntimeError::GenerationMismatch)?,
            request: self.request.decoded().request(),
            transaction: self
                .request
                .decoded()
                .signed_transaction()
                .ok_or(RuntimeError::Denied)?,
            anchor: &self.evidence.anchor,
            configuration_digest: &configuration_digest,
            policy_artifact_digest: &policy_artifact_digest,
            policy_generation_digest: &captured.state().active().capsule().policy_bundle_digest,
            route_witness_set_digest: &route_digest,
        };
        analyze_signed_method(
            observation,
            &AnalysisSources {
                configuration_bytes,
                policy_bytes,
                root_contract_method_policy_id: root,
                observation_context_digest: &observation_context_digest,
            },
            &subjects,
            &context,
            &|| {
                captured.authorize_invocation()?;
                facts
                    .revalidate()
                    .map_err(|_| RuntimeError::GenerationMismatch)?;
                self.validate_state(captured.state())
            },
        )
    }

    pub(super) fn method_cigl_context(
        &self,
        purpose: ObservationPurpose,
    ) -> RuntimeResult<Option<(Digest, pc_policy_core::cigl::TraceLimits)>> {
        let captured = self.acquire()?;
        match purpose {
            ObservationPurpose::Analysis => captured.analysis_observation_context().map(Some),
            ObservationPurpose::Submission => Ok(captured.selected_cigl_profile()?.map(|profile| {
                (profile.grants().profile_digest.clone(), profile.definition().limits)
            })),
        }
    }

    pub(super) async fn observe_method_cigl(
        &mut self,
        preflight: openpc_multi_rpc::write_preflight::WritePreflight,
        profile_digest: Digest,
        limits: pc_policy_core::cigl::TraceLimits,
        deadline: tokio::time::Instant,
        purpose: ObservationPurpose,
    ) -> RuntimeResult<()> {
        let route_digest = self.evidence.witness_set.material().semantic_digest()?;
        let (preflight, observation) = observe_signed(
            &self.evidence.connection,
            self.request.decoded().request(),
            self.request
                .decoded()
                .signed_transaction()
                .ok_or(RuntimeError::Denied)?,
            &self.evidence.anchor,
            &ObservationScope {
                profile_digest: &profile_digest,
                route_witness_set_digest: &route_digest,
            },
            preflight,
            limits,
            deadline,
            &|| self.revalidate_observation(purpose),
        )
        .await?;
        self.preflight = Some(preflight);
        self.cigl_preflight = Some(observation);
        Ok(())
    }

    pub(super) fn validate_method_cigl(
        &self,
        captured: &CapturedRequestLease<'_>,
        facts: &crate::fact_lease::FactLease,
    ) -> RuntimeResult<Option<Digest>> {
        let Some(profile) = captured.selected_cigl_profile()? else {
            return if self.cigl_preflight.is_none() {
                Ok(None)
            } else {
                Err(RuntimeError::GenerationMismatch)
            };
        };
        let observation = self
            .cigl_preflight
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let subjects = captured.authorize_invocation()?;
        let (configuration_digest, policy_artifact_digest) = profile.source_digests();
        let route_digest = self.evidence.witness_set.material().semantic_digest()?;
        let deny_keys = captured.state().active().emergency_deny_keys();
        let base_activation = deny_keys
            .iter()
            .any(|key| key.starts_with(pc_policy_core::cigl::grants::WRITE_RESTRICTION_SCOPE_PREFIX))
            .then(|| captured.base_activation_digest())
            .transpose()?;
        let context = SignedMethodContext {
            grant_restrictions: base_activation.as_ref().map(|base_activation| {
                pc_policy_core::cigl::grants::GrantRestrictions { base_activation, deny_keys }
            }),
            connection: self
                .evidence
                .connection
                .record()
                .map_err(|_| RuntimeError::GenerationMismatch)?,
            request: self.request.decoded().request(),
            transaction: self
                .request
                .decoded()
                .signed_transaction()
                .ok_or(RuntimeError::Denied)?,
            anchor: &self.evidence.anchor,
            configuration_digest,
            policy_artifact_digest,
            policy_generation_digest: &captured.state().active().capsule().policy_bundle_digest,
            route_witness_set_digest: &route_digest,
        };
        let revalidate = || {
            // Retain this synchronous capsule fence; do not reacquire an active
            // lease recursively or hold it across asynchronous provider work.
            captured.authorize_invocation()?;
            facts
                .revalidate()
                .map_err(|_| RuntimeError::GenerationMismatch)?;
            self.validate_state(captured.state())
        };
        let state = CapturedStateEvidence {
            facts,
            anchor: &self.evidence.anchor,
            participant: &subjects.authorization.facts().participant_id,
            privacy: &subjects.authorization.facts().privacy_domain_id,
        };
        evaluate_signed_method_profile(
            observation,
            profile,
            &subjects,
            &state,
            &context,
            &revalidate,
        )?
        .digest()
        .map(Some)
    }
}
