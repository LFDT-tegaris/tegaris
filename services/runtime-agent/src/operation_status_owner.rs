//! Caller-owned status is an independent local capability. It does not need a
//! provider route, current wallet association or permission to submit again.
use super::*;
use openpc_broker::write_dispatch::SubmissionBroker;
use openpc_multi_rpc::{
    submission_operation::SubmissionOwner, submission_status::OperationStatusView,
};
use pc_policy_core::invocation_capability::InvocationCapability;
use sha2::{Digest as _, Sha256};

impl TargetState {
    /// A repeated signed submission is securely bound by the original verified
    /// peer and exact signed identity. C17 requires its durable outcome before
    /// current profile, policy, session, route or evidence admission checks.
    /// This does not implement or grant the independent status-poll capability.
    pub(crate) fn repeated_submission_response(
        &self,
        broker: &SubmissionBroker,
        peer: &WorkloadPeer,
        body: &[u8],
        maximum_bytes: usize,
        response_budget: u64,
    ) -> RuntimeResult<Option<Vec<u8>>> {
        if broker.target_id() != self.agent.target_id {
            return Err(RuntimeError::TargetIdentity);
        }
        let envelope = crate::request_decode::strict_json_rpc_envelope(body, maximum_bytes)?;
        let Some(transaction) = crate::request_decode::signed_submission_identity(&envelope)?
        else {
            return Ok(None);
        };
        let now = wall_clock_ns()? / 1_000_000;
        if now < peer.not_before_ms() || now >= peer.not_after_ms() {
            return Err(RuntimeError::TargetIdentity);
        }
        let Some(view) = broker.repeated_submission_view(
            &transaction,
            peer.participant_id(),
            &self.privacy_domain_id,
            peer.workload_id(),
            &peer.submission_binding_digest()?,
        )?
        else {
            return Ok(None);
        };
        crate::operation_status_rpc::encode_response(&envelope["id"], &view, response_budget)
            .map(Some)
    }
}

impl CapturedTargetState {
    /// Internal read boundary. A response adapter must commit disclosure
    /// evidence and reapply this current-owner check at the release boundary.
    pub fn read_owned_submission_status(
        &self,
        broker: &SubmissionBroker,
        operation_id: &str,
        assertion: &IdentityAssertionEvidence,
    ) -> RuntimeResult<OperationStatusView> {
        let state = self.acquire()?;
        self.authorized_submission_status(&state, broker, operation_id, assertion)
            .map(|(status, _)| status)
    }

    fn authorized_submission_status(
        &self,
        state: &TargetStateLease<'_>,
        broker: &SubmissionBroker,
        operation_id: &str,
        assertion: &IdentityAssertionEvidence,
    ) -> RuntimeResult<(OperationStatusView, WorkloadAuthorization)> {
        if !uuid::Uuid::try_parse(operation_id)
            .is_ok_and(|id| id.get_version_num() == 7 && id.to_string() == operation_id)
        {
            return Err(RuntimeError::InvalidInput);
        }
        let capability = Self::status_capability(state)?;
        let now = wall_clock_ns()?;
        let (identity, principal) = state
            .identities
            .identity_for_peer(self.peer.workload()?, now)?;
        self.owner
            .identity_assertions
            .verify(assertion, &identity, now / 1_000_000)?;
        let owner = SubmissionOwner {
            actor_subject: None,
            participant_id: self.peer.participant_id().into(),
            privacy_domain_id: self.owner.privacy_domain_id.clone(),
            actor_principal_id: principal.into(),
            workload_id: self.peer.workload_id().into(),
        };
        // Unknown and foreign operations share the same closed denial.
        let (_, admission, _) = broker
            .lookup(operation_id, &owner)?
            .ok_or(RuntimeError::Denied)?;
        if admission.target_runtime_id != state.active().capsule().target_runtime_id {
            return Err(RuntimeError::Denied);
        }
        let grant = state
            .authorize_identity(
                &RuntimeInvocationAuthorityRequest {
                    capability,
                    resource_id: &admission.runtime_binding_id,
                    risk_class: admission
                        .risk_class
                        .as_deref()
                        .ok_or(RuntimeError::Denied)?,
                },
                assertion,
            )
            .inspect_err(|error| {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"owned_operation_status_denied",
                "operationId":operation_id, "boundary":"invocation_capability",
                "pcCode":error.pc_code()})
                );
            })?;
        pc_policy_core::rpc_policy::RpcSurfacePolicy::authorize_operation_status(
            &state.rpc_policies,
            &owner.participant_id,
            &owner.privacy_domain_id,
            &grant.authorization.facts().roles,
        )
        .inspect_err(|error| {
            eprintln!(
                "{}",
                serde_json::json!({"event":"owned_operation_status_denied",
                "operationId":operation_id, "boundary":"rpc_surface_policy",
                "selected_roles":grant.authorization.facts().roles,
                "pcCode":error.pc_code()})
            );
        })?;
        let status = broker
            .view(operation_id, &owner)?
            .ok_or(RuntimeError::Denied)?;
        let now = wall_clock_ns()?;
        state.active().revalidate(now)?;
        if now >= grant.valid_until_ns {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        Ok((status, grant))
    }

    fn status_capability(state: &TargetStateLease<'_>) -> RuntimeResult<InvocationCapability> {
        let capability = state
            .invocation_profile()
            .capability_for_method("pc_getOperationStatus")?;
        if capability != InvocationCapability::OperationStatusDisclosure {
            return Err(RuntimeError::Denied);
        }
        // The signed profile must select the canonical C17 method/result
        // registry. Only the authenticated original submitter can see its
        // already-known transaction hash in that registered six-field view.
        if state.invocation_profile().disclosure_policy_digest
            != crate::provider_response::call_result_disclosure_policy_digest()
        {
            return Err(RuntimeError::Denied);
        }
        Ok(capability)
    }

    fn authorized_wallet_status(
        &self,
        state: &TargetStateLease<'_>,
        submissions: &SubmissionBroker,
        operation_id: &str,
        body: &[u8],
        replay: &openpc_broker::BrokerService,
    ) -> RuntimeResult<(OperationStatusView, Digest, u64)> {
        let capability = Self::status_capability(state)?;
        let activated = state.active();
        if submissions.target_id() != activated.capsule().target_runtime_id {
            return Err(RuntimeError::TargetIdentity);
        }
        let peer = self
            .peer
            .human()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let now = wall_clock_ns()?;
        let claims = peer.lease.claims();
        let human = state.identities.human(&claims.sub, now)?;
        let authentication = human.authenticate_wallet_request(
            &peer.lease,
            &peer.evidence.proof,
            &Sha256::digest(body).into(),
            now,
        )?;
        replay.consume_wallet_request(&peer.lease, authentication.request(), now / 1_000_000)?;
        let owner = SubmissionOwner {
            actor_subject: Some(authentication.subject().clone()),
            participant_id: self.peer.participant_id().into(),
            privacy_domain_id: self.owner.privacy_domain_id.clone(),
            actor_principal_id: authentication.principal_id().into(),
            workload_id: String::new(),
        };
        let (_, admission, _) = submissions
            .lookup(operation_id, &owner)?
            .ok_or(RuntimeError::Denied)?;
        if admission.target_runtime_id != activated.capsule().target_runtime_id
            || admission.wallet_binding_id != claims.wallet_binding_id
            || admission.wallet_binding_epoch.to_string() != claims.wallet_epoch
        {
            return Err(RuntimeError::Denied);
        }
        state.check_emergency_scopes(&owner.actor_principal_id, &admission.runtime_binding_id)?;
        let selected = human.select_runtime_permissions(
            capability,
            &admission.runtime_binding_id,
            admission
                .risk_class
                .as_deref()
                .ok_or(RuntimeError::Denied)?,
            now,
        )?;
        let roles = selected.roles.into_iter().collect::<Vec<_>>();
        pc_policy_core::rpc_policy::RpcSurfacePolicy::authorize_operation_status(
            &state.rpc_policies,
            &owner.participant_id,
            &owner.privacy_domain_id,
            &roles,
        )?;
        let status = submissions
            .view(operation_id, &owner)?
            .ok_or(RuntimeError::Denied)?;
        let authority_digest = Digest::of(pc_runtime_types::canonical_bytes(&(
            &owner,
            roles,
            authentication.authority_vector_digest(),
            authentication.request().evidence_digest(),
            &activated.capsule().rpc_invocation_profile_digest,
            operation_id,
        ))?);
        Ok((
            status,
            authority_digest,
            selected.valid_until_ns.min(authentication.valid_until_ns()),
        ))
    }

    pub(crate) fn release_submission_status(
        &self,
        broker: &SubmissionBroker,
        decoded: &crate::operation_status_rpc::OperationStatusRequest,
        assertion: Option<&IdentityAssertionEvidence>,
        body: &[u8],
        replay: &openpc_broker::BrokerService,
    ) -> RuntimeResult<Vec<u8>> {
        let state = self.acquire()?;
        let (status, authority_digest, valid_until_ns) = match assertion {
            Some(assertion) => {
                let (status, grant) = self.authorized_submission_status(
                    &state,
                    broker,
                    &decoded.operation_id,
                    assertion,
                )?;
                let authority_digest = Digest::of(pc_runtime_types::canonical_bytes(&(
                    &grant.authorization,
                    grant.identity.workload()?,
                    &state.active().capsule().rpc_invocation_profile_digest,
                    &decoded.operation_id,
                ))?);
                (status, authority_digest, grant.valid_until_ns)
            }
            None => {
                self.authorized_wallet_status(&state, broker, &decoded.operation_id, body, replay)?
            }
        };
        let response = decoded.response(&status)?;
        let mut evidence = self.evidence().reserve_for_trace_until(
            state.active(),
            &decoded.request,
            &self.trace,
            valid_until_ns,
            wall_clock_ns()?,
        )?;
        let now = wall_clock_ns()?;
        state.active().revalidate(now)?;
        if now >= valid_until_ns {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        evidence.commit_operation_status(
            state.active(),
            &decoded.request,
            &decoded.operation_id,
            authority_digest,
            &response,
            now,
        )?;
        Ok(response)
    }
}
