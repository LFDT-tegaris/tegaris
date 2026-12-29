//! Compose a signed method's root policy, trusted trace, reviewed profile,
//! registered targets, typed method constraints and current shared grants.
//! This is one required evidence layer; it does not reserve a nonce or send.
use super::{
    CrossCheckedTrace,
    observer::{ObservationScope, ObservedCiglTrace},
    read_observer::ObservedReadCiglTrace,
};
use crate::{
    provider_connection::{ConnectionRecord, now_ms},
    route_witness::VerifiedChainAnchor,
    signed_transaction::SignedTransaction,
};
use pc_policy_core::{
    cigl::{
        grants::{
            CurrentInteractionSubjects, GrantScope, InteractionSurface, MatchedInteraction,
            RequiredMethodInteraction,
        },
        profile::ValidatedMethodProfile,
        program::{CurrentStateEvidence, ProgramResult},
    },
    invocation::{
        ActiveInvocationScope, InvocationEvaluation, ValidatedInvocationPolicy,
        evaluate_invocation, evaluate_nested_contract_method, resolve_nested_contract_invocation,
    },
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeRequest, RuntimeResult, canonical_bytes};
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

fn authority_now_ns() -> RuntimeResult<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| RuntimeError::RuntimeUnavailable)?
        .as_nanos()
        .try_into()
        .map_err(|_| RuntimeError::RuntimeUnavailable)
}

pub struct SignedMethodContext<'a> {
    pub connection: &'a ConnectionRecord,
    pub request: &'a RuntimeRequest,
    pub transaction: &'a SignedTransaction,
    pub grant_restrictions: Option<pc_policy_core::cigl::grants::GrantRestrictions<'a>>,
    pub anchor: &'a VerifiedChainAnchor,
    pub configuration_digest: &'a Digest,
    pub policy_artifact_digest: &'a Digest,
    pub policy_generation_digest: &'a Digest,
    pub route_witness_set_digest: &'a Digest,
}

/// Read-specific context contains no signed transaction, nonce or signer.
pub struct ReadMethodContext<'a> {
    pub connection: &'a ConnectionRecord,
    pub request: &'a RuntimeRequest,
    pub anchor: &'a VerifiedChainAnchor,
    pub configuration_digest: &'a Digest,
    pub policy_artifact_digest: &'a Digest,
    pub policy_generation_digest: &'a Digest,
    pub route_witness_set_digest: &'a Digest,
    pub grant_restrictions: Option<pc_policy_core::cigl::grants::GrantRestrictions<'a>>,
}
impl<'a> SignedMethodContext<'a> {
    pub(super) fn method_context(&self) -> ReadMethodContext<'a> {
        ReadMethodContext {
            connection: self.connection,
            request: self.request,
            anchor: self.anchor,
            configuration_digest: self.configuration_digest,
            policy_artifact_digest: self.policy_artifact_digest,
            policy_generation_digest: self.policy_generation_digest,
            route_witness_set_digest: self.route_witness_set_digest,
            grant_restrictions: self.grant_restrictions,
        }
    }
}

pub(super) enum MethodObservation<'a> {
    Signed(&'a ObservedCiglTrace, &'a SignedTransaction),
    Read(&'a ObservedReadCiglTrace),
}
impl MethodObservation<'_> {
    pub(super) fn validate(
        &self,
        context: &ReadMethodContext<'_>,
        scope: &ObservationScope<'_>,
        now: u64,
    ) -> RuntimeResult<()> {
        match self {
            Self::Signed(observation, transaction) => observation.validate(
                context.connection,
                context.request,
                transaction,
                context.anchor,
                scope,
                now,
            ),
            Self::Read(observation) => observation.validate(
                context.connection,
                context.request,
                context.anchor,
                scope,
                now,
            ),
        }
    }
    pub(super) fn trace(&self) -> &CrossCheckedTrace {
        match self {
            Self::Signed(observation, _) => observation.trace(),
            Self::Read(observation) => observation.trace(),
        }
    }
    pub(super) fn code_digest(&self, address: &[u8; 20]) -> RuntimeResult<&Digest> {
        match self {
            Self::Signed(observation, _) => observation.code_digest(address),
            Self::Read(observation) => observation.code_digest(address),
        }
    }
    pub(super) fn digest(&self) -> RuntimeResult<Digest> {
        match self {
            Self::Signed(observation, _) => observation.digest(),
            Self::Read(observation) => observation.digest(),
        }
    }
    fn surface(&self) -> InteractionSurface {
        match self {
            Self::Signed(_, _) => InteractionSurface::RawSubmission,
            Self::Read(_) => InteractionSurface::EthCall,
        }
    }
}

pub struct MethodCiglDecision {
    request_digest: Digest,
    profile_digest: Digest,
    configuration_digest: Digest,
    policy_artifact_digest: Digest,
    policy_generation_digest: Digest,
    observation_digest: Digest,
    authority_digest: Digest,
    matches: Vec<MatchedInteraction>,
}
impl MethodCiglDecision {
    pub fn digest(&self) -> RuntimeResult<Digest> {
        canonical_bytes(&(
            "openpc:cigl-method-decision:v1",
            &self.request_digest,
            &self.profile_digest,
            &self.configuration_digest,
            &self.policy_artifact_digest,
            &self.policy_generation_digest,
            &self.observation_digest,
            &self.authority_digest,
            &self.matches,
        ))
        .map(Digest::of)
    }
    pub fn interaction_count(&self) -> usize {
        self.matches.len()
    }
}

/// `revalidate` retains the current installation/identity/route owners, including
/// revocations. No request-supplied frame path, principal or readiness is used.
pub fn evaluate_signed_method_profile(
    observation: &ObservedCiglTrace,
    profile: &ValidatedMethodProfile,
    subjects: &impl CurrentInteractionSubjects,
    state: &impl CurrentStateEvidence,
    context: &SignedMethodContext<'_>,
    revalidate: &impl Fn() -> RuntimeResult<()>,
) -> RuntimeResult<MethodCiglDecision> {
    revalidate()?;
    crate::governed_write::validate_runtime_signed_command(context.request, context.transaction)?;
    if context.request.deployment.is_some() || context.request.invocation.is_none() {
        return Err(RuntimeError::Denied);
    }
    evaluate_method_profile(
        MethodObservation::Signed(observation, context.transaction),
        profile,
        subjects,
        state,
        &context.method_context(),
        None,
        revalidate,
    )
}

pub fn evaluate_read_method_profile<S: CurrentInteractionSubjects>(
    observation: &ObservedReadCiglTrace,
    profile: &ValidatedMethodProfile,
    subjects: &S,
    state: &impl CurrentStateEvidence,
    context: &ReadMethodContext<'_>,
    scoped_subjects: Option<&dyn Fn(&ValidatedInvocationPolicy) -> RuntimeResult<S>>,
    revalidate: &impl Fn() -> RuntimeResult<()>,
) -> RuntimeResult<MethodCiglDecision> {
    revalidate()?;
    if context.request.method != "eth_call"
        || context.request.class != pc_runtime_types::RequestClass::Read
        || context.request.deployment.is_some()
        || context.request.visibility.is_some()
        || context.request.invocation.is_none()
    {
        return Err(RuntimeError::Denied);
    }
    context.request.validate_digest()?;
    evaluate_method_profile(
        MethodObservation::Read(observation),
        profile,
        subjects,
        state,
        context,
        scoped_subjects,
        revalidate,
    )
}

fn evaluate_method_profile<S: CurrentInteractionSubjects>(
    observation: MethodObservation<'_>,
    profile: &ValidatedMethodProfile,
    subjects: &S,
    state: &impl CurrentStateEvidence,
    context: &ReadMethodContext<'_>,
    scoped_subjects: Option<&dyn Fn(&ValidatedInvocationPolicy) -> RuntimeResult<S>>,
    revalidate: &impl Fn() -> RuntimeResult<()>,
) -> RuntimeResult<MethodCiglDecision> {
    let authorization = subjects.invocation_authorization()?;
    let facts = authorization.facts();
    let scope = ActiveInvocationScope {
        policy_generation_digest: context.policy_generation_digest,
        tenant_id: &facts.participant_id,
        privacy_domain_id: &facts.privacy_domain_id,
        workload_id: &facts.workload_id,
    };
    profile.validate_scope(
        context.configuration_digest,
        context.policy_artifact_digest,
        &scope,
    )?;
    let definition = profile.definition();
    let observation_scope = ObservationScope {
        profile_digest: &profile.grants().profile_digest,
        route_witness_set_digest: context.route_witness_set_digest,
    };
    let now = now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    let now_ns = authority_now_ns()?;
    subjects.require_current(now_ns)?;
    observation.validate(context, &observation_scope, now)?;
    if observation.trace().steps() == 0
        || observation.trace().inspection().limits() != definition.limits
    {
        return Err(RuntimeError::ResponseWithheld);
    }
    let frames = observation.trace().inspection().frames();
    let root = frames.first().ok_or(RuntimeError::ResponseWithheld)?;
    let code_at = |address: &[u8; 20]| observation.code_digest(address).cloned();
    let (root_policy, root_invocation) = resolve_nested_contract_invocation(
        std::slice::from_ref(profile.root_method()?),
        &definition.root_contract_method_policy_id,
        *root.target(),
        root.input().to_vec(),
        code_at,
    )?;
    if context.request.invocation.as_ref() != Some(&root_invocation) {
        return Err(RuntimeError::GenerationMismatch);
    }
    let evaluation = InvocationEvaluation {
        request_method: &context.request.method,
        request_class: context.request.class,
        request_digest: &context.request.request_digest,
        active_policy_generation: context.policy_generation_digest,
        now_ms: now,
    };
    evaluate_invocation(&root_invocation, root_policy, authorization, &evaluation)?;
    if let Some(program) = profile.program() {
        match program.evaluate_invocation(&root_invocation, root_policy, state) {
            ProgramResult::Allow => {}
            ProgramResult::Deny => return Err(RuntimeError::Denied),
            ProgramResult::Indeterminate(_) => return Err(RuntimeError::ResponseWithheld),
        }
    }
    let grant_scope = GrantScope {
        profile_id: &definition.profile_id,
        profile_revision: definition.revision,
        profile_digest: &profile.grants().profile_digest,
        participant_id: &facts.participant_id,
        privacy_domain_id: &facts.privacy_domain_id,
        surface: observation.surface(),
    };
    let mut common_roles = BTreeSet::new();
    if scoped_subjects.is_some() {
        let method_roles = root_policy
            .artifact()
            .method_required_roles
            .as_ref()
            .ok_or(RuntimeError::Denied)?;
        common_roles.extend(
            facts
                .roles
                .iter()
                .filter(|role| method_roles.is_empty() || method_roles.contains(role))
                .cloned(),
        );
        if common_roles.is_empty() {
            return Err(RuntimeError::Denied);
        }
    }
    let mut required = Vec::with_capacity(frames.len() - 1);
    let mut matches = Vec::with_capacity(frames.len() - 1);
    for frame in &frames[1..] {
        let (rule, method) = profile.reviewed_call(
            *frame.caller(),
            frame.kind(),
            *frame.target(),
            frame.input(),
        )?;
        if frame.message_value() > &rule.maximum_value {
            return Err(RuntimeError::Denied);
        }
        let (method, invocation) = resolve_nested_contract_invocation(
            std::slice::from_ref(method),
            &rule.contract_method_policy_id,
            *frame.target(),
            frame.input().to_vec(),
            code_at,
        )?;
        let interaction = RequiredMethodInteraction {
            interaction_id: &rule.interaction_id,
            runtime_binding_id: method.configured_identity()?.runtime_binding_id(),
            selector: method.selector(),
        };
        if let Some(resolve_subjects) = scoped_subjects {
            let frame_subjects = resolve_subjects(method)?;
            let frame_authorization = frame_subjects.invocation_authorization()?;
            evaluate_nested_contract_method(&invocation, method, frame_authorization, &evaluation)?;
            let method_roles = method
                .artifact()
                .method_required_roles
                .as_ref()
                .ok_or(RuntimeError::Denied)?;
            common_roles.retain(|role| method_roles.is_empty() || method_roles.contains(role));
            matches.extend(profile.grants().match_restricted_interactions(
                &[interaction],
                &grant_scope,
                &frame_subjects,
                authority_now_ns()?,
                Some(&mut common_roles),
                context.grant_restrictions.as_ref(),
            )?);
        } else {
            evaluate_nested_contract_method(&invocation, method, authorization, &evaluation)?;
            required.push(interaction);
        }
    }
    if scoped_subjects.is_none() {
        matches = profile.grants().match_restricted_interactions(
        &required,
        &grant_scope,
        subjects,
        now_ns,
        None,
        context.grant_restrictions.as_ref(),
    ).inspect_err(|error| {
        if matches!(error, RuntimeError::Denied) {
            eprintln!("{}", serde_json::json!({"event":"native_cigl_grants_denied",
                "request_digest":context.request.request_digest, "profile_digest":profile.grants().profile_digest,
                "gate":"CIGL_REQUIRED_METHOD_GRANTS", "required_count":required.len(), "truncated":required.len()>64,
                "required":required.iter().take(64).map(|method| serde_json::json!({
                    "interaction_id":method.interaction_id, "runtime_binding_id":method.runtime_binding_id,
                    "selector":method.selector})).collect::<Vec<_>>() }));
        }
    })?;
    }
    revalidate()?;
    let completed = now_ms().map_err(|_| RuntimeError::RuntimeUnavailable)?;
    subjects.require_current(authority_now_ns()?)?;
    observation.validate(context, &observation_scope, completed)?;
    Ok(MethodCiglDecision {
        request_digest: context.request.request_digest.clone(),
        profile_digest: profile.grants().profile_digest.clone(),
        configuration_digest: context.configuration_digest.clone(),
        policy_artifact_digest: context.policy_artifact_digest.clone(),
        policy_generation_digest: context.policy_generation_digest.clone(),
        observation_digest: observation.digest()?,
        authority_digest: Digest::of(canonical_bytes(facts)?),
        matches,
    })
}
