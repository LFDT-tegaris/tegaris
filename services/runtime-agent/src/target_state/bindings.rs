//! Current native policy/routing bindings shared by HTTP and event decisions.
use super::*;
use pc_runtime_types::{RuntimeBindings, RuntimeRequest};
impl TargetStateLease<'_> {
    pub(crate) fn runtime_bindings(
        &self,
        request: &RuntimeRequest,
        grant: &WorkloadAuthorization,
    ) -> RuntimeResult<RuntimeBindings> {
        let state = self;
        let capsule = state.active().capsule();
        let admitted = state.route_for_request(request)?;
        let active = capsule.digest()?;
        let scope = grant.authorization.facts();
        Ok(RuntimeBindings {
            participant_id: scope.participant_id.clone(),
            privacy_domain_id: scope.privacy_domain_id.clone(),
            workload_id: scope.workload_id.clone(),
            target_id: capsule.target_runtime_id.clone(),
            active_generation_digest: active.clone(),
            observed_generation_digest: active,
            policy_generation_digest: capsule.policy_bundle_digest.clone(),
            expected_policy_generation_digest: capsule.policy_bundle_digest.clone(),
            fact_generation_digest: capsule.policy_fact_state_digest.clone(),
            expected_fact_generation_digest: capsule.policy_fact_state_digest.clone(),
            route_profile_digest: capsule.routing_snapshot_digest.clone(),
            expected_route_profile_digest: capsule.routing_snapshot_digest.clone(),
            eligible_provider_profile_ids: vec![admitted.certification.provider_profile_id.clone()],
            provider_profile_digest: admitted.certification.provider_artifact_digest.clone(),
            expected_provider_profile_digest: admitted
                .certification
                .provider_artifact_digest
                .clone(),
        })
    }
}
