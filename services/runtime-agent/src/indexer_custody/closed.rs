//! Explicit empty Participant custody. This proves installation only and cannot
//! construct InstalledIndexerPolicies or authorize source/provider I/O.
use super::*;
use pc_policy_core::invocation::{
    active_invocation_participant_scope, decode_active_invocation_configuration,
    is_deny_all_generation,
};

pub enum NonInvocationPolicyCustody {
    Restrictions(InstalledIndexerPolicies),
    ClosedParticipant,
}

impl IndexerArtifactAdmission {
    pub fn admit_custody(
        &self,
        capsule: &RuntimeCapsule,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<(NonInvocationPolicyCustody, BTreeSet<Digest>)> {
        let (configuration_component, configuration, bytes) =
            self.configuration
                .in_capsule(&self.verifier, capsule, artifacts)?;
        let (policy_component, policy, policy_bytes) =
            self.policy.in_capsule(&self.verifier, capsule, artifacts)?;
        if policy.source_content_sha256 != capsule.semantic_model_digest
            || configuration.source_content_sha256 != capsule.named_set_registry_digest
        {
            return Err(RuntimeError::InvalidDigest);
        }
        let configured =
            decode_active_invocation_configuration(bytes, &configuration.source_content_sha256)?;
        if configured.participant_scope.is_none() {
            return self
                .admit_policies(capsule, artifacts)
                .map(|(policies, closure)| {
                    (NonInvocationPolicyCustody::Restrictions(policies), closure)
                });
        }
        let generation = decode_active_invocation_policy_generation(
            policy_bytes,
            &policy.source_content_sha256,
        )?;
        if !is_deny_all_generation(&generation)
            || !generation.required_facts.is_empty()
            || !generation.fact_conditions.is_empty()
            || !configured.resource_artifacts.is_empty()
            || capsule.policy_fact_state_digest != Digest::of(NO_FACT_PUBLICATION)
            || active_invocation_participant_scope(
                bytes,
                &configuration.source_content_sha256,
                &self.participant_id,
                &self.privacy_domain_id,
            )?
            .is_none()
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let validated = ValidatedInvocationPolicy::load_active(
            bytes,
            &configuration.source_content_sha256,
            policy_bytes,
            &policy.source_content_sha256,
            &ActiveInvocationScope {
                policy_generation_digest: &capsule.policy_bundle_digest,
                tenant_id: &self.participant_id,
                privacy_domain_id: &self.privacy_domain_id,
                workload_id: "",
            },
        )?;
        if !validated.is_empty() {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok((
            NonInvocationPolicyCustody::ClosedParticipant,
            BTreeSet::from([
                configuration_component.content_digest.clone(),
                configuration.source_content_sha256,
                policy_component.content_digest.clone(),
                policy.source_content_sha256,
            ]),
        ))
    }
}
