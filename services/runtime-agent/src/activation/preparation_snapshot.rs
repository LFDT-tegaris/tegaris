//! Authenticated historical preparation inspection; never activation authority.
use super::*;

impl RuntimeAgent {
    /// Read one atomic journal snapshot without acquiring its writer. Callers
    /// must revalidate through the normal native mutation owner after inspection.
    pub fn read_canonical_preparation(
        trust: &CapsuleTrust,
        fleet_public_key: &[u8],
        agent_public_key: &[u8],
        directory: &Path,
        admission: &dyn ArtifactAdmission,
    ) -> RuntimeResult<Option<RuntimeCapsule>> {
        Self::read_canonical_preparation_kind(
            trust,
            fleet_public_key,
            agent_public_key,
            directory,
            admission,
        )
        .map(|prepared| prepared.map(|(capsule, _)| capsule))
    }

    /// The boolean identifies authenticated data-only lineage, not authority
    /// to replace custody. The native mutation owner rechecks the actual journal.
    pub fn read_canonical_preparation_kind(
        trust: &CapsuleTrust,
        fleet_public_key: &[u8],
        agent_public_key: &[u8],
        directory: &Path,
        admission: &dyn ArtifactAdmission,
    ) -> RuntimeResult<Option<(RuntimeCapsule, bool)>> {
        let fleet = RuntimeWireVerifier::from_public_key_bytes(fleet_public_key)?;
        let agent = RuntimeWireVerifier::from_public_key_bytes(agent_public_key)?;
        Self::read_canonical_activation_custody(
            trust,
            fleet_public_key,
            agent_public_key,
            directory,
            None,
            admission,
            |active, _, _, _, _, _, state| {
                let Some(prepared) = &state.prepared else {
                    return Ok(None);
                };
                let capsule = verify_custody(trust, &fleet, admission, prepared)?;
                if capsule.previous_capsule_digest.as_ref() != Some(&active.digest()?)
                    || capsule.generation <= active.generation
                    || prepared.policy_lineage != state.prepared_data_refresh
                {
                    return Err(RuntimeError::GenerationMismatch);
                }
                let digest = capsule.digest()?;
                for signed in &state.receipts {
                    if agent.verify_receipt(signed)?.capsule_digest == digest {
                        return Err(RuntimeError::GenerationMismatch);
                    }
                }
                Ok(Some((capsule, prepared.policy_lineage.is_some())))
            },
        )
    }
}
