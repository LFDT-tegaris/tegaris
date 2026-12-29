//! Passive native custody and authenticated data-transition classification.
use super::*;

impl RuntimeAgent {
    /// Recognize only a fully verified direct data successor while its signed
    /// bootstrap pointer is being committed. Never return successor bytes as
    /// the requested installed generation, or classify invalid bytes as busy.
    pub fn read_canonical_data_snapshot_during_refresh(
        trust: &CapsuleTrust,
        fleet_public_key: &[u8],
        agent_public_key: &[u8],
        directory: &Path,
        expected_capsule: &Digest,
        admission: &dyn ArtifactAdmission,
    ) -> RuntimeResult<crate::data_refresh::DataSnapshotRead> {
        let fleet = RuntimeWireVerifier::from_public_key_bytes(fleet_public_key)?;
        let agent = RuntimeWireVerifier::from_public_key_bytes(agent_public_key)?;
        Self::read_canonical_activation_custody(
            trust,
            fleet_public_key,
            agent_public_key,
            directory,
            None,
            admission,
            |capsule, _, _, _, _, active, state| {
                if capsule.digest()? == *expected_capsule {
                    return crate::data_refresh::custody_snapshot(
                        capsule.clone(),
                        active,
                        state,
                        &fleet,
                    )
                    .map(crate::data_refresh::DataSnapshotRead::Current);
                }
                let previous = state
                    .previous
                    .as_ref()
                    .ok_or(RuntimeError::GenerationMismatch)?;
                let base = verify_custody(trust, &fleet, admission, &previous.custody)?;
                let receipt = verify_activation(trust, &fleet, &agent, &base, previous)?;
                if base.digest()? != *expected_capsule || receipt.status != 1 {
                    return Err(RuntimeError::GenerationMismatch);
                }
                crate::data_refresh::validate_same_policy_data_refresh(&base, capsule)?;
                let lineage = active
                    .custody
                    .policy_lineage
                    .as_ref()
                    .ok_or(RuntimeError::GenerationMismatch)?;
                if state.active_data_refresh.as_ref() != Some(lineage) {
                    return Err(RuntimeError::GenerationMismatch);
                }
                lineage.verify_historical_base(&fleet, capsule)?;
                crate::data_refresh::custody_snapshot(capsule.clone(), active, state, &fleet)
                    .map(crate::data_refresh::DataSnapshotRead::CompatibleTransition)
            },
        )
    }
}
