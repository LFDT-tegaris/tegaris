//! Current authenticated ownership for a denial-only historical close.
//! This deliberately creates no invocation grant, capability or provider route.
use super::*;
use openpc_multi_rpc::{
    deployment::no_start::HistoricalHandoff, submission_operation::SubmissionOwner,
};
use pc_runtime_types::PurposeSigner;

impl CapturedTargetState {
    pub(crate) fn close_expired_unseen_deployment(
        &self,
        broker: &openpc_broker::write_dispatch::SubmissionBroker,
        original: &HistoricalHandoff,
        assertion: &IdentityAssertionEvidence,
        signer: &PurposeSigner,
    ) -> RuntimeResult<Vec<u8>> {
        let state = self.acquire()?;
        let now = wall_clock_ns()?;
        let (identity, principal) = state
            .identities
            .identity_for_peer(self.peer.workload()?, now)?;
        let owner = SubmissionOwner {
            actor_subject: None,
            participant_id: self.peer.participant_id().into(),
            privacy_domain_id: self.owner.privacy_domain_id.clone(),
            actor_principal_id: principal.into(),
            workload_id: self.peer.workload_id().into(),
        };
        let peer_digest = self.peer.workload()?.submission_binding_digest()?;
        original.verify_current_owner(&owner, &peer_digest, broker.target_id())?;
        let revalidate = || {
            let now = wall_clock_ns()?;
            state.active().revalidate(now)?;
            self.owner
                .identity_assertions
                .verify(assertion, &identity, now / 1_000_000)?;
            original.verify_current_owner(&owner, &peer_digest, broker.target_id())?;
            state.check_emergency_scopes(
                &owner.actor_principal_id,
                &format!("urn:openpc:operation:{}", original.binding().command_id),
            )?;
            Ok(now / 1_000_000)
        };
        revalidate()?;
        let proof = broker.close_expired_unseen_deployment(original, signer, revalidate)?;
        // A later revocation/generation change may withhold disclosure, never
        // erase the already-durable barrier or cause a second signed proof.
        revalidate()?;
        Ok(proof)
    }
}
