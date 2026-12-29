//! Recovery comparison metadata, never a permission or a bearer checkpoint.
//! The ABI universe is installed policy content, known before WSS commands.
use super::*;
use std::collections::BTreeMap;

impl CapturedTargetState {
    pub(crate) fn event_context(&self) -> RuntimeResult<Digest> {
        let state = self.acquire()?;
        let mut bindings = BTreeMap::new();
        for resource in &state.visibility_resources {
            if !matches!(
                resource.selector,
                pc_policy_core::visibility_policy::VisibilitySelector::Event { .. }
            ) {
                continue;
            }
            let binding = resource
                .contract_binding
                .as_ref()
                .ok_or(RuntimeError::InvalidAuthorization)?;
            let digest = binding.digest()?;
            if bindings
                .insert(resource.selector.resource_id(), digest.clone())
                .is_some_and(|previous| previous != digest)
            {
                return Err(RuntimeError::InvalidAuthorization);
            }
        }
        let active = state.active();
        // A new signed evidence window can replace the transport, while
        // reconnect still authenticates the same approved event universe.
        let policy = match active.policy_lineage()? {
            Some(lineage) => {
                lineage
                    .verify_historical_base(&self.owner.agent.wire()?.verifier, active.capsule())?
                    .0
            }
            None => active.capsule().clone(),
        };
        Ok(Digest::of(pc_runtime_types::canonical_bytes(&(
            "openpc:event-recovery-context:v1",
            self.peer.participant_id(),
            &self.owner.privacy_domain_id,
            self.peer.subject(),
            socket::source_fence(&policy)?,
            bindings,
        ))?))
    }
}

impl CapturedWalletSocket {
    pub(crate) fn event_context(&self, trace: &RequestTraceId) -> RuntimeResult<Digest> {
        self.capture(trace)?.event_context()
    }
}
