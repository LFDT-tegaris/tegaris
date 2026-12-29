//! Human capture and revalidation share the same active capsule/source owners.
//! A wallet lease never creates a workload or substitutes for current grants.
use super::*;
use crate::{identity_state::HumanAuthorityQuery, request_peer::RequestPeer};
use sha2::{Digest as _, Sha256};

impl TargetState {
    pub(crate) fn capture_human(
        self: &Arc<Self>,
        headers: &[(String, Vec<u8>)],
        generation: &EnvoyGeneration,
        trace: &RequestTraceId,
    ) -> RuntimeResult<CapturedTargetState> {
        let peer = self
            .identity
            .wallet_peer(headers, wall_clock_ns()? / 1_000_000)?;
        self.capture_peer(RequestPeer::Human(Arc::new(peer)), generation, trace)
    }
}
impl CapturedTargetState {
    pub(crate) fn bind_human_request(
        mut self,
        body: &[u8],
        limits: RequestDecodeLimits<'_>,
        read_blocks: Option<&openpc_multi_rpc::read_block_authority::ReadBlockAuthority>,
        broker: &openpc_broker::BrokerService,
    ) -> RuntimeResult<CapturedTargetRequest> {
        self.submission_data_refresh =
            crate::request_decode::ordinary_submission_body(body, limits.maximum_request_bytes)?;
        let peer = self
            .peer
            .human()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let (decoded, routing) = {
            let lease = self.acquire()?;
            let human = lease
                .identities
                .human(&peer.lease.claims().sub, wall_clock_ns()?)?;
            let digest = Sha256::digest(body).into();
            let authenticated = human.authenticate_wallet_request(
                &peer.lease,
                &peer.evidence.proof,
                &digest,
                wall_clock_ns()?,
            )?;
            let decoded = lease.decode_with_read_block_authority(body, limits, read_blocks)?;
            broker.consume_wallet_request(
                &peer.lease,
                authenticated.request(),
                wall_clock_ns()? / 1_000_000,
            )?;
            let route = self.capture_call_route(&lease, &decoded)?;
            (Arc::new(decoded), route)
        };
        self.read_routing = routing;
        Ok(CapturedTargetRequest {
            context: self,
            decoded,
            assertion: None,
        })
    }
}
impl CapturedRequestLease<'_> {
    pub(crate) fn wallet_request_context(
        &self,
    ) -> RuntimeResult<Option<openpc_pds::WalletRequestContext>> {
        let Some(peer) = self.request.context.peer.human() else {
            return Ok(None);
        };
        let human = self
            .state
            .identities
            .human(&peer.lease.claims().sub, wall_clock_ns()?)?;
        Ok(Some(human.request_context(
            Sha256::digest(self.request.decoded.body()).into(),
        )))
    }
}
impl CapturedRequestLease<'_> {
    pub(super) fn human_authorization(&self) -> RuntimeResult<Option<WorkloadAuthorization>> {
        let Some(peer) = self.request.context.peer.human() else {
            return Ok(None);
        };
        let state = &self.state;
        let decoded = self.request.decoded.request();
        let route = state.route_for_request(decoded)?;
        let binding = &route.assignment.runtime_binding_id;
        let now = wall_clock_ns()?;
        let human = state.identities.human(&peer.lease.claims().sub, now)?;
        let digest = Sha256::digest(self.request.decoded.body()).into();
        let capability = if decoded.visibility.is_some() {
            None
        } else {
            Some(RuntimeInvocationAuthorityRequest {
                capability: state
                    .invocation_profile
                    .capability_for_method(&decoded.method)?,
                resource_id: binding,
                risk_class: &route.assignment.risk_class,
            })
        };
        let query = match &capability {
            None => HumanAuthorityQuery::VisibilityScope {
                resource_id: binding,
                risk_class: &route.assignment.risk_class,
            },
            Some(capability) => HumanAuthorityQuery::Capability(capability),
        };
        let transaction = self.request.decoded.signed_transaction();
        let mut grant = human.authorize_request(
            peer,
            &digest,
            query,
            transaction,
            now,
        )?;
        if let Some(transaction) = transaction {
            transaction
                .enforce_policy(self.transaction_policy()?)
                .map_err(|_| RuntimeError::Denied)?;
        }
        state.check_emergency_scopes(&grant.authorization.facts().actor_principal_id, binding)?;
        grant.valid_until_ns = grant
            .valid_until_ns
            .min(state.active.expires_at_ns())
            .min(route.valid_until_ns())
            .min(decoded.deadline_at_ms.saturating_mul(1_000_000));
        if wall_clock_ns()? >= grant.valid_until_ns {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        Ok(Some(grant))
    }

    pub(crate) fn human_read_method_authorization(
        &self,
        method: &ValidatedInvocationPolicy,
        root: &WorkloadAuthorization,
    ) -> RuntimeResult<WorkloadAuthorization> {
        use pc_policy_core::invocation_capability::InvocationCapability;

        let request = self.request.decoded.request();
        if request.method != "eth_call"
            || request.class != pc_runtime_types::RequestClass::Read
            || request.visibility.is_some()
            || !crate::allocation::method_allowed(self.state.active(), method)?
        {
            return Err(RuntimeError::Denied);
        }
        let peer = self
            .request
            .context
            .peer
            .human()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let now = wall_clock_ns()?;
        let human = self.state.identities.human(&peer.lease.claims().sub, now)?;
        let binding = method.configured_identity()?.runtime_binding_id();
        let route = self.state.route_for_request(request)?;
        self.state
            .check_emergency_scopes(human.principal_id(), binding)?;
        let selected = human.select_runtime_permissions(
            InvocationCapability::CallResultDisclosure,
            binding,
            &route.assignment.risk_class,
            now,
        )?;
        root.scoped_human_read(selected, now)
    }
}
