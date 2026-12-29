//! Socket continuity compares policy/routing meaning, not a renewable Identity
//! snapshot or whole capsule digest. Every decision captures current custody.
use super::*;
use crate::RuntimeCapsule;
use pc_policy_core::wallet_rpc::{
    socket_authentication::AuthenticatedWalletSocket, websocket_upgrade::WalletRpcUpgradeIntent,
};

mod subscription;
pub use subscription::EventSubscriptionRoutes;

pub struct CapturedWalletSocket {
    target: Arc<TargetState>,
    authentication: Arc<AuthenticatedWalletSocket>,
    source_fence: Digest,
}

pub(super) fn source_fence(capsule: &RuntimeCapsule) -> RuntimeResult<Digest> {
    let profiles = [
        &capsule.contract_set_manifest_digest,
        &capsule.schema_registry_digest,
        &capsule.cose_purpose_registry_digest,
        &capsule.policy_bundle_digest,
        &capsule.semantic_model_digest,
        &capsule.named_set_registry_digest,
        &capsule.blocklist_digest,
        &capsule.routing_snapshot_digest,
        &capsule.provider_certification_registry_digest,
        &capsule.mrpc_runtime_profile_digest,
        &capsule.dynamic_event_profile_digest,
        &capsule.rpc_invocation_profile_digest,
        &capsule.capability_registry_digest,
        &capsule.request_form_registry_digest,
        &capsule.error_registry_digest,
        &capsule.evidence_admission_profile_digest,
    ];
    let components: Vec<_> = capsule
        .artifact_components
        .iter()
        .filter(|component| !crate::data_refresh::data_component(component))
        .collect();
    Ok(Digest::of(pc_policy_core::pc_cbor_1(&(
        "openpc:event-socket-policy-source:v1",
        &capsule.target_runtime_id,
        &capsule.fleet_id,
        profiles,
        components,
    ))))
}

impl TargetState {
    pub(crate) fn admit_wallet_socket(
        self: &Arc<Self>,
        headers: &[(String, Vec<u8>)],
        generation: &EnvoyGeneration,
        trace: &RequestTraceId,
        intent: &WalletRpcUpgradeIntent,
        maximum_lifetime_ms: u64,
        broker: &openpc_broker::BrokerService,
    ) -> RuntimeResult<CapturedWalletSocket> {
        let captured = self.capture_human(headers, generation, trace)?;
        let state = captured.acquire()?;
        let peer = captured
            .peer
            .human()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let now = wall_clock_ns()?;
        let human = state.identities.human(&peer.lease.claims().sub, now)?;
        let authenticated = human.authenticate_wallet_request(
            &peer.lease,
            &peer.evidence.proof,
            &intent.digest()?,
            now,
        )?;
        state.check_emergency_scopes(
            &peer.lease.claims().principal_id,
            &peer.lease.claims().wallet_binding_id,
        )?;
        let fence = source_fence(state.active().capsule())?;
        let authentication = AuthenticatedWalletSocket::admit(
            peer.lease.clone(),
            authenticated.request(),
            intent,
            maximum_lifetime_ms,
            now / 1_000_000,
            broker,
        )?;
        Ok(CapturedWalletSocket {
            target: Arc::clone(self),
            authentication: Arc::new(authentication),
            source_fence: fence,
        })
    }
}

impl CapturedRequestLease<'_> {
    pub(super) fn socket_authorization(&self) -> RuntimeResult<Option<WorkloadAuthorization>> {
        let Some(socket) = self.request.context.peer.socket() else {
            return Ok(None);
        };
        let decoded = self.request.decoded.request();
        if decoded.transport != pc_runtime_types::Transport::WebSocket
            || decoded.visibility.is_none()
            || decoded.class != pc_runtime_types::RequestClass::Subscription
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let route = self.state.route_for_request(decoded)?;
        let now = wall_clock_ns()?;
        let human = self
            .state
            .identities
            .human(&socket.lease().claims().sub, now)?;
        let mut grant = human.authorize_socket(
            socket,
            &route.assignment.runtime_binding_id,
            &route.assignment.risk_class,
            now,
        )?;
        self.state.check_emergency_scopes(
            &grant.authorization.facts().actor_principal_id,
            &route.assignment.runtime_binding_id,
        )?;
        grant.valid_until_ns = grant
            .valid_until_ns
            .min(self.state.active.expires_at_ns())
            .min(route.valid_until_ns())
            .min(
                decoded
                    .deadline_at_ms
                    .checked_mul(1_000_000)
                    .ok_or(RuntimeError::InvalidAuthorization)?,
            );
        if wall_clock_ns()? >= grant.valid_until_ns {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        Ok(Some(grant))
    }
}

impl CapturedWalletSocket {
    pub fn bind_event_record(
        &self,
        trace: &RequestTraceId,
        original: &DecodedProtectedRequest,
        log: &pc_policy_core::event_stream::record::EventLog,
        timeout_ms: u64,
    ) -> RuntimeResult<CapturedTargetRequest> {
        let deadline = (wall_clock_ns()? / 1_000_000)
            .checked_add(timeout_ms)
            .ok_or(RuntimeError::InvalidInput)?;
        self.bind_event_record_until(trace, original, log, deadline)
    }

    pub(crate) fn bind_event_record_until(
        &self,
        trace: &RequestTraceId,
        original: &DecodedProtectedRequest,
        log: &pc_policy_core::event_stream::record::EventLog,
        deadline_at_ms: u64,
    ) -> RuntimeResult<CapturedTargetRequest> {
        let context = self.capture(trace)?;
        let now_ms = wall_clock_ns()? / 1_000_000;
        let remaining = deadline_at_ms
            .checked_sub(now_ms)
            .filter(|remaining| *remaining > 0)
            .ok_or(RuntimeError::BudgetExhausted)?;
        let decoded = original.event_record_request(
            log,
            self.authentication.socket_id(),
            remaining,
            now_ms,
        )?;
        let decoded = {
            let state = context.acquire()?;
            let selector = original.event_subscription_selector()?;
            if !selector.matches(&log.address, &log.topics) {
                return Err(RuntimeError::ResponseWithheld);
            }
            let bindings = crate::request_decode::resolve_event_bindings(
                &state.visibility_resources,
                &selector,
            )?;
            let binding = bindings
                .iter()
                .find(|binding| binding.address().eq_ignore_ascii_case(&log.address))
                .ok_or(RuntimeError::ResponseWithheld)?;
            decoded.event_binding_projection(binding)?
        };
        Ok(CapturedTargetRequest {
            context,
            decoded: Arc::new(decoded),
            assertion: None,
        })
    }

    pub fn bind_unsubscribe(
        &self,
        trace: &RequestTraceId,
        original: &DecodedProtectedRequest,
        body: &[u8],
        limits: RequestDecodeLimits<'_>,
    ) -> RuntimeResult<CapturedTargetRequest> {
        // Role refresh may leave a different peer binding eligible. Reauthorize
        // the frozen original selector before deriving this socket-owned stop.
        let selected = self.bind_subscription(trace, original.body(), limits)?;
        let decoded = selected.decoded.event_unsubscribe_request(
            body,
            limits,
            wall_clock_ns()? / 1_000_000,
        )?;
        Ok(CapturedTargetRequest {
            context: selected.context,
            decoded: Arc::new(decoded),
            assertion: None,
        })
    }

    pub fn bind_subscription(
        &self,
        trace: &RequestTraceId,
        body: &[u8],
        limits: RequestDecodeLimits<'_>,
    ) -> RuntimeResult<CapturedTargetRequest> {
        // A PTV-only refresh during the upstream ACK cannot change Event
        // authority. All other components and current release checks still apply.
        let captured = self.capture_with_event_fence(trace, true)?;
        let decoded = {
            let state = captured.acquire()?;
            Arc::new(DecodedProtectedRequest::decode_event_subscription(
                body,
                &state.visibility_resources,
                limits,
                wall_clock_ns()? / 1_000_000,
            )?)
        };
        let request = CapturedTargetRequest {
            context: captured,
            decoded,
            assertion: None,
        };
        request.select_subscription_binding()
    }

    pub fn authentication(&self) -> &Arc<AuthenticatedWalletSocket> {
        &self.authentication
    }

    /// Read-only marker for one bounded local recapture, never an event grant.
    pub(crate) fn data_generation_marker(&self) -> RuntimeResult<Digest> {
        let active = self
            .target
            .agent
            .acquire_fresh_active_capsule(&self.target.protected_class_set, wall_clock_ns()?)?;
        if source_fence(active.capsule())? != self.source_fence {
            return Err(RuntimeError::GenerationMismatch);
        }
        active.capsule().digest()
    }

    pub(crate) fn ptv_generation_marker(&self) -> RuntimeResult<(Digest, Digest)> {
        let active = self
            .target
            .agent
            .acquire_fresh_active_capsule(&self.target.protected_class_set, wall_clock_ns()?)?;
        if source_fence(active.capsule())? != self.source_fence {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok((
            active.capsule().digest()?,
            super::event_read::EventReadDataFence::fingerprint(
                &active,
                &self.target.configuration_digest(&active)?,
            )?,
        ))
    }

    pub fn capture(&self, trace: &RequestTraceId) -> RuntimeResult<CapturedTargetState> {
        self.capture_with_event_fence(trace, false)
    }

    fn capture_with_event_fence(
        &self,
        trace: &RequestTraceId,
        allow_ptv_refresh: bool,
    ) -> RuntimeResult<CapturedTargetState> {
        let now = wall_clock_ns()?;
        self.authentication.require_live(now / 1_000_000)?;
        let active = self
            .target
            .agent
            .acquire_fresh_active_capsule(&self.target.protected_class_set, now)?;
        if source_fence(active.capsule())? != self.source_fence {
            return Err(RuntimeError::GenerationMismatch);
        }
        let captured = CapturedTargetState {
            owner: Arc::clone(&self.target),
            peer: crate::request_peer::RequestPeer::Socket(Arc::clone(&self.authentication)),
            generation: None,
            capsule_digest: active.capsule().digest()?,
            configuration_digest: None,
            submission_data_refresh: false,
            read_routing: None,
            event_data_fence: if allow_ptv_refresh {
                Some(Arc::new(super::event_read::EventReadDataFence::new(
                    &active,
                    &self.target.configuration_digest(&active)?,
                )?))
            } else {
                None
            },
            trace: trace.clone(),
        };
        // Drop the capsule guard before another current owner acquisition.
        drop(active);
        let state = captured.acquire()?;
        state
            .identities
            .human(&self.authentication.lease().claims().sub, now)?
            .require_current_wallet_lease(self.authentication.lease(), now)?;
        state.check_emergency_scopes(
            &self.authentication.lease().claims().principal_id,
            &self.authentication.lease().claims().wallet_binding_id,
        )?;
        drop(state);
        Ok(captured)
    }
}
