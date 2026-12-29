//! PDS owner for a real socket command or one independently anchored event.
//! Admission needs no mined event; disclosure carries the actual log reference.
use super::*;
use openpc_multi_rpc::{
    provider_connection::{ConnectionRegistry, WebsocketConnectionSnapshot},
    route_witness::VerifiedChainAnchor,
};
use openpc_pds::{LocalDecisionLease, LocalDecisionOwner, LocalDecisionState};
use pc_policy_core::{
    event_stream::record::{EventLog, quantity},
    visibility_policy::{ValidatedVisibilityRead, VisibilityReadPolicySet, read_resource},
};
use pc_runtime_types::{RuntimeBindings, RuntimeDecision, RuntimeRequest, VisibilityReadQuery};

pub struct CapturedEventRequest {
    request: Arc<CapturedTargetRequest>,
    connection: WebsocketConnectionSnapshot,
    record: Option<(EventLog, VerifiedChainAnchor)>,
}

pub struct ReleasedEventFrame {
    pub bytes: Vec<u8>,
    pub expires_at_ms: u64,
}

impl CapturedEventRequest {
    /// Called after Broker's durable completion, immediately before transport
    /// release. No active/source/evidence guard escapes this synchronous call.
    pub fn release(
        &self,
        receipt: openpc_broker::event_stream::EventDispatchReceipt,
    ) -> RuntimeResult<ReleasedEventFrame> {
        self.release_with(receipt, Ok)
    }

    /// The transport has already awaited writer readiness. Its callback must
    /// only enqueue synchronously; the current authority fence remains held
    /// until that enqueue finishes and must never span a network wait.
    pub(crate) fn release_with<T>(
        &self,
        receipt: openpc_broker::event_stream::EventDispatchReceipt,
        enqueue: impl FnOnce(ReleasedEventFrame) -> RuntimeResult<T>,
    ) -> RuntimeResult<T> {
        let socket = self
            .request
            .peer()
            .socket()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if receipt.request_digest() != &self.request.decoded().request().request_digest
            || receipt.socket_id() != socket.socket_id()
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let lease = self.request.acquire()?;
        let source_until = self.validate(lease.state())?;
        let grant = lease.authorize_invocation()?;
        self.visibility(lease.state(), &grant)?;
        let facts = lease.acquire_required_facts()?;
        let mut until = source_until.min(grant.valid_until_ns);
        for snapshot in facts.snapshots() {
            let fresh = u64::try_from(snapshot.fresh_until_ms)
                .ok()
                .and_then(|ms| ms.checked_mul(1_000_000))
                .ok_or(RuntimeError::ExpiredAuthorization)?;
            until = until.min(fresh);
        }
        facts
            .revalidate()
            .map_err(crate::fact_lease::runtime_error)?;
        let expires_at_ms = until / 1_000_000;
        let now = wall_clock_ns()?;
        if now / 1_000_000 >= expires_at_ms {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        self.request
            .evidence()
            .release_for_trace(self.request.trace(), receipt.body(), now)?;
        enqueue(ReleasedEventFrame {
            bytes: receipt.body().to_vec(),
            expires_at_ms,
        })
    }

    pub fn new(
        request: Arc<CapturedTargetRequest>,
        connections: &ConnectionRegistry,
        record: Option<(EventLog, VerifiedChainAnchor)>,
    ) -> RuntimeResult<Self> {
        let state = request.acquire()?;
        Self::from_lease(&state, request.clone(), connections, record)
    }

    fn from_lease(
        state: &CapturedRequestLease<'_>,
        request: Arc<CapturedTargetRequest>,
        connections: &ConnectionRegistry,
        record: Option<(EventLog, VerifiedChainAnchor)>,
    ) -> RuntimeResult<Self> {
        let route = state
            .state()
            .route_for_request(request.decoded().request())?;
        let connection = connections
            .websocket(
                &route.certification.provider_profile_id,
                &route.assignment.endpoint_id,
                &route.certification.connection_configuration_digest,
            )
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let captured = Self {
            request,
            connection,
            record,
        };
        captured.validate(state.state())?;
        Ok(captured)
    }
    pub fn request(&self) -> &Arc<CapturedTargetRequest> {
        &self.request
    }
    pub fn connection(&self) -> &WebsocketConnectionSnapshot {
        &self.connection
    }
    /// Periodic current-authority check without creating another command or
    /// consuming evidence capacity for an idle subscription.
    pub(crate) fn check_subscription(
        request: Arc<CapturedTargetRequest>,
        connections: &ConnectionRegistry,
    ) -> RuntimeResult<()> {
        let state = request.acquire()?;
        let event = Self::from_lease(&state, request.clone(), connections, None)?;
        let grant = state.authorize_invocation()?;
        event.visibility(state.state(), &grant)?;
        Ok(())
    }
    pub fn bindings(&self) -> RuntimeResult<RuntimeBindings> {
        let state = self.request.acquire()?;
        self.validate(state.state())?;
        state.state().runtime_bindings(
            self.request.decoded().request(),
            &state.authorize_invocation()?,
        )
    }
    fn validate(&self, state: &TargetStateLease<'_>) -> RuntimeResult<u64> {
        self.connection
            .require_current()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        let request = self.request.decoded().request();
        let route = state.route_for_request(request)?;
        route.validate_connection(self.connection.record(), wall_clock_ns()?)?;
        let mut until = route.valid_until_ns().min(
            self.connection
                .record()
                .valid_until_ms
                .checked_mul(1_000_000)
                .ok_or(RuntimeError::InvalidInput)?,
        );
        let read = request.visibility.as_ref().ok_or(RuntimeError::Denied)?;
        let VisibilityReadQuery::Events {
            record: reference, ..
        } = &read.query
        else {
            return Err(RuntimeError::InvalidAuthorization);
        };
        match (&self.record, reference) {
            (None, None) => {}
            (Some((log, anchor)), Some(reference)) => {
                state
                    .captured
                    .owner
                    .route_evidence_trust
                    .validate_event_anchor(anchor)?;
                let binding = read_resource(&state.visibility_resources, request)?
                    .contract_binding
                    .as_ref()
                    .ok_or(RuntimeError::Denied)?;
                let canonical = anchor.anchor();
                if reference != &log.reference()?
                    || log.removed
                    || canonical.block_number != quantity(&log.block_number)?
                    || format!("0x{}", canonical.block_hash.as_str()) != log.block_hash
                    || canonical.chain_environment_id != route.assignment.chain_environment_id
                    || canonical.canonical_generation != route.assignment.canonical_generation
                    || canonical.chain_id.to_string() != binding.chain_id
                {
                    return Err(RuntimeError::ResponseWithheld);
                }
                until = until.min(anchor.valid_until_ns());
            }
            _ => return Err(RuntimeError::InvalidAuthorization),
        }
        if wall_clock_ns()? >= until {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        Ok(until)
    }
    fn visibility(
        &self,
        state: &TargetStateLease<'_>,
        grant: &WorkloadAuthorization,
    ) -> RuntimeResult<ValidatedVisibilityRead> {
        let request = self.request.decoded().request();
        let resource = read_resource(&state.visibility_resources, request)?;
        let set = VisibilityReadPolicySet {
            resource,
            resources: &state.visibility_resources,
            policies: &state.visibility_policies,
            rpc: &state.rpc_policies,
            required: &state.required_facts,
        };
        let generation = &state.active().capsule().policy_bundle_digest;
        match &self.record {
            Some((log, anchor)) => ValidatedVisibilityRead::evaluate_event_record(
                request,
                generation,
                set,
                grant.authorization.facts(),
                log,
                |condition| {
                    state.visibility_condition_at_occurrence(
                        anchor.anchor(),
                        condition,
                        quantity(&log.transaction_index)?,
                        quantity(&log.log_index)?,
                    )
                },
            ),
            // Pure role/event admission has no conditions. An independent
            // condition requiring an occurrence cannot be manufactured here.
            None => ValidatedVisibilityRead::evaluate(
                request,
                generation,
                set,
                grant.authorization.facts(),
                |_| false,
            ),
        }
    }
}

struct EventDecisionLease<'a> {
    owner: &'a CapturedEventRequest,
    fence: CapturedDecisionFence<'a>,
    projection: LocalDecisionState,
}
impl LocalDecisionOwner for CapturedEventRequest {
    fn acquire(&self, request: &RuntimeRequest) -> RuntimeResult<Box<dyn LocalDecisionLease + '_>> {
        if request != self.request.decoded().request() {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let fence = self.request.acquire_decision_fence()?;
        let source_until = self.validate(fence.state())?;
        let state = fence.state();
        let grant = fence.authorization();
        let visibility = match self.visibility(state, grant) {
            Ok(proof) => Some(proof),
            // Let PDS commit the actual scoped denial under the reservation;
            // unavailable/inconsistent sources remain failures, not misses.
            Err(RuntimeError::Denied) => None,
            Err(error) => return Err(error),
        };
        let projection = LocalDecisionState {
            decision_id: fence.decision_id().into(),
            request_digest: request.request_digest.clone(),
            submission_witness_digest: None,
            bindings: state.runtime_bindings(request, grant)?,
            active_invocation_policies: Vec::new(),
            deployment_policy: None,
            visibility_read: visibility,
            authorization: grant.authorization.clone(),
            identity: grant.identity.clone(),
            emergency_deny: false,
            evidence: fence.evidence_capacity()?,
            valid_until_ms: fence.valid_until_ns().min(source_until) / 1_000_000,
        };
        let lease = EventDecisionLease {
            owner: self,
            fence,
            projection,
        };
        lease.revalidate()?;
        Ok(Box::new(lease))
    }
}
impl LocalDecisionLease for EventDecisionLease<'_> {
    fn state(&self) -> &LocalDecisionState {
        &self.projection
    }
    fn revalidate(&self) -> RuntimeResult<()> {
        self.fence.revalidate()?;
        self.owner.validate(self.fence.state())?;
        if wall_clock_ns()? / 1_000_000 >= self.projection.valid_until_ms {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        Ok(())
    }
    fn commit(&mut self, decision: &RuntimeDecision) -> RuntimeResult<()> {
        if decision.effect == pc_runtime_types::DecisionEffect::AllowForward {
            self.revalidate()?;
        }
        self.fence.commit(decision)
    }
}
