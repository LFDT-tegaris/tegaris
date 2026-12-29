//! One consumed HTTP proof owns all finite internal event partitions. Children
//! retain its exact body and event authority; they cannot be used as fresh calls.
use super::*;
use crate::request_decode::{EventBinding, resolve_event_bindings};
use pc_policy_core::event_stream::query::{EventLogQuery, MAX_EVENT_QUERY_BYTES};
use sha2::{Digest as _, Sha256};

use std::{collections::BTreeSet, sync::Mutex};

/// One finite HTTP event request may span unrelated PTV-index refreshes only.
/// This is not authority: each acquisition still reconstructs all current owners.
/// Keep exact admitted child generations for the final sealed-evidence check.
pub(super) struct EventReadDataFence {
    fingerprint: Digest,
    capsules: Mutex<BTreeSet<Digest>>,
    // Projected metadata and log requests share only the decoded artifacts
    // of one signed capsule. Never retain a lease or a permission decision.
    pub(super) decoded: std::sync::OnceLock<EventArtifacts>,
}

pub(super) struct EventArtifacts {
    pub(super) digest: Digest,
    pub(super) identities: Arc<InstalledWorkloadIdentities>,
    pub(super) invocation: crate::invocation_custody::InstalledInvocationPolicies,
    pub(super) routing: Arc<InstalledRoutingAuthority>,
}
impl EventReadDataFence {
    pub(super) fn fingerprint(
        active: &ActiveCapsuleLease<'_>,
        configured: &Digest,
    ) -> RuntimeResult<Digest> {
        let capsule = active.capsule();
        let components: Vec<_> = capsule
            .artifact_components
            .iter()
            .filter(|component| {
                component.component_id
                    != openpc_fact_service::ptv_publication::PTV_INDEX_COMPONENT_ID
            })
            .collect();
        Ok(Digest::of(pc_policy_core::pc_cbor_1(&(
            "openpc:finite-event-data-fence:v1",
            configured,
            &capsule.identity_snapshot_manifest_digest,
            components,
        ))))
    }
    pub(super) fn new(active: &ActiveCapsuleLease<'_>, configured: &Digest) -> RuntimeResult<Self> {
        Ok(Self {
            fingerprint: Self::fingerprint(active, configured)?,
            capsules: Mutex::new(BTreeSet::from([active.capsule().digest()?])),
            decoded: std::sync::OnceLock::new(),
        })
    }
    pub(super) fn admit(
        &self,
        active: &ActiveCapsuleLease<'_>,
        configured: &Digest,
    ) -> RuntimeResult<bool> {
        if Self::fingerprint(active, configured)? != self.fingerprint {
            return Ok(false);
        }
        self.capsules
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?
            .insert(active.capsule().digest()?);
        Ok(true)
    }
    fn capsules(&self) -> RuntimeResult<BTreeSet<Digest>> {
        Ok(self
            .capsules
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?
            .clone())
    }
}

mod acquisition;
mod budget;
pub(crate) use budget::EventReadAcquisitionBudget;
mod plan;
pub(crate) use acquisition::EventReadQueryTransport;

pub struct CapturedEventRead {
    context: CapturedTargetState,
    body: Vec<u8>,
    query: EventLogQuery,
    bindings: Vec<EventBinding>,
    received_at_ms: u64,
    maximum_response_bytes: u64,
    acquisition_budget: Arc<EventReadAcquisitionBudget>,
    timeout_ms: u64,
    received_at_mono: tokio::time::Instant,
    assertion: Option<IdentityAssertionEvidence>,
}
impl CapturedTargetState {
    pub(crate) fn bind_event_read(
        mut self,
        body: &[u8],
        limits: RequestDecodeLimits<'_>,
        broker: &openpc_broker::BrokerService,
        assertion: Option<IdentityAssertionEvidence>,
    ) -> RuntimeResult<CapturedEventRead> {
        if body.len() > MAX_EVENT_QUERY_BYTES || !(1..=60_000).contains(&limits.timeout_ms) {
            return Err(RuntimeError::InvalidInput);
        }
        let envelope =
            crate::request_decode::strict_json_rpc_envelope(body, limits.maximum_request_bytes)?;
        if envelope["method"] != pc_runtime_types::event::LOGS_METHOD
            || envelope["params"]
                .as_array()
                .is_none_or(|params| params.len() != 1)
        {
            return Err(RuntimeError::InvalidInput);
        }
        let query = EventLogQuery::parse(&envelope["params"][0])?;
        let received_at_ms = wall_clock_ns()? / 1_000_000;
        let received_at_mono = tokio::time::Instant::now();
        let (bindings, fence) = {
            let state = self.acquire()?;
            if let Some(peer) = self.peer.human() {
                if assertion.is_some() {
                    return Err(RuntimeError::InvalidAuthorization);
                }
                let human = state
                    .identities
                    .human(&peer.lease.claims().sub, wall_clock_ns()?)?;
                let authenticated = human.authenticate_wallet_request(
                    &peer.lease,
                    &peer.evidence.proof,
                    &Sha256::digest(body).into(),
                    wall_clock_ns()?,
                )?;
                broker.consume_wallet_request(
                    &peer.lease,
                    authenticated.request(),
                    received_at_ms,
                )?;
            } else if self.peer.workload().is_err() || assertion.is_none() {
                return Err(RuntimeError::InvalidAuthorization);
            }
            // Authenticate and durably consume the exact body proof before
            // inspecting installed contract catalogue membership.
            (
                resolve_event_bindings(&state.visibility_resources, &query.selector)?,
                EventReadDataFence::new(
                    state.active(),
                    &self.owner.configuration_digest(state.active())?,
                )?,
            )
        };
        self.event_data_fence = Some(Arc::new(fence));
        Ok(CapturedEventRead {
            context: self,
            body: body.to_vec(),
            query,
            bindings,
            received_at_ms,
            maximum_response_bytes: limits.maximum_response_bytes,
            acquisition_budget: Arc::new(EventReadAcquisitionBudget::new(
                limits.maximum_response_bytes,
            )),
            timeout_ms: limits.timeout_ms,
            received_at_mono,
            assertion,
        })
    }
}
impl CapturedEventRead {
    pub(crate) fn limit_request_budget(
        &mut self,
        budget: pc_runtime_types::event::budget::EventReadBudget,
    ) -> RuntimeResult<()> {
        self.timeout_ms = self.timeout_ms.min(budget.work_ms());
        self.revalidate()
    }
    pub(crate) fn operation_deadline(&self) -> tokio::time::Instant {
        self.received_at_mono + std::time::Duration::from_millis(self.timeout_ms)
    }
    /// Signed routing metadata under this authenticated original capture. These
    /// assignments select custody only; PDS still admits each source exchange.
    pub fn source_assignments(
        &self,
    ) -> RuntimeResult<Vec<crate::routing_custody::RoutingAssignment>> {
        let state = self.context.acquire()?;
        self.revalidate_with(&state)?;
        self.bindings
            .iter()
            .map(|binding| {
                let resource = state
                    .visibility_resources
                    .iter()
                    .find(|resource| resource.selector.resource_id() == binding.id())
                    .ok_or(RuntimeError::InvalidAuthorization)?;
                if resource
                    .contract_binding
                    .as_ref()
                    .ok_or(RuntimeError::InvalidAuthorization)?
                    .digest()?
                    != *binding.digest()
                {
                    return Err(RuntimeError::InvalidAuthorization);
                }
                let route = state.admit_route(
                    state
                        .routing
                        .select_event_read(resource, self.maximum_response_bytes)?,
                )?;
                Ok(route.assignment.clone())
            })
            .collect()
    }
    pub(crate) fn context_digest(&self) -> RuntimeResult<Digest> {
        self.context.event_context()
    }
    pub(crate) fn limit_acquisition_bytes(&self, maximum: u64) -> RuntimeResult<()> {
        self.acquisition_budget.restrict(maximum)
    }
    pub(crate) fn acquisition_budget(&self) -> Arc<EventReadAcquisitionBudget> {
        self.acquisition_budget.clone()
    }
    pub(crate) fn query(&self) -> &EventLogQuery {
        &self.query
    }
    pub(crate) fn bindings(&self) -> &[EventBinding] {
        &self.bindings
    }
    pub(crate) fn body_digest(&self) -> Digest {
        Digest::of(&self.body)
    }
    pub(crate) fn trace(&self) -> &RequestTraceId {
        &self.context.trace
    }
    pub(crate) fn deadline_at_ms(&self) -> RuntimeResult<u64> {
        self.received_at_ms
            .checked_add(self.timeout_ms)
            .ok_or(RuntimeError::InvalidInput)
    }
    pub(crate) fn revalidate(&self) -> RuntimeResult<()> {
        let state = self.context.acquire()?;
        self.revalidate_with(&state)
    }
    // Only projected children share this peer, generation and event data fence.
    fn revalidate_with(&self, state: &TargetStateLease<'_>) -> RuntimeResult<()> {
        if tokio::time::Instant::now() >= self.operation_deadline()
            || wall_clock_ns()? / 1_000_000 >= self.deadline_at_ms()?
        {
            return Err(RuntimeError::BudgetExhausted);
        }
        if let Some(peer) = self.context.peer.human() {
            let human = state
                .identities
                .human(&peer.lease.claims().sub, wall_clock_ns()?)?;
            human.authenticate_wallet_request(
                &peer.lease,
                &peer.evidence.proof,
                &Sha256::digest(&self.body).into(),
                wall_clock_ns()?,
            )?;
        }
        Ok(())
    }
    fn partition(
        &self,
        binding: &EventBinding,
        block: &openpc_multi_rpc::source_header::SourceBlockHeader,
        resolution: &openpc_multi_rpc::event_query::ResolvedEventQuery,
        connection: &openpc_multi_rpc::provider_connection::ConnectionRecord,
        authority: &openpc_multi_rpc::read_block_authority::ReadBlockAuthority,
    ) -> RuntimeResult<Arc<CapturedTargetRequest>> {
        resolution.require_binding(&self.query, &self.body_digest(), connection)?;
        if !resolution
            .blocks()
            .iter()
            .any(|selected| selected.number == block.number && selected.hash == block.hash)
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        authority.require_number(block.number)?;
        self.child(binding, block.number)
    }
    fn child(
        &self,
        binding: &EventBinding,
        block: u64,
    ) -> RuntimeResult<Arc<CapturedTargetRequest>> {
        self.revalidate()?;
        if !self
            .bindings
            .iter()
            .any(|selected| selected.id() == binding.id() && selected.digest() == binding.digest())
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let decoded = DecodedProtectedRequest::event_partition(
            &self.body,
            binding,
            block,
            &self.context.trace,
            self.received_at_ms,
            RequestDecodeLimits {
                maximum_request_bytes: MAX_EVENT_QUERY_BYTES,
                maximum_response_bytes: self.maximum_response_bytes,
                timeout_ms: self.timeout_ms,
                block_selector: "latest",
            },
        )?;
        Ok(self.project(decoded, RequestTraceId::new()))
    }
    fn project(
        &self,
        decoded: DecodedProtectedRequest,
        trace: RequestTraceId,
    ) -> Arc<CapturedTargetRequest> {
        let context = CapturedTargetState {
            owner: self.context.owner.clone(),
            peer: self.context.peer.clone(),
            generation: self.context.generation.clone(),
            capsule_digest: self.context.capsule_digest.clone(),
            configuration_digest: None,
            submission_data_refresh: false,
            read_routing: None,
            event_data_fence: self.context.event_data_fence.clone(),
            trace,
        };
        Arc::new(CapturedTargetRequest {
            context,
            decoded: Arc::new(decoded),
            assertion: self.assertion.clone(),
        })
    }
}

/// Reuse the already held installation lease across aggregate children. This
/// performs no provider I/O, replay consumption or new decision reservation.
impl<'a> TargetStateLease<'a> {
    pub(super) fn fence_event_partition(
        self,
        request: &'a CapturedTargetRequest,
        connection: &openpc_multi_rpc::provider_connection::ConnectionRecord,
    ) -> RuntimeResult<(Self, Vec<FactReference>, u64)> {
        request.revalidate_time()?;
        let lease = CapturedRequestLease {
            state: self,
            request,
        };
        lease.revalidate_identity()?;
        let grant = lease.authorize_invocation()?;
        let route = lease
            .state()
            .route_for_request(request.decoded().request())?;
        route.validate_connection(connection, wall_clock_ns()?)?;
        let until = grant.valid_until_ns.min(route.valid_until_ns());
        let facts = lease.required_facts()?;
        if wall_clock_ns()? >= until {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        Ok((lease.state, facts, until))
    }
}
