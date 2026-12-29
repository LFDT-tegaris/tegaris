//! Pre-observation local PDS admission. No anchor or eventual disclosure proof
//! is needed to authorize a bounded metadata exchange through the exact Broker.
use super::*;
use openpc_multi_rpc::{
    event_query::{EventQueryExchange, EventQueryTransport},
    provider_connection::HttpConnectionSnapshot,
};
use openpc_pds::{
    LocalDecisionLease, LocalDecisionOwner, LocalDecisionState, PolicyDecisionService,
};
use pc_policy_core::visibility_policy::{ValidatedVisibilityRead, VisibilityReadPolicySet};
use pc_runtime_types::{DecisionEffect, RuntimeDecision, RuntimeRequest};
use std::{future::Future, pin::Pin};
use tokio::time::Instant;

struct CapturedEventAcquisition {
    request: Arc<CapturedTargetRequest>,
    connection: Arc<HttpConnectionSnapshot>,
}

pub(crate) struct EventReadQueryTransport<'a> {
    original: &'a CapturedEventRead,
    pds: &'a PolicyDecisionService,
    broker: &'a openpc_broker::BrokerService,
    connection: Arc<HttpConnectionSnapshot>,
}

impl<'a> EventReadQueryTransport<'a> {
    pub(crate) fn new(
        original: &'a CapturedEventRead,
        pds: &'a PolicyDecisionService,
        broker: &'a openpc_broker::BrokerService,
        connection: Arc<HttpConnectionSnapshot>,
    ) -> Self {
        Self {
            original,
            pds,
            broker,
            connection,
        }
    }

    fn capture(
        &self,
        binding: &EventBinding,
        exchange: &EventQueryExchange,
        trace: RequestTraceId,
    ) -> RuntimeResult<CapturedEventAcquisition> {
        let decoded = DecodedProtectedRequest::event_acquisition(
            &self.original.body,
            binding,
            exchange,
            self.original.trace(),
            self.original.received_at_ms,
            RequestDecodeLimits {
                maximum_request_bytes: MAX_EVENT_QUERY_BYTES,
                maximum_response_bytes: self.original.maximum_response_bytes,
                timeout_ms: self.original.timeout_ms,
                block_selector: "latest",
            },
        )?;
        Ok(CapturedEventAcquisition {
            request: self.original.project(decoded, trace),
            connection: self.connection.clone(),
        })
    }
}

impl EventQueryTransport for EventReadQueryTransport<'_> {
    fn exchange<'a>(
        &'a self,
        body: Vec<u8>,
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = RuntimeResult<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move {
            let metadata_trace = RequestTraceId::new();
            let trace_step = |phase: &str, status: &str, elapsed_ms: u128| {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"event_acquisition_step",
                    "parentTrace":self.original.trace().as_str(),"metadataTrace":metadata_trace.as_str(),
                    "phase":phase,"status":status,"elapsedMs":elapsed_ms})
                );
            };
            let mut phase = "CAPTURE_BINDINGS";
            let mut phase_started = Instant::now();
            trace_step(phase, "START", 0);
            let result = async {
                let exchange = EventQueryExchange::parse(body)?;
                let mut captures = Vec::with_capacity(self.original.bindings.len());
                // Every explicitly selected binding must be within current caller
                // resource/risk scope and the exact same admitted source cohort.
                let mut selected = None;
                for (index, binding) in self.original.bindings.iter().enumerate() {
                    let captured = self.capture(binding, &exchange, RequestTraceId::new())?;
                    {
                        let lease = captured.request.acquire()?;
                        self.original.revalidate_with(lease.state())?;
                        let grant = lease.authorize_invocation()?;
                        captured.validate_source(lease.state())?;
                        if selected.is_none() {
                            match captured.visibility(lease.state(), &grant) {
                                Ok(_) => selected = Some(index),
                                Err(RuntimeError::Denied) => {}
                                Err(error) => return Err(error),
                            }
                        }
                    }
                    captures.push(captured);
                }
                // Even no applicable grant obtains an actual PDS terminal decision,
                // rather than translating a local miss into an uncorrelated error.
                if selected.is_none() {
                    self.original.revalidate()?;
                    let binding = self.original.bindings.first().ok_or(RuntimeError::Denied)?;
                    captures[0] =
                        self.capture(binding, &exchange, self.original.trace().clone())?;
                }
                let captured = captures
                    .get(selected.unwrap_or(0))
                    .ok_or(RuntimeError::Denied)?;
                trace_step(phase, "COMPLETE", phase_started.elapsed().as_millis());
                phase = "PDS_DECISION";
                phase_started = Instant::now();
                trace_step(phase, "START", 0);
                let decision = self
                    .pds
                    .evaluate_for(&captured.request.evaluation(), captured)?;
                if decision.effect != DecisionEffect::AllowForward {
                    return Err(RuntimeError::from_local_code(&decision.pc_code)
                        .unwrap_or(RuntimeError::RuntimeUnavailable));
                }
                trace_step(phase, "COMPLETE", phase_started.elapsed().as_millis());
                phase = "CURRENT_BINDINGS";
                phase_started = Instant::now();
                trace_step(phase, "START", 0);
                let bindings = {
                    let lease = captured.request.acquire()?;
                    let grant = lease.authorize_invocation()?;
                    captured.validate_source(lease.state())?;
                    lease
                        .state()
                        .runtime_bindings(captured.request.decoded().request(), &grant)?
                };
                // A compatible refresh may race the short PDS-to-dispatch window.
                // The one-use capability still names its exact decision generation;
                // never pass new bindings as though that capability authorized them.
                if bindings.active_generation_digest != decision.active_generation_digest {
                    return Err(RuntimeError::GenerationMismatch);
                }
                let check_other_bindings = || {
                    for (index, other) in captures.iter().enumerate() {
                        if index == selected.unwrap_or(0) {
                            continue;
                        }
                        let lease = other.request.acquire()?;
                        lease.authorize_invocation()?;
                        other.validate_source(lease.state())?;
                    }
                    Ok::<(), RuntimeError>(())
                };
                let current = || {
                    check_other_bindings()?;
                    // Resolve source and visibility under one fresh lease for
                    // the selected binding at each Broker boundary.
                    let lease = captured.request.acquire()?;
                    self.original.revalidate_with(lease.state())?;
                    let grant = lease.authorize_invocation()?;
                    captured.validate_source(lease.state())?;
                    captured.visibility(lease.state(), &grant).map(|_| ())
                };
                trace_step(phase, "COMPLETE", phase_started.elapsed().as_millis());
                phase = "BROKER_EXCHANGE";
                phase_started = Instant::now();
                trace_step(phase, "START", 0);
                let response = self
                    .broker
                    .execute_event_query_exchange(
                        captured.request.decoded().request(),
                        &bindings,
                        &decision,
                        &self.connection,
                        exchange,
                        self.original.trace().as_str(),
                        captured.request.trace().as_str(),
                        &self.original.body_digest(),
                        deadline,
                        &current,
                    )
                    .await?;
                trace_step(phase, "COMPLETE", phase_started.elapsed().as_millis());
                phase = "FINAL_RELEASE";
                phase_started = Instant::now();
                trace_step(phase, "START", 0);
                self.original.acquisition_budget.charge(&response, false)?;
                check_other_bindings()?;
                // Metadata stays inside source resolution; this release records its
                // validated custody, never a response to the external RPC caller.
                let lease = captured.request.acquire()?;
                self.original.revalidate_with(lease.state())?;
                let grant = lease.authorize_invocation()?;
                captured.validate_source(lease.state())?;
                captured.visibility(lease.state(), &grant)?;
                captured.request.evidence().release_for_trace(
                    captured.request.trace(),
                    &response,
                    wall_clock_ns()?,
                )?;
                Ok(response)
            }
            .await;
            trace_step(
                phase,
                if result.is_ok() { "COMPLETE" } else { "FAILED" },
                phase_started.elapsed().as_millis(),
            );
            result
        })
    }
}

impl CapturedEventAcquisition {
    fn validate_source(&self, state: &TargetStateLease<'_>) -> RuntimeResult<u64> {
        self.connection
            .require_current()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        let route = state.route_for_request(self.request.decoded().request())?;
        route.validate_connection(
            self.connection
                .record()
                .map_err(|_| RuntimeError::GenerationMismatch)?,
            wall_clock_ns()?,
        )?;
        Ok(route.valid_until_ns())
    }
    fn visibility(
        &self,
        state: &TargetStateLease<'_>,
        grant: &WorkloadAuthorization,
    ) -> RuntimeResult<pc_policy_core::visibility_policy::ValidatedVisibilityRead> {
        let request = self.request.decoded().request();
        let resource =
            pc_policy_core::visibility_policy::read_resource(&state.visibility_resources, request)?;
        ValidatedVisibilityRead::evaluate(
            request,
            &state.active().capsule().policy_bundle_digest,
            VisibilityReadPolicySet {
                resource,
                resources: &state.visibility_resources,
                policies: &state.visibility_policies,
                rpc: &state.rpc_policies,
                required: &state.required_facts,
            },
            grant.authorization.facts(),
            |_| false,
        )
    }
}

struct AcquisitionLease<'a> {
    owner: &'a CapturedEventAcquisition,
    fence: CapturedDecisionFence<'a>,
    projection: LocalDecisionState,
}
impl LocalDecisionOwner for CapturedEventAcquisition {
    fn acquire(&self, request: &RuntimeRequest) -> RuntimeResult<Box<dyn LocalDecisionLease + '_>> {
        if request != self.request.decoded().request() {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let fence = self.request.acquire_decision_fence()?;
        let until = self.validate_source(fence.state())?;
        let grant = fence.authorization();
        let visibility = match self.visibility(fence.state(), grant) {
            Ok(proof) => Some(proof),
            Err(RuntimeError::Denied) => None,
            Err(error) => return Err(error),
        };
        let projection = LocalDecisionState {
            decision_id: fence.decision_id().into(),
            request_digest: request.request_digest.clone(),
            submission_witness_digest: None,
            bindings: fence.state().runtime_bindings(request, grant)?,
            active_invocation_policies: Vec::new(),
            deployment_policy: None,
            visibility_read: visibility,
            authorization: grant.authorization.clone(),
            identity: grant.identity.clone(),
            emergency_deny: false,
            evidence: fence.evidence_capacity()?,
            valid_until_ms: fence.valid_until_ns().min(until) / 1_000_000,
        };
        let lease = AcquisitionLease {
            owner: self,
            fence,
            projection,
        };
        lease.revalidate()?;
        Ok(Box::new(lease))
    }
}
impl LocalDecisionLease for AcquisitionLease<'_> {
    fn state(&self) -> &LocalDecisionState {
        &self.projection
    }
    fn wallet_request_context(&self) -> RuntimeResult<Option<openpc_pds::WalletRequestContext>> {
        self.fence.request_lease().wallet_request_context()
    }
    fn revalidate(&self) -> RuntimeResult<()> {
        self.fence.revalidate()?;
        self.owner.validate_source(self.fence.state())?;
        if wall_clock_ns()? / 1_000_000 >= self.projection.valid_until_ms {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        Ok(())
    }
    fn commit(&mut self, decision: &RuntimeDecision) -> RuntimeResult<()> {
        if decision.effect == DecisionEffect::AllowForward {
            self.revalidate()?;
        }
        self.fence.commit(decision)
    }
}
