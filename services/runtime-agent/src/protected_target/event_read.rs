//! One protected HTTP event-query pipeline, including the exact-block case.
//! Provider acquisition is locally admitted and Broker-owned; external response
//! release waits for all partitions and final canonical/current custody.
use super::*;
use crate::target_state::EventReadQueryTransport;
use openpc_multi_rpc::{
    event_query, provider_connection::HttpConnectionSnapshot,
    read_block_authority::ReadBlockAuthority,
};
use openpc_pds::PolicyDecisionService;
use pc_runtime_types::event::budget::EventReadBudget;
use tokio::time::Instant;

#[derive(Clone)]
pub(super) struct EventReadOwner {
    pds: Arc<PolicyDecisionService>,
    maximum_budget: EventReadBudget,
}

pub struct EventReadSource {
    pub request_budget: EventReadBudget,
    pub connection: Arc<HttpConnectionSnapshot>,
    pub chain_id: u64,
    pub genesis: Digest,
    pub read_blocks: ReadBlockAuthority,
    pub maximum_blocks: u64,
    pub maximum_response_bytes: u64,
}

impl ProtectedTargetOwner {
    pub fn with_event_reads(
        mut self,
        pds: Arc<PolicyDecisionService>,
        maximum_budget: EventReadBudget,
    ) -> Self {
        self.event_reads = Some(EventReadOwner {
            pds,
            maximum_budget,
        });
        self
    }
}

impl TargetRequest {
    pub(super) async fn read_events(&mut self, body: &[u8]) -> RuntimeResult<Vec<u8>> {
        let started = Instant::now();
        let mut failure_stage = "CAPTURE";
        let mut phase_started = Instant::now();
        let trace_id = self.trace.clone();
        let trace_step = |phase: &str, status: &str, elapsed_ms: u128| {
            eprintln!(
                "{}",
                serde_json::json!({"event":"event_http_step",
                "traceId":trace_id.as_str(),"phase":phase,"status":status,"elapsedMs":elapsed_ms})
            );
        };
        trace_step(failure_stage, "START", 0);
        let result: RuntimeResult<Vec<u8>> = async {
            if self.route.is_some() || self.body.is_some() || self.analysis_id.is_some() {
                return Err(RuntimeError::Replay);
            }
            self.request_id = Some(crate::request_decode::request_id_from_body(
                body,
                self.decode.maximum_request_bytes,
            )?);
            let captured = self.captured.take().ok_or(RuntimeError::Replay)??;
            let assertion = self.assertion.take().transpose()?;
            let owner = self.event_reads.as_ref().ok_or(RuntimeError::Denied)?;
            let mut original = captured.bind_event_read(
                body,
                RequestDecodeLimits {
                    maximum_request_bytes: self.decode.maximum_request_bytes,
                    maximum_response_bytes: self.decode.maximum_response_bytes,
                    timeout_ms: owner.maximum_budget.work_ms(),
                    block_selector: &self.decode.block_selector,
                },
                &self.broker,
                assertion,
            )?;
            self.body = Some(body.to_vec());
            let pds = owner.pds.as_ref();
            let source = self.authority.event_query_source(&original)?;
            original.limit_request_budget(source.request_budget)?;
            let original = Arc::new(original);
            original.limit_acquisition_bytes(source.maximum_response_bytes)?;
            let remaining = original
                .deadline_at_ms()?
                .checked_sub(crate::target_state::wall_clock_ns()? / 1_000_000)
                .filter(|remaining| *remaining > 0)
                .ok_or(RuntimeError::BudgetExhausted)?;
            let deadline = original
                .operation_deadline()
                .min(Instant::now() + std::time::Duration::from_millis(remaining));
            let transport = EventReadQueryTransport::new(
                &original,
                pds,
                &self.broker,
                source.connection.clone(),
            );
            let current = || original.revalidate();
            trace_step(
                failure_stage,
                "COMPLETE",
                phase_started.elapsed().as_millis(),
            );
            failure_stage = "METADATA_ACQUISITION";
            phase_started = Instant::now();
            trace_step(failure_stage, "START", 0);
            let resolution = event_query::resolve(
                &source.connection,
                original.query(),
                &original.body_digest(),
                source.chain_id,
                &source.genesis,
                &source.read_blocks,
                original.bindings().len(),
                source.maximum_blocks,
                &transport,
                deadline,
                &current,
            )
            .await?;
            let mut plan = original.clone().plan(
                &resolution,
                source
                    .connection
                    .record()
                    .map_err(|_| RuntimeError::GenerationMismatch)?,
                &source.read_blocks,
            )?;
            trace_step(
                failure_stage,
                "COMPLETE",
                phase_started.elapsed().as_millis(),
            );
            failure_stage = "PARTITION_RELEASE";
            phase_started = Instant::now();
            trace_step(failure_stage, "START", 0);
            for index in 0..plan.len() {
                let request = plan.partition(index)?;
                let observed = resolution.read_anchor(request.decoded().request())?;
                let evidence = self
                    .authority
                    .event_read_route_evidence(&request, &observed)?;
                let route = Arc::new(request.clone().bind_route_evidence(evidence)?);
                let decision = pds.evaluate_for(&request.evaluation(), route.as_ref())?;
                if decision.effect != DecisionEffect::AllowForward {
                    let error = RuntimeError::from_local_code(&decision.pc_code)
                        .unwrap_or(RuntimeError::RuntimeUnavailable);
                    if error != RuntimeError::Denied {
                        return Err(error);
                    }
                    plan.collect(index, None)?;
                    continue;
                }
                let prepared = route.admit_broker_read(&self.broker, &decision)?;
                let mut provider = route
                    .provider_transport()?
                    .with_event_budget(original.acquisition_budget(), deadline);
                let outcome = self
                    .broker
                    .execute_prepared_async(prepared, &mut provider, None)
                    .await?;
                let response = outcome.response.ok_or(RuntimeError::ResponseWithheld)?;
                let released = route.release_provider_response(&response.body)?;
                plan.collect(index, Some(released))?;
            }
            trace_step(
                failure_stage,
                "COMPLETE",
                phase_started.elapsed().as_millis(),
            );
            failure_stage = "CANONICAL_REVALIDATION";
            phase_started = Instant::now();
            trace_step(failure_stage, "START", 0);
            let canonical = resolution
                .revalidate(&source.connection, &transport, deadline, &current)
                .await?;
            let context = original.context_digest()?;
            let response = plan.complete(canonical, &source.connection)?;
            self.event_context = Some(context);
            Ok(response)
        }
        .await;
        trace_step(
            failure_stage,
            if result.is_ok() { "COMPLETE" } else { "FAILED" },
            phase_started.elapsed().as_millis(),
        );
        if let Err(error) = &result {
            eprintln!(
                "{}",
                serde_json::json!({"event":"event_http_terminated", "traceId":self.trace.as_str(), "stage":failure_stage, "pcCode":error.pc_code(), "elapsedMs":started.elapsed().as_millis()})
            );
        }
        result
    }
}
