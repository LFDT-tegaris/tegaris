//! Each event-query metadata exchange has its own consumed PDS capability and
//! durable attempt before egress. Metadata never becomes a caller RPC tunnel.
use super::*;
use openpc_multi_rpc::{
    event_query::{EventQueryExchange, MAX_EVENT_OBSERVATION_BYTES},
    provider_connection::{ConnectionError, HttpConnectionSnapshot},
};
use tokio::time::Instant;

impl BrokerService {
    pub async fn execute_event_query_exchange(
        &self,
        request: &RuntimeRequest,
        bindings: &RuntimeBindings,
        decision: &RuntimeDecision,
        connection: &HttpConnectionSnapshot,
        exchange: EventQueryExchange,
        parent_trace: &str,
        child_trace: &str,
        original_body_digest: &Digest,
        deadline: Instant,
        current: &(dyn Fn() -> RuntimeResult<()> + Sync),
    ) -> RuntimeResult<Vec<u8>> {
        if Instant::now() >= deadline {
            return Err(RuntimeError::BudgetExhausted);
        }
        request.validate_digest()?;
        let read = request
            .visibility
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let record = connection
            .record()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        if request.method != pc_runtime_types::event::LOGS_METHOD
            || request.class != RequestClass::Read
            || request.transport != pc_runtime_types::Transport::Http
            || !matches!(
                read.query,
                pc_runtime_types::VisibilityReadQuery::Events {
                    operation: pc_runtime_types::event::EventOperation::Read,
                    record: None,
                    ..
                }
            )
            || request.params_digest
                != exchange.intent_digest(
                    parent_trace,
                    original_body_digest,
                    &read.runtime_binding_id,
                    &read.binding_digest,
                )?
            || bindings.eligible_provider_profile_ids.as_slice() != [record.provider_id.clone()]
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let trace_step = |phase: &str, status: &str, elapsed_ms: u128| {
            eprintln!(
                "{}",
                serde_json::json!({"event":"event_metadata_step",
                "parentTrace":parent_trace,"childTrace":child_trace,"method":exchange.method(),
                "exchangeIndex":exchange.index(),"phase":phase,"status":status,"elapsedMs":elapsed_ms})
            );
        };
        let check_current = |phase: &str| {
            trace_step(phase, "START", 0);
            let started = Instant::now();
            let result = current();
            trace_step(
                phase,
                if result.is_ok() { "COMPLETE" } else { "FAILED" },
                started.elapsed().as_millis(),
            );
            result
        };
        check_current("INITIAL_CURRENT")?;
        connection
            .require_current()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        let now_ms = clock_ms()?;
        let capability = decision
            .capability
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        trace_step("CAPABILITY_CONSUMPTION", "START", 0);
        let consumption_started = Instant::now();
        let consumed = self.validate_and_consume(capability, request, bindings, decision, now_ms);
        trace_step(
            "CAPABILITY_CONSUMPTION",
            if consumed.is_ok() {
                "COMPLETE"
            } else {
                "FAILED"
            },
            consumption_started.elapsed().as_millis(),
        );
        let attempt = consumed?;
        let started = Instant::now();
        let mut transport_failure = None;
        let effective_deadline_ms = capability.claims.expires_at_ms.min(request.deadline_at_ms);
        let result = async {
            // The one-use capability also bounds the metadata send; the original
            // query deadline cannot be extended by a new internal exchange.
            let remaining = capability
                .claims
                .expires_at_ms
                .min(request.deadline_at_ms)
                .checked_sub(clock_ms()?)
                .filter(|remaining| *remaining > 0)
                .ok_or(RuntimeError::BudgetExhausted)?;
            let deadline =
                deadline.min(Instant::now() + std::time::Duration::from_millis(remaining));
            check_current("PRE_SEND_CURRENT")?;
            trace_step("PROVIDER_IO", "START", 0);
            let provider_started = Instant::now();
            let body = connection
                .connection()
                .map_err(|_| RuntimeError::GenerationMismatch)?
                .post_event_read(
                    exchange.body().to_vec(),
                    deadline,
                    MAX_EVENT_OBSERVATION_BYTES.min(
                        usize::try_from(request.response_budget_bytes)
                            .map_err(|_| RuntimeError::InvalidInput)?,
                    ),
                )
                .await
                .map_err(|error| {
                    trace_step(
                        "PROVIDER_IO",
                        "FAILED",
                        provider_started.elapsed().as_millis(),
                    );
                    transport_failure = Some(error);
                    if error == ConnectionError::DeadlineExceeded {
                        RuntimeError::BudgetExhausted
                    } else {
                        RuntimeError::RuntimeUnavailable
                    }
                })?;
            trace_step(
                "PROVIDER_IO",
                "COMPLETE",
                provider_started.elapsed().as_millis(),
            );
            check_current("POST_RECEIVE_CURRENT")?;
            connection
                .require_current()
                .map_err(|_| RuntimeError::GenerationMismatch)?;
            if Instant::now() >= deadline {
                return Err(RuntimeError::BudgetExhausted);
            }
            let digest = exchange.validate_response(&body)?;
            trace_step("ATTEMPT_COMMIT", "START", 0);
            let commit_started = Instant::now();
            let committed = self.finish_attempt(
                &attempt,
                ReadAttemptStatus::EventQueryCompleted {
                    effect: DecisionEffect::AllowForward,
                    pc_code: pc_runtime_types::RUNTIME_SUCCESS_CODE.into(),
                    provider_request_digest: Digest::of(exchange.body()),
                    evidence_digest: ReadAttemptStatus::completion_digest(
                        &attempt,
                        &request.request_digest,
                        &digest,
                        Some(&Digest::of(exchange.body())),
                    )?,
                    response_digest: digest,
                },
            );
            trace_step(
                "ATTEMPT_COMMIT",
                if committed.is_ok() {
                    "COMPLETE"
                } else {
                    "FAILED"
                },
                commit_started.elapsed().as_millis(),
            );
            committed?;
            Ok(body)
        }
        .await;
        if let Err(error) = &result {
            let category = transport_failure
                .map(ConnectionError::diagnostic_category)
                .unwrap_or(match error {
                    RuntimeError::BudgetExhausted => "DEADLINE_EXHAUSTED",
                    RuntimeError::GenerationMismatch => "GENERATION_CHANGED",
                    RuntimeError::ResponseWithheld => "RESPONSE_REJECTED",
                    RuntimeError::ExpiredAuthorization => "AUTHORITY_EXPIRED",
                    RuntimeError::Denied | RuntimeError::InvalidAuthorization => {
                        "AUTHORITY_REJECTED"
                    }
                    _ => "LOCAL_CUSTODY_FAILURE",
                });
            eprintln!(
                "{}",
                serde_json::json!({
                    "event": "event_metadata_failed",
                    "parentTrace": parent_trace,
                    "childTrace": child_trace,
                    "attemptRef": attempt,
                    "method": exchange.method(),
                    "exchangeIndex": exchange.index(),
                    "elapsedMs": started.elapsed().as_millis(),
                    "remainingMs": clock_ms().ok().map(|now| effective_deadline_ms.saturating_sub(now)),
                    "category": category,
                    "pcCode": error.pc_code(),
                })
            );
            trace_step("FAILURE_COMMIT", "START", 0);
            let commit_started = Instant::now();
            let committed = self.finish_attempt(
                &attempt,
                ReadAttemptStatus::Failed {
                    pc_code: error.pc_code().into(),
                },
            );
            trace_step(
                "FAILURE_COMMIT",
                if committed.is_ok() {
                    "COMPLETE"
                } else {
                    "FAILED"
                },
                commit_started.elapsed().as_millis(),
            );
            committed?;
        }
        result
    }
}

fn clock_ms() -> RuntimeResult<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| RuntimeError::RuntimeUnavailable)?
        .as_millis()
        .try_into()
        .map_err(|_| RuntimeError::RuntimeUnavailable)
}
