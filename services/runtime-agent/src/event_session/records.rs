use super::diagnostics::Stage;
use super::io::Writer;
use super::*;
use futures::{SinkExt, future::poll_fn};
use tokio_tungstenite::tungstenite::Message;

impl Session {
    pub(super) async fn record(
        &self,
        writer: &mut Writer,
        subscriptions: &[Subscription],
        frame: upstream::SourceFrame,
    ) -> RuntimeResult<()> {
        let frame_trace = frame.trace.clone();
        openpc_multi_rpc::event_timing::mark(
            "QUEUE",
            &frame_trace,
            serde_json::json!({"elapsedMs":frame.received_at.elapsed().as_secs_f64()*1000.0}),
        );
        let mut timing = openpc_multi_rpc::event_timing::Step::start("RECORD", &frame_trace);
        let result = self.record_inner(writer, subscriptions, frame).await;
        timing.finish(&result);
        result
    }

    async fn record_inner(
        &self,
        writer: &mut Writer,
        subscriptions: &[Subscription],
        frame: upstream::SourceFrame,
    ) -> RuntimeResult<()> {
        let Some(subscription) = subscriptions
            .iter()
            .find(|subscription| subscription.source == frame.source)
        else {
            // A previously queued frame from an acknowledged unsubscribe grants nothing.
            return Ok(());
        };
        let value = &frame.value;
        if value["jsonrpc"] != "2.0"
            || value.as_object().is_none_or(|object| object.len() != 3)
            || value["params"]
                .as_object()
                .is_none_or(|object| object.len() != 2)
            || value["params"]["subscription"] != subscription.record.upstream_id()
        {
            return Err(RuntimeError::ResponseWithheld);
        }
        let log: EventLog = serde_json::from_value(value["params"]["result"].clone())
            .map_err(|_| RuntimeError::ResponseWithheld)?;
        log.validate()?;
        if log.removed {
            return Err(RuntimeError::ResponseWithheld);
        }
        let work_ms = subscription.record_budget.work_ms();
        let operation_deadline = Instant::now() + Duration::from_millis(work_ms);
        let deadline_at_ms = self
            .now_ms()?
            .checked_add(work_ms)
            .ok_or(RuntimeError::InvalidInput)?;
        for attempt in 0..=1 {
            let trace = RequestTraceId::new();
            openpc_multi_rpc::event_timing::mark(
                "RECORD_ATTEMPT",
                trace.as_str(),
                serde_json::json!({
                "frameTraceId":frame.trace,"attempt":attempt,
                "recordId":pc_runtime_types::Digest::of(format!("{}:{}",log.transaction_hash,log.log_index)).as_str()}),
            );
            let captured = Arc::new(self.timed(Stage::RecordCapture, &trace, || {
                self.socket.bind_event_record_until(
                    &trace,
                    &subscription.original,
                    &log,
                    deadline_at_ms,
                )
            })?);
            openpc_multi_rpc::event_timing::mark(
                "RECORD_CAPTURED",
                trace.as_str(),
                serde_json::json!({
                "requestDigest":captured.decoded().request().request_digest.as_str()}),
            );
            let previous = captured.captured_capsule_digest().clone();
            let result = tokio::time::timeout_at(
                operation_deadline,
                self.release_record(writer, subscription, &log, captured),
            )
            .await
            .map_err(|_| RuntimeError::BudgetExhausted)?;
            if result == Err(RuntimeError::GenerationMismatch) && attempt == 0 {
                // Recapture only an actual compatible data-generation advance.
                // capture() fences policy/source changes and current lease loss.
                let current = self.socket.capture(&self.trace)?;
                if current.captured_capsule_digest() != &previous {
                    continue;
                }
            }
            return result;
        }
        Err(RuntimeError::GenerationMismatch)
    }

    async fn release_record(
        &self,
        writer: &mut Writer,
        subscription: &Subscription,
        log: &EventLog,
        captured: Arc<CapturedTargetRequest>,
    ) -> RuntimeResult<()> {
        let mut anchor_timing =
            openpc_multi_rpc::event_timing::Step::start("RECORD_ANCHOR", captured.trace().as_str());
        let anchor_result = self.sources.observe(&captured, log).await;
        anchor_timing.finish(&anchor_result);
        let anchor = self.diagnose(Stage::RecordAnchor, captured.trace(), anchor_result)?;
        let event = self.timed(Stage::Admission, captured.trace(), || {
            crate::target_state::CapturedEventRequest::new(
                captured.clone(),
                &subscription.registry,
                Some((log.clone(), anchor)),
            )
        })?;
        let mut timing =
            openpc_multi_rpc::event_timing::Step::start("PDS", captured.trace().as_str());
        let decision = self.evaluate(&event);
        timing.finish(&decision);
        let decision = decision?;
        if decision.effect != pc_runtime_types::DecisionEffect::AllowForward {
            let error = RuntimeError::from_local_code(&decision.pc_code)
                .unwrap_or(RuntimeError::RuntimeUnavailable);
            // Only a genuine scoped visibility miss can be suppressed. Failures
            // in current authority, integrity, evidence or continuity close.
            if error == RuntimeError::Denied {
                captured.acquire()?.authorize_invocation()?;
                openpc_multi_rpc::event_timing::mark(
                    "RECORD_OUTCOME",
                    captured.trace().as_str(),
                    serde_json::json!({"status":"SUPPRESSED"}),
                );
                return Ok(());
            }
            return Err(error);
        }
        let prepared = self.timed(Stage::BrokerPrepare, captured.trace(), || {
            self.broker.prepare_event_dispatch(
                captured.decoded().request(),
                &event.bindings()?,
                &decision,
                self.socket.authentication(),
                self.now_ms()?,
            )
        })?;
        let receipt = self.timed(Stage::BrokerComplete, captured.trace(), || {
            self.broker
                .complete_event_release(prepared, &subscription.record, log)
        })?;
        let remaining = captured
            .decoded()
            .request()
            .deadline_at_ms
            .checked_sub(self.now_ms()?)
            .filter(|remaining| *remaining > 0)
            .ok_or(RuntimeError::BudgetExhausted)?;
        let deadline = Instant::now() + Duration::from_millis(remaining);
        let mut ready_timing =
            openpc_multi_rpc::event_timing::Step::start("WRITER_READY", captured.trace().as_str());
        // Writer readiness can wait on the client. No authority guard spans it.
        let ready = tokio::time::timeout_at(
            deadline,
            poll_fn(|context| writer.poll_ready_unpin(context)),
        )
        .await
        .map_err(|_| RuntimeError::BudgetExhausted)?
        .map_err(|_| RuntimeError::RuntimeUnavailable);
        ready_timing.finish(&ready);
        ready?;
        self.timed(Stage::FinalRelease, captured.trace(), || {
            event.release_with(receipt, |released| {
                if released.bytes.len() as u64 > self.limits.maximum_response_bytes
                    || self.now_ms()? >= released.expires_at_ms
                    || Instant::now() >= deadline
                {
                    return Err(RuntimeError::BudgetExhausted);
                }
                let body = String::from_utf8(released.bytes)
                    .map_err(|_| RuntimeError::ResponseWithheld)?;
                // Synchronous queue admission is inside the event owner's current
                // authority fence. A queued record is never retried after a failure.
                writer
                    .start_send_unpin(Message::Text(body.into()))
                    .map_err(|_| RuntimeError::RuntimeUnavailable)
            })
        })?;
        openpc_multi_rpc::event_timing::mark(
            "RECORD_ENQUEUED",
            captured.trace().as_str(),
            serde_json::json!({"status":"QUEUED"}),
        );
        let mut timing =
            openpc_multi_rpc::event_timing::Step::start("FLUSH", captured.trace().as_str());
        let flushed = tokio::time::timeout_at(deadline, writer.flush())
            .await
            .map_err(|_| RuntimeError::BudgetExhausted)?
            .map_err(|_| RuntimeError::RuntimeUnavailable);
        timing.finish(&flushed);
        if flushed.is_ok() {
            openpc_multi_rpc::event_timing::mark(
                "RECORD_OUTCOME",
                captured.trace().as_str(),
                serde_json::json!({"status":"FLUSHED"}),
            );
        }
        flushed
    }
}
