use super::diagnostics::Stage;
use super::*;
use futures::{SinkExt, StreamExt, stream::SplitSink};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_tungstenite::tungstenite::Message;

pub(super) type Writer = SplitSink<BrokerWebsocket, Message>;
impl BrokerWebsocketSession for Session {
    fn event_context(&self) -> RuntimeResult<Option<pc_runtime_types::Digest>> {
        self.socket.event_context(&self.trace).map(Some)
    }
    fn run(
        self: Box<Self>,
        socket: BrokerWebsocket,
    ) -> Pin<Box<dyn Future<Output = RuntimeResult<()>> + Send>> {
        Box::pin(async move {
            let (mut writer, mut reader) = socket.split();
            let (frames, mut incoming) = mpsc::channel(MAX_QUEUED_EVENT_FRAMES);
            let bytes = Arc::new(Semaphore::new(MAX_QUEUED_EVENT_BYTES));
            let (failures, mut failed) = watch::channel(None);
            let mut subscriptions = Vec::new();
            let mut next_source = 0u64;
            let mut timer = tokio::time::interval(Duration::from_millis(EVENT_RECHECK_MS));
            // Each check reads current authority; obsolete timer ticks confer no
            // additional safety and must not become a catch-up work backlog.
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut failure_stage = "SESSION";
            let result: RuntimeResult<()> = async {
                loop {
                    if let Some(error) = failed.borrow().clone() { failure_stage = "UPSTREAM"; return Err(error); }
                    tokio::select! {
                        changed = failed.changed() => {
                            changed.map_err(|_| RuntimeError::RuntimeUnavailable)?;
                            if let Some(error) = failed.borrow().clone() { failure_stage = "UPSTREAM"; return Err(error); }
                        }
                        scheduled = timer.tick() => {
                            failure_stage = "CURRENT_ADMISSION";
                            let started = Instant::now();
                            eprintln!("{}",serde_json::json!({"event":"event_session_periodic_step",
                                "sessionTraceId":self.trace.as_str(),"phase":"CURRENT_ADMISSION","status":"START",
                                "tickLatenessMs":started.saturating_duration_since(scheduled).as_millis(),
                                "subscriptions":subscriptions.len()}));
                            // Synchronous authority checks must not stall unrelated
                            // socket and HTTP futures on this Tokio worker.
                            let checked = tokio::task::block_in_place(|| self.recheck(&subscriptions));
                            eprintln!("{}",serde_json::json!({"event":"event_session_periodic_step",
                                "sessionTraceId":self.trace.as_str(),"phase":"CURRENT_ADMISSION",
                                "status":if checked.is_ok(){"COMPLETE"}else{"FAILED"},
                                "elapsedMs":started.elapsed().as_millis(),
                                "pcCode":checked.as_ref().err().map(|error|error.pc_code())}));
                            checked?;
                            // The synchronous check has dropped all source and
                            // journal guards before another task may run.
                            tokio::task::yield_now().await;
                        },
                        frame = incoming.recv() => {
                            let frame = frame.ok_or(RuntimeError::RuntimeUnavailable)?;
                            failure_stage = "RECORD_RELEASE";
                            self.record(&mut writer, &subscriptions, frame).await?;
                        }
                        message = reader.next() => {
                            match message {
                                None | Some(Ok(Message::Close(_))) => return Ok(()),
                                Some(Ok(Message::Ping(value))) => {
                                    tokio::time::timeout(Duration::from_millis(self.limits.timeout_ms), writer.send(Message::Pong(value)))
                                        .await.map_err(|_| RuntimeError::BudgetExhausted)?.map_err(|_| RuntimeError::RuntimeUnavailable)?;
                                }
                                Some(Ok(Message::Pong(_))) => {},
                                Some(Ok(Message::Text(body))) => {
                                    let value = openpc_multi_rpc::parse_strict_json(body.as_bytes(), 16)
                                        .map_err(|_| RuntimeError::InvalidInput)?;
                                    let command_trace = RequestTraceId::new();
                                    let result = match value["method"].as_str() {
                                        Some(pc_policy_core::event_stream::SUBSCRIBE_METHOD) => {
                                            failure_stage = "SUBSCRIBE";
                                            next_source = next_source.checked_add(1).ok_or(RuntimeError::BudgetExhausted)?;
                                            self.subscribe(&mut writer, &mut subscriptions, next_source, body.as_bytes(),
                                                frames.clone(), bytes.clone(), failures.clone(), &command_trace).await
                                        },
                                        Some(pc_policy_core::event_stream::UNSUBSCRIBE_METHOD) => {
                                            failure_stage = "UNSUBSCRIBE";
                                            self.unsubscribe(&mut writer, &mut subscriptions, body.as_bytes(), &value, &command_trace).await
                                        },
                                        _ => Err(RuntimeError::InvalidInput),
                                    };
                                    if let Err(error) = result {
                                        self.evidence.record(&error, &command_trace)?;
                                        let public = error.public_error();
                                        let id = value.get("id").cloned().unwrap_or(Value::Null);
                                        let error_body = serde_json::json!({"jsonrpc":"2.0","id":id,
                                            "error":{"code":public.json_rpc_code,"message":public.message,
                                                "data":{"pcCode":public.pc_code,"traceId":command_trace.as_str()}}});
                                        self.send(&mut writer, openpc_multi_rpc::rfc8785_canonical_bytes(&error_body)
                                            .map_err(|_| RuntimeError::InvalidInput)?, None).await?;
                                        if error != RuntimeError::Denied { return Err(error); }
                                    }
                                }
                                _ => return Err(RuntimeError::InvalidInput),
                            }
                        }
                    }
                }
            }.await;
            if let Err(error) = &result {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"event_session_failed", "stage":failure_stage,
                    "pcCode":error.pc_code(), "traceId":self.trace.as_str()})
                );
            }
            // Dropping each source closes its sole connection and owned upstream
            // subscriptions. No reconnect or uncertain command is replayed.
            for subscription in subscriptions {
                subscription.upstream.stop().await?;
            }
            if let Err(error) = &result {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"event_session_terminated", "stage":failure_stage, "pcCode":error.pc_code(), "traceId":self.trace.as_str()})
                );
                self.evidence.record(error, &self.trace)?;
            }
            let _ = tokio::time::timeout(
                Duration::from_millis(self.limits.timeout_ms),
                writer.close(),
            )
            .await;
            result
        })
    }
}
impl Session {
    pub(super) fn decode_limits(&self) -> crate::request_decode::RequestDecodeLimits<'static> {
        crate::request_decode::RequestDecodeLimits {
            maximum_request_bytes: self.limits.maximum_request_bytes,
            maximum_response_bytes: self.limits.maximum_response_bytes,
            timeout_ms: self.limits.timeout_ms,
            block_selector: "latest",
        }
    }
    pub(super) fn deadline(&self) -> Instant {
        Instant::now() + Duration::from_millis(self.limits.timeout_ms)
    }
    pub(super) fn now_ms(&self) -> RuntimeResult<u64> {
        Ok(crate::target_state::wall_clock_ns()? / 1_000_000)
    }
    pub(super) fn evaluate(
        &self,
        event: &crate::target_state::CapturedEventRequest,
    ) -> RuntimeResult<pc_runtime_types::RuntimeDecision> {
        self.pds.evaluate_socket_for(
            &openpc_pds::EvaluationInput {
                request: event.request().decoded().request().clone(),
                identity_assertion: None,
                wallet_request: None,
            },
            event,
            self.socket.authentication(),
        )
    }
    pub(super) fn require_allow(
        &self,
        decision: &pc_runtime_types::RuntimeDecision,
    ) -> RuntimeResult<()> {
        if decision.effect != pc_runtime_types::DecisionEffect::AllowForward {
            return Err(RuntimeError::from_local_code(&decision.pc_code)
                .unwrap_or(RuntimeError::RuntimeUnavailable));
        }
        Ok(())
    }
    fn recheck(&self, subscriptions: &[Subscription]) -> RuntimeResult<()> {
        for attempt in 0..=1 {
            let before = self.socket.data_generation_marker()?;
            let result = self.recheck_current(subscriptions);
            if attempt == 0
                && result == Err(RuntimeError::GenerationMismatch)
                && self.socket.data_generation_marker()? != before
            {
                continue;
            }
            return result;
        }
        Err(RuntimeError::GenerationMismatch)
    }
    fn recheck_current(&self, subscriptions: &[Subscription]) -> RuntimeResult<()> {
        // Each bind below already captures the current socket authority.
        if subscriptions.is_empty() {
            self.timed(Stage::PeriodicCapture, &self.trace, || {
                self.socket.capture(&self.trace)
            })?;
        }
        for subscription in subscriptions {
            let trace = RequestTraceId::new();
            let request = Arc::new(self.timed(Stage::PeriodicSubscription, &trace, || {
                self.socket.bind_subscription(
                    &trace,
                    subscription.original.body(),
                    self.decode_limits(),
                )
            })?);
            self.timed(Stage::PeriodicAdmission, &trace, || {
                crate::target_state::CapturedEventRequest::check_subscription(
                    request,
                    &subscription.registry,
                )
            })?;
        }
        Ok(())
    }
    pub(super) async fn send(
        &self,
        writer: &mut Writer,
        bytes: Vec<u8>,
        expires_at_ms: Option<u64>,
    ) -> RuntimeResult<()> {
        self.socket.capture(&self.trace)?;
        if bytes.len() as u64 > self.limits.maximum_response_bytes {
            return Err(RuntimeError::BudgetExhausted);
        }
        let remaining = expires_at_ms.map_or(Ok(self.limits.timeout_ms), |expires| {
            expires
                .checked_sub(self.now_ms()?)
                .filter(|ms| *ms > 0)
                .ok_or(RuntimeError::ExpiredAuthorization)
        })?;
        let body = String::from_utf8(bytes).map_err(|_| RuntimeError::ResponseWithheld)?;
        tokio::time::timeout(
            Duration::from_millis(remaining.min(self.limits.timeout_ms)),
            writer.send(Message::Text(body.into())),
        )
        .await
        .map_err(|_| RuntimeError::BudgetExhausted)?
        .map_err(|_| RuntimeError::RuntimeUnavailable)
    }
}
