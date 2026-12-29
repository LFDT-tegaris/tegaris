use super::diagnostics::Stage;
use super::io::Writer;
use super::*;
use futures::{SinkExt, future::poll_fn};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_tungstenite::tungstenite::Message;

impl Session {
    pub(super) async fn subscribe(
        &self,
        writer: &mut Writer,
        subscriptions: &mut Vec<Subscription>,
        source: u64,
        body: &[u8],
        frames: mpsc::Sender<upstream::SourceFrame>,
        bytes: Arc<Semaphore>,
        failures: watch::Sender<Option<RuntimeError>>,
        trace: &RequestTraceId,
    ) -> RuntimeResult<()> {
        if subscriptions.len() >= MAX_EVENT_SUBSCRIPTIONS {
            return Err(RuntimeError::BudgetExhausted);
        }
        let captured = Arc::new(self.timed(Stage::SubscriptionCapture, trace, || {
            self.socket
                .bind_subscription(trace, body, self.decode_limits())
        })?);
        let source_owner = self.timed(Stage::SourceSelection, trace, || {
            self.sources.source(&captured)
        })?;
        let event = self.timed(Stage::Admission, trace, || {
            crate::target_state::CapturedEventRequest::new(
                captured.clone(),
                &source_owner.registry,
                None,
            )
        })?;
        let decision = self.timed(Stage::Decision, trace, || self.evaluate(&event))?;
        self.require_allow(&decision)?;
        let prepared = self.broker.prepare_event_subscription(
            captured.decoded().request(),
            body,
            captured.event_subscription_bindings()?,
            &event.bindings()?,
            &decision,
            self.socket.authentication(),
            self.now_ms()?,
        )?;
        let mut dispatch_timing =
            openpc_multi_rpc::event_timing::Step::start("UPSTREAM_SUBSCRIBE", trace.as_str());
        let dispatch = async {
            let upstream = upstream::Upstream::start(
                source,
                self.trace.as_str().to_owned(),
                event.connection().clone(),
                self.deadline(),
                frames,
                bytes,
                failures,
            )
            .await?;
            let value = prepared.subscription_body()?;
            let ack = upstream.request(value, self.deadline()).await?;
            let ack = openpc_multi_rpc::rfc8785_canonical_bytes(&ack)
                .map_err(|_| RuntimeError::ResponseWithheld)?;
            Ok::<_, RuntimeError>((upstream, ack))
        }
        .await;
        dispatch_timing.finish(&dispatch);
        let (upstream, ack) = match dispatch {
            Ok(result) => result,
            Err(error) => {
                self.diagnose::<()>(Stage::SubscriptionDispatch, trace, Err(error.clone()))
                    .ok();
                self.broker.reject_event_dispatch(prepared, error.clone())?;
                return Err(error);
            }
        };
        let (record, receipt) = self.broker.complete_subscribe(prepared, &ack)?;
        let released = self.timed(Stage::FinalRelease, trace, || event.release(receipt))?;
        subscriptions.push(Subscription {
            source,
            original: captured.decoded().clone(),
            record,
            upstream,
            registry: source_owner.registry,
            record_budget: source_owner.record_budget,
        });
        self.send(writer, released.bytes, Some(released.expires_at_ms))
            .await
    }
    pub(super) async fn unsubscribe(
        &self,
        writer: &mut Writer,
        subscriptions: &mut Vec<Subscription>,
        body: &[u8],
        value: &Value,
        trace: &RequestTraceId,
    ) -> RuntimeResult<()> {
        let id = value["params"][0]
            .as_str()
            .ok_or(RuntimeError::InvalidInput)?;
        let position = subscriptions
            .iter()
            .position(|subscription| subscription.record.local_id() == id)
            .ok_or(RuntimeError::Denied)?;
        let subscription = &subscriptions[position];
        let deadline = self.deadline();
        let mut retried = false;
        let (event, prepared, attempt_trace) = loop {
            let before = self.socket.ptv_generation_marker()?;
            let attempt_trace = if retried {
                RequestTraceId::new()
            } else {
                trace.clone()
            };
            let attempt = self.timed(Stage::UnsubscribePrepare, &attempt_trace, || {
                let mut limits = self.decode_limits();
                limits.timeout_ms = u64::try_from(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis(),
                )
                .map_err(|_| RuntimeError::BudgetExhausted)?;
                if limits.timeout_ms == 0 {
                    return Err(RuntimeError::BudgetExhausted);
                }
                let captured = Arc::new(self.socket.bind_unsubscribe(
                    &attempt_trace,
                    &subscription.original,
                    body,
                    limits,
                )?);
                let event = crate::target_state::CapturedEventRequest::new(
                    captured.clone(),
                    &subscription.registry,
                    None,
                )?;
                let decision = self.evaluate(&event)?;
                self.require_allow(&decision)?;
                let bindings = event.bindings()?;
                if bindings.active_generation_digest != decision.active_generation_digest {
                    return Err(RuntimeError::GenerationMismatch);
                }
                let prepared = self.broker.prepare_event_dispatch(
                    captured.decoded().request(),
                    &bindings,
                    &decision,
                    self.socket.authentication(),
                    self.now_ms()?,
                )?;
                Ok((event, prepared, attempt_trace.clone()))
            });
            match attempt {
                Ok(prepared) => break prepared,
                Err(RuntimeError::GenerationMismatch) if !retried => {
                    let after = self.socket.ptv_generation_marker()?;
                    if after.0 == before.0 || after.1 != before.1 {
                        return Err(RuntimeError::GenerationMismatch);
                    }
                    retried = true;
                }
                Err(error) => return Err(error),
            }
        };
        let mut forwarded = value.clone();
        forwarded["params"] = serde_json::json!([subscription.record.upstream_id()]);
        let ack = match subscription.upstream.request(forwarded, deadline).await {
            Ok(value) => value,
            Err(error) => {
                self.diagnose::<()>(
                    Stage::UnsubscribeDispatch,
                    &attempt_trace,
                    Err(error.clone()),
                )
                .ok();
                self.broker.reject_event_dispatch(prepared, error.clone())?;
                return Err(error);
            }
        };
        let ack = match openpc_multi_rpc::rfc8785_canonical_bytes(&ack) {
            Ok(bytes) => bytes,
            Err(_) => {
                self.broker
                    .reject_event_dispatch(prepared, RuntimeError::ResponseWithheld)?;
                return Err(RuntimeError::ResponseWithheld);
            }
        };
        let receipt = self.timed(Stage::UnsubscribeComplete, &attempt_trace, || {
            self.broker
                .complete_unsubscribe(prepared, &subscription.record, &ack)
        })?;
        subscriptions.remove(position).upstream.stop().await?;
        tokio::time::timeout_at(deadline, poll_fn(|cx| writer.poll_ready_unpin(cx)))
            .await
            .map_err(|_| RuntimeError::BudgetExhausted)?
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        self.timed(Stage::FinalRelease, &attempt_trace, || {
            event.release_with(receipt, |released| {
                if Instant::now() >= deadline
                    || self.now_ms()? >= released.expires_at_ms
                    || released.bytes.len() as u64 > self.limits.maximum_response_bytes
                {
                    return Err(RuntimeError::BudgetExhausted);
                }
                let body = String::from_utf8(released.bytes)
                    .map_err(|_| RuntimeError::ResponseWithheld)?;
                writer
                    .start_send_unpin(Message::Text(body.into()))
                    .map_err(|_| RuntimeError::RuntimeUnavailable)
            })
        })?;
        tokio::time::timeout_at(deadline, writer.flush())
            .await
            .map_err(|_| RuntimeError::BudgetExhausted)?
            .map_err(|_| RuntimeError::RuntimeUnavailable)
    }
}
