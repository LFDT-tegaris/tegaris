//! One-use PDS capability custody for stateful event commands and releases.
//! A subscription grant is never reused as a per-record disclosure grant.
use super::*;
use pc_policy_core::{
    event_stream::{NOTIFICATION_METHOD, record::EventLog},
    wallet_rpc::socket_authentication::AuthenticatedWalletSocket,
};
use pc_runtime_types::{VisibilityRead, VisibilityReadQuery, event::EventOperation};
use serde_json::{Value, json};
mod provider_subscription;
mod scope;
pub use provider_subscription::ProviderSubscriptionId;
pub use scope::SubscriptionBinding;
use scope::SubscriptionScope;

pub struct PreparedEventDispatch {
    attempt_id: String,
    request: RuntimeRequest,
    socket_id: [u8; 32],
    subscription_scope: Option<SubscriptionScope>,
}

impl PreparedEventDispatch {
    pub fn subscription_body(&self) -> RuntimeResult<Value> {
        self.subscription_scope
            .as_ref()
            .map(|scope| scope.provider_body.clone())
            .ok_or(RuntimeError::InvalidAuthorization)
    }
}

pub struct EventSubscription {
    local_id: String,
    upstream_id: ProviderSubscriptionId,
    socket_id: [u8; 32],
    intent: VisibilityRead,
    scope: SubscriptionScope,
    request_digest: Digest,
}
impl EventSubscription {
    pub fn local_id(&self) -> &str {
        &self.local_id
    }
    pub fn upstream_id(&self) -> &str {
        self.upstream_id.as_str()
    }
}

pub struct EventDispatchReceipt {
    body: Vec<u8>,
    request_digest: Digest,
    socket_id: [u8; 32],
}
impl EventDispatchReceipt {
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    pub fn request_digest(&self) -> &Digest {
        &self.request_digest
    }
    pub fn socket_id(&self) -> &[u8; 32] {
        &self.socket_id
    }
}

fn intent(request: &RuntimeRequest) -> RuntimeResult<&VisibilityRead> {
    let read = request
        .visibility
        .as_ref()
        .ok_or(RuntimeError::InvalidAuthorization)?;
    if request.transport != pc_runtime_types::Transport::WebSocket
        || request.class != RequestClass::Subscription
        || !matches!(
            read.query,
            VisibilityReadQuery::Events {
                operation: EventOperation::Subscribe | EventOperation::Unsubscribe,
                ..
            }
        )
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(read)
}

fn acknowledgement(body: &[u8], prepared: &PreparedEventDispatch) -> RuntimeResult<Value> {
    if body.len() as u64 > prepared.request.response_budget_bytes {
        return Err(RuntimeError::BudgetExhausted);
    }
    let value =
        openpc_multi_rpc::parse_strict_json(body, 8).map_err(|_| RuntimeError::ResponseWithheld)?;
    let object = value.as_object().ok_or(RuntimeError::ResponseWithheld)?;
    if object.len() != 3
        || value["jsonrpc"] != "2.0"
        || !object.contains_key("result")
        || openpc_multi_rpc::rfc8785_canonical_bytes(&value["id"])
            .map_err(|_| RuntimeError::ResponseWithheld)?
            != prepared.request.request_id.as_bytes()
    {
        return Err(RuntimeError::ResponseWithheld);
    }
    Ok(value)
}

fn belongs(
    prepared: &PreparedEventDispatch,
    subscription: &EventSubscription,
) -> RuntimeResult<()> {
    let current = intent(&prepared.request)?;
    let VisibilityReadQuery::Events { topics, .. } = &current.query else {
        return Err(RuntimeError::InvalidAuthorization);
    };
    let VisibilityReadQuery::Events {
        topics: original, ..
    } = &subscription.intent.query
    else {
        return Err(RuntimeError::InvalidAuthorization);
    };
    if prepared.socket_id != subscription.socket_id
        || !subscription.scope.bindings.iter().any(|binding| {
            binding.id == current.runtime_binding_id && binding.digest == current.binding_digest
        })
        || topics != original
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(())
}

impl BrokerService {
    pub fn prepare_event_subscription(
        &self,
        request: &RuntimeRequest,
        body: &[u8],
        scope: Vec<SubscriptionBinding>,
        bindings: &RuntimeBindings,
        decision: &RuntimeDecision,
        socket: &AuthenticatedWalletSocket,
        now_ms: u64,
    ) -> RuntimeResult<PreparedEventDispatch> {
        let scope = SubscriptionScope::new(request, body, scope)?;
        let mut prepared =
            self.prepare_event_dispatch(request, bindings, decision, socket, now_ms)?;
        prepared.subscription_scope = Some(scope);
        Ok(prepared)
    }
    pub fn prepare_event_dispatch(
        &self,
        request: &RuntimeRequest,
        bindings: &RuntimeBindings,
        decision: &RuntimeDecision,
        socket: &AuthenticatedWalletSocket,
        now_ms: u64,
    ) -> RuntimeResult<PreparedEventDispatch> {
        socket.require_live(now_ms)?;
        intent(request)?;
        if now_ms >= request.deadline_at_ms
            || bindings.participant_id != socket.lease().claims().participant_id
            || bindings.privacy_domain_id != socket.lease().claims().privacy_domain_id
            || bindings.target_id != socket.lease().claims().target_runtime_id
            || !bindings.workload_id.is_empty()
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let capability = decision
            .capability
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let attempt_id =
            self.validate_and_consume(capability, request, bindings, decision, now_ms)?;
        Ok(PreparedEventDispatch {
            attempt_id,
            request: request.clone(),
            socket_id: *socket.socket_id(),
            subscription_scope: None,
        })
    }

    pub fn complete_subscribe(
        &self,
        prepared: PreparedEventDispatch,
        provider_ack: &[u8],
    ) -> RuntimeResult<(EventSubscription, EventDispatchReceipt)> {
        if !matches!(
            intent(&prepared.request)?.query,
            VisibilityReadQuery::Events {
                operation: EventOperation::Subscribe,
                record: None,
                ..
            }
        ) {
            self.reject_event_dispatch(prepared, RuntimeError::InvalidAuthorization)?;
            return Err(RuntimeError::InvalidAuthorization);
        }
        let mut prepared = prepared;
        let result: RuntimeResult<(EventSubscription, Vec<u8>)> = (|| {
            let mut ack = acknowledgement(provider_ack, &prepared)?;
            let upstream_id = ProviderSubscriptionId::from_response(
                ack["result"]
                    .as_str()
                    .ok_or(RuntimeError::ResponseWithheld)?,
            )?;
            let local_id = format!("0x{}", uuid::Uuid::now_v7().simple());
            ack["result"] = Value::String(local_id.clone());
            let body = openpc_multi_rpc::rfc8785_canonical_bytes(&ack)
                .map_err(|_| RuntimeError::ResponseWithheld)?;
            Ok((
                EventSubscription {
                    local_id,
                    upstream_id,
                    socket_id: prepared.socket_id,
                    intent: intent(&prepared.request)?.clone(),
                    scope: prepared
                        .subscription_scope
                        .take()
                        .ok_or(RuntimeError::InvalidAuthorization)?,
                    request_digest: prepared.request.request_digest.clone(),
                },
                body,
            ))
        })();
        match result {
            Ok((subscription, body)) => {
                Ok((subscription, self.complete_event_bytes(prepared, body)?))
            }
            Err(error) => {
                self.reject_event_dispatch(prepared, error.clone())?;
                Err(error)
            }
        }
    }

    pub fn complete_unsubscribe(
        &self,
        prepared: PreparedEventDispatch,
        subscription: &EventSubscription,
        provider_ack: &[u8],
    ) -> RuntimeResult<EventDispatchReceipt> {
        let result = (|| {
            belongs(&prepared, subscription)?;
            if !matches!(
                intent(&prepared.request)?.query,
                VisibilityReadQuery::Events {
                    operation: EventOperation::Unsubscribe,
                    record: None,
                    ..
                }
            ) {
                return Err(RuntimeError::InvalidAuthorization);
            }
            let expected_params =
                openpc_multi_rpc::rfc8785_canonical_bytes(&json!([subscription.local_id]))
                    .map_err(|_| RuntimeError::InvalidInput)?;
            if prepared.request.params_digest != Digest::of(expected_params) {
                return Err(RuntimeError::InvalidAuthorization);
            }
            let ack = acknowledgement(provider_ack, &prepared)?;
            if ack["result"] != true {
                return Err(RuntimeError::ResponseWithheld);
            }
            openpc_multi_rpc::rfc8785_canonical_bytes(&ack)
                .map_err(|_| RuntimeError::ResponseWithheld)
        })();
        match result {
            Ok(body) => self.complete_event_bytes(prepared, body),
            Err(error) => {
                self.reject_event_dispatch(prepared, error.clone())?;
                Err(error)
            }
        }
    }

    pub fn complete_event_release(
        &self,
        prepared: PreparedEventDispatch,
        subscription: &EventSubscription,
        log: &EventLog,
    ) -> RuntimeResult<EventDispatchReceipt> {
        let result = (|| {
            belongs(&prepared, subscription)?;
            let read = intent(&prepared.request)?;
            let VisibilityReadQuery::Events {
                operation: EventOperation::Subscribe,
                record: Some(reference),
                ..
            } = &read.query
            else {
                return Err(RuntimeError::InvalidAuthorization);
            };
            if reference != &log.reference()?
                || log.removed
                || !subscription
                    .scope
                    .selector
                    .matches(&log.address, &log.topics)
                || !subscription.scope.bindings.iter().any(|binding| {
                    binding.id == read.runtime_binding_id
                        && binding.address.eq_ignore_ascii_case(&log.address)
                })
                || prepared.request.params_digest
                    != Digest::of(pc_policy_core::pc_cbor_1(&(
                        pc_runtime_types::event::RECORD_RELEASE_DOMAIN,
                        &prepared.socket_id,
                        &subscription.request_digest,
                        reference,
                    )))
            {
                return Err(RuntimeError::InvalidAuthorization);
            }
            openpc_multi_rpc::rfc8785_canonical_bytes(
                &json!({"jsonrpc":"2.0","method":NOTIFICATION_METHOD,
                "params":{"subscription":subscription.local_id,"result":log}}),
            )
            .map_err(|_| RuntimeError::ResponseWithheld)
        })();
        match result {
            Ok(body) => self.complete_event_bytes(prepared, body),
            Err(error) => {
                self.reject_event_dispatch(prepared, error.clone())?;
                Err(error)
            }
        }
    }

    fn complete_event_bytes(
        &self,
        prepared: PreparedEventDispatch,
        body: Vec<u8>,
    ) -> RuntimeResult<EventDispatchReceipt> {
        if body.is_empty() || body.len() as u64 > prepared.request.response_budget_bytes {
            self.reject_event_dispatch(prepared, RuntimeError::BudgetExhausted)?;
            return Err(RuntimeError::BudgetExhausted);
        }
        let response_digest = Digest::of(&body);
        self.finish_attempt(
            &prepared.attempt_id,
            ReadAttemptStatus::Completed {
                effect: DecisionEffect::AllowForward,
                pc_code: pc_runtime_types::RUNTIME_SUCCESS_CODE.into(),
                evidence_digest: ReadAttemptStatus::completion_digest(
                    &prepared.attempt_id,
                    &prepared.request.request_digest,
                    &response_digest,
                    None,
                )?,
                response_digest,
            },
        )?;
        Ok(EventDispatchReceipt {
            body,
            request_digest: prepared.request.request_digest,
            socket_id: prepared.socket_id,
        })
    }

    pub fn reject_event_dispatch(
        &self,
        prepared: PreparedEventDispatch,
        error: RuntimeError,
    ) -> RuntimeResult<()> {
        self.finish_attempt(
            &prepared.attempt_id,
            ReadAttemptStatus::Failed {
                pc_code: error.pc_code().into(),
            },
        )
    }
}
