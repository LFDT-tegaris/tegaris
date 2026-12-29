//! Target-owned protected event session. Transport and source preparation confer
//! no event grant; each command and complete record uses current PDS/Broker custody.
use crate::{
    RequestTraceId,
    broker_handoff::{BrokerWebsocket, BrokerWebsocketSession},
    protected_target::{EventSocketSessionFactory, TargetTransportEvidence},
    target_state::{CapturedTargetRequest, CapturedWalletSocket},
};
use openpc_broker::{BrokerService, event_stream::EventSubscription};
use openpc_pds::PolicyDecisionService;
use pc_policy_core::event_stream::record::EventLog;
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde_json::Value;
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::time::Instant;
mod commands;
mod diagnostics;
mod io;
mod records;
mod upstream;

pub const MAX_EVENT_SUBSCRIPTIONS: usize = 16;
pub const MAX_EVENT_SOCKETS: usize = 32;
pub const MAX_QUEUED_EVENT_FRAMES: usize = 64;
pub const MAX_QUEUED_EVENT_BYTES: usize = 8 * 1024 * 1024;
pub const EVENT_RECHECK_MS: u64 = 1_000;
pub const EVENT_CLEANUP_MS: u64 = 5_000;

pub struct EventSource {
    pub registry: Arc<openpc_multi_rpc::provider_connection::ConnectionRegistry>,
    pub record_budget: pc_runtime_types::event::budget::EventReadBudget,
}
/// Installed native source and signer only; never supplied by a caller frame.
pub trait EventSourceOwner: Send + Sync {
    fn source(&self, request: &CapturedTargetRequest) -> RuntimeResult<EventSource>;
    fn observe<'a>(
        &'a self,
        request: &'a CapturedTargetRequest,
        log: &'a EventLog,
    ) -> Pin<
        Box<
            dyn Future<Output = RuntimeResult<openpc_multi_rpc::route_witness::VerifiedChainAnchor>>
                + Send
                + 'a,
        >,
    >;
}

#[derive(Clone, Copy)]
pub struct EventSessionLimits {
    pub maximum_request_bytes: usize,
    pub maximum_response_bytes: u64,
    pub timeout_ms: u64,
}
pub struct EventSessionFactory {
    pds: Arc<PolicyDecisionService>,
    broker: Arc<BrokerService>,
    sources: Arc<dyn EventSourceOwner>,
    evidence: Arc<dyn TargetTransportEvidence>,
    limits: EventSessionLimits,
    sockets: Arc<tokio::sync::Semaphore>,
}
impl EventSessionFactory {
    pub fn new(
        pds: Arc<PolicyDecisionService>,
        broker: Arc<BrokerService>,
        sources: Arc<dyn EventSourceOwner>,
        evidence: Arc<dyn TargetTransportEvidence>,
        limits: EventSessionLimits,
    ) -> RuntimeResult<Self> {
        if !(1..=4 * 1024 * 1024).contains(&limits.maximum_request_bytes)
            || !(1..=4 * 1024 * 1024).contains(&limits.maximum_response_bytes)
            || !(1..=60_000).contains(&limits.timeout_ms)
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            pds,
            broker,
            sources,
            evidence,
            limits,
            sockets: Arc::new(tokio::sync::Semaphore::new(MAX_EVENT_SOCKETS)),
        })
    }
}
impl EventSocketSessionFactory for EventSessionFactory {
    fn maximum_lifetime_ms(&self) -> u64 {
        pc_policy_core::wallet_rpc::socket_authentication::MAX_WALLET_SOCKET_LIFETIME_MS
    }
    fn create(
        &self,
        socket: CapturedWalletSocket,
        trace: RequestTraceId,
    ) -> RuntimeResult<Box<dyn BrokerWebsocketSession>> {
        let permit = self
            .sockets
            .clone()
            .try_acquire_owned()
            .map_err(|_| RuntimeError::BudgetExhausted)?;
        Ok(Box::new(Session {
            socket,
            trace,
            pds: self.pds.clone(),
            broker: self.broker.clone(),
            sources: self.sources.clone(),
            evidence: self.evidence.clone(),
            limits: self.limits,
            _permit: permit,
        }))
    }
}
struct Session {
    socket: CapturedWalletSocket,
    trace: RequestTraceId,
    pds: Arc<PolicyDecisionService>,
    broker: Arc<BrokerService>,
    sources: Arc<dyn EventSourceOwner>,
    evidence: Arc<dyn TargetTransportEvidence>,
    limits: EventSessionLimits,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
struct Subscription {
    source: u64,
    original: Arc<crate::request_decode::DecodedProtectedRequest>,
    record: EventSubscription,
    upstream: upstream::Upstream,
    registry: Arc<openpc_multi_rpc::provider_connection::ConnectionRegistry>,
    record_budget: pc_runtime_types::event::budget::EventReadBudget,
}
