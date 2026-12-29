//! Off-path, exact-source WSS protocol observations. Successful connectivity is
//! evidence for governed qualification, never certification or caller authority.
use super::{
    ConnectionError, ConnectionRecord, WebsocketConnectionSnapshot, now_ms,
    websocket::ProviderWebsocket,
};
use pc_policy_core::event_stream::{
    LOGS_SUBSCRIPTION, LogSelector, NOTIFICATION_METHOD, SUBSCRIBE_METHOD, UNSUBSCRIBE_METHOD,
};
use pc_runtime_types::Digest;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::Instant;

pub const WSS_CONNECTIVITY_PROBE_SCOPE: &str =
    "EXACT_SOURCE_CHAIN_AND_LOG_SUBSCRIPTION_LIFECYCLE_ONLY";

const MAX_PROBE_NOTIFICATIONS: usize = 64;
const MAX_PROBE_MS: u64 = 30_000;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WssProbePlan {
    pub corpus_digest: Digest,
    pub chain_id: u64,
    pub network_id: String,
    pub genesis_hash: Digest,
    pub selector: LogSelector,
}

/// Deliberately non-deserializable and without endpoint or event payload data.
#[derive(Serialize)]
pub struct WssProbeObservation {
    connection: ConnectionRecord,
    corpus_digest: Digest,
    plan_digest: Digest,
    started_at_ms: u64,
    completed_at_ms: u64,
    source_valid_until_ms: u64,
    exchanges: Vec<(Digest, Digest)>,
    admission_scope: &'static str,
    historical_reorg_conformance: &'static str,
    probe_scope: &'static str,
}

impl WssProbeObservation {
    pub fn connection(&self) -> &ConnectionRecord {
        &self.connection
    }
    pub fn content_digest(&self) -> Result<Digest, ConnectionError> {
        serde_json::to_vec(self)
            .map(Digest::of)
            .map_err(|_| ConnectionError::Response)
    }
}

pub async fn probe(
    source: &WebsocketConnectionSnapshot,
    plan: WssProbePlan,
    deadline: Instant,
) -> Result<WssProbeObservation, ConnectionError> {
    let deadline = deadline.min(Instant::now() + std::time::Duration::from_millis(MAX_PROBE_MS));
    if plan.chain_id == 0 || plan.network_id.is_empty() || plan.network_id.len() > 160 {
        return Err(ConnectionError::RequestLimit);
    }
    let selector = plan
        .selector
        .normalize()
        .map_err(|_| ConnectionError::RequestLimit)?;
    let plan_digest = Digest::of(pc_policy_core::pc_cbor_1(&(
        "openpc:wss-log-probe:v1",
        plan.chain_id,
        &plan.network_id,
        &plan.genesis_hash,
        &selector,
    )));
    source.require_current()?;
    let started_at_ms = now_ms()?;
    let mut socket = source.prepared().connect(deadline).await?;
    let mut exchanges = Vec::new();
    let checked = async {
        let chain = request(
            &mut socket,
            1,
            "eth_chainId",
            json!([]),
            deadline,
            &mut exchanges,
        )
        .await?;
        if chain != format!("0x{:x}", plan.chain_id) {
            return Err(ConnectionError::Response);
        }
        let network = request(
            &mut socket,
            2,
            "net_version",
            json!([]),
            deadline,
            &mut exchanges,
        )
        .await?;
        if network != plan.network_id {
            return Err(ConnectionError::Response);
        }
        let genesis = request(
            &mut socket,
            3,
            "eth_getBlockByNumber",
            json!(["0x0", false]),
            deadline,
            &mut exchanges,
        )
        .await?;
        if genesis["hash"] != format!("0x{}", plan.genesis_hash.as_str())
            || genesis["number"] != "0x0"
        {
            return Err(ConnectionError::Response);
        }
        let subscription = request(
            &mut socket,
            4,
            SUBSCRIBE_METHOD,
            json!([LOGS_SUBSCRIPTION, selector]),
            deadline,
            &mut exchanges,
        )
        .await?;
        let id = subscription
            .as_str()
            .filter(|id| pc_policy_core::event_stream::is_subscription_id(id))
            .ok_or(ConnectionError::Response)?;
        let unsubscribed = request(
            &mut socket,
            5,
            UNSUBSCRIBE_METHOD,
            json!([id]),
            deadline,
            &mut exchanges,
        )
        .await?;
        if unsubscribed != true {
            return Err(ConnectionError::Response);
        }
        Ok(())
    }
    .await;
    let closed = socket.close(deadline).await;
    checked?;
    closed?;
    source.require_current()?;
    Ok(WssProbeObservation {
        connection: source.record().clone(),
        corpus_digest: plan.corpus_digest,
        plan_digest,
        started_at_ms,
        completed_at_ms: now_ms()?,
        source_valid_until_ms: source.record().valid_until_ms,
        exchanges,
        admission_scope: "BOUNDED_QA",
        historical_reorg_conformance: "NOT_TESTED",
        probe_scope: WSS_CONNECTIVITY_PROBE_SCOPE,
    })
}

async fn request(
    socket: &mut ProviderWebsocket,
    id: u64,
    method: &str,
    params: Value,
    deadline: Instant,
    exchanges: &mut Vec<(Digest, Digest)>,
) -> Result<Value, ConnectionError> {
    let request = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
    socket.send_json(&request, deadline).await?;
    // A genuine log may arrive between subscribe and unsubscribe. Bound and
    // validate it, without publishing it or treating it as a response.
    for _ in 0..=MAX_PROBE_NOTIFICATIONS {
        let response = socket.next_json(deadline).await?;
        let object = response.as_object().ok_or(ConnectionError::Response)?;
        if object.get("method").and_then(Value::as_str) == Some(NOTIFICATION_METHOD) {
            if object.len() != 3
                || response["jsonrpc"] != "2.0"
                || response["params"]
                    .as_object()
                    .is_none_or(|params| params.len() != 2)
                || method != UNSUBSCRIBE_METHOD
                || response["params"]["subscription"].as_str() != request["params"][0].as_str()
            {
                return Err(ConnectionError::Response);
            }
            let log: pc_policy_core::event_stream::record::EventLog =
                serde_json::from_value(response["params"]["result"].clone())
                    .map_err(|_| ConnectionError::Response)?;
            log.validate().map_err(|_| ConnectionError::Response)?;
            continue;
        }
        if object.len() != 3
            || response["jsonrpc"] != "2.0"
            || response["id"] != id
            || !object.contains_key("result")
        {
            return Err(ConnectionError::Response);
        }
        exchanges.push((
            Digest::of(
                crate::rfc8785_canonical_bytes(&request).map_err(|_| ConnectionError::Response)?,
            ),
            Digest::of(
                crate::rfc8785_canonical_bytes(&response).map_err(|_| ConnectionError::Response)?,
            ),
        ));
        return Ok(response["result"].clone());
    }
    Err(ConnectionError::RequestLimit)
}
