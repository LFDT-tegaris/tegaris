//! Shared bounded pinned JSON-RPC observation transport. Authorization is
//! reacquired before every exchange; no synchronous owner lock crosses I/O.
use crate::provider_connection::ConnectionLease;
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
use serde_json::{Value, json};
use tokio::time::Instant;

pub(crate) struct ObservationRpc<'a> {
    pub connection: &'a ConnectionLease,
    pub request_digest: &'a Digest,
    pub deadline: Instant,
    pub revalidate: &'a (dyn Fn() -> RuntimeResult<()> + Sync),
    pub exchanges: Vec<(Digest, Digest)>,
    pub maximum_calls: usize,
    pub maximum_depth: u32,
    pub purpose: &'static str,
}
impl ObservationRpc<'_> {
    /// Fixed read groups preserve canonical proof order, independent of completion order.
    pub async fn rpc_group<const N: usize>(
        &mut self,
        calls: [(&'static str, Value); N],
    ) -> RuntimeResult<[Value; N]> {
        self.rpc_group_limited(calls, usize::MAX)
            .await
            .map(|results| results.map(|(value, _)| value))
    }

    pub async fn rpc_group_limited<const N: usize>(
        &mut self,
        calls: [(&'static str, Value); N],
        response_limit: usize,
    ) -> RuntimeResult<[(Value, usize); N]> {
        self.rpc_batch_limited(Vec::from(calls), response_limit)
            .await?
            .try_into()
            .map_err(|_| RuntimeError::RuntimeUnavailable)
    }

    pub async fn rpc_batch_limited(
        &mut self,
        calls: Vec<(&'static str, Value)>,
        response_limit: usize,
    ) -> RuntimeResult<Vec<(Value, usize)>> {
        self.exchange_group(
            calls
                .into_iter()
                .map(|(method, params)| (method, params, response_limit, self.maximum_depth))
                .collect(),
        )
        .await
    }

    pub(crate) async fn exchange_group(
        &mut self,
        calls: Vec<(&'static str, Value, usize, u32)>,
    ) -> RuntimeResult<Vec<(Value, usize)>> {
        let count = calls.len();
        let base = self.exchanges.len();
        if count == 0
            || count > 4
            || base
                .checked_add(count)
                .is_none_or(|end| end > self.maximum_calls)
        {
            return Err(RuntimeError::BudgetExhausted);
        }
        let connection = self.connection;
        let request_digest = self.request_digest;
        let deadline = self.deadline;
        let revalidate = self.revalidate;
        let maximum_calls = self.maximum_calls;

        let purpose = self.purpose;
        let results = futures::future::try_join_all(calls.into_iter().enumerate().map(
            |(index, (method, params, response_limit, maximum_depth))| async move {
                let mut observer = ObservationRpc {
                    connection,
                    request_digest,
                    deadline,
                    revalidate,
                    exchanges: Vec::new(),
                    maximum_calls,
                    maximum_depth,
                    purpose,
                };
                let mut remaining = usize::MAX;
                let value = observer
                    .rpc_at(method, params, response_limit, &mut remaining, base + index)
                    .await?;
                let exchange = observer
                    .exchanges
                    .pop()
                    .ok_or(RuntimeError::RuntimeUnavailable)?;
                Ok::<_, RuntimeError>(((value, usize::MAX - remaining), exchange))
            },
        ))
        .await?;
        let mut values = Vec::with_capacity(count);
        for (value, exchange) in results {
            values.push(value);
            self.exchanges.push(exchange);
        }
        Ok(values)
    }

    pub async fn rpc(&mut self, method: &str, params: Value) -> RuntimeResult<Value> {
        self.rpc_with_response_limit(method, params, usize::MAX)
            .await
    }

    pub async fn rpc_with_response_limit(
        &mut self,
        method: &str,
        params: Value,
        response_limit: usize,
    ) -> RuntimeResult<Value> {
        let mut remaining_response_bytes = usize::MAX;
        self.rpc_with_response_budget(
            method,
            params,
            response_limit,
            &mut remaining_response_bytes,
        )
        .await
    }

    pub async fn rpc_with_response_budget(
        &mut self,
        method: &str,
        params: Value,
        response_limit: usize,
        remaining_response_bytes: &mut usize,
    ) -> RuntimeResult<Value> {
        self.rpc_at(
            method,
            params,
            response_limit,
            remaining_response_bytes,
            self.exchanges.len(),
        )
        .await
    }

    async fn rpc_at(
        &mut self,
        method: &str,
        params: Value,
        response_limit: usize,
        remaining_response_bytes: &mut usize,
        exchange_index: usize,
    ) -> RuntimeResult<Value> {
        if exchange_index >= self.maximum_calls || Instant::now() >= self.deadline {
            return Err(RuntimeError::BudgetExhausted);
        }
        let response_limit = response_limit.min(*remaining_response_bytes);
        if response_limit == 0 {
            return Err(RuntimeError::BudgetExhausted);
        }
        (self.revalidate)()?;
        let id = format!(
            "{}:{}:{}",
            self.purpose,
            self.request_digest.as_str(),
            exchange_index
        );
        let trace_anchor = params
            .get(1)
            .and_then(|v| v.get("blockHash"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let traced_transaction_hash = (method == "debug_traceTransaction")
            .then(|| params.get(0).and_then(Value::as_str).map(str::to_owned))
            .flatten();
        let body = crate::rfc8785_canonical_bytes(&json!({
            "jsonrpc":"2.0", "id":id, "method":method, "params":params
        }))
        .map_err(|_| RuntimeError::InvalidInput)?;
        let request_digest = Digest::of(&body);
        let transport = self
            .connection
            .connection()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        let record = self
            .connection
            .record()
            .map_err(|_| RuntimeError::GenerationMismatch)?;
        eprintln!(
            "{}",
            json!({"event":"provider_dispatch_started", "boundary":"internal_observation",
            "method":method, "purpose":self.purpose, "request_digest":self.request_digest.as_str(),
            "exchange_digest":request_digest.as_str(), "exchange_index":exchange_index,
            "provider_id":record.provider_id, "endpoint_id":record.endpoint_id, "endpoint_generation":record.endpoint_generation})
        );
        let exchange_started = Instant::now();
        let response = if self.purpose.starts_with("cigl-eth-call") {
            let result = transport
                .post_contract_read(body, self.deadline, response_limit)
                .await;
            eprintln!(
                "{}",
                json!({"event":"read_observation_exchange","request_digest":self.request_digest,
                "purpose":self.purpose,"exchange_index":exchange_index,"method":method,
                "elapsedMs":exchange_started.elapsed().as_millis(),
                "remainingMs":self.deadline.saturating_duration_since(Instant::now()).as_millis(),
                "failure":result.as_ref().err().map(RuntimeError::pc_code)})
            );
            result?
        } else {
            transport
            .post_json_with_response_limit(body, self.deadline, response_limit)
            .await
            .map_err(|error| {
                if self.purpose == crate::ptv_observation::PTV_OBSERVATION_PURPOSE || self.purpose == "preflight" {
                    eprintln!("{}", json!({"event":if self.purpose == "preflight" { "preflight_observation_exchange_failed" } else { "ptv_observation_exchange_failed" },
                        "queryDigest":self.request_digest.as_str(),"exchangeIndex":exchange_index,
                        "method":method,"category":error.diagnostic_category(),
                        "elapsedMs":exchange_started.elapsed().as_millis(),
                        "remainingMs":self.deadline.saturating_duration_since(Instant::now()).as_millis()}));
                }
                if matches!(self.purpose, "cigl" | "preflight")
                    && matches!(error, crate::provider_connection::ConnectionError::DeadlineExceeded)
                {
                    RuntimeError::BudgetExhausted
                } else {
                    RuntimeError::RuntimeUnavailable
                }
            })?
        };
        *remaining_response_bytes = remaining_response_bytes
            .checked_sub(response.len())
            .ok_or(RuntimeError::BudgetExhausted)?;
        let value = crate::parse_strict_json(&response, self.maximum_depth)
            .map_err(|_| RuntimeError::ResponseWithheld)?;
        let Value::Object(mut object) = value else {
            return Err(RuntimeError::ResponseWithheld);
        };
        if object.len() != 3
            || object.get("jsonrpc") != Some(&Value::String("2.0".into()))
            || object.get("id") != Some(&Value::String(id))
            || !object.contains_key("result")
        {
            return Err(RuntimeError::ResponseWithheld);
        }
        if matches!(method, "debug_traceCall" | "debug_traceTransaction") {
            let result = &object["result"];
            let steps = result.get("structLogs").and_then(Value::as_array);
            let nested_opcodes = steps.map(|steps| {
                steps
                    .iter()
                    .filter(|step| {
                        matches!(
                            step.get("op").and_then(Value::as_str),
                            Some(
                                "CALL"
                                    | "CALLCODE"
                                    | "DELEGATECALL"
                                    | "STATICCALL"
                                    | "CREATE"
                                    | "CREATE2"
                                    | "SELFDESTRUCT"
                            )
                        )
                    })
                    .count()
            });
            let root_depth = steps
                .and_then(|steps| steps.first())
                .and_then(|step| step.get("depth"))
                .and_then(Value::as_u64);
            let non_root_steps = steps.map(|steps| {
                steps
                    .iter()
                    .filter(|step| step.get("depth").and_then(Value::as_u64) != root_depth)
                    .count()
            });
            eprintln!(
                "{}",
                json!({"event":"native_trace_exchange_observed", "method":method,
                "purpose":self.purpose, "request_digest":self.request_digest.as_str(),
                "exchange_digest":request_digest.as_str(), "response_digest":Digest::of(&response).as_str(),
                "anchor_hash":trace_anchor, "transaction_hash":traced_transaction_hash,
                "root_type":result.get("type"), "root_to_digest":result.get("to").and_then(Value::as_str).map(|v| Digest::of(v.to_lowercase().as_bytes())), "root_selector":result.get("input").and_then(Value::as_str).and_then(|v| v.get(..10)),
                "root_failed":result.get("error").is_some(), "root_children":result.get("calls").and_then(Value::as_array).map(Vec::len).or(Some(0)),
                "opcode_failed":result.get("failed"), "opcode_count":steps.map(Vec::len),
                "nested_call_opcodes":nested_opcodes, "non_root_steps":non_root_steps,
                "terminal_opcode":steps.and_then(|steps| steps.last()).and_then(|step| step.get("op"))})
            );
        }
        self.exchanges.push((request_digest, Digest::of(response)));
        // Transfer the parsed result. Traces can be large; cloning the entire
        // result tree adds a second live copy without adding any evidence.
        object
            .remove("result")
            .ok_or(RuntimeError::ResponseWithheld)
    }
}
