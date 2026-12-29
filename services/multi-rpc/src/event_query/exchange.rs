//! Closed metadata exchanges for an authenticated event-query acquisition.
//! These inputs cannot carry arbitrary provider methods or caller egress URLs.
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};

pub const MAX_EVENT_OBSERVATION_BYTES: usize = 1024 * 1024;
const MAX_EXCHANGE_REQUEST_BYTES: usize = 4096;

pub struct EventQueryExchange {
    body: Vec<u8>,
    method: &'static str,
    index: Option<u64>,
}

impl EventQueryExchange {
    pub fn parse(body: Vec<u8>) -> RuntimeResult<Self> {
        if body.is_empty() || body.len() > MAX_EXCHANGE_REQUEST_BYTES {
            return Err(RuntimeError::InvalidInput);
        }
        let value = crate::parse_strict_json(&body, 8).map_err(|_| RuntimeError::InvalidInput)?;
        let object = value.as_object().ok_or(RuntimeError::InvalidInput)?;
        if object.len() != 4
            || value["jsonrpc"] != "2.0"
            || !value["id"].is_string()
            || crate::rfc8785_canonical_bytes(&value).map_err(|_| RuntimeError::InvalidInput)?
                != body
        {
            return Err(RuntimeError::InvalidInput);
        }
        let params = value["params"]
            .as_array()
            .ok_or(RuntimeError::InvalidInput)?;
        let valid = match value["method"].as_str() {
            Some("eth_chainId") => params.is_empty(),
            Some("eth_getBlockByNumber") if params.len() == 2 && params[1] == false => {
                params[0].as_str().is_some_and(|selector| {
                    matches!(selector, "latest" | "safe" | "finalized")
                        || pc_policy_core::event_stream::record::quantity(selector).is_ok()
                })
            }
            Some("eth_getBlockByHash") if params.len() == 2 && params[1] == false => params[0]
                .as_str()
                .is_some_and(|hash| pc_policy_core::event_stream::canonical_hex(hash, 32)),
            _ => false,
        };
        if !valid {
            return Err(RuntimeError::InvalidInput);
        }
        let method = match value["method"].as_str() {
            Some("eth_chainId") => "eth_chainId",
            Some("eth_getBlockByNumber") => "eth_getBlockByNumber",
            Some("eth_getBlockByHash") => "eth_getBlockByHash",
            _ => return Err(RuntimeError::InvalidInput),
        };
        // Diagnostic only: historical exchange IDs remain accepted unchanged.
        let index = value["id"]
            .as_str()
            .and_then(|id| id.rsplit_once(':'))
            .and_then(|(_, index)| index.parse().ok());
        Ok(Self {
            body,
            method,
            index,
        })
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn method(&self) -> &'static str {
        self.method
    }

    pub fn index(&self) -> Option<u64> {
        self.index
    }

    pub fn intent_digest(
        &self,
        parent_trace: &str,
        original_body: &Digest,
        binding_id: &str,
        binding_digest: &Digest,
    ) -> RuntimeResult<Digest> {
        Ok(Digest::of(pc_runtime_types::canonical_bytes(&(
            "openpc:event-query-acquisition:v1",
            parent_trace,
            original_body,
            binding_id,
            binding_digest,
            Digest::of(&self.body),
        ))?))
    }

    pub fn validate_response(&self, body: &[u8]) -> RuntimeResult<Digest> {
        if body.len() > MAX_EVENT_OBSERVATION_BYTES {
            return Err(RuntimeError::ResponseWithheld);
        }
        let request =
            crate::parse_strict_json(&self.body, 8).map_err(|_| RuntimeError::InvalidInput)?;
        let response =
            crate::parse_strict_json(body, 16).map_err(|_| RuntimeError::ResponseWithheld)?;
        if response
            .as_object()
            .is_none_or(|value| value.len() != 3 || !value.contains_key("result"))
            || response["jsonrpc"] != "2.0"
            || response["id"] != request["id"]
        {
            return Err(RuntimeError::ResponseWithheld);
        }
        Ok(Digest::of(
            crate::rfc8785_canonical_bytes(&response)
                .map_err(|_| RuntimeError::ResponseWithheld)?,
        ))
    }
}
