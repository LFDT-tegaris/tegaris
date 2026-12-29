//! Parse only the approved second-parameter PTV carrier. This supplies public
//! declarations, never Identity facts, eligibility or provider submission bytes.
use pc_runtime_types::{ActorSubject, RuntimeError, RuntimeResult};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PrivateMetadata {
    private_for: Vec<ActorSubject>,
}

pub fn declared_viewers(envelope: &Value) -> RuntimeResult<Vec<ActorSubject>> {
    if envelope.get("method").and_then(Value::as_str) != Some("eth_sendRawTransaction") {
        return Err(RuntimeError::InvalidInput);
    }
    let params = envelope
        .get("params")
        .and_then(Value::as_array)
        .ok_or(RuntimeError::InvalidInput)?;
    if params.len() == 1 {
        return Ok(Vec::new());
    }
    if params.len() != 2 {
        return Err(RuntimeError::InvalidInput);
    }
    let metadata: PrivateMetadata =
        serde_json::from_value(params[1].clone()).map_err(|_| RuntimeError::InvalidInput)?;
    if metadata.private_for.len() > pc_policy_core::ptv::MAX_ADDITIONAL_VIEWERS {
        return Err(RuntimeError::BudgetExhausted);
    }
    let mut viewers = BTreeSet::new();
    for subject in metadata.private_for {
        subject.validate()?;
        viewers.insert(subject);
    }
    Ok(viewers.into_iter().collect())
}
