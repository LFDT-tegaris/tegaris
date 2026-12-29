//! RPC nodes encode signature integers as padded data or canonical quantities.
//! Exact transaction reconstruction separately verifies their value and signer.
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde_json::Value;

pub(super) fn validate(value: &Value) -> RuntimeResult<()> {
    let digits = value
        .as_str()
        .and_then(|text| text.strip_prefix("0x"))
        .filter(|digits| !digits.is_empty() && digits.len() <= 64)
        .ok_or(RuntimeError::ResponseWithheld)?;
    if !digits
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || !digits.bytes().any(|b| b != b'0')
        || (digits.len() != 64 && digits.starts_with('0'))
    {
        return Err(RuntimeError::ResponseWithheld);
    }
    Ok(())
}
