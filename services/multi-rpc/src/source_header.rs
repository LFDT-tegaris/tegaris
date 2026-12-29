//! Closed BLOCK_HEADER decoding shared by live conformance and source consumers.
//! Shape admission alone establishes neither canonicality nor finality.
use serde_json::Value;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("source block header rejected")]
pub struct SourceHeaderError;

#[derive(Clone)]
pub struct SourceBlockHeader {
    pub number: u64,
    pub hash: String,
    pub parent_hash: String,
    pub state_root: String,
    pub timestamp_seconds: u64,
}
impl SourceBlockHeader {
    pub fn decode(result: &Value, expected_number: u64) -> Result<Self, SourceHeaderError> {
        validate(result, expected_number)?;
        Ok(Self {
            number: expected_number,
            hash: bytes(&result["hash"], Some(32))?.to_owned(),
            parent_hash: bytes(&result["parentHash"], Some(32))?.to_owned(),
            state_root: bytes(&result["stateRoot"], Some(32))?.to_owned(),
            timestamp_seconds: quantity(&result["timestamp"])?,
        })
    }
}

fn bytes(value: &Value, length: Option<usize>) -> Result<&str, SourceHeaderError> {
    let hex = value
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .ok_or(SourceHeaderError)?;
    if !hex.len().is_multiple_of(2)
        || length.is_some_and(|n| hex.len() != n * 2)
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SourceHeaderError);
    }
    Ok(hex)
}

fn quantity(value: &Value) -> Result<u64, SourceHeaderError> {
    let text = value
        .as_str()
        .and_then(|value| value.strip_prefix("0x"))
        .ok_or(SourceHeaderError)?;
    if text.is_empty()
        || text.len() > 16
        || (text.len() > 1 && text.starts_with('0'))
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SourceHeaderError);
    }
    u64::from_str_radix(text, 16).map_err(|_| SourceHeaderError)
}

fn validate(result: &Value, expected_number: u64) -> Result<(), SourceHeaderError> {
    let object = result.as_object().ok_or(SourceHeaderError)?;
    // This registered header response admits hashes, never full transaction or
    // withdrawal objects. A different response class needs its own permission.
    let required = [
        "number",
        "hash",
        "parentHash",
        "nonce",
        "sha3Uncles",
        "logsBloom",
        "transactionsRoot",
        "stateRoot",
        "receiptsRoot",
        "miner",
        "difficulty",
        "totalDifficulty",
        "extraData",
        "size",
        "gasLimit",
        "gasUsed",
        "timestamp",
        "transactions",
        "uncles",
    ];
    // Fork-specific fields are optional. Closed validation still rejects
    // unknown fields and full transaction/withdrawal objects. Watr's pinned
    // EVM endpoint also returns the listed Avalanche header quantities.
    let optional = [
        "baseFeePerGas",
        "withdrawalsRoot",
        "blobGasUsed",
        "excessBlobGas",
        "parentBeaconBlockRoot",
        "requestsHash",
        "mixHash",
        "blockGasCost",
        "minDelayExcess",
        "timestampMilliseconds",
    ];
    if required.iter().any(|key| !object.contains_key(*key))
        || object
            .keys()
            .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
        || quantity(&result["number"])? != expected_number
    {
        return Err(SourceHeaderError);
    }
    for key in [
        "hash",
        "parentHash",
        "stateRoot",
        "receiptsRoot",
        "transactionsRoot",
    ] {
        bytes(&result[key], Some(32))?;
    }
    for (key, value) in object {
        if value.is_null()
            && [
                "nonce",
                "logsBloom",
                "totalDifficulty",
                "baseFeePerGas",
                "withdrawalsRoot",
                "blobGasUsed",
                "excessBlobGas",
                "parentBeaconBlockRoot",
                "requestsHash",
            ]
            .contains(&key.as_str())
        {
            continue;
        }
        match key.as_str() {
            "number" | "difficulty" | "totalDifficulty" | "baseFeePerGas" => {
                let hex = value
                    .as_str()
                    .and_then(|s| s.strip_prefix("0x"))
                    .ok_or(SourceHeaderError)?;
                if hex.is_empty()
                    || hex.len() > 64
                    || (hex.len() > 1 && hex.starts_with('0'))
                    || !hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(SourceHeaderError);
                }
            }
            "size"
            | "gasLimit"
            | "gasUsed"
            | "timestamp"
            | "blobGasUsed"
            | "excessBlobGas"
            | "blockGasCost"
            | "minDelayExcess"
            | "timestampMilliseconds" => {
                quantity(value)?;
            }
            "transactions" | "uncles" => {
                for hash in value.as_array().ok_or(SourceHeaderError)? {
                    bytes(hash, Some(32))?;
                }
            }
            "nonce" => {
                bytes(value, Some(8))?;
            }
            "logsBloom" => {
                bytes(value, Some(256))?;
            }
            "miner" => {
                bytes(value, Some(20))?;
            }
            "extraData" => {
                bytes(value, None)?;
            }
            _ => {
                bytes(value, Some(32))?;
            }
        }
    }
    Ok(())
}
