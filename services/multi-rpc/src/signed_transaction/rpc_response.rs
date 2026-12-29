//! Reconstruct the exact signed envelope from qualified RPC fields, then use
//! the existing signature/hash decoder. Hash/from labels alone are not proof.
use super::*;
use serde_json::Value;

impl SignedTransaction {
    pub fn from_rpc_response(value: &Value) -> Result<Self> {
        let object = value.as_object().ok_or(TransactionError)?;
        if object.len() > 64 {
            return Err(TransactionError);
        }
        let kind = match object.get("type") {
            None => 0,
            Some(value) => u64_quantity(value)?,
        };
        if kind > 2 {
            return Err(TransactionError);
        }
        let mut fields = Vec::new();
        if kind != 0 {
            fields.extend(scalar(&value["chainId"])?);
        }
        fields.extend(scalar(&value["nonce"])?);
        if kind == 2 {
            fields.extend(scalar(&value["maxPriorityFeePerGas"])?);
            fields.extend(scalar(&value["maxFeePerGas"])?);
        } else {
            fields.extend(scalar(&value["gasPrice"])?);
        }
        fields.extend(scalar(&value["gas"])?);
        let to = if value.get("to") == Some(&Value::Null) {
            Vec::new()
        } else {
            fixed_data(&value["to"], 20)?
        };
        fields.extend(string(&to));
        fields.extend(scalar(&value["value"])?);
        let input = data(&value["input"], MAX_BYTES)?;
        if value
            .get("data")
            .is_some_and(|other| data(other, MAX_BYTES) != Ok(input.clone()))
        {
            return Err(TransactionError);
        }
        fields.extend(string(&input));
        if kind != 0 {
            fields.extend(access_list(&value["accessList"])?);
        }
        let v = u64_quantity(&value["v"])?;
        if value.get("yParity").is_some_and(|other| {
            u64_quantity(other)
                != Ok(if kind == 0 {
                    v.checked_sub(35).map(|value| value % 2).unwrap_or(2)
                } else {
                    v
                })
        }) {
            return Err(TransactionError);
        }
        fields.extend(rlp_integer(v));
        fields.extend(signature_scalar(&value["r"])?);
        fields.extend(signature_scalar(&value["s"])?);
        let mut raw = Vec::new();
        if kind != 0 {
            raw.push(kind as u8);
        }
        raw.extend(rlp_list(&fields));
        let signed = Self::decode(&raw)?;
        if fixed_data(&value["hash"], 32)?.as_slice() != signed.hash()
            || fixed_data(&value["from"], 20)?.as_slice() != signed.signer()
            || value
                .get("chainId")
                .is_some_and(|chain| u64_quantity(chain) != Ok(signed.chain_id()))
        {
            return Err(TransactionError);
        }
        Ok(signed)
    }
}
fn quantity(value: &Value) -> Result<Vec<u8>> {
    let text = value
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .ok_or(TransactionError)?;
    if text.is_empty()
        || text.len() > 64
        || (text.len() > 1 && text.starts_with('0'))
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(TransactionError);
    }
    if text == "0" {
        return Ok(Vec::new());
    }
    let padded = if text.len() % 2 == 1 {
        format!("0{text}")
    } else {
        text.into()
    };
    decode_hex(&padded)
}
fn u64_quantity(value: &Value) -> Result<u64> {
    let bytes = quantity(value)?;
    if bytes.len() > 8 {
        return Err(TransactionError);
    }
    Ok(bytes
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte)))
}
fn scalar(value: &Value) -> Result<Vec<u8>> {
    Ok(string(&quantity(value)?))
}
fn signature_scalar(value: &Value) -> Result<Vec<u8>> {
    let bytes = if value.as_str().is_some_and(|s| s.len() == 66) {
        fixed_data(value, 32)?
    } else {
        quantity(value)?
    };
    let first = bytes.iter().position(|b| *b != 0).ok_or(TransactionError)?;
    Ok(string(&bytes[first..]))
}
fn data(value: &Value, maximum: usize) -> Result<Vec<u8>> {
    let text = value
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .ok_or(TransactionError)?;
    if text.len() % 2 != 0 || text.len() / 2 > maximum {
        return Err(TransactionError);
    }
    decode_hex(text)
}
fn decode_hex(text: &str) -> Result<Vec<u8>> {
    if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TransactionError);
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).map_err(|_| TransactionError))
        .collect()
}
fn fixed_data(value: &Value, length: usize) -> Result<Vec<u8>> {
    let bytes = data(value, length)?;
    if bytes.len() != length {
        return Err(TransactionError);
    }
    Ok(bytes)
}
fn string(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return bytes.to_vec();
    }
    let mut encoded = Vec::new();
    if bytes.len() < 56 {
        encoded.push(0x80 + bytes.len() as u8);
    } else {
        let length = (bytes.len() as u64).to_be_bytes();
        let first = length.iter().position(|b| *b != 0).expect("nonzero length");
        encoded.push(0xb7 + (8 - first) as u8);
        encoded.extend_from_slice(&length[first..]);
    }
    encoded.extend_from_slice(bytes);
    encoded
}
fn access_list(value: &Value) -> Result<Vec<u8>> {
    let entries = value
        .as_array()
        .filter(|v| v.len() <= 1024)
        .ok_or(TransactionError)?;
    let mut encoded = Vec::new();
    let mut count = 0;
    for entry in entries {
        let object = entry
            .as_object()
            .filter(|v| v.len() == 2 && v.contains_key("address") && v.contains_key("storageKeys"))
            .ok_or(TransactionError)?;
        let mut item = string(&fixed_data(&object["address"], 20)?);
        let keys = object["storageKeys"].as_array().ok_or(TransactionError)?;
        count += keys.len();
        if count > 4096 {
            return Err(TransactionError);
        }
        let mut encoded_keys = Vec::new();
        for key in keys {
            encoded_keys.extend(string(&fixed_data(key, 32)?));
        }
        item.extend(rlp_list(&encoded_keys));
        encoded.extend(rlp_list(&item));
    }
    Ok(rlp_list(&encoded))
}
