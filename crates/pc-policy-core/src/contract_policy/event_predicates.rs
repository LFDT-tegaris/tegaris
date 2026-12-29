//! ABI-aware authoring codec. Encoded words are validated by the same ABI decoder
//! used at runtime; hashed complex values require explicitly prehashed input.
use super::*;
use crate::visibility_policy::{EventFilter, MAX_TOPIC_ALTERNATIVES, is_topic_word};
use std::collections::{BTreeMap, BTreeSet};

const MAX_TOPIC_INPUT_BYTES: usize = 4096;

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventPredicateInput {
    pub canonical_abi: Value,
    pub event_signature: String,
    pub predicates: Vec<IndexedPredicate>,
    pub from_block: Option<String>,
    pub to_block: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IndexedPredicate {
    pub input_index: usize,
    pub values: Vec<TopicValue>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(
    tag = "encoding",
    rename_all = "SCREAMING_SNAKE_CASE",
    deny_unknown_fields
)]
pub enum TopicValue {
    Scalar { value: String },
    Word { value: String },
    Prehashed { value: String },
}

fn bytes(value: &str) -> CompileResult<Vec<u8>> {
    let value = value
        .strip_prefix("0x")
        .ok_or("event hexadecimal input rejected")?;
    if value.len() > MAX_TOPIC_INPUT_BYTES * 2
        || !value.len().is_multiple_of(2)
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("event hexadecimal input rejected".into());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            u8::from_str_radix(
                std::str::from_utf8(pair).map_err(|_| "event input rejected")?,
                16,
            )
            .map_err(|_| "event input rejected".to_owned())
        })
        .collect()
}

fn word(ty: &AbiType, input: &TopicValue) -> CompileResult<String> {
    use sha3::{Digest as _, Keccak256};
    let hashed = matches!(
        ty,
        AbiType::String | AbiType::Bytes | AbiType::Array { .. } | AbiType::Tuple(_)
    );
    let value = match input {
        TopicValue::Scalar { value }
        | TopicValue::Word { value }
        | TopicValue::Prehashed { value } => value,
    };
    if value.len() > MAX_TOPIC_INPUT_BYTES {
        return Err("event input bound rejected".into());
    }
    match input {
        TopicValue::Prehashed { .. } if hashed && is_topic_word(value) => return Ok(value.clone()),
        TopicValue::Prehashed { .. } => return Err("prehashed event input rejected".into()),
        TopicValue::Word { .. } if !hashed && is_topic_word(value) => {
            crate::invocation::decode_canonical_abi(std::slice::from_ref(ty), &bytes(value)?)
                .map_err(|_| "event topic width rejected")?;
            return Ok(value.clone());
        }
        TopicValue::Word { .. } => return Err("encoded event word rejected".into()),
        TopicValue::Scalar { .. } => {}
    }
    let mut result = [0u8; 32];
    match ty {
        AbiType::Address => result[12..].copy_from_slice(&hex::<20>(value)?),
        AbiType::Bool => {
            result[31] = match value.as_str() {
                "true" => 1,
                "false" => 0,
                _ => return Err("event boolean rejected".into()),
            }
        }
        AbiType::Uint(_) | AbiType::Int(_) => {
            let magnitude = value.strip_prefix('-').unwrap_or(value);
            if magnitude.is_empty()
                || (magnitude.len() > 1 && magnitude.starts_with('0'))
                || value == "-0"
            {
                return Err("canonical event integer required".into());
            }
            result = match integer(value, ty)? {
                ArgumentValue::Uint(word) | ArgumentValue::Int(word) => word,
                _ => return Err("event integer rejected".into()),
            };
        }
        AbiType::FixedBytes(length) => {
            let value = bytes(value)?;
            if value.len() != usize::from(*length) {
                return Err("event fixed bytes width rejected".into());
            }
            result[..value.len()].copy_from_slice(&value);
        }
        AbiType::String => result.copy_from_slice(&Keccak256::digest(value.as_bytes())),
        AbiType::Bytes => result.copy_from_slice(&Keccak256::digest(bytes(value)?)),
        AbiType::Array { .. } | AbiType::Tuple(_) => {
            return Err("complex indexed input requires prehashed value".into());
        }
    }
    if !hashed {
        crate::invocation::decode_canonical_abi(std::slice::from_ref(ty), &result)
            .map_err(|_| "event topic rejected")?;
    }
    Ok(format!(
        "0x{}",
        result
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ))
}

fn selected_event(abi: &Value, signature: &str) -> CompileResult<AbiEvent> {
    abi.as_array()
        .ok_or("event ABI required")?
        .iter()
        .find_map(|item| {
            let event: AbiEvent = serde_json::from_value(item.clone()).ok()?;
            let types = event
                .inputs
                .iter()
                .map(canonical_type)
                .collect::<CompileResult<Vec<_>>>()
                .ok()?;
            (event.item_type == "event"
                && format!("{}({})", event.name, types.join(",")) == signature)
                .then_some(event)
        })
        .ok_or_else(|| "event ABI required".to_owned())
}

pub fn encode_event_predicates(input: &EventPredicateInput) -> CompileResult<EventFilter> {
    let positions = event_indexed_positions(&input.canonical_abi, &input.event_signature)?;
    if input.predicates.len() > positions.len() {
        return Err("event predicate count rejected".into());
    }
    let event = selected_event(&input.canonical_abi, &input.event_signature)?;
    let mut seen = BTreeSet::new();
    let mut indexed_topics = BTreeMap::new();
    for predicate in &input.predicates {
        let parameter = event
            .inputs
            .get(predicate.input_index)
            .ok_or("event input unavailable")?;
        if parameter._indexed != Some(true)
            || !seen.insert(predicate.input_index)
            || predicate.values.is_empty()
            || predicate.values.len() > MAX_TOPIC_ALTERNATIVES
        {
            return Err("event indexed predicate rejected".into());
        }
        let position = 1 + event.inputs[..predicate.input_index]
            .iter()
            .filter(|parameter| parameter._indexed == Some(true))
            .count();
        let ty = abi_node(parameter)?.abi;
        let words = predicate
            .values
            .iter()
            .map(|value| word(&ty, value))
            .collect::<CompileResult<BTreeSet<_>>>()?;
        // Equivalent authoring spellings become one deterministic OR member.
        indexed_topics.insert(position.to_string(), words.into_iter().collect());
    }
    let filter = EventFilter {
        indexed_topics,
        from_block: input.from_block.clone(),
        to_block: input.to_block.clone(),
    };
    filter.validate().map_err(|_| "event filter rejected")?;
    Ok(filter)
}

/// Canonical indexed values for a prospective log; no chain observation is made.
pub fn validate_event_topics(abi: &Value, signature: &str, topics: &[String]) -> CompileResult<()> {
    let positions = event_indexed_positions(abi, signature)?;
    if topics.len() != positions.len() + 1 || topics.first() != Some(&event_topic(abi, signature)?)
    {
        return Err("event sample topic layout rejected".into());
    }
    let event = selected_event(abi, signature)?;
    let mut position = 1;
    for parameter in &event.inputs {
        if parameter._indexed != Some(true) {
            continue;
        }
        let ty = abi_node(parameter)?.abi;
        let value = topics
            .get(position)
            .ok_or("event sample topic missing")?
            .clone();
        let input = if matches!(
            ty,
            AbiType::String | AbiType::Bytes | AbiType::Array { .. } | AbiType::Tuple(_)
        ) {
            TopicValue::Prehashed { value }
        } else {
            TopicValue::Word { value }
        };
        word(&ty, &input)?;
        position += 1;
    }
    Ok(())
}
