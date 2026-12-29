//! Static predicates shared by simulation, backfill and subscription release.
use std::collections::{BTreeMap, BTreeSet};

use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};

pub use crate::event_stream::{MAX_TOPIC_ALTERNATIVES, MAX_TOPIC_POSITIONS as EVM_LOG_TOPIC_COUNT};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventFilter {
    /// Absolute ABI topic positions. Omission is a wildcard; each list is OR.
    pub indexed_topics: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_block: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_block: Option<String>,
}

pub struct EventRecord<'a> {
    pub block_number: u64,
    pub topics: &'a [String],
}

fn block(value: &str) -> RuntimeResult<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|parsed| parsed.to_string() == value)
        .ok_or(RuntimeError::InvalidInput)
}

pub fn is_topic_word(value: &str) -> bool {
    value.strip_prefix("0x").is_some_and(|digits| {
        digits.len() == 64
            && digits
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

impl EventFilter {
    pub fn validate(&self) -> RuntimeResult<()> {
        let from = self.from_block.as_deref().map(block).transpose()?;
        let to = self.to_block.as_deref().map(block).transpose()?;
        if from.zip(to).is_some_and(|(from, to)| from > to)
            || self.indexed_topics.iter().any(|(position, words)| {
                position
                    .parse::<usize>()
                    .ok()
                    .filter(|index| index.to_string() == *position && *index < EVM_LOG_TOPIC_COUNT)
                    .is_none()
                    || words.is_empty()
                    || words.len() > MAX_TOPIC_ALTERNATIVES
                    || words.iter().any(|word| !is_topic_word(word))
                    || words.iter().collect::<BTreeSet<_>>().len() != words.len()
            })
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(())
    }

    /// The ABI owner additionally proves each position names an indexed input.
    pub fn matches(&self, record: &EventRecord<'_>) -> RuntimeResult<bool> {
        self.validate()?;
        if record.topics.len() > EVM_LOG_TOPIC_COUNT
            || record.topics.iter().any(|word| !is_topic_word(word))
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(!self
            .from_block
            .as_deref()
            .map(block)
            .transpose()?
            .is_some_and(|from| record.block_number < from)
            && !self
                .to_block
                .as_deref()
                .map(block)
                .transpose()?
                .is_some_and(|to| record.block_number > to)
            && self.indexed_topics.iter().all(|(position, words)| {
                position
                    .parse::<usize>()
                    .ok()
                    .and_then(|index| record.topics.get(index))
                    .is_some_and(|word| words.contains(word))
            }))
    }
}
