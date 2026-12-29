//! Closed normal-event protocol shared by subscription and historical reads.
//! These predicates narrow an authorized policy; they never confer authority.
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};
pub mod record;
pub mod query;

pub use pc_runtime_types::event::{LOGS_METHOD, SUBSCRIBE_METHOD, UNSUBSCRIBE_METHOD};
pub const LOGS_SUBSCRIPTION: &str = "logs";
pub const MODULE_ID: &str = "pc.policy.event-visibility";
pub const NOTIFICATION_METHOD: &str = "eth_subscription";
pub const MAX_TOPIC_POSITIONS: usize = 4;
pub const MAX_TOPIC_ALTERNATIVES: usize = 64;
pub const MAX_FILTER_ADDRESSES: usize = 64;
pub const SOCKET_WRITE_BUFFER_BYTES: usize = 128 * 1024;
pub const SUBSCRIPTION_ID_BYTES: usize = 16;

pub fn is_subscription_id(value: &str) -> bool {
    canonical_hex(value, SUBSCRIPTION_ID_BYTES)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum AddressFilter {
    One(String),
    AnyOf(Vec<String>),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum TopicFilter {
    One(String),
    AnyOf(Vec<String>),
}

/// Standard Ethereum log selector. Omitted addresses/topics are wildcards;
/// arrays contain alternatives and positions compose by conjunction.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LogSelector {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<AddressFilter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topics: Vec<Option<TopicFilter>>,
}

impl AddressFilter {
    pub fn addresses(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::AnyOf(values) => values,
        }
    }
}
impl TopicFilter {
    pub fn words(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::AnyOf(values) => values,
        }
    }
}

/// Canonical fixed-width event wire bytes; shape validation grants no authority.
pub fn canonical_hex(value: &str, bytes: usize) -> bool {
    value.len() == 2 + bytes * 2
        && value.starts_with("0x")
        && value[2..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl LogSelector {
    pub fn for_query(query: &pc_runtime_types::VisibilityReadQuery) -> RuntimeResult<Self> {
        let topics = match query {
            pc_runtime_types::VisibilityReadQuery::Logs { topics, .. } => topics
                .iter()
                .cloned()
                .map(|word| Some(TopicFilter::One(word)))
                .collect(),
            pc_runtime_types::VisibilityReadQuery::Events { topics, .. } => topics
                .iter()
                .cloned()
                .map(|words| words.map(TopicFilter::AnyOf))
                .collect(),
            _ => return Err(RuntimeError::InvalidInput),
        };
        Self {
            address: None,
            topics,
        }
        .normalize()
    }

    pub fn normalize(mut self) -> RuntimeResult<Self> {
        if let Some(address) = &mut self.address {
            let values = match address {
                AddressFilter::One(value) => std::slice::from_mut(value),
                AddressFilter::AnyOf(values) => values.as_mut_slice(),
            };
            normalize_values(values, 20, MAX_FILTER_ADDRESSES)?;
        }
        if self.topics.len() > MAX_TOPIC_POSITIONS {
            return Err(RuntimeError::InvalidInput);
        }
        for filter in self.topics.iter_mut().flatten() {
            let values = match filter {
                TopicFilter::One(value) => std::slice::from_mut(value),
                TopicFilter::AnyOf(values) => values.as_mut_slice(),
            };
            normalize_values(values, 32, MAX_TOPIC_ALTERNATIVES)?;
        }
        // Trailing wildcards do not change selector meaning or its digest.
        while self.topics.last() == Some(&None) {
            self.topics.pop();
        }
        Ok(self)
    }

    pub fn matches_address(&self, address: &str) -> bool {
        self.address.as_ref().is_none_or(|filter| {
            filter
                .addresses()
                .iter()
                .any(|expected| expected.eq_ignore_ascii_case(address))
        })
    }

    pub fn matches(&self, address: &str, topics: &[String]) -> bool {
        self.matches_address(address)
            && self.topics.iter().enumerate().all(|(position, filter)| {
                filter.as_ref().is_none_or(|filter| {
                    topics
                        .get(position)
                        .is_some_and(|actual| filter.words().contains(actual))
                })
            })
    }

    /// Admission may consider any signature allowed by the requested topic zero.
    /// Indexed predicates are checked on each actual record before disclosure.
    pub fn permits_signature(&self, topic: &str) -> bool {
        self.topics
            .first()
            .and_then(Option::as_ref)
            .is_none_or(|filter| filter.words().iter().any(|word| word == topic))
    }
}

fn normalize_values(values: &mut [String], bytes: usize, maximum: usize) -> RuntimeResult<()> {
    if values.is_empty() || values.len() > maximum {
        return Err(RuntimeError::InvalidInput);
    }
    for value in values.iter_mut() {
        value.make_ascii_lowercase();
        if !canonical_hex(value, bytes) {
            return Err(RuntimeError::InvalidInput);
        }
    }
    values.sort_unstable();
    if values.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(())
}

pub fn is_event_method(method: &str) -> bool {
    matches!(method, SUBSCRIBE_METHOD | UNSUBSCRIBE_METHOD | LOGS_METHOD)
}
