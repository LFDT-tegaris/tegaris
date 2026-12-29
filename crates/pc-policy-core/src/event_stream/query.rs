//! Standard historical log grammar. Parsing narrows a request; source-owned
//! resolution and current resource authority are still required before dispatch.
use super::{LogSelector, canonical_hex, record::quantity};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde_json::{Map, Value};
use serde::Serialize;

/// Finite local work ceilings, independent of an upstream's larger limits.
pub const MAX_EVENT_QUERY_BYTES: usize = 64 * 1024;
pub const MAX_EVENT_READ_BLOCKS: u64 = 64;
pub const MAX_EVENT_READ_PARTITIONS: usize = 64;
pub const MAX_EVENT_READ_LOGS: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub enum BlockSelector {
    Number(u64),
    Latest,
    Safe,
    Finalized,
}
impl BlockSelector {
    fn parse(value: Option<&Value>) -> RuntimeResult<Self> {
        Ok(match value.map(Value::as_str) {
            None | Some(Some("latest")) => Self::Latest,
            Some(Some("earliest")) => Self::Number(0),
            Some(Some("safe")) => Self::Safe,
            Some(Some("finalized")) => Self::Finalized,
            // Pending has no canonical mined occurrence to authenticate.
            Some(Some(value)) => Self::Number(quantity(value)?),
            Some(None) => return Err(RuntimeError::InvalidInput),
        })
    }
    pub fn rpc_value(&self) -> String {
        match self {
            Self::Number(number) => format!("0x{number:x}"),
            Self::Latest => "latest".into(),
            Self::Safe => "safe".into(),
            Self::Finalized => "finalized".into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub enum BlockQuery {
    Range { from: BlockSelector, to: BlockSelector },
    Hash(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EventLogQuery {
    pub selector: LogSelector,
    pub blocks: BlockQuery,
}
impl EventLogQuery {
    pub fn parse(value: &Value) -> RuntimeResult<Self> {
        let filter = value.as_object().ok_or(RuntimeError::InvalidInput)?;
        if filter.keys().any(|key| !matches!(key.as_str(),
            "address" | "topics" | "fromBlock" | "toBlock" | "blockHash"))
        {
            return Err(RuntimeError::InvalidInput);
        }
        let mut selected = Map::new();
        for key in ["address", "topics"] {
            if let Some(value) = filter.get(key) {
                selected.insert(key.into(), value.clone());
            }
        }
        let selector = serde_json::from_value::<LogSelector>(Value::Object(selected))
            .map_err(|_| RuntimeError::InvalidInput)?.normalize()?;
        let blocks = if let Some(hash) = filter.get("blockHash") {
            if filter.contains_key("fromBlock") || filter.contains_key("toBlock") {
                return Err(RuntimeError::InvalidInput);
            }
            let hash = hash.as_str().ok_or(RuntimeError::InvalidInput)?.to_ascii_lowercase();
            if !canonical_hex(&hash, 32) { return Err(RuntimeError::InvalidInput); }
            BlockQuery::Hash(hash)
        } else {
            let from = BlockSelector::parse(filter.get("fromBlock"))?;
            let to = BlockSelector::parse(filter.get("toBlock"))?;
            if let (BlockSelector::Number(from), BlockSelector::Number(to)) = (&from, &to) {
                require_finite_range(*from, *to)?;
            }
            BlockQuery::Range { from, to }
        };
        Ok(Self { selector, blocks })
    }
}

pub fn require_finite_range(from: u64, to: u64) -> RuntimeResult<u64> {
    if from > to { return Err(RuntimeError::InvalidInput); }
    let count = to.checked_sub(from).and_then(|span| span.checked_add(1))
        .filter(|count| *count <= MAX_EVENT_READ_BLOCKS)
        .ok_or(RuntimeError::BudgetExhausted)?;
    Ok(count)
}
