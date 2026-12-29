use super::release::ContractPurpose;
use serde::{Deserialize, Deserializer};
use std::collections::HashSet;

pub const REQUEST_BYTES: usize = 128 * 1024;
pub const RESPONSE_BYTES: usize = 512 * 1024;
pub const PROOF_BYTES: usize = 8 * 1024;
const MAXIMUM_PAGE_ROWS: usize = 20;
const MAXIMUM_BATCH_ROWS: usize = 64;
pub(super) const MAXIMUM_CURSOR_BYTES: usize = 2 * 1024;
const MAXIMUM_REVISION_BYTES: usize = 256;
const RELEASE_TOKEN_CHARS: usize = 43;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadOperation {
    Contracts,
    Contract,
    TransactionSources,
    Transactions,
    VisibleEvents,
    Release,
}

impl ReadOperation {
    pub fn from_path(path: &str) -> Option<Self> {
        let operation = path.strip_prefix("/internal/v1/explorer/")?;
        Some(match operation {
            "contracts:read" => Self::Contracts,
            "contract:read" => Self::Contract,
            "transaction-sources:read" => Self::TransactionSources,
            "transactions:authorize" => Self::Transactions,
            "visible-events:read" => Self::VisibleEvents,
            "release:confirm" => Self::Release,
            _ => return None,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct InvalidExplorerRead;

fn nullable<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    source: D,
) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(source)
}

fn opaque(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

pub(super) fn prefixed_hex(value: &str, bytes: usize) -> bool {
    value.strip_prefix("0x").is_some_and(|hex| {
        hex.len() == bytes * 2
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn quantity<'de, D: Deserializer<'de>>(source: D) -> Result<u64, D::Error> {
    let input = String::deserialize(source)?;
    let value = input.parse::<u64>().map_err(serde::de::Error::custom)?;
    if value.to_string() != input {
        return Err(serde::de::Error::custom("invalid unsigned decimal input"));
    }
    Ok(value)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageRequest {
    pub limit: usize,
    #[serde(deserialize_with = "nullable")]
    pub cursor: Option<String>,
}

impl PageRequest {
    fn valid(&self) -> bool {
        (1..=MAXIMUM_PAGE_ROWS).contains(&self.limit)
            && self
                .cursor
                .as_ref()
                .is_none_or(|cursor| opaque(cursor, MAXIMUM_CURSOR_BYTES))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractRequest {
    pub address: String,
    pub purpose: ContractPurpose,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalizedAnchor {
    #[serde(deserialize_with = "quantity")]
    pub block_number: u64,
    pub block_hash: String,
}

impl FinalizedAnchor {
    fn valid(&self) -> bool {
        prefixed_hex(&self.block_hash, 32)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionPosition {
    #[serde(deserialize_with = "quantity")]
    pub block_number: u64,
    #[serde(deserialize_with = "quantity")]
    pub tx_index: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionSourcesRequest {
    pub anchor: FinalizedAnchor,
    #[serde(deserialize_with = "nullable")]
    pub before: Option<TransactionPosition>,
    pub limit: usize,
    #[serde(deserialize_with = "nullable")]
    pub revision: Option<String>,
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TransactionCandidate {
    pub hash: String,
    #[serde(deserialize_with = "quantity")]
    pub block_number: u64,
    pub block_hash: String,
    #[serde(deserialize_with = "quantity")]
    pub tx_index: u64,
    pub from: String,
    #[serde(deserialize_with = "nullable")]
    pub to: Option<String>,
}

impl TransactionCandidate {
    fn position(&self) -> (u64, u64) {
        (self.block_number, self.tx_index)
    }

    fn valid(&self, anchor: &FinalizedAnchor) -> bool {
        prefixed_hex(&self.hash, 32)
            && prefixed_hex(&self.block_hash, 32)
            && prefixed_hex(&self.from, 20)
            && self.to.as_ref().is_none_or(|value| prefixed_hex(value, 20))
            && (self.block_number < anchor.block_number
                || (self.block_number == anchor.block_number
                    && self.block_hash == anchor.block_hash))
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransactionsRequest {
    Exact {
        hash: String,
        anchor: FinalizedAnchor,
        candidates: Vec<TransactionCandidate>,
    },
    Page {
        anchor: FinalizedAnchor,
        revision: String,
        candidates: Vec<TransactionCandidate>,
    },
}

fn exact_candidates(
    hash: &str,
    anchor: &FinalizedAnchor,
    candidates: &[TransactionCandidate],
) -> bool {
    prefixed_hex(hash, 32)
        && anchor.valid()
        && candidates.len() <= 1
        && candidates
            .first()
            .is_none_or(|item| item.hash == hash && item.valid(anchor))
}

impl TransactionsRequest {
    fn valid(&self) -> bool {
        match self {
            Self::Exact {
                hash,
                anchor,
                candidates,
            } => exact_candidates(hash, anchor, candidates),
            Self::Page {
                anchor,
                revision,
                candidates,
            } => {
                let mut seen = HashSet::new();
                anchor.valid()
                    && opaque(revision, MAXIMUM_REVISION_BYTES)
                    && candidates.len() <= MAXIMUM_BATCH_ROWS
                    && candidates
                        .iter()
                        .all(|item| item.valid(anchor) && seen.insert(&item.hash))
                    && candidates
                        .windows(2)
                        .all(|items| items[0].position() > items[1].position())
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisibleEventsRequest {
    pub hash: String,
    pub anchor: FinalizedAnchor,
    pub candidates: Vec<TransactionCandidate>,
    pub limit: usize,
    #[serde(deserialize_with = "nullable")]
    pub cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseRequest {
    pub release_token: String,
}

pub enum ExplorerReadRequest {
    Contracts(PageRequest),
    Contract(ContractRequest),
    TransactionSources(TransactionSourcesRequest),
    Transactions(TransactionsRequest),
    VisibleEvents(VisibleEventsRequest),
    Release(ReleaseRequest),
}

fn parse<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, InvalidExplorerRead> {
    serde_json::from_slice(body).map_err(|_| InvalidExplorerRead)
}

impl ExplorerReadRequest {
    pub fn decode(operation: ReadOperation, body: &[u8]) -> Result<Self, InvalidExplorerRead> {
        if body.len() > REQUEST_BYTES {
            return Err(InvalidExplorerRead);
        }
        let request = match operation {
            ReadOperation::Contracts => Self::Contracts(parse(body)?),
            ReadOperation::Contract => Self::Contract(parse(body)?),
            ReadOperation::TransactionSources => Self::TransactionSources(parse(body)?),
            ReadOperation::Transactions => Self::Transactions(parse(body)?),
            ReadOperation::VisibleEvents => Self::VisibleEvents(parse(body)?),
            ReadOperation::Release => Self::Release(parse(body)?),
        };
        let valid = match &request {
            Self::Contracts(page) => page.valid(),
            Self::Contract(contract) => prefixed_hex(&contract.address, 20),
            Self::TransactionSources(source) => {
                source.anchor.valid()
                    && (1..=MAXIMUM_BATCH_ROWS).contains(&source.limit)
                    && source
                        .revision
                        .as_ref()
                        .is_none_or(|value| opaque(value, MAXIMUM_REVISION_BYTES))
                    && source.before.as_ref().is_none_or(|position| {
                        source.revision.is_some()
                            && position.block_number <= source.anchor.block_number
                    })
            }
            Self::Transactions(transactions) => transactions.valid(),
            Self::VisibleEvents(events) => {
                exact_candidates(&events.hash, &events.anchor, &events.candidates)
                    && (1..=MAXIMUM_PAGE_ROWS).contains(&events.limit)
                    && events
                        .cursor
                        .as_ref()
                        .is_none_or(|value| opaque(value, MAXIMUM_CURSOR_BYTES))
            }
            Self::Release(release) => {
                release.release_token.len() == RELEASE_TOKEN_CHARS
                    && opaque(&release.release_token, RELEASE_TOKEN_CHARS)
            }
        };
        valid.then_some(request).ok_or(InvalidExplorerRead)
    }
}
