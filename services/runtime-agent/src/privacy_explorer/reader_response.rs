use super::{
    historical_events::VisibleHistoricalEvent,
    read_request::FinalizedAnchor,
    release::{ProtectedOperation, ReadVersions},
};
use axum::body::Body;
use http::Response;
use pc_policy_core::contract_policy::explorer_abi::PublicAbiItem;
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReaderError {
    InvalidRequest,
    ProofExpired,
    SignInRequired,
    WalletRequired,
    AccessDenied,
    NotFound,
    RestartPage,
    TemporarilyUnavailable,
}

#[derive(Serialize)]
pub struct ContractSummary {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Serialize)]
pub struct TransactionSummary {
    pub hash: String,
    pub block_number: String,
}

#[derive(Serialize)]
pub struct NamedTransaction {
    pub hash: String,
    pub block_number: String,
    pub block_hash: String,
    pub tx_index: String,
}

#[derive(Serialize)]
pub struct TransactionSources {
    pub wallets: Vec<String>,
    pub named: Vec<NamedTransaction>,
    pub more_named: bool,
    pub revision: String,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum VisibleResult {
    Contracts {
        items: Vec<ContractSummary>,
        next_cursor: Option<String>,
    },
    Contract {
        #[serde(flatten)]
        summary: ContractSummary,
        abi: Vec<PublicAbiItem>,
    },
    Transactions {
        items: Vec<TransactionSummary>,
    },
    Events {
        items: Vec<VisibleHistoricalEvent>,
        next_cursor: Option<String>,
    },
}

impl VisibleResult {
    pub(super) fn matches(&self, operation: ProtectedOperation) -> bool {
        matches!(
            (self, operation),
            (Self::Contracts { .. }, ProtectedOperation::Contracts)
                | (Self::Contract { .. }, ProtectedOperation::Contract(_))
                | (Self::Transactions { .. }, ProtectedOperation::Transactions)
                | (Self::Events { .. }, ProtectedOperation::VisibleEvents)
        )
    }
}

pub enum ReaderDecision {
    Sources {
        sources: TransactionSources,
        anchor: FinalizedAnchor,
        versions: ReadVersions,
        valid_until_ms: u64,
    },
    Visible {
        result: VisibleResult,
        versions: ReadVersions,
        event_facts: Vec<pc_policy_core::semantics::FactReference>,
        valid_until_ms: u64,
    },
}

impl ReaderError {
    pub(super) fn response(self) -> Response<Body> {
        use http::StatusCode as Status;
        let status = match self {
            Self::InvalidRequest => Status::BAD_REQUEST,
            Self::ProofExpired | Self::SignInRequired => Status::UNAUTHORIZED,
            Self::WalletRequired | Self::AccessDenied => Status::FORBIDDEN,
            Self::NotFound => Status::NOT_FOUND,
            Self::RestartPage => Status::CONFLICT,
            Self::TemporarilyUnavailable => Status::SERVICE_UNAVAILABLE,
        };
        #[derive(Serialize)]
        struct Problem {
            code: ReaderError,
        }
        #[derive(Serialize)]
        struct ErrorBody {
            error: Problem,
        }
        json_response(
            status,
            serde_json::to_vec(&ErrorBody {
                error: Problem { code: self },
            })
            .expect("fixed enum error can be serialized"),
        )
    }
}

pub(super) fn json_response(status: http::StatusCode, value: Vec<u8>) -> Response<Body> {
    response(status, Body::from(value), true)
}

pub(super) fn response(status: http::StatusCode, body: Body, json: bool) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    if json {
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
    }
    response
}
