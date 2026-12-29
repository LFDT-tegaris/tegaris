use super::{read_request::FinalizedAnchor, viewer_proof::ExplorerViewer};
use base64ct::{Base64UrlUnpadded, Encoding};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, hash_map::Entry},
    num::NonZeroUsize,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

const RELEASE_TIME: Duration = Duration::from_secs(5);
const MILLISECONDS_PER_SECOND: u64 = 1_000;
const TOKEN_BYTES: usize = 32;

type ReleaseDigest = [u8; TOKEN_BYTES];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractPurpose {
    View,
    AbiDownload,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectedOperation {
    Contracts,
    Contract(ContractPurpose),
    Transactions,
    VisibleEvents,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseError {
    Invalid,
    Unavailable,
    RestartPage,
}

struct RequestOwner {
    peer_fingerprint: ReleaseDigest,
    proof_digest: ReleaseDigest,
    authorization_id: Uuid,
    participant_id: Uuid,
    privacy_domain_id: Uuid,
    target_id: Uuid,
    installation_binding: ReleaseDigest,
}

impl RequestOwner {
    fn matches(&self, context: &ReleaseContext<'_>) -> bool {
        self.authorization_id == context.viewer.authorization_id
            && self.participant_id == context.viewer.participant_id
            && self.privacy_domain_id == context.viewer.privacy_domain_id
            && self.target_id == context.target_id
            && &self.peer_fingerprint == context.core_leaf_fingerprint
            && self.proof_digest == fingerprint(context.exact_proof.as_bytes())
            && self.installation_binding == context.viewer.installation_binding
    }
}

pub struct ReleaseContext<'a> {
    pub viewer: &'a ExplorerViewer,
    pub target_id: Uuid,
    pub core_leaf_fingerprint: &'a ReleaseDigest,
    pub exact_proof: &'a str,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadVersions {
    pub active_permission_digest: ReleaseDigest,
    pub source_digest: ReleaseDigest,
    pub anchor_digest: Option<ReleaseDigest>,
}

pub enum ReleaseSubject {
    Contracts,
    Contract {
        address: String,
        purpose: ContractPurpose,
    },
    ExactTransaction {
        hash: String,
        anchor: FinalizedAnchor,
    },
    TransactionPage {
        anchor: FinalizedAnchor,
    },
    Events {
        hash: String,
        anchor: FinalizedAnchor,
    },
}

impl ReleaseSubject {
    pub fn operation(&self) -> ProtectedOperation {
        match self {
            Self::Contracts => ProtectedOperation::Contracts,
            Self::Contract { purpose, .. } => ProtectedOperation::Contract(*purpose),
            Self::ExactTransaction { .. } | Self::TransactionPage { .. } => {
                ProtectedOperation::Transactions
            }
            Self::Events { .. } => ProtectedOperation::VisibleEvents,
        }
    }

    pub(super) fn is_page(&self) -> bool {
        matches!(
            self,
            Self::Contracts | Self::TransactionPage { .. } | Self::Events { .. }
        )
    }
}

pub struct BufferedDecision {
    pub subject: ReleaseSubject,
    pub request_digest: ReleaseDigest,
    pub result_digest: ReleaseDigest,
    pub event_facts: Vec<pc_policy_core::semantics::FactReference>,
    pub versions: ReadVersions,
}

impl BufferedDecision {
    pub fn verify_current_versions(&self, current: ReadVersions) -> Result<(), ReleaseError> {
        if self.versions != current {
            return Err(if self.subject.is_page() {
                ReleaseError::RestartPage
            } else {
                ReleaseError::Unavailable
            });
        }
        Ok(())
    }
}

pub struct ConsumedRelease {
    decision: BufferedDecision,
    deadline: Instant,
}

impl ConsumedRelease {
    pub(super) fn event_facts(&self) -> &[pc_policy_core::semantics::FactReference] {
        &self.decision.event_facts
    }

    pub fn subject(&self) -> &ReleaseSubject {
        &self.decision.subject
    }

    pub fn verify_current_versions(&self, current: ReadVersions) -> Result<(), ReleaseError> {
        self.decision.verify_current_versions(current)?;
        if Instant::now() >= self.deadline {
            return Err(ReleaseError::Unavailable);
        }
        Ok(())
    }
}

struct PendingRelease {
    owner: RequestOwner,
    decision: BufferedDecision,
    deadline: Instant,
}

/// One target serving instance owns these entries. Restart discards buffered
/// decisions. The private listener must route confirmation to the same owner.
pub struct ExplorerReleaseStore {
    entries: Mutex<HashMap<ReleaseDigest, PendingRelease>>,
    capacity: NonZeroUsize,
    random: SystemRandom,
}

fn fingerprint(bytes: &[u8]) -> ReleaseDigest {
    let value = digest(&SHA256, bytes);
    let mut result = [0; TOKEN_BYTES];
    result.copy_from_slice(value.as_ref());
    result
}

impl ExplorerReleaseStore {
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            capacity,
            random: SystemRandom::new(),
        }
    }

    /// Buffer only successful decisions, including an authorized empty result.
    pub fn issue(
        &self,
        context: &ReleaseContext<'_>,
        decision: BufferedDecision,
        source_valid_until_ms: u64,
        now_unix_ms: u64,
    ) -> Result<String, ReleaseError> {
        let now = Instant::now();
        let effective_end = source_valid_until_ms.min(
            context
                .viewer
                .expires_at
                .saturating_mul(MILLISECONDS_PER_SECOND),
        );
        let time_left = Duration::from_millis(effective_end.saturating_sub(now_unix_ms));
        if time_left.is_zero() {
            return Err(ReleaseError::Unavailable);
        }
        let mut entries = self.entries.lock().map_err(|_| ReleaseError::Unavailable)?;
        entries.retain(|_, pending| pending.deadline > now);
        if entries.len() >= self.capacity.get() {
            return Err(ReleaseError::Unavailable);
        }
        let mut token = [0; TOKEN_BYTES];
        self.random
            .fill(&mut token)
            .map_err(|_| ReleaseError::Unavailable)?;
        let Entry::Vacant(slot) = entries.entry(fingerprint(&token)) else {
            return Err(ReleaseError::Unavailable);
        };
        slot.insert(PendingRelease {
            owner: RequestOwner {
                peer_fingerprint: *context.core_leaf_fingerprint,
                proof_digest: fingerprint(context.exact_proof.as_bytes()),
                authorization_id: context.viewer.authorization_id,
                participant_id: context.viewer.participant_id,
                privacy_domain_id: context.viewer.privacy_domain_id,
                target_id: context.target_id,
                installation_binding: context.viewer.installation_binding,
            },
            decision,
            deadline: now + RELEASE_TIME.min(time_left),
        });
        Ok(Base64UrlUnpadded::encode_string(&token))
    }

    /// Consume atomically only for the original proof and authenticated
    /// service leaf, even if the connection changed. The caller must then
    /// recheck the current serving authority before sending a 204.
    pub fn consume(
        &self,
        context: &ReleaseContext<'_>,
        release_token: &str,
    ) -> Result<ConsumedRelease, ReleaseError> {
        if release_token.len() != Base64UrlUnpadded::encoded_len(&[0; TOKEN_BYTES]) {
            return Err(ReleaseError::Invalid);
        }
        let token =
            Base64UrlUnpadded::decode_vec(release_token).map_err(|_| ReleaseError::Invalid)?;
        if token.len() != TOKEN_BYTES || Base64UrlUnpadded::encode_string(&token) != release_token {
            return Err(ReleaseError::Invalid);
        }
        let key = fingerprint(&token);
        let mut entries = self.entries.lock().map_err(|_| ReleaseError::Unavailable)?;
        let Some(pending) = entries.get(&key) else {
            return Err(ReleaseError::Unavailable);
        };
        if pending.deadline <= Instant::now() {
            entries.remove(&key);
            return Err(ReleaseError::Unavailable);
        }
        if !pending.owner.matches(context) {
            return Err(ReleaseError::Invalid);
        }
        entries
            .remove(&key)
            .map(|pending| ConsumedRelease {
                decision: pending.decision,
                deadline: pending.deadline,
            })
            .ok_or(ReleaseError::Unavailable)
    }
}
