//! Current version and source ownership for the private Explorer reader.
use super::{
    chain_read::unavailable,
    contract_owner::{ContractProfiles, read_contracts},
    event_bindings::ExplorerEventBindings,
    paging::ExplorerPaging,
    read_request::{ExplorerReadRequest, FinalizedAnchor},
    reader_http::{ExplorerReadOwner, ExplorerRequestAuthority, NANOS_PER_MILLISECOND},
    reader_response::{ReaderDecision, ReaderError},
    release::{ReadVersions, ReleaseSubject},
};
use crate::target_state::{ExplorerIdentityLease, wall_clock_ns};
use openpc_multi_rpc::{
    explorer_source::ExplorerProviderCapabilities, provider_connection::HttpConnectionSnapshot,
};
use pc_policy_core::{
    invocation::ValidatedInvocationPolicy,
    visibility_policy::{VisibilityMode, VisibilitySelector},
};
use sha2::{Digest as _, Sha256};
use std::{future::Future, pin::Pin, sync::Arc};

pub use super::named_history::NamedHistory;

pub type ReadFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ReaderError>> + Send + 'a>>;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SourceVersion {
    pub digest: [u8; 32],
    pub valid_until_ns: u64,
}

pub struct EventConditionResult {
    pub allowed: bool,
    pub valid_until_ns: u64,
}

pub trait ExplorerContractAbiOwner: Send + Sync {
    fn method_abi<'a>(&'a self, policy: &'a ValidatedInvocationPolicy) -> ReadFuture<'a, Vec<u8>>;
}

#[derive(Clone)]
pub struct SummaryProfile {
    pub selector: VisibilitySelector,
    pub purpose: String,
    pub mode: VisibilityMode,
    pub risk_class: String,
}

pub struct ExplorerProvider {
    pub connection: Arc<HttpConnectionSnapshot>,
    pub capabilities: ExplorerProviderCapabilities,
}

pub type ExplorerProviderSource = dyn Fn(&crate::RuntimeCapsule) -> pc_runtime_types::RuntimeResult<ExplorerProvider>
    + Send
    + Sync;

pub struct TegarisExplorerReader {
    pub provider: Arc<ExplorerProviderSource>,
    pub network_id: String,
    pub chain_id: std::num::NonZeroU64,
    pub genesis_hash: String,
    pub contract_profiles: ContractProfiles,
    pub event_bindings: Arc<ExplorerEventBindings>,
    pub named_history: NamedHistory,
    pub contract_abi: Arc<dyn ExplorerContractAbiOwner>,
    pub paging: ExplorerPaging,
}

impl TegarisExplorerReader {
    fn source_version(
        &self,
        active: &ExplorerIdentityLease<'_>,
        subject: &ReleaseSubject,
    ) -> Result<SourceVersion, ReaderError> {
        if matches!(
            subject,
            ReleaseSubject::Contracts | ReleaseSubject::Contract { .. }
        ) {
            let active = active.active();
            return Ok(SourceVersion {
                digest: Sha256::digest(active.capsule().digest().map_err(unavailable)?.as_str())
                    .into(),
                valid_until_ns: active.expires_at_ns(),
            });
        }
        let capsule = active.active();
        let capsule_digest = capsule.capsule().digest().map_err(unavailable)?;
        let selected = (self.provider)(capsule.capsule()).map_err(unavailable)?;
        let connection = selected.connection.record().map_err(unavailable)?;
        if wall_clock_ns().map_err(unavailable)? / NANOS_PER_MILLISECOND
            >= connection.valid_until_ms
        {
            return Err(ReaderError::TemporarilyUnavailable);
        }
        let provider = serde_json::to_vec(connection).map_err(unavailable)?;
        // The signed capsule pins the exact PTV publication when one is
        // installed. Each operation also caps its result by that publication's
        // actual expiry, without re-decoding it on each version comparison.
        Ok(SourceVersion {
            digest: Sha256::new()
                .chain_update(provider)
                .chain_update(capsule_digest.as_str())
                .finalize()
                .into(),
            valid_until_ns: connection
                .valid_until_ms
                .saturating_mul(NANOS_PER_MILLISECOND),
        })
    }

    pub(super) fn versions(
        &self,
        active: &ExplorerIdentityLease<'_>,
        subject: &ReleaseSubject,
    ) -> Result<(ReadVersions, u64), ReaderError> {
        active.human().map_err(unavailable)?;
        let source = self.source_version(active, subject)?;
        let now = wall_clock_ns().map_err(unavailable)?;
        if source.valid_until_ns <= now {
            return Err(ReaderError::TemporarilyUnavailable);
        }
        let capsule = active.active();
        let identity = capsule.capsule().digest().map_err(unavailable)?;
        let mut permissions = Sha256::new()
            .chain_update(identity.as_str())
            .chain_update(capsule.emergency_generation().to_be_bytes());
        let mut expires = source.valid_until_ns.min(capsule.expires_at_ns());
        if matches!(
            subject,
            ReleaseSubject::Contracts
                | ReleaseSubject::Contract { .. }
                | ReleaseSubject::Events { .. }
        ) {
            let (allocation, allocation_expires) = capsule.explorer_allocation();
            permissions.update(serde_json::to_vec(allocation).map_err(unavailable)?);
            expires = expires.min(allocation_expires);
        }
        let permissions = permissions.finalize().into();
        let anchor_digest = match subject {
            ReleaseSubject::ExactTransaction { anchor, .. }
            | ReleaseSubject::TransactionPage { anchor }
            | ReleaseSubject::Events { anchor, .. } => Some(anchor_digest(anchor)),
            _ => None,
        };
        Ok((
            ReadVersions {
                active_permission_digest: permissions,
                source_digest: source.digest,
                anchor_digest,
            },
            expires,
        ))
    }
}

pub(super) fn anchor_digest(anchor: &FinalizedAnchor) -> [u8; 32] {
    Sha256::new()
        .chain_update(anchor.block_number.to_be_bytes())
        .chain_update(anchor.block_hash.as_bytes())
        .finalize()
        .into()
}

impl ExplorerReadOwner for TegarisExplorerReader {
    fn read<'a>(
        &'a self,
        authority: ExplorerRequestAuthority<'a>,
        request: ExplorerReadRequest,
    ) -> ReadFuture<'a, ReaderDecision> {
        match request {
            ExplorerReadRequest::Contract(_) | ExplorerReadRequest::Contracts(_) => {
                Box::pin(read_contracts(self, authority, request))
            }
            _ => Box::pin(self.read_transaction_request(authority, request)),
        }
    }

    fn verify_release_anchor<'a>(
        &'a self,
        authority: ExplorerRequestAuthority<'a>,
        subject: &'a ReleaseSubject,
    ) -> ReadFuture<'a, ()> {
        Box::pin(async move {
            let anchor = match subject {
                ReleaseSubject::ExactTransaction { anchor, .. }
                | ReleaseSubject::TransactionPage { anchor }
                | ReleaseSubject::Events { anchor, .. } => anchor,
                _ => return Ok(()),
            };
            let selected =
                (self.provider)(authority.acquire()?.active().capsule()).map_err(unavailable)?;
            let connection = selected.connection.capture_lease().map_err(unavailable)?;
            super::chain_read::ExplorerProviderRead::admit(
                &connection,
                authority,
                anchor,
                selected.capabilities,
            )
            .await
            .map(|_| ())
        })
    }

    fn current_versions(
        &self,
        authority: &ExplorerIdentityLease<'_>,
        subject: &ReleaseSubject,
    ) -> Result<ReadVersions, ReaderError> {
        self.versions(authority, subject)
            .map(|(versions, _)| versions)
    }
}
