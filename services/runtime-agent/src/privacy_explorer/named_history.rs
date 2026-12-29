//! Derive a small viewer lookup from the existing signed PTV publication.
//! The lookup stores PTV keys only. OpenOS owns the blockchain index.
use super::{
    chain_read::unavailable, read_request::TransactionSourcesRequest, reader_response::ReaderError,
    transaction_access::additional_human_occurrence, transaction_read::TransactionViewer,
};
use openpc_fact_service::{
    CurrentPtvLookup, VerifiedPtvIndex,
    facts::{FactObject, FactRecord},
};
use pc_policy_core::ptv::PtvSubject;
use pc_runtime_types::Digest;
use std::{
    collections::BTreeMap,
    ops::Bound::{Excluded, Included, Unbounded},
    sync::Mutex,
};

const MAXIMUM_NAMED_MEMBERSHIPS: usize = 262_144;
type Position = (u64, u64);
type HumanPositions = BTreeMap<String, BTreeMap<Position, String>>;

struct NamedView {
    publication: Digest,
    humans: HumanPositions,
}

#[derive(Default)]
pub struct NamedHistory {
    current: Mutex<Option<NamedView>>,
}

impl NamedHistory {
    pub(super) fn page<'a>(
        &self,
        index: &'a VerifiedPtvIndex,
        viewer: &TransactionViewer<'_>,
        request: &TransactionSourcesRequest,
        now_ms: u64,
    ) -> Result<Vec<&'a FactRecord>, ReaderError> {
        use ReaderError::TemporarilyUnavailable;
        if !index.is_current(now_ms) {
            return Err(TemporarilyUnavailable);
        }
        let mut current = self.current.lock().map_err(unavailable)?;
        if current
            .as_ref()
            .is_none_or(|view| &view.publication != index.digest())
        {
            *current = Some(NamedView {
                publication: index.digest().clone(),
                humans: build_view(index, viewer.network_id, now_ms)?,
            });
        }
        let Some(positions) = current
            .as_ref()
            .and_then(|view| view.humans.get(viewer.human_id))
        else {
            return Ok(Vec::new());
        };
        let upper = request.before.as_ref().map_or(
            Included((request.anchor.block_number, u64::MAX)),
            |before| Excluded((before.block_number, before.tx_index)),
        );
        positions
            .range((Unbounded, upper))
            .rev()
            .take(request.limit.saturating_add(1))
            .map(|(_, hash)| match index.lookup_current(hash, now_ms) {
                CurrentPtvLookup::Found(record) => Ok(record),
                _ => Err(TemporarilyUnavailable),
            })
            .collect()
    }
}

fn build_view(
    index: &VerifiedPtvIndex,
    network: &str,
    now_ms: u64,
) -> Result<HumanPositions, ReaderError> {
    use ReaderError::TemporarilyUnavailable;
    let mut humans = HumanPositions::new();
    let mut positions = BTreeMap::new();
    let mut count = 0;
    for reference in index.references() {
        let CurrentPtvLookup::Found(record) =
            index.lookup_current(&reference.transaction_hash, now_ms)
        else {
            return Err(TemporarilyUnavailable);
        };
        let anchor = &record.identity.chain_anchor;
        let position = (
            anchor.block_height,
            anchor.transaction_index.ok_or(TemporarilyUnavailable)?,
        );
        if anchor.network_id != network
            || anchor.log_index.is_some()
            || positions
                .insert(position, &reference.transaction_hash)
                .is_some()
        {
            return Err(TemporarilyUnavailable);
        }
        let FactObject::TransactionViewers { viewers, .. } = &record.value else {
            return Err(TemporarilyUnavailable);
        };
        for viewer in viewers {
            let PtvSubject::Human {
                identity_subject_id,
            } = viewer
            else {
                continue;
            };
            if additional_human_occurrence(record, viewer) != Some(true) {
                continue;
            }
            count += 1;
            if count > MAXIMUM_NAMED_MEMBERSHIPS {
                return Err(TemporarilyUnavailable);
            }
            humans
                .entry(identity_subject_id.clone())
                .or_default()
                .insert(position, reference.transaction_hash.clone());
        }
    }
    Ok(humans)
}
