//! Exact source capture from the existing durable journal. No mining fact,
//! visibility permission or independent delivery authority is created here.
use super::{JournalRecord, WriteJournal};
use crate::{
    journal::{JournalState, SenderBoundary},
    submission_operation::SubmissionAdmission,
    submission_ptv::PtvPublicationIntent,
};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvSignedTransactionReference {
    pub chain_id: u64,
    pub sender_address: [u8; 20],
    pub nonce: u64,
    pub transaction_hash: [u8; 32],
}
/// Candidate provenance from the journal's qualified observer. Fact Bridge
/// must independently check inclusion and current source authority before
/// signing; this is not itself an authoritative Fact or readiness grant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvMinedAnchor {
    pub block_number: u64,
    pub block_hash: pc_runtime_types::Digest,
    pub transaction_index: u64,
    pub observation: crate::submission_status::ChainObservation,
    pub execution: crate::submission_status::ExecutionOutcome,
    pub observed_at_ms: u64,
    pub valid_until_ms: u64,
    pub evidence_digest: pc_runtime_types::Digest,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvPreparedProjection {
    pub sequence: u64,
    pub intent: PtvPublicationIntent,
    pub admission: SubmissionAdmission,
    pub sender_boundary: SenderBoundary,
    pub submission_state: JournalState,
    pub transaction: PtvSignedTransactionReference,
    pub mined_anchor: Option<PtvMinedAnchor>,
}
pub(super) fn capture_for_ack(
    sequence: u64,
    record: &JournalRecord,
) -> RuntimeResult<Option<PtvPreparedProjection>> {
    if record.ptv_delivery.is_some() {
        return Ok(None);
    }
    let Some(intent) = &record.ptv_publication else {
        return Ok(None);
    };
    let admission = record
        .submission_admission
        .as_ref()
        .ok_or(RuntimeError::InvalidAuthorization)?;
    let sender = record
        .sender_boundary
        .as_ref()
        .ok_or(RuntimeError::InvalidAuthorization)?;
    let signed = record
        .signed_identity
        .as_ref()
        .ok_or(RuntimeError::InvalidAuthorization)?;
    if sender.operation_id != record.command_id
        || sender.attempt_id != record.attempt_id
        || intent.transaction_hash != signed.transaction_hash
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(Some(PtvPreparedProjection {
        sequence,
        intent: intent.clone(),
        admission: admission.clone(),
        sender_boundary: sender.clone(),
        submission_state: record.state,
        transaction: PtvSignedTransactionReference {
            chain_id: signed.chain_id,
            sender_address: signed.signer,
            nonce: signed.nonce,
            transaction_hash: signed.transaction_hash,
        },
        mined_anchor: record
            .observation
            .as_ref()
            .and_then(|value| value.ptv_mined_anchor()),
    }))
}
impl WriteJournal {
    pub fn ptv_projection_after(
        &self,
        after: u64,
    ) -> RuntimeResult<(u64, Option<PtvPreparedProjection>)> {
        self.ensure_healthy()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        for frame in self.current_heads_after(after) {
            if let Some(projection) = capture_for_ack(frame.sequence, &frame.record)? {
                return Ok((frame.sequence, Some(projection)));
            }
        }
        Ok((after.saturating_add(256).min(self.physical_sequence), None))
    }
}
