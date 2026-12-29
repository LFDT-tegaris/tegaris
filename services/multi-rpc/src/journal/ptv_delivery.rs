//! Record Fact acknowledgements in the write journal without changing
//! sender or observation state.
use super::*;
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};

/// Implement this trait for receipts whose Fact signature has been verified.
/// Transport JSON, a boolean acknowledgement or an HTTP status is insufficient.
pub trait PtvAdmissionReceiptEvidence {
    fn source_candidate_digest(&self) -> &Digest;
    fn candidate_id(&self) -> &str;
    fn fact_digest(&self) -> &str;
    fn receipt_digest(&self) -> &Digest;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PtvDeliveryAcknowledgement {
    source_sequence: u64,
    candidate_id: String,
    source_candidate_digest: Digest,
    original_admission_digest: Digest,
    fact_digest: Digest,
    receipt_digest: Digest,
}

impl WriteJournal {
    pub fn acknowledge_ptv_admission(
        &mut self,
        candidate: &VerifiedPtvJournalCandidate,
        receipt: &dyn PtvAdmissionReceiptEvidence,
    ) -> RuntimeResult<()> {
        self.ensure_healthy()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let projection = candidate.projection();
        if receipt.source_candidate_digest() != &Digest::of(candidate.original_cose())
            || receipt.candidate_id() != candidate.candidate_id()
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let original = self
            .frames
            .iter()
            .find(|frame| frame.sequence == projection.sequence)
            .ok_or(RuntimeError::GenerationMismatch)?;
        if super::ptv::capture_for_ack(original.sequence, &original.record)?.as_ref()
            != Some(projection)
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        let acknowledgement = PtvDeliveryAcknowledgement {
            source_sequence: projection.sequence,
            candidate_id: candidate.candidate_id().into(),
            source_candidate_digest: Digest::of(candidate.original_cose()),
            original_admission_digest: projection.intent.admission_digest.clone(),
            fact_digest: Digest::parse(
                receipt
                    .fact_digest()
                    .strip_prefix("sha256:")
                    .ok_or(RuntimeError::InvalidDigest)?,
            )?,
            receipt_digest: receipt.receipt_digest().clone(),
        };
        let current = self
            .latest_by_command
            .get(&projection.intent.command_id)
            .ok_or(RuntimeError::GenerationMismatch)?;
        if current.ptv_publication.as_ref() != Some(&projection.intent) {
            return Err(RuntimeError::GenerationMismatch);
        }
        if let Some(retained) = &current.ptv_delivery {
            return if retained == &acknowledgement {
                Ok(())
            } else {
                Err(RuntimeError::Replay)
            };
        }
        let mut next = current.clone();
        next.ptv_delivery = Some(acknowledgement);
        validate_ack_transition(&self.latest_by_command, &next)
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        self.append_record(next)
            .map_err(|_| RuntimeError::RuntimeUnavailable)
    }
}

pub(super) fn validate_ack_transition(
    latest: &BTreeMap<String, JournalRecord>,
    record: &JournalRecord,
) -> Result<bool, JournalError> {
    let Some(ack) = &record.ptv_delivery else {
        return Ok(false);
    };
    let Some(prior) = latest.get(&record.command_id) else {
        return Err(JournalError::Integrity);
    };
    if prior.ptv_delivery.is_some() {
        return Ok(false);
    }
    let intent = prior
        .ptv_publication
        .as_ref()
        .ok_or(JournalError::Integrity)?;
    let id = Uuid::try_parse(&ack.candidate_id).map_err(|_| JournalError::Integrity)?;
    if ack.source_sequence == 0
        || id.get_version_num() != 7
        || id.get_variant() != uuid::Variant::RFC4122
        || id.to_string() != ack.candidate_id
        || ack.original_admission_digest != intent.admission_digest
        || prior
            .observation
            .as_ref()
            .and_then(|value| value.ptv_mined_anchor())
            .is_none()
    {
        return Err(JournalError::Integrity);
    }
    let mut expected = prior.clone();
    expected.ptv_delivery = Some(ack.clone());
    if expected != *record {
        return Err(JournalError::Integrity);
    }
    Ok(true)
}

pub(super) fn validate_ack_source(
    record: &JournalRecord,
    prior_frames: &[JournalFrame],
) -> Result<(), JournalError> {
    let Some(ack) = &record.ptv_delivery else {
        return Ok(());
    };
    let frame = prior_frames
        .iter()
        .find(|frame| frame.sequence == ack.source_sequence)
        .ok_or(JournalError::Integrity)?;
    if frame.record.command_id != record.command_id
        || frame.record.ptv_publication != record.ptv_publication
        || frame.record.ptv_delivery.is_some()
        || frame
            .record
            .observation
            .as_ref()
            .and_then(|value| value.ptv_mined_anchor())
            .is_none()
    {
        return Err(JournalError::Integrity);
    }
    Ok(())
}
