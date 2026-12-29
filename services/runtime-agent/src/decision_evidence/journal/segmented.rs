//! Version-two working-set manifest. Retired history belongs to acknowledged
//! archive custody, not to a growing in-memory decision map.
use super::*;
use crate::decision_evidence::acknowledgement::VerifiedArchiveCheckpoint;
use pc_runtime_types::evidence_storage::EvidenceStorageProfile;

pub(super) const VERSION: &str = "OPENPC_RPC_DECISION_MANIFEST_V2";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SegmentReference {
    pub first_sequence: u64,
    pub through_sequence: u64,
    pub content_digest: Digest,
    pub previous_record_digest: Option<Digest>,
    pub last_record_digest: Digest,
    pub source_tail_digest: Digest,
    pub bytes: u64,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ArchiveProgress {
    pub through_sequence: u64,
    pub source_digest: Digest,
    pub checkpoint_digest: Digest,
    pub receipt_digest: Digest,
    pub sink_id: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WorkingSetManifest {
    pub version: String,
    pub binding: EvidenceSpoolBinding,
    /// Original V1 bytes are retained unchanged, including unverified legacy.
    pub predecessor_v1_digest: Digest,
    pub profile: EvidenceStorageProfile,
    pub last_sequence: u64,
    pub last_record_digest: Option<Digest>,
    pub last_source_digest: Option<Digest>,
    pub archive: Option<ArchiveProgress>,
    pub segments: Vec<SegmentReference>,
}

impl WorkingSetManifest {
    pub fn validate(&self) -> RuntimeResult<()> {
        self.binding.validate()?;
        self.profile.validate()?;
        // Reference count is bounded by the configured complete working-set
        // byte limit and the decoder's independent physical ceiling.
        if self.version != VERSION {
            return Err(RuntimeError::InvalidInput);
        }
        if (self.last_sequence == 0) != self.last_record_digest.is_none()
            || (self.last_sequence == 0) != self.last_source_digest.is_none()
        {
            return Err(RuntimeError::InvalidDigest);
        }
        let mut previous = None;
        let mut previous_record = None;
        for segment in &self.segments {
            if segment.first_sequence == 0
                || segment.through_sequence < segment.first_sequence
                || segment.through_sequence > self.last_sequence
                || segment.bytes == 0
                || (segment.first_sequence == 1) != segment.previous_record_digest.is_none()
                || previous_record
                    .as_ref()
                    .is_some_and(|digest| segment.previous_record_digest.as_ref() != Some(digest))
                || previous
                    .is_some_and(|end: u64| end.checked_add(1) != Some(segment.first_sequence))
            {
                return Err(RuntimeError::InvalidDigest);
            }
            previous = Some(segment.through_sequence);
            previous_record = Some(segment.last_record_digest.clone());
        }
        if let Some(archive) = &self.archive {
            if archive.through_sequence == 0
                || archive.through_sequence > self.last_sequence
                || archive.sink_id.is_empty()
                || archive.sink_id.len() > 160
            {
                return Err(RuntimeError::InvalidDigest);
            }
        }
        // An acknowledged prefix may have been reclaimed. An unacknowledged
        // gap, including an empty manifest with a missing tail, is never valid.
        let archived = self.archive.as_ref().map_or(0, |a| a.through_sequence);
        if self
            .segments
            .first()
            .is_some_and(|s| s.first_sequence > archived.saturating_add(1))
            || (self.segments.is_empty() && self.last_sequence > archived)
            || self
                .segments
                .last()
                .is_some_and(|s| s.through_sequence != self.last_sequence)
        {
            return Err(RuntimeError::InvalidDigest);
        }
        if self.segments.last().is_some_and(|segment| {
            Some(&segment.last_record_digest) != self.last_record_digest.as_ref()
                || Some(&segment.source_tail_digest) != self.last_source_digest.as_ref()
        }) {
            return Err(RuntimeError::InvalidDigest);
        }
        self.pending_bytes()?;
        Ok(())
    }

    pub fn pending_bytes(&self) -> RuntimeResult<u64> {
        let through = self.archive.as_ref().map_or(0, |a| a.through_sequence);
        self.segments
            .iter()
            .filter(|s| s.through_sequence > through)
            .try_fold(0u64, |sum, s| {
                sum.checked_add(s.bytes)
                    .ok_or(RuntimeError::EvidenceCapacity)
            })
    }

    pub fn resident_bytes(&self) -> RuntimeResult<u64> {
        self.segments.iter().try_fold(0u64, |sum, s| {
            sum.checked_add(s.bytes)
                .ok_or(RuntimeError::EvidenceCapacity)
        })
    }

    /// The caller authenticates the exact local source record before supplying
    /// its digest. An archive checkpoint cannot skip uncommitted local bytes.
    pub fn acknowledge(
        &mut self,
        verified: &VerifiedArchiveCheckpoint,
        local_source_digest: &Digest,
    ) -> RuntimeResult<()> {
        self.validate()?;
        let checkpoint = verified.checkpoint();
        let through = checkpoint.sequence()?;
        if checkpoint.binding != self.binding
            || &checkpoint.source_digest != local_source_digest
            || through > self.last_sequence
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        if let Some(prior) = &self.archive {
            if through < prior.through_sequence || checkpoint.sink_id != prior.sink_id {
                return Err(RuntimeError::Replay);
            }
            if through == prior.through_sequence {
                return if checkpoint.source_digest == prior.source_digest
                    && checkpoint.checkpoint_digest == prior.checkpoint_digest
                    && checkpoint.receipt_digest == prior.receipt_digest
                {
                    Ok(())
                } else {
                    Err(RuntimeError::InvalidDigest)
                };
            }
        }
        self.archive = Some(ArchiveProgress {
            through_sequence: through,
            source_digest: checkpoint.source_digest.clone(),
            checkpoint_digest: checkpoint.checkpoint_digest.clone(),
            receipt_digest: checkpoint.receipt_digest.clone(),
            sink_id: checkpoint.sink_id.clone(),
        });
        Ok(())
    }

    /// Selection only. The writer must commit the successor manifest before
    /// unlinking any selected file, and preserve pinned live/replay segments.
    pub fn reclaimable<'a>(
        &'a self,
        pinned: &'a BTreeSet<Digest>,
    ) -> impl Iterator<Item = &'a SegmentReference> {
        let through = self.archive.as_ref().map_or(0, |a| a.through_sequence);
        self.segments.iter().take_while(move |s| {
            s.through_sequence <= through && !pinned.contains(&s.content_digest)
        })
    }
}
