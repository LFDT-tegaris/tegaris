//! Operational storage bounds. These settings grant no request authority.
use crate::{EvidenceCapacity, RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};

pub const MAXIMUM_WORKING_SET_BYTES: usize = 4 * 1024 * 1024;
/// Worst-case JSON expansion of a bounded encrypted transition, including its
/// receipt and framing. This is a format reservation, not an operator quota.
pub const TRANSITION_RESERVATION_BYTES: u64 = 96 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceStorageProfile {
    #[serde(rename = "evidence.local_spool_capacity")]
    pub pending_bytes: u64,
    #[serde(rename = "evidence.high_watermark")]
    pub high_percent: u8,
    #[serde(rename = "evidence.critical_watermark")]
    pub critical_percent: u8,
    /// Internal segment bound, distinct from the total pending-byte budget.
    pub segment_bytes: u64,
    /// Independent operational bound on the complete active snapshot.
    pub working_set_bytes: u64,
}

impl EvidenceStorageProfile {
    pub fn validate(&self) -> RuntimeResult<()> {
        crate::configuration::validate_evidence_thresholds(
            self.high_percent,
            self.critical_percent,
        )?;
        // Each atomic manifest remains below LocalJournal's independent 16 MiB
        // ceiling. A larger spool consists of segments, never a larger JSON file.
        if !(32 * 1024..=8 * 1024 * 1024).contains(&self.segment_bytes)
            || self.pending_bytes < self.segment_bytes.saturating_mul(2)
            || self.pending_bytes > 1024 * 1024 * 1024
            || !(64 * 1024..=MAXIMUM_WORKING_SET_BYTES as u64).contains(&self.working_set_bytes)
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(())
    }

    pub fn pressure(&self, pending: u64, reserved: u64) -> RuntimeResult<EvidenceCapacity> {
        self.validate()?;
        Ok(EvidenceCapacity {
            used: pending
                .checked_add(reserved)
                .ok_or(RuntimeError::EvidenceCapacity)?,
            capacity: self.pending_bytes,
            high_watermark_percent: self.high_percent,
            critical_watermark_percent: self.critical_percent,
        })
    }
}
