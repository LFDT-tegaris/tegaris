//! Bounded receipt custody. This never changes the 24-hour replay window.
use pc_runtime_types::{RuntimeError, RuntimeResult};

pub const MAXIMUM_RECEIPT_REPLAY_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct ReceiptReplayCapacity {
    pub maximum_count: usize,
    pub maximum_serialized_bytes: usize,
}
impl ReceiptReplayCapacity {
    pub fn new(maximum_count: usize, maximum_serialized_bytes: usize) -> RuntimeResult<Self> {
        let capacity = Self {
            maximum_count,
            maximum_serialized_bytes,
        };
        capacity.validate()?;
        Ok(capacity)
    }
    pub(super) fn validate(self) -> RuntimeResult<()> {
        if self.maximum_count == 0
            || self.maximum_count > 8192
            || self.maximum_serialized_bytes == 0
            || self.maximum_serialized_bytes > MAXIMUM_RECEIPT_REPLAY_BYTES
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(())
    }
    pub(super) fn admit(self, receipts: &[Vec<u8>]) -> RuntimeResult<()> {
        self.validate()?;
        if receipts.len() > self.maximum_count
            || serde_json::to_vec(receipts)
                .map_err(|_| RuntimeError::InvalidInput)?
                .len()
                > self.maximum_serialized_bytes
        {
            eprintln!("runtime_receipt_capacity_exceeded count={} maximumCount={} maximumBytes={}",
                receipts.len(), self.maximum_count, self.maximum_serialized_bytes);
            return Err(RuntimeError::ReplayCapacity);
        }
        Ok(())
    }
}
