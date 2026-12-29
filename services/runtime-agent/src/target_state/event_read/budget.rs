//! One original query owns raw acquisition limits, including metadata. Filtering
//! cannot refund work, and a failed charge permanently fences this query.
use pc_policy_core::event_stream::query::MAX_EVENT_READ_LOGS;
use pc_runtime_types::{RuntimeError, RuntimeResult};
use std::sync::Mutex;

pub(crate) struct EventReadAcquisitionBudget {
    consumed: Mutex<Option<(u64, u64, usize)>>,
}

impl EventReadAcquisitionBudget {
    pub(crate) fn new(maximum_bytes: u64) -> Self {
        Self {
            consumed: Mutex::new(Some((maximum_bytes, 0, 0))),
        }
    }

    pub(crate) fn restrict(&self, maximum: u64) -> RuntimeResult<()> {
        let mut guard = self
            .consumed
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let (limit, bytes, count) = guard.as_mut().ok_or(RuntimeError::BudgetExhausted)?;
        if maximum == 0 || *bytes != 0 || *count != 0 {
            return Err(RuntimeError::InvalidInput);
        }
        *limit = (*limit).min(maximum);
        Ok(())
    }

    pub(crate) fn charge(&self, body: &[u8], logs: bool) -> RuntimeResult<()> {
        let mut guard = self
            .consumed
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let (limit, bytes, count) = guard.take().ok_or(RuntimeError::BudgetExhausted)?;
        let bytes = bytes
            .checked_add(body.len() as u64)
            .filter(|bytes| *bytes <= limit)
            .ok_or(RuntimeError::BudgetExhausted)?;
        let acquired = if logs {
            let value = openpc_multi_rpc::parse_strict_json(body, 16)
                .map_err(|_| RuntimeError::ResponseWithheld)?;
            value["result"]
                .as_array()
                .ok_or(RuntimeError::ResponseWithheld)?
                .len()
        } else {
            0
        };
        let count = count
            .checked_add(acquired)
            .filter(|count| *count <= MAX_EVENT_READ_LOGS)
            .ok_or(RuntimeError::BudgetExhausted)?;
        *guard = Some((limit, bytes, count));
        Ok(())
    }
}
