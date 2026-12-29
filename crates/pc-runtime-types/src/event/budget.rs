//! Event query execution and its finite transport response envelope. Budgets
//! are supplied by the exact signed provider profile, never a caller setting.
use crate::{RuntimeError, RuntimeResult};

pub const MAX_REQUEST_ENVELOPE_MS: u64 = 60_000;
pub const RESPONSE_RESERVE_MS: u64 = 1_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventReadBudget {
    envelope_ms: u64,
}
impl EventReadBudget {
    pub fn from_profile(envelope_ms: u64) -> RuntimeResult<Self> {
        if envelope_ms <= RESPONSE_RESERVE_MS || envelope_ms > MAX_REQUEST_ENVELOPE_MS {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self { envelope_ms })
    }
    pub fn envelope_ms(self) -> u64 {
        self.envelope_ms
    }
    pub fn work_ms(self) -> u64 {
        self.envelope_ms - RESPONSE_RESERVE_MS
    }
}

/// Envoy must accommodate every installed request profile; each native request
/// still selects and enforces its own narrower, authenticated execution budget.
pub fn transport_envelope_ms(budgets: impl IntoIterator<Item = u64>) -> RuntimeResult<u64> {
    let mut maximum = None;
    for budget in budgets {
        if !(1..=MAX_REQUEST_ENVELOPE_MS).contains(&budget) {
            return Err(RuntimeError::InvalidInput);
        }
        maximum = Some(maximum.map_or(budget, |previous: u64| previous.max(budget)));
    }
    maximum.ok_or(RuntimeError::InvalidInput)
}
