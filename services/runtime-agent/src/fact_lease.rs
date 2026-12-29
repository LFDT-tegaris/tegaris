//! Target adapter for the Fact owner's retained decision-time read fence.
pub use openpc_fact_service::{FactLease, FactLeaseError, FactLeaseReader};

/// Preserve the Fact owner's failure category at protected release boundaries.
pub(crate) fn runtime_error(error: FactLeaseError) -> pc_runtime_types::RuntimeError {
    use pc_runtime_types::RuntimeError;
    match error {
        FactLeaseError::InvalidInput => RuntimeError::InvalidInput,
        FactLeaseError::Denied => RuntimeError::GenerationMismatch,
        FactLeaseError::BudgetExhausted => RuntimeError::BudgetExhausted,
        FactLeaseError::RuntimeUnavailable => RuntimeError::RuntimeUnavailable,
    }
}
