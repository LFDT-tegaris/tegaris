//! Process-local admission; signed custody and freshness remain separate checks.
use pc_runtime_types::{RuntimeError, RuntimeResult};
use std::sync::{Arc, Mutex};

#[derive(Default)]
pub(super) struct Admission {
    epoch: u64,
    established: bool,
}
impl Admission {
    pub(super) fn epoch(&self) -> u64 {
        self.epoch
    }
    pub(super) fn establish(&mut self, expected_epoch: u64) -> RuntimeResult<()> {
        if self.epoch != expected_epoch {
            return Err(RuntimeError::GenerationMismatch);
        }
        self.established = true;
        Ok(())
    }
    pub(super) fn fence(&mut self) -> RuntimeResult<()> {
        self.established = false;
        self.epoch = self
            .epoch
            .checked_add(1)
            .ok_or(RuntimeError::ReplayCapacity)?;
        Ok(())
    }
}

pub(crate) struct AdmissionGuard {
    owner: Arc<Mutex<Admission>>,
    epoch: u64,
}
impl AdmissionGuard {
    pub(super) fn acquire(owner: &Arc<Mutex<Admission>>) -> RuntimeResult<Self> {
        let state = owner.lock().map_err(|_| RuntimeError::RuntimeUnavailable)?;
        if !state.established {
            // No request has acquired current admission yet. Keep the request
            // denied with the existing stale-generation classification.
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(Self {
            owner: Arc::clone(owner),
            epoch: state.epoch,
        })
    }
    pub(crate) fn revalidate(&self) -> RuntimeResult<()> {
        let state = self
            .owner
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        if !state.established || state.epoch != self.epoch {
            return Err(RuntimeError::RuntimeUnavailable);
        }
        Ok(())
    }
}
