//! Bounded currentness diagnostics. These observations never grant authority.
use super::{AuthorityError, DispositionOwner, RuntimeError};
use serde::Serialize;
use std::{collections::BTreeMap, time::Instant};

const FAILURE_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum CurrentFailure {
    MissingDisposition,
    MissingGrant,
    InvalidInstalledCustody,
    MissingInstalledCustody,
    InstalledBindingMismatch,
    SourceMismatch,
}

impl DispositionOwner {
    pub(super) fn current_failure(
        &self,
        reason: CurrentFailure,
        error: RuntimeError,
        observed_revision: Option<u64>,
    ) -> RuntimeError {
        if let Ok(mut previous) = self.last_diagnostic_failure.lock() {
            if previous
                .as_ref()
                .is_some_and(|(last, at)| *last == reason && at.elapsed() < FAILURE_LOG_INTERVAL)
            {
                return error;
            }
            *previous = Some((reason, Instant::now()));
            eprintln!(
                "{}",
                serde_json::json!({
                    "event":"target_current_admission_rejected",
                    "targetId":self.target.target_id,
                    "reason":reason, "pcCode":error.pc_code(),
                    "observedRevision":observed_revision,
                })
            );
        }
        error
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum RenewalStage {
    Journal,
    ReadCurrent,
    Install,
    Acknowledge,
    Confirm,
    Commit,
}

pub(super) struct CurrentRenewal<'a> {
    owner: &'a DispositionOwner,
    id: uuid::Uuid,
    pub(super) confirmed: bool,
    observation_unavailable: bool,
    stage: RenewalStage,
    pub(super) started: Instant,
    marked: Instant,
    pub(super) admission_epoch: u64,
    stage_ms: BTreeMap<String, u128>,
    error_code: Option<&'static str>,
}
impl<'a> CurrentRenewal<'a> {
    pub(super) fn new(owner: &'a DispositionOwner) -> Self {
        let started = Instant::now();
        let admission_epoch = owner
            .admission
            .lock()
            .map(|state| state.epoch())
            .unwrap_or(u64::MAX);
        let renewal = Self {
            owner,
            id: uuid::Uuid::now_v7(),
            confirmed: false,
            observation_unavailable: false,
            stage: RenewalStage::Journal,
            started,
            marked: started,
            admission_epoch,
            stage_ms: BTreeMap::new(),
            error_code: None,
        };
        eprintln!(
            "{}",
            serde_json::json!({"event":"target_current_renewal_step",
            "renewalId":renewal.id,"targetId":owner.target.target_id,"phase":RenewalStage::Journal,"status":"START"})
        );
        renewal
    }
    pub(super) fn advance(&mut self, stage: RenewalStage) {
        self.mark();
        self.stage = stage;
        eprintln!(
            "{}",
            serde_json::json!({"event":"target_current_renewal_step",
            "renewalId":self.id,"targetId":self.owner.target.target_id,"phase":stage,"status":"START"})
        );
    }
    fn mark(&mut self) {
        let now = Instant::now();
        self.stage_ms.insert(
            format!("{:?}", self.stage),
            now.duration_since(self.marked).as_millis(),
        );
        eprintln!(
            "{}",
            serde_json::json!({"event":"target_current_renewal_step",
            "renewalId":self.id,"targetId":self.owner.target.target_id,
            "phase":self.stage,"status":if self.error_code.is_some(){"FAILED"}else if self.observation_unavailable{"UNAVAILABLE"}else{"FINISHED"},"elapsedMs":now.duration_since(self.marked).as_millis(),
            "observationUnavailable":self.observation_unavailable,"pcCode":self.error_code})
        );
        self.marked = now;
    }
    pub(super) fn observe<T>(
        &mut self,
        result: Result<T, AuthorityError>,
    ) -> Result<Option<T>, RuntimeError> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(AuthorityError::Unavailable) => {
                self.observation_unavailable = true;
                Ok(None)
            }
            Err(AuthorityError::Rejected(error)) => Err(self.failed(error)),
        }
    }
    pub(super) fn failed(&mut self, error: RuntimeError) -> RuntimeError {
        self.error_code = Some(error.pc_code());
        error
    }
}
impl Drop for CurrentRenewal<'_> {
    fn drop(&mut self) {
        self.mark();
        if !self.confirmed && !self.observation_unavailable {
            if let Ok(mut state) = self.owner.admission.lock() {
                let _ = state.fence();
            }
        }
        eprintln!(
            "{}",
            serde_json::json!({
                "event":if self.confirmed { "target_current_renewal_completed" } else if self.observation_unavailable { "target_control_observation_unavailable" } else { "target_current_renewal_fenced" },
                "targetId":self.owner.target.target_id,
                "renewalId":self.id.to_string(), "stage":self.stage,
                "pcCode":self.error_code, "elapsedMs":self.started.elapsed().as_millis(),
                "admissionEpoch":self.admission_epoch,
                 "stageMs":self.stage_ms,
            })
        );
    }
}
