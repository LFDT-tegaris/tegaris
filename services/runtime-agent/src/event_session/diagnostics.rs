//! Failure-only event-session stages; bodies and credentials are never logged.
use super::*;
use serde::Serialize;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum Stage {
    SubscriptionCapture,
    SourceSelection,
    Admission,
    Decision,
    SubscriptionDispatch,
    UnsubscribePrepare,
    UnsubscribeDispatch,
    UnsubscribeComplete,
    FinalRelease,
    PeriodicCapture,
    PeriodicSubscription,
    PeriodicAdmission,
    RecordCapture,
    RecordAnchor,
    BrokerPrepare,
    BrokerComplete,
}

impl Stage {
    fn name(self) -> &'static str {
        match self {
            Self::SubscriptionCapture => "SubscriptionCapture",
            Self::SourceSelection => "SourceSelection",
            Self::Admission => "Admission",
            Self::Decision => "Decision",
            Self::SubscriptionDispatch => "SubscriptionDispatch",
            Self::UnsubscribePrepare => "UnsubscribePrepare",
            Self::UnsubscribeDispatch => "UnsubscribeDispatch",
            Self::UnsubscribeComplete => "UnsubscribeComplete",
            Self::FinalRelease => "FinalRelease",
            Self::PeriodicCapture => "PeriodicCapture",
            Self::PeriodicSubscription => "PeriodicSubscription",
            Self::PeriodicAdmission => "PeriodicAdmission",
            Self::RecordCapture => "RecordCapture",
            Self::RecordAnchor => "RecordAnchor",
            Self::BrokerPrepare => "BrokerPrepare",
            Self::BrokerComplete => "BrokerComplete",
        }
    }
}

impl Session {
    pub(super) fn timed<T>(
        &self,
        stage: Stage,
        trace: &RequestTraceId,
        check: impl FnOnce() -> RuntimeResult<T>,
    ) -> RuntimeResult<T> {
        let mut timing = openpc_multi_rpc::event_timing::Step::start(stage.name(), trace.as_str());
        let result = check();
        timing.finish(&result);
        self.diagnose(stage, trace, result)
    }

    pub(super) fn diagnose<T>(
        &self,
        stage: Stage,
        trace: &RequestTraceId,
        result: RuntimeResult<T>,
    ) -> RuntimeResult<T> {
        result.inspect_err(|error| {
            eprintln!(
                "{}",
                serde_json::json!({
                    "event":"event_session_check_rejected", "stage":stage,
                    "pcCode":error.pc_code(), "sessionTraceId":self.trace.as_str(),
                    "traceId":trace.as_str(),
                })
            );
        })
    }
}
