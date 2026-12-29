//! Opt-in WSS diagnostics only. These records never establish authority.
use pc_runtime_types::RuntimeResult;
use serde_json::{Value, json};
use std::{sync::OnceLock, time::Instant};

pub fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("OPENPC_WSS_TIMING").as_deref() == Ok("1"))
}

pub fn mark(stage: &str, trace: &str, details: Value) {
    if enabled() {
        eprintln!(
            "{}",
            json!({"event":"event_wss_timing", "stage":stage,
            "traceId":trace, "details":details})
        );
    }
}

/// Call finish after synchronous owners have dropped their authority guards.
/// A dropped pending future is cancellation, never successful completion.
pub struct Step<'a> {
    stage: &'static str,
    trace: &'a str,
    started: Instant,
    finished: bool,
}
impl<'a> Step<'a> {
    pub fn start(stage: &'static str, trace: &'a str) -> Self {
        mark(stage, trace, json!({"status":"START"}));
        Self {
            stage,
            trace,
            started: Instant::now(),
            finished: false,
        }
    }
    pub fn finish<T>(&mut self, result: &RuntimeResult<T>) {
        self.finished = true;
        mark(
            self.stage,
            self.trace,
            json!({"status":if result.is_ok(){"COMPLETE"}else{"FAILED"},
            "elapsedMs":self.started.elapsed().as_secs_f64()*1000.0,
            "pcCode":result.as_ref().err().map(|error|error.pc_code())}),
        );
    }
}
impl Drop for Step<'_> {
    fn drop(&mut self) {
        if !self.finished {
            mark(
                self.stage,
                self.trace,
                json!({"status":"CANCELLED",
                "elapsedMs":self.started.elapsed().as_secs_f64()*1000.0}),
            );
        }
    }
}
