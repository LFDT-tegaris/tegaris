//! Startup-bound local testing exception for signed workload authentication.
use std::sync::OnceLock;
static LIFETIME: OnceLock<Result<u64, String>> = OnceLock::new();
pub fn milliseconds() -> Result<u64, String> {
    LIFETIME.get_or_init(|| {
        let value = |key| std::env::var(key).ok().filter(|v| !v.is_empty());
        let raw = value("OPENPC_TEST_WORKLOAD_ASSERTION_TTL_MS");
        match value("OPENPC_TEST_TTL_OVERRIDES").as_deref() {
            None | Some("0") if raw.is_none() => return Ok(60_000),
            Some("1") => {},
            _ => return Err("Workload assertion lifetime requires test opt-in".into()),
        }
        if value("OPENPC_LOCAL_RUNTIME").as_deref() != Some("1") || value("OPENPC_LOCAL_QA_DURATION_PROFILE").is_some() {
            return Err("Workload assertion lifetime requires independent local test profile".into());
        }
        let result = match raw {
            None => 3_600_000,
            Some(raw) if !raw.starts_with('0') && raw.bytes().all(|b| b.is_ascii_digit()) => raw.parse::<u64>().map_err(|_| "Workload assertion lifetime invalid")?,
            _ => return Err("Workload assertion lifetime invalid".into()),
        };
        if !(1_000..=21_600_000).contains(&result) { return Err("Workload assertion lifetime outside supported range".into()); }
        eprintln!("{{\"event\":\"workload_assertion_lifetime\",\"profile\":\"LOCAL_TEST\",\"milliseconds\":{result}}}");
        Ok(result)
    }).clone()
}
