//! Explicit local-testing lifetime exception, resolved once per process.
use std::sync::OnceLock;

static VALIDITY: OnceLock<Result<Option<u64>, String>> = OnceLock::new();

pub(super) fn configured() -> Result<Option<u64>, String> {
    VALIDITY
        .get_or_init(|| {
            let value = |key| std::env::var(key).ok().filter(|v| !v.is_empty());
            let raw = value("OPENPC_TEST_PROVIDER_VALIDITY_MS");
            match value("OPENPC_TEST_TTL_OVERRIDES").as_deref() {
                None | Some("0") if raw.is_none() => return Ok(None),
                Some("1") => {}
                _ => return Err("provider test validity requires explicit test TTL opt-in".into()),
            }
            if value("OPENPC_LOCAL_RUNTIME").as_deref() != Some("1") {
                return Err("provider test validity requires explicit local runtime".into());
            }
            let milliseconds = match raw {
                None => 86_400_000,
                Some(raw) => {
                    if raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
                        return Err("provider test validity must be integer milliseconds".into());
                    }
                    raw.parse::<u64>()
                        .map_err(|_| "provider test validity exceeds supported range")?
                }
            };
            if !(30_000..=518_400_000).contains(&milliseconds) {
                return Err("provider test validity must be within 30000..518400000ms".into());
            }
            eprintln!(
                "{{\"event\":\"provider_test_validity\",\"profile\":\"LOCAL_TEST\",\"milliseconds\":{milliseconds}}}"
            );
            Ok(Some(milliseconds))
        })
        .clone()
}
