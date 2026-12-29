//! One process configuration for every owner opening the same activation journal.
use openpc_runtime_agent::ReceiptReplayCapacity;
use std::{env, sync::OnceLock};

static CAPACITY: OnceLock<Result<ReceiptReplayCapacity, String>> = OnceLock::new();

pub fn deployment_receipt_capacity() -> Result<ReceiptReplayCapacity, String> {
    CAPACITY
        .get_or_init(|| {
            let read = |name: &str, fallback: usize| -> Result<usize, String> {
                match env::var(name) {
                    Ok(value) if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                        value
                            .parse()
                            .map_err(|_| "runtime receipt capacity rejected".into())
                    }
                    Err(env::VarError::NotPresent) => Ok(fallback),
                    _ => Err("runtime receipt capacity rejected".into()),
                }
            };
            // 4096 receipts covers the five-minute PTV profile's half-life refresh
            // cadence for 24h, with room for Identity and transaction publications.
            // Actual serialized bytes and the existing 16MiB journal are also bounded.
            ReceiptReplayCapacity::new(
                read("OPENPC_RUNTIME_RECEIPT_REPLAY_CAPACITY", 4096)?,
                read("OPENPC_RUNTIME_RECEIPT_REPLAY_BYTES", 8 * 1024 * 1024)?,
            )
            .map_err(|_| "runtime receipt capacity rejected".into())
        })
        .clone()
}
