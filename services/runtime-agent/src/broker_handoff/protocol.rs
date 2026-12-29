//! Canonical target-local handoff wire names; these carry no caller authority.
pub const DISPATCH_PATH: &str = "/openpc/broker/v1/dispatch";
pub const SOCKET_PATH: &str = "/openpc/broker/v1/events";
pub const HANDOFF_HEADER: &str = "x-openpc-runtime-capability";
pub const PROTECTED_RPC_PATH: &str = "/";
pub const MAX_HANDOFF_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_UPGRADE_HANDOFF_MS: u64 = 5_000;
