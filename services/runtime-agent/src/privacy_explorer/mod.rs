//! Private Explorer authorization, separate from wallet RPC and workbench auth.
mod chain_read;
pub mod contract_owner;
pub mod contract_read;
pub mod disclosure;
pub mod event_authority;
pub mod event_bindings;
pub mod event_read;
pub mod historical_events;
pub mod identity_observation;
pub mod module_binding;
pub mod module_features;
mod named_history;
pub mod paging;
pub mod read_request;
pub mod reader_http;
pub mod reader_owner;
pub mod reader_response;
pub mod release;
pub mod selected_event;
pub mod transaction_access;
mod transaction_inputs;
mod transaction_restrictions;
mod transaction_owner;
pub mod transaction_read;
pub mod transaction_sources;
pub(crate) mod verified_wallets;
pub mod viewer_proof;

#[cfg(test)]
#[path = "../../tests/privacy_explorer/unit.rs"]
mod tests;
