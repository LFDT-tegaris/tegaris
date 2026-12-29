//! Feature-specific dependencies are checked only for the selected policy.
use pc_module_sdk::generated::{
    PRIVACY_EXPLORER_CONTRACT_METHODS_MODULE_IDS, PRIVACY_EXPLORER_DYNAMIC_EVENTS_MODULE_IDS,
    PRIVACY_EXPLORER_HISTORICAL_EVENTS_MODULE_IDS, PRIVACY_EXPLORER_NAMED_TRANSACTIONS_MODULE_IDS,
};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde::Deserialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExplorerFeature {
    ContractMethods,
    HistoricalEvents,
    DynamicEvents,
    NamedTransactions,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ExplorerModuleState {
    VerifiedActive,
    KnownInactive,
    Unavailable,
}

impl ExplorerFeature {
    pub fn allowed(
        self,
        current_module: impl Fn(&str) -> ExplorerModuleState,
    ) -> RuntimeResult<bool> {
        let modules = match self {
            Self::ContractMethods => PRIVACY_EXPLORER_CONTRACT_METHODS_MODULE_IDS,
            Self::HistoricalEvents => PRIVACY_EXPLORER_HISTORICAL_EVENTS_MODULE_IDS,
            Self::DynamicEvents => PRIVACY_EXPLORER_DYNAMIC_EVENTS_MODULE_IDS,
            Self::NamedTransactions => PRIVACY_EXPLORER_NAMED_TRANSACTIONS_MODULE_IDS,
        };
        let mut active = true;
        for module in modules {
            match current_module(module) {
                ExplorerModuleState::VerifiedActive => {}
                ExplorerModuleState::KnownInactive => active = false,
                ExplorerModuleState::Unavailable => return Err(RuntimeError::RuntimeUnavailable),
            }
        }
        Ok(active)
    }
}
