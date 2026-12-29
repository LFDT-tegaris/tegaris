//! Provider subscription IDs are opaque correlation values. They never confer
//! Tegaris authority and are distinct from the locally minted subscription IDs.
use pc_runtime_types::{RuntimeError, RuntimeResult};

pub const MAX_PROVIDER_SUBSCRIPTION_ID_BYTES: usize = 128;

pub struct ProviderSubscriptionId(String);

impl ProviderSubscriptionId {
    pub fn from_response(value: &str) -> RuntimeResult<Self> {
        if value.is_empty() || value.len() > MAX_PROVIDER_SUBSCRIPTION_ID_BYTES {
            return Err(RuntimeError::ResponseWithheld);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}
