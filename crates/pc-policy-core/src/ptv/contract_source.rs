//! Execution-resource provenance is independent of the PTV audience.
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};
use sha3::{Digest as _, Keccak256};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvContractSource {
    pub contract_method_policy_id: String,
    pub contract_method_policy_revision: u64,
    pub runtime_binding_id: String,
    pub runtime_binding_revision: u64,
    pub contract_address: [u8; 20],
    pub abi_digest: Digest,
    pub canonical_signature: String,
    pub selector: [u8; 4],
}
impl PtvContractSource {
    pub fn validate(&self) -> RuntimeResult<()> {
        if [&self.contract_method_policy_id, &self.runtime_binding_id]
            .into_iter()
            .any(|id| !crate::semantics::uuid_v7(id))
            || self.contract_method_policy_revision == 0
            || self.runtime_binding_revision == 0
            || self.canonical_signature.is_empty()
            || self.canonical_signature.len() > 4096
            || Keccak256::digest(self.canonical_signature.as_bytes())[..4] != self.selector
            || Digest::parse(self.abi_digest.as_str()).as_ref() != Ok(&self.abi_digest)
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(())
    }
    pub fn digest(&self) -> Digest {
        Digest::of(crate::pc_cbor_1(&(
            "pc.policy.ptv.contract-source.v2",
            self,
        )))
    }
}
