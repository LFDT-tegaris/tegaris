//! Concrete R1 forms shared by source publishers and native consumers. A
//! profile definition identifies required evidence; it grants no permission.
use ciborium::value::Value;
use pc_runtime_types::{RuntimeError, RuntimeResult};
use sha2::{Digest as _, Sha256};

pub const WORKLOAD_PROFILE_ID: &str = "pc.identity.r1.workload-mtls";
pub const HUMAN_PROFILE_ID: &str = "pc.identity.r1.wallet-rpc-human";
pub const IDENTITY_SNAPSHOT_COMPONENT_ID: &str = "openpc.identity.snapshot";
pub const WORKLOAD_PROFILE_COMPONENT_ID: &str = "openpc.identity.runtime-profile";
pub const HUMAN_PROFILE_COMPONENT_ID: &str = "openpc.identity.human-runtime-profile";
pub fn r1_profile_digest(human: bool, signer: &str) -> [u8; 32] {
    let mask = if human {
        [1u64, 1, 1, 1, 0, 1, 1, 0, 0, 0, 0, 1]
    } else {
        [1u64, 1, 0, 1, 0, 1, 1, 0, 1, 0, 0, 1]
    };
    let value = Value::Map(vec![
        (
            Value::Integer(0.into()),
            Value::Text(
                if human {
                    HUMAN_PROFILE_ID
                } else {
                    WORKLOAD_PROFILE_ID
                }
                .into(),
            ),
        ),
        (Value::Integer(1.into()), Value::Integer(1.into())),
        (Value::Integer(2.into()), Value::Integer(2.into())),
        (
            Value::Integer(3.into()),
            Value::Array(mask.into_iter().map(|v| Value::Integer(v.into())).collect()),
        ),
        (Value::Integer(5.into()), Value::Integer(1.into())),
        (Value::Integer(6.into()), Value::Text(signer.into())),
    ]);
    crate::pc_cbor_1_semantic_digest(3010, 2, &value)
}
pub fn r1_profile_registry_digest(digests: &[[u8; 32]]) -> RuntimeResult<[u8; 32]> {
    if digests.is_empty() || digests.len() > 2 {
        return Err(RuntimeError::InvalidInput);
    }
    let mut sorted = digests.to_vec();
    sorted.sort();
    if sorted.len() == 1 {
        return Ok(sorted[0]);
    }
    if sorted[0] == sorted[1] {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(Sha256::digest(crate::pc_cbor_1(&Value::Array(vec![
        Value::Text("pc.identity.runtime-profile-registry.v1".into()),
        Value::Array(
            sorted
                .into_iter()
                .map(|v| Value::Bytes(v.to_vec()))
                .collect(),
        ),
    ])))
    .into())
}
