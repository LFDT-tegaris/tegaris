//! Canonical workload context bindings shared by Identity snapshot consumers.
//! These digests identify context; they do not authenticate or authorize it.
use ciborium::value::Value;
use pc_runtime_types::{RuntimeError, RuntimeResult};
use sha2::{Digest as _, Sha256};

#[derive(Clone)]
pub struct RuntimeIdentityContext {
    pub participant_id: String,
    pub privacy_domain_id: String,
    pub target_runtime_id: String,
}

pub fn tuple_digest(values: Vec<Value>) -> [u8; 32] {
    Sha256::digest(crate::pc_cbor_1(&Value::Array(values))).into()
}

pub fn workload_actor_key_digest(participant: &str, principal: &str) -> RuntimeResult<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"pc.identity.actor-key.v2\0");
    for value in [participant, principal] {
        let length = u32::try_from(value.len()).map_err(|_| RuntimeError::InvalidInput)?;
        hash.update(length.to_be_bytes());
        hash.update(value.as_bytes());
    }
    Ok(hash.finalize().into())
}

impl RuntimeIdentityContext {
    pub fn participant_context_digest(&self) -> [u8; 32] {
        tuple_digest(vec![
            Value::Text(self.participant_id.clone()),
            Value::Text(self.privacy_domain_id.clone()),
        ])
    }
    pub fn target_scope_digest(&self) -> [u8; 32] {
        tuple_digest(vec![
            Value::Text(self.participant_id.clone()),
            Value::Text(self.privacy_domain_id.clone()),
            Value::Text(self.target_runtime_id.clone()),
        ])
    }
}
