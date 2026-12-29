use super::*;
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy)]
pub struct DataRefreshLimits {
    pub maximum_message_bytes: usize,
    pub timeout_ms: u64,
}
impl DataRefreshLimits {
    pub(super) fn validate(self) -> RuntimeResult<()> {
        if self.maximum_message_bytes == 0
            || self.maximum_message_bytes > 64 * 1024 * 1024
            || self.timeout_ms == 0
            || self.timeout_ms > 30_000
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(())
    }
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ArtifactBytes {
    pub digest: Digest,
    pub bytes_base64: String,
}
#[derive(Deserialize, Serialize)]
#[serde(
    tag = "operation",
    rename_all = "SCREAMING_SNAKE_CASE",
    deny_unknown_fields
)]
pub(super) enum Request {
    Current,
    CurrentWithReadRestrictions,
    CurrentWithWriteGrantRestrictions,
    Prepare {
        signed_capsule_base64: String,
        artifacts: Vec<ArtifactBytes>,
    },
    RecoverCurrent {
        signed_capsule_base64: String,
        artifacts: Vec<ArtifactBytes>,
    },
    Activate {
        activation_token_base64: String,
        freshness_lease_base64: String,
        bootstrap_base64: String,
    },
}
#[derive(Deserialize, Serialize)]
#[serde(
    tag = "outcome",
    rename_all = "SCREAMING_SNAKE_CASE",
    deny_unknown_fields
)]
pub(super) enum Reply {
    Current { snapshot: ActiveDataSnapshot },
    Prepared { digest: Digest },
    Activated { receipt_base64: String },
    Rejected { code: String },
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActiveDataSnapshot {
    pub capsule: RuntimeCapsule,
    pub signed_capsule_base64: String,
    pub activation_receipt_base64: String,
    #[serde(default)]
    pub activation_token_base64: String,
    pub next_freshness_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage: Option<DataRefreshLineage>,
    /// Local committed-journal evidence. Socket callers cannot supply it.
    #[serde(skip)]
    pub(super) emergency_overlay: Option<(Vec<u8>, Vec<u8>)>,
    /// Local preflight only. The target rechecks actual contents under its journal lock.
    #[serde(skip)]
    pub previous_sizes: BTreeMap<Digest, u64>,
    pub(super) artifacts: Vec<ArtifactBytes>,
}
impl ActiveDataSnapshot {
    pub fn installed_emergency_overlay(&self) -> Option<(&[u8], &[u8])> {
        self.emergency_overlay
            .as_ref()
            .map(|(overlay, keys)| (overlay.as_slice(), keys.as_slice()))
    }
    pub fn artifacts(&self) -> RuntimeResult<BTreeMap<Digest, Vec<u8>>> {
        unpack(&self.artifacts)
    }
}
pub(super) fn pack(artifacts: &BTreeMap<Digest, Vec<u8>>) -> Vec<ArtifactBytes> {
    artifacts
        .iter()
        .map(|(digest, bytes)| ArtifactBytes {
            digest: digest.clone(),
            bytes_base64: Base64::encode_string(bytes),
        })
        .collect()
}
pub(super) fn unpack(artifacts: &[ArtifactBytes]) -> RuntimeResult<BTreeMap<Digest, Vec<u8>>> {
    let mut output = BTreeMap::new();
    for artifact in artifacts {
        let bytes = decode(&artifact.bytes_base64)?;
        if Digest::of(&bytes) != artifact.digest
            || output.insert(artifact.digest.clone(), bytes).is_some()
        {
            return Err(RuntimeError::InvalidDigest);
        }
    }
    Ok(output)
}
pub(super) fn decode(value: &str) -> RuntimeResult<Vec<u8>> {
    let bytes = Base64::decode_vec(value).map_err(|_| RuntimeError::InvalidInput)?;
    if Base64::encode_string(&bytes) != value {
        return Err(RuntimeError::CanonicalEncoding);
    }
    Ok(bytes)
}
