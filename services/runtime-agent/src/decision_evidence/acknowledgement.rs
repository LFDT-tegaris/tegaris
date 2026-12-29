//! Off-path custody acknowledgement. It attests durable archive storage only;
//! it never authenticates a caller or grants a runtime action.
use super::EvidenceSpoolBinding;
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

pub const ACKNOWLEDGEMENT_DOMAIN: &[u8] = b"openpc.rpc-evidence-custody-ack.v1\0";
pub const MAXIMUM_ACKNOWLEDGEMENT_BYTES: usize = 32 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveCheckpoint {
    pub version: String,
    pub binding: EvidenceSpoolBinding,
    pub sink_id: String,
    pub through_sequence: String,
    pub source_digest: Digest,
    pub checkpoint_digest: Digest,
    pub receipt_digest: Digest,
    pub assurance: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedArchiveCheckpoint {
    pub key_id: String,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

pub struct VerifiedArchiveCheckpoint(ArchiveCheckpoint);
impl VerifiedArchiveCheckpoint {
    pub fn checkpoint(&self) -> &ArchiveCheckpoint {
        &self.0
    }
}

impl ArchiveCheckpoint {
    pub fn sequence(&self) -> RuntimeResult<u64> {
        let value = &self.through_sequence;
        if value.is_empty()
            || value.len() > 20
            || value.starts_with('0')
            || !value.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(RuntimeError::InvalidInput);
        }
        value.parse().map_err(|_| RuntimeError::InvalidInput)
    }
}

/// Trust comes from the host-provisioned exporter key and exact installed sink.
/// A request, arbitrary key file or copied archive object cannot supply it.
pub struct ArchiveAcknowledgementTrust {
    pub binding: EvidenceSpoolBinding,
    pub sink_id: String,
    pub key_id: String,
    pub public_key: [u8; 32],
}

impl ArchiveAcknowledgementTrust {
    pub fn verify(&self, bytes: &[u8]) -> RuntimeResult<VerifiedArchiveCheckpoint> {
        self.binding.validate()?;
        if bytes.len() > MAXIMUM_ACKNOWLEDGEMENT_BYTES
            || self.sink_id.is_empty()
            || self.sink_id.len() > 160
            || self.key_id.is_empty()
            || self.key_id.len() > 160
            || self.key_id != format!("sha256:{}", Digest::of(self.public_key).as_str())
        {
            return Err(RuntimeError::InvalidInput);
        }
        let signed: SignedArchiveCheckpoint =
            serde_json::from_slice(bytes).map_err(|_| RuntimeError::InvalidInput)?;
        if signed.key_id != self.key_id
            || signed.signature.len() != 64
            || signed.payload.is_empty()
            || signed.payload.len() > 4096
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let mut message = ACKNOWLEDGEMENT_DOMAIN.to_vec();
        message.extend_from_slice(&signed.payload);
        UnparsedPublicKey::new(&ED25519, self.public_key)
            .verify(&message, &signed.signature)
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        let checkpoint: ArchiveCheckpoint =
            serde_json::from_slice(&signed.payload).map_err(|_| RuntimeError::InvalidInput)?;
        if checkpoint.version != "OPENPC_RPC_ARCHIVE_CHECKPOINT_V1"
            || checkpoint.binding != self.binding
            || checkpoint.sink_id != self.sink_id
            || checkpoint.assurance != "LOCAL_FSYNC_READBACK"
        {
            return Err(RuntimeError::TargetIdentity);
        }
        checkpoint.sequence()?;
        Ok(VerifiedArchiveCheckpoint(checkpoint))
    }
}
