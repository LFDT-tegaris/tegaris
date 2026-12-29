//! Existing immutable artifact maps carry the index and original shards. No
//! combined mega-payload, new journal or caller-selected verification key.
use crate::{FactSignatureVerifier, FactSigningError, PtvShardArtifact, VerifiedPtvIndex};
use pc_facts_core::{
    ptv_index::{PtvIndexScope, PtvTransactionIndex},
    validate_pc_cbor,
};
use pc_runtime_types::Digest;
use std::collections::{BTreeMap, BTreeSet};
pub const PTV_INDEX_COMPONENT_ID: &str = "openpc.fact.ptv-transaction-index";
pub const PTV_INDEX_COMPONENT_TYPE: &str = "ptv-transaction-index";

pub struct PtvIndexPublication {
    verified: VerifiedPtvIndex,
    artifacts: BTreeMap<Digest, Vec<u8>>,
    closure: BTreeSet<Digest>,
}
impl PtvIndexPublication {
    pub fn index(&self) -> &VerifiedPtvIndex {
        &self.verified
    }
    pub fn artifacts(&self) -> &BTreeMap<Digest, Vec<u8>> {
        &self.artifacts
    }
    pub fn closure(&self) -> &BTreeSet<Digest> {
        &self.closure
    }
}
impl FactSignatureVerifier {
    /// Immutable archive/capsule replay verification. This grants no current
    /// use; runtime lookup and the live Fact lease enforce the actual clock.
    pub fn verify_ptv_publication_history(
        &self,
        original_cose: &[u8],
        scope: &PtvIndexScope,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
    ) -> Result<PtvIndexPublication, FactSigningError> {
        if original_cose.len() > 1_049_600 {
            return Err(FactSigningError::Verification);
        }
        validate_pc_cbor(original_cose)?;
        let value: ciborium::Value =
            ciborium::from_reader(original_cose).map_err(|_| FactSigningError::InvalidCose)?;
        let payload = value
            .as_array()
            .and_then(|fields| fields.get(2))
            .and_then(ciborium::Value::as_bytes)
            .ok_or(FactSigningError::InvalidCose)?;
        let claims = PtvTransactionIndex::from_cbor(payload)?;
        self.verify_ptv_publication(original_cose, scope, artifacts, claims.not_before_ms)
    }
    pub fn verify_ptv_publication(
        &self,
        original_cose: &[u8],
        scope: &PtvIndexScope,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
        now_ms: u64,
    ) -> Result<PtvIndexPublication, FactSigningError> {
        // Untrusted claims select only content-addressed artifacts. Full Fact
        // owner signature, scope, contents and completeness verification below
        // must succeed before any accepted local value is constructed.
        if original_cose.len() > 1_049_600 {
            return Err(FactSigningError::Verification);
        }
        validate_pc_cbor(original_cose)?;
        let value: ciborium::Value =
            ciborium::from_reader(original_cose).map_err(|_| FactSigningError::InvalidCose)?;
        let Some(payload) = value
            .as_array()
            .and_then(|fields| fields.get(2))
            .and_then(ciborium::Value::as_bytes)
        else {
            return Err(FactSigningError::InvalidCose);
        };
        let claims = PtvTransactionIndex::from_cbor(payload)?;
        let mut selected = BTreeMap::new();
        let mut closure = BTreeSet::from([Digest::of(original_cose)]);
        let entries = claims.page_entries(|d| {
            let id = parse_digest(d).ok()?;
            closure.insert(id.clone());
            artifacts.get(&id).cloned()
        })?;
        for entry in &entries {
            let manifest = parse_digest(&entry.shard_manifest_digest)?;
            let content = parse_digest(&entry.shard_content_digest)?;
            selected.insert(manifest.clone(), content.clone());
            closure.insert(manifest);
            closure.insert(content);
        }
        let mut references = Vec::new();
        for (manifest, content) in selected {
            let manifest_bytes = artifacts
                .get(&manifest)
                .ok_or(FactSigningError::Verification)?;
            let content_bytes = artifacts
                .get(&content)
                .ok_or(FactSigningError::Verification)?;
            if Digest::of(manifest_bytes) != manifest || Digest::of(content_bytes) != content {
                return Err(FactSigningError::Verification);
            }
            references.push(PtvShardArtifact {
                manifest_cose: manifest_bytes,
                content_cbor: content_bytes,
            });
        }
        let verified =
            self.verify_ptv_index(original_cose, scope, &references, artifacts, now_ms)?;
        let mut retained = BTreeMap::new();
        for digest in &closure {
            let bytes = if *digest == Digest::of(original_cose) {
                original_cose.to_vec()
            } else {
                artifacts
                    .get(digest)
                    .ok_or(FactSigningError::Verification)?
                    .clone()
            };
            retained.insert(digest.clone(), bytes);
        }
        Ok(PtvIndexPublication {
            verified,
            artifacts: retained,
            closure,
        })
    }
}
fn parse_digest(value: &str) -> Result<Digest, FactSigningError> {
    Digest::parse(
        value
            .strip_prefix("sha256:")
            .ok_or(FactSigningError::Verification)?,
    )
    .map_err(|_| FactSigningError::Verification)
}
