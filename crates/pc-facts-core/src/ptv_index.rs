//! Signed transaction discovery is separate from policy compilation. An empty
//! index is valid initialized state, but cannot supply a transaction or viewer.
use crate::{
    AdmissionError, FactRecord, FactSubject, PTV_FACT_SCHEMA_ID, PTV_SCHEMA_DIGEST_V2,
    PTV_TRANSACTION_INDEX_PURPOSE, PTV_TRANSACTION_INDEX_SCHEMA_ID, encode_pc_cbor, sha256,
    validate_pc_cbor,
};
use ciborium::value::Value;
use pc_runtime_types::ptv_fact_schema::{PTV_COVERED_INDEX_PURPOSE, PTV_COVERED_INDEX_SCHEMA_ID};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAXIMUM_PTV_INDEX_ENTRIES: usize = 4096;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvCoverage {
    pub profile_digest: String,
    pub evidence_digest: String,
    pub anchor_height: u64,
    pub anchor_hash: String,
    pub observed_at_ms: u64,
    pub pages: Vec<String>,
    pub entry_count: usize,
}

pub fn coverage_schema_digest() -> String {
    crate::identity::digest_text(&sha256(b"openpc:ptv-covered-index:v1:21308+coverage(profileDigest,evidenceDigest,anchorHeight,anchorHash,observedAtMs,pages,entryCount)"))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvIndexScope {
    pub participant_id: String,
    pub privacy_domain_id: String,
    pub runtime_target_id: String,
    pub chain_id: u64,
    pub genesis_hash: String,
}
impl PtvIndexScope {
    pub fn validate(&self) -> Result<(), AdmissionError> {
        if ![
            &self.participant_id,
            &self.privacy_domain_id,
            &self.runtime_target_id,
        ]
        .into_iter()
        .all(|value| uuid(value))
            || self.chain_id == 0
            || !hash(&self.genesis_hash)
        {
            return Err(AdmissionError::SemanticOrPrivacy);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvIndexEntry {
    pub transaction_hash: String,
    pub runtime_binding_id: String,
    pub fact_id: String,
    pub fact_digest: String,
    pub shard_manifest_digest: String,
    pub shard_content_digest: String,
    pub canonical_generation: u64,
}
impl PtvIndexEntry {
    pub fn matches(&self, scope: &PtvIndexScope, record: &FactRecord) -> bool {
        let identity = &record.identity;
        matches!(&identity.typed_subject, FactSubject::TransactionVisibility {
            transaction_hash, runtime_binding_id, ..
        } if *transaction_hash == self.transaction_hash && *runtime_binding_id == self.runtime_binding_id)
            && identity.fact_schema_id == PTV_FACT_SCHEMA_ID
            && identity.participant_id == format!("urn:openpc:participant:{}", scope.participant_id)
            && identity.privacy_domain_id
                == Some(format!(
                    "urn:openpc:privacy-domain:{}",
                    scope.privacy_domain_id
                ))
            && identity.fact_id == self.fact_id
            && identity.local_fact_digest == self.fact_digest
            && identity.canonical_generation == self.canonical_generation
            && identity.chain_anchor.chain_id == scope.chain_id.to_string()
            && identity.chain_anchor.genesis_hash == scope.genesis_hash
    }
    fn validate(&self) -> bool {
        hash(&self.transaction_hash)
            && uuid(&self.runtime_binding_id)
            && self
                .fact_id
                .strip_prefix("urn:openpc:fact:")
                .is_some_and(uuid)
            && [
                &self.fact_digest,
                &self.shard_manifest_digest,
                &self.shard_content_digest,
            ]
            .into_iter()
            .all(|value| digest(value))
            && self.canonical_generation > 0
    }
}

/// Plain claims until verified by the installed Fact signer and live source
/// owner. Public deserialization never creates an accepted runtime index.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvTransactionIndex {
    pub schema_id: u32,
    pub schema_version: String,
    pub schema_digest: String,
    pub purpose: String,
    pub scope: PtvIndexScope,
    pub publication_id: String,
    pub sequence: u64,
    pub predecessor_digest: Option<String>,
    pub source_digest: String,
    pub entries: Vec<PtvIndexEntry>,
    pub entries_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<PtvCoverage>,
    pub not_before_ms: u64,
    pub expires_at_ms: u64,
    pub max_age_ms: u64,
    pub signer_key_id: String,
}
impl PtvTransactionIndex {
    pub fn semantic_digest(&self) -> Result<pc_runtime_types::Digest, AdmissionError> {
        self.validate()?;
        let value = Value::serialized(self).map_err(|_| AdmissionError::SchemaOrEncoding)?;
        let digest = pc_policy_core::pc_cbor_1_semantic_digest(
            u64::from(self.schema_id),
            if self.coverage.is_some() {
                1
            } else {
                pc_runtime_types::ptv_fact_schema::PTV_SCHEMA_MAJOR
            },
            &value,
        );
        pc_runtime_types::Digest::parse(
            digest
                .iter()
                .map(|v| format!("{v:02x}"))
                .collect::<String>(),
        )
        .map_err(|_| AdmissionError::SchemaOrEncoding)
    }
    pub fn entries_digest(entries: &[PtvIndexEntry]) -> Result<String, AdmissionError> {
        let bytes = encode_pc_cbor(Value::Array(vec![
            Value::Text("openpc:ptv-index-entries:v1".into()),
            Value::serialized(entries).map_err(|_| AdmissionError::SchemaOrEncoding)?,
        ]))?;
        Ok(crate::identity::digest_text(&sha256(&bytes)))
    }
    pub fn validate(&self) -> Result<(), AdmissionError> {
        self.scope.validate()?;
        let valid_schema = match &self.coverage {
            Some(c) => {
                self.schema_id == PTV_COVERED_INDEX_SCHEMA_ID
                    && self.schema_version == "1.0.0"
                    && self.schema_digest == coverage_schema_digest()
                    && self.purpose == PTV_COVERED_INDEX_PURPOSE
                    && digest(&c.profile_digest)
                    && digest(&c.evidence_digest)
                    && hash(&c.anchor_hash)
                    && c.observed_at_ms > 0
                    && c.observed_at_ms <= self.not_before_ms
                    && self.expires_at_ms.saturating_sub(c.observed_at_ms) <= self.max_age_ms
                    && self.entries.is_empty()
                    && c.pages.len() <= PAGE_LIMIT
                    && c.pages.iter().all(|d| digest(d))
                    && c.entry_count <= c.pages.len() * PAGE_SIZE
                    && c.entry_count >= c.pages.len()
                    && self.entries_digest == Self::page_root(&c.pages)?
                    && (c.pages.is_empty() == (c.anchor_height == 0))
                    && (c.anchor_height != 0 || c.anchor_hash == self.scope.genesis_hash)
            }
            None => {
                self.schema_id == PTV_TRANSACTION_INDEX_SCHEMA_ID
                    && self.schema_version == crate::family::PTV_SCHEMA_VERSION
                    && self.schema_digest == crate::identity::digest_text(&PTV_SCHEMA_DIGEST_V2)
                    && self.purpose == PTV_TRANSACTION_INDEX_PURPOSE
            }
        };
        if !valid_schema
            || !uuid(&self.publication_id)
            || self.sequence == 0
            || (self.sequence == 1) != self.predecessor_digest.is_none()
            || self
                .predecessor_digest
                .as_ref()
                .is_some_and(|value| !digest(value))
            || !digest(&self.source_digest)
            || !digest(&self.signer_key_id)
            || self.entries.len() > MAXIMUM_PTV_INDEX_ENTRIES
            || self.entries.iter().any(|entry| !entry.validate())
            || self
                .entries
                .windows(2)
                .any(|pair| pair[0].transaction_hash >= pair[1].transaction_hash)
            || (self.coverage.is_none()
                && self.entries_digest != Self::entries_digest(&self.entries)?)
            || self.max_age_ms == 0
            || self.not_before_ms >= self.expires_at_ms
            || self.expires_at_ms - self.not_before_ms > self.max_age_ms
        {
            return Err(AdmissionError::SemanticOrPrivacy);
        }
        Ok(())
    }
    pub fn to_cbor(&self) -> Result<Vec<u8>, AdmissionError> {
        self.validate()?;
        let bytes =
            encode_pc_cbor(Value::serialized(self).map_err(|_| AdmissionError::SchemaOrEncoding)?)?;
        if bytes.len() > 1_048_576 {
            return Err(AdmissionError::SchemaOrEncoding);
        }
        Ok(bytes)
    }
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, AdmissionError> {
        if bytes.len() > 1_048_576 {
            return Err(AdmissionError::SchemaOrEncoding);
        }
        validate_pc_cbor(bytes)?;
        let value: Self =
            ciborium::from_reader(bytes).map_err(|_| AdmissionError::SchemaOrEncoding)?;
        value.validate()?;
        if value.to_cbor()? != bytes {
            return Err(AdmissionError::SchemaOrEncoding);
        }
        Ok(value)
    }
}

fn uuid(value: &str) -> bool {
    Uuid::try_parse(value).is_ok_and(|id| {
        id.get_version_num() == 7
            && id.get_variant() == uuid::Variant::RFC4122
            && id.to_string() == value
    })
}
fn hash(value: &str) -> bool {
    hex(value, "0x")
}
fn digest(value: &str) -> bool {
    hex(value, "sha256:")
}
fn hex(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|text| {
        text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Deterministic pages keep unrelated hash ranges stable on insertion.
/// Page bytes are opaque artifacts, bound by the signed ordered digest list.
pub const PAGE_SIZE: usize = 512;
pub const PAGE_LIMIT: usize = 8192;
pub const MAX_COVERED_ENTRIES: usize = PAGE_LIMIT * PAGE_SIZE;

pub fn index_pages(entries: &[PtvIndexEntry]) -> Result<Vec<(String, Vec<u8>)>, AdmissionError> {
    let mut pages = Vec::new();
    if entries.iter().any(|e| !e.validate())
        || entries
            .windows(2)
            .any(|w| w[0].transaction_hash >= w[1].transaction_hash)
    {
        return Err(AdmissionError::SemanticOrPrivacy);
    }
    for range in entries.chunk_by(|a, b| a.transaction_hash[..5] == b.transaction_hash[..5]) {
        for page in range.chunks(PAGE_SIZE) {
            let bytes = serde_json::to_vec(page).map_err(|_| AdmissionError::SchemaOrEncoding)?;
            if bytes.len() > 1_048_576 || pages.len() >= PAGE_LIMIT {
                return Err(AdmissionError::SchemaOrEncoding);
            }
            pages.push((crate::identity::digest_text(&sha256(&bytes)), bytes));
        }
    }
    Ok(pages)
}
impl PtvTransactionIndex {
    pub fn page_entries(
        &self,
        mut load: impl FnMut(&str) -> Option<Vec<u8>>,
    ) -> Result<Vec<PtvIndexEntry>, AdmissionError> {
        let Some(proof) = &self.coverage else {
            return Ok(self.entries.clone());
        };
        let mut entries = Vec::new();
        for digest in &proof.pages {
            let bytes = load(digest).ok_or(AdmissionError::SchemaOrEncoding)?;
            if bytes.len() > 1_048_576 || &crate::identity::digest_text(&sha256(&bytes)) != digest {
                return Err(AdmissionError::SchemaOrEncoding);
            }
            let page: Vec<PtvIndexEntry> =
                serde_json::from_slice(&bytes).map_err(|_| AdmissionError::SchemaOrEncoding)?;
            if page.is_empty() || page.len() > PAGE_SIZE || page.iter().any(|e| !e.validate()) {
                return Err(AdmissionError::SemanticOrPrivacy);
            }
            entries.extend(page);
        }
        if entries.len() != proof.entry_count
            || entries
                .windows(2)
                .any(|w| w[0].transaction_hash >= w[1].transaction_hash)
        {
            return Err(AdmissionError::SemanticOrPrivacy);
        }
        Ok(entries)
    }
    pub fn page_root(pages: &[String]) -> Result<String, AdmissionError> {
        let bytes = encode_pc_cbor(
            Value::serialized(pages).map_err(|_| AdmissionError::SchemaOrEncoding)?,
        )?;
        Ok(crate::identity::digest_text(&sha256(&bytes)))
    }
}
