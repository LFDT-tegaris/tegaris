//! Installation verifies the signed discovery index and each original shard.
//! No request may replace entries, synthesize a Fact or renew signed expiries.
use super::*;
use base64ct::{Base64, Encoding};
use pc_facts_core::{
    FactObject, FactRecord, PTV_FACT_SCHEMA_ID,
    ptv_index::{PtvIndexScope, PtvTransactionIndex},
};
use pc_runtime_types::{ActorSubject, Digest};
use std::collections::BTreeMap;

/// Original admitted Fact and provenance serve as the producer's durable ACK.
/// This receipt asserts no current readiness or user disclosure permission.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvAdmissionReceipt {
    pub(crate) fact_cose_base64: String,
    pub(crate) provenance_cbor_base64: String,
}
pub struct VerifiedPtvAdmissionReceipt {
    candidate_id: String,
    source_candidate_digest: Digest,
    fact_digest: String,
    receipt_digest: Digest,
}
impl openpc_multi_rpc::journal::PtvAdmissionReceiptEvidence for VerifiedPtvAdmissionReceipt {
    fn source_candidate_digest(&self) -> &Digest {
        &self.source_candidate_digest
    }
    fn candidate_id(&self) -> &str {
        &self.candidate_id
    }
    fn fact_digest(&self) -> &str {
        &self.fact_digest
    }
    fn receipt_digest(&self) -> &Digest {
        &self.receipt_digest
    }
}
impl VerifiedPtvAdmissionReceipt {
    pub fn candidate_id(&self) -> &str {
        &self.candidate_id
    }
    pub fn source_candidate_digest(&self) -> &Digest {
        &self.source_candidate_digest
    }
    pub fn fact_digest(&self) -> &str {
        &self.fact_digest
    }
}

impl PurposeBoundFactSigner {
    /// Only the Fact Store publication owner calls this after original record
    /// and source verification under retained mutation custody.
    pub(crate) fn sign_ptv_index(&self, payload: &[u8]) -> Result<Vec<u8>, FactSigningError> {
        let claims = PtvTransactionIndex::from_cbor(payload)?;
        if claims.signer_key_id != self.record_key_id()? {
            return Err(FactSigningError::Verification);
        }
        self.sign_cose(&claims.purpose, payload)
    }
}

pub struct PtvShardArtifact<'a> {
    pub manifest_cose: &'a [u8],
    pub content_cbor: &'a [u8],
}

/// Accepted immutable local evidence, not a liveness or disclosure capability.
/// The installed projection owner must fence this digest/source/sequence and
/// intersect current caller and policy authority before releasing a response.
pub struct VerifiedPtvIndex {
    claims: PtvTransactionIndex,
    signed_digest: Digest,
    semantic_digest: Digest,
    original_cose: Vec<u8>,
    records: BTreeMap<String, FactRecord>,
    references: Vec<pc_facts_core::ptv_index::PtvIndexEntry>,
}
/// An index miss says only that this publication has no entry. It cannot
/// classify a chain transaction as ordinary or prove complete history.
pub enum CurrentPtvLookup<'a> {
    Found(&'a FactRecord),
    AbsentFromIndex,
    Unavailable,
}

impl VerifiedPtvIndex {
    pub fn schema_id(&self) -> u32 {
        self.claims.schema_id
    }
    pub fn matches_profile(&self, profile: &pc_policy_core::ptv::PtvFactAdmissionProfile) -> bool {
        match &self.claims.coverage {
            None => profile.version == 1,
            Some(c) => {
                profile.version == 2
                    && profile.maximum_staleness_ms == self.claims.max_age_ms
                    && profile.to_cbor().is_ok_and(|bytes| {
                        c.profile_digest == format!("sha256:{}", Digest::of(bytes).as_str())
                    })
            }
        }
    }
    pub fn covered(&self) -> bool {
        self.claims.coverage.is_some()
    }
    pub fn scope(&self) -> &PtvIndexScope {
        &self.claims.scope
    }
    pub fn digest(&self) -> &Digest {
        &self.signed_digest
    }
    pub fn semantic_digest(&self) -> &Digest {
        &self.semantic_digest
    }
    pub fn references(&self) -> &[pc_facts_core::ptv_index::PtvIndexEntry] {
        &self.references
    }
    pub fn sequence(&self) -> u64 {
        self.claims.sequence
    }
    pub fn source_digest(&self) -> &str {
        &self.claims.source_digest
    }
    pub fn original_cose(&self) -> &[u8] {
        &self.original_cose
    }
    pub fn expires_at_ms(&self) -> u64 {
        self.claims.expires_at_ms
    }
    pub fn is_current(&self, now_ms: u64) -> bool {
        self.claims.not_before_ms <= now_ms && now_ms < self.claims.expires_at_ms
    }
    pub fn entry_count(&self) -> usize {
        self.records.len()
    }
    pub fn lookup_current(&self, transaction_hash: &str, now_ms: u64) -> CurrentPtvLookup<'_> {
        if !self.is_current(now_ms) {
            return CurrentPtvLookup::Unavailable;
        }
        let Some(record) = self.records.get(transaction_hash) else {
            return CurrentPtvLookup::AbsentFromIndex;
        };
        let (Ok((start, end)), Ok(now)) = (record.temporal_millis(), i64::try_from(now_ms)) else {
            return CurrentPtvLookup::Unavailable;
        };
        if now < start || (!self.covered() && now >= end) {
            return CurrentPtvLookup::Unavailable;
        }
        CurrentPtvLookup::Found(record)
    }

    pub fn lookup(&self, transaction_hash: &str, now_ms: u64) -> Option<&FactRecord> {
        match self.lookup_current(transaction_hash, now_ms) {
            CurrentPtvLookup::Found(record) => Some(record),
            CurrentPtvLookup::AbsentFromIndex | CurrentPtvLookup::Unavailable => None,
        }
    }
    /// Checks only this original Fact's viewer set. Current identity, RPC
    /// assignment, visibility policy and projection lease remain separate.
    pub fn contains_viewer(&self, hash: &str, subject: &ActorSubject, now_ms: u64) -> bool {
        subject.validate().is_ok()
            && self.lookup(hash, now_ms).is_some_and(|record| {
                matches!(&record.value, FactObject::TransactionViewers { viewers, .. }
                if viewers.binary_search(subject).is_ok())
            })
    }
}
impl FactSignatureVerifier {
    pub fn verify_ptv_admission_receipt(
        &self,
        receipt: &PtvAdmissionReceipt,
        source: &openpc_multi_rpc::journal::VerifiedPtvJournalCandidate,
    ) -> Result<VerifiedPtvAdmissionReceipt, FactSigningError> {
        if receipt.fact_cose_base64.len() > 1_398_104
            || receipt.provenance_cbor_base64.len() > 174_764
        {
            return Err(FactSigningError::Verification);
        }
        let cose = Base64::decode_vec(&receipt.fact_cose_base64)
            .map_err(|_| FactSigningError::InvalidCose)?;
        let provenance = Base64::decode_vec(&receipt.provenance_cbor_base64)
            .map_err(|_| FactSigningError::InvalidCose)?;
        if Base64::encode_string(&cose) != receipt.fact_cose_base64
            || Base64::encode_string(&provenance) != receipt.provenance_cbor_base64
        {
            return Err(FactSigningError::InvalidCose);
        }
        let claims = self.verified_stored_claims(PTV_FACT_SCHEMA_ID, &cose)?;
        let record = FactRecord::from_cbor(&encode_pc_cbor(claims)?)?;
        validate_pc_cbor(&provenance)?;
        let provenance_value: serde_json::Value = ciborium::from_reader(provenance.as_slice())
            .map_err(|_| FactSigningError::Verification)?;
        let projection = source.projection();
        let ptv = projection
            .admission
            .ptv
            .as_ref()
            .ok_or(FactSigningError::Verification)?;
        let source_digest = Digest::of(source.original_cose());
        let mined = projection
            .mined_anchor
            .as_ref()
            .ok_or(FactSigningError::Verification)?;
        let chain = projection
            .admission
            .chain
            .as_ref()
            .ok_or(FactSigningError::Verification)?;
        let expected = FactObject::TransactionViewers {
            sender: ptv.sender.clone(),
            viewers: ptv.normalized_viewers.clone(),
            normalized_viewer_digest: format!("sha256:{}", ptv.normalized_viewer_digest.as_str()),
            admission_digest: format!("sha256:{}", projection.intent.admission_digest.as_str()),
        };
        if record.value != expected
            || record.provenance_digest != shard::digest_text(&sha256(&provenance))
            || provenance_value["originalCandidateCoseDigest"].as_str()
                != Some(source_digest.as_str())
            || record.identity.participant_id
                != format!(
                    "urn:openpc:participant:{}",
                    projection.intent.participant_id
                )
            || record.identity.privacy_domain_id
                != Some(format!(
                    "urn:openpc:privacy-domain:{}",
                    projection.intent.privacy_domain_id
                ))
            || record.identity.chain_anchor.chain_id != projection.transaction.chain_id.to_string()
            || record.identity.chain_anchor.genesis_hash
                != format!("0x{}", chain.genesis_digest.as_str())
            || record.identity.chain_anchor.network_id != chain.network_id
            || record.identity.chain_anchor.block_height != mined.block_number
            || record.identity.chain_anchor.block_hash != format!("0x{}", mined.block_hash.as_str())
            || record.identity.chain_anchor.transaction_index != Some(mined.transaction_index)
            || record.identity.chain_anchor.log_index.is_some()
            || record.completeness_scope.partition_id
                != format!("urn:openpc:candidate-partition:{}", source.candidate_id())
            || record.completeness_scope.checkpoint_digest
                != format!("sha256:{}", source_digest.as_str())
            || !matches!(&record.identity.typed_subject,pc_facts_core::FactSubject::TransactionVisibility {
                transaction_hash,runtime_binding_id,..
            } if *runtime_binding_id==projection.intent.runtime_binding_id
                && *transaction_hash==format!("0x{}",projection.transaction.transaction_hash.iter().map(|v|format!("{v:02x}")).collect::<String>()))
        {
            return Err(FactSigningError::Verification);
        }
        Ok(VerifiedPtvAdmissionReceipt {
            candidate_id: source.candidate_id().into(),
            source_candidate_digest: source_digest,
            fact_digest: record.identity.local_fact_digest,
            receipt_digest: Digest::of(pc_policy_core::pc_cbor_1(&(
                "openpc:ptv-admission-receipt-custody:v1",
                &cose,
                &provenance,
            ))),
        })
    }
    pub(crate) fn verify_index_signature(
        &self,
        original_cose: &[u8],
    ) -> Result<PtvTransactionIndex, FactSigningError> {
        validate_pc_cbor(original_cose)?;
        let Value::Array(fields) = decode_value(original_cose)? else {
            return Err(FactSigningError::InvalidCose);
        };
        let Some(Value::Bytes(payload)) = fields.get(2) else {
            return Err(FactSigningError::InvalidCose);
        };
        let claims = PtvTransactionIndex::from_cbor(payload)?;
        self.verify_cose(&claims.purpose, payload, original_cose)?;
        if claims.signer_key_id != record_key_id(&self.key_id)? {
            return Err(FactSigningError::Verification);
        }
        Ok(claims)
    }
    pub fn verify_ptv_index(
        &self,
        original_cose: &[u8],
        expected_scope: &PtvIndexScope,
        shards: &[PtvShardArtifact<'_>],
        pages: &BTreeMap<Digest, Vec<u8>>,
        now_ms: u64,
    ) -> Result<VerifiedPtvIndex, FactSigningError> {
        if original_cose.len() > 1_049_600
            || shards.len() > pc_facts_core::ptv_index::MAX_COVERED_ENTRIES
        {
            return Err(FactSigningError::Verification);
        }
        let claims = self.verify_index_signature(original_cose)?;
        if &claims.scope != expected_scope
            || claims.signer_key_id != record_key_id(&self.key_id)?
            || now_ms < claims.not_before_ms
            || now_ms >= claims.expires_at_ms
        {
            return Err(FactSigningError::Verification);
        }
        let mut records = BTreeMap::new();
        let references = claims.page_entries(|d| {
            pages
                .get(&Digest::parse(d.strip_prefix("sha256:")?).ok()?)
                .cloned()
        })?;
        let entries: BTreeMap<_, _> = references
            .iter()
            .map(|entry| (entry.fact_digest.as_str(), entry))
            .collect();
        if entries.len() != references.len() {
            return Err(FactSigningError::Verification);
        }
        let mut manifests = std::collections::BTreeSet::new();
        for artifact in shards {
            let manifest_digest = shard::digest_text(&sha256(artifact.manifest_cose));
            if !manifests.insert(manifest_digest.clone()) {
                return Err(FactSigningError::Verification);
            }
            let shard = self.verify_shard_cose(artifact.manifest_cose)?;
            let local = self.verify_local_facts(&shard, artifact.content_cbor)?;
            for record in local.records() {
                let (record_start, record_end) = record.temporal_millis()?;
                if i64::try_from(claims.not_before_ms)
                    .ok()
                    .is_none_or(|start| start < record_start)
                    || claims.coverage.is_none()
                        && i64::try_from(claims.expires_at_ms)
                            .ok()
                            .is_none_or(|end| end > record_end)
                {
                    return Err(FactSigningError::Verification);
                }
                if record.identity.fact_schema_id != PTV_FACT_SCHEMA_ID {
                    return Err(FactSigningError::Verification);
                }
                let entry = entries
                    .get(record.identity.local_fact_digest.as_str())
                    .ok_or(FactSigningError::Verification)?;
                if !entry.matches(&claims.scope, record)
                    || entry.shard_manifest_digest != manifest_digest
                    || entry.shard_content_digest != shard::digest_text(shard.shard_digest())
                    || records
                        .insert(entry.transaction_hash.clone(), record.clone())
                        .is_some()
                {
                    return Err(FactSigningError::Verification);
                }
            }
        }
        if let Some(proof) = &claims.coverage {
            for record in records.values() {
                let block = &record.identity.chain_anchor;
                if block.block_height > proof.anchor_height
                    || (block.block_height == proof.anchor_height
                        && block.block_hash != proof.anchor_hash)
                {
                    return Err(FactSigningError::Verification);
                }
            }
        }
        if records.len() != references.len() {
            return Err(FactSigningError::Verification);
        }
        Ok(VerifiedPtvIndex {
            semantic_digest: claims.semantic_digest()?,
            claims,
            signed_digest: Digest::of(original_cose),
            original_cose: original_cose.to_vec(),
            records,
            references,
        })
    }
}
