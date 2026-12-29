//! Authenticated delivery of existing durable journal material. A verified
//! candidate is source provenance only; Fact Bridge observes and admits it.
use super::*;
use ciborium::value::Value;
use pc_policy_core::runtime_wire::{Profile, Signer, Verifier};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};

#[derive(Clone)]
pub struct PtvCandidatePin {
    pub participant_id: String,
    pub privacy_domain_id: String,
    pub runtime_target_id: String,
    pub agent_public_key: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Claims {
    schema_digest: Digest,
    participant_id: String,
    privacy_domain_id: String,
    runtime_target_id: String,
    projection_digest: Digest,
    projection_cbor: Value,
    not_before_ms: u64,
    expires_at_ms: u64,
}
/// Durable provenance has no executable freshness claim.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DurableClaims {
    schema_digest: Digest,
    participant_id: String,
    privacy_domain_id: String,
    runtime_target_id: String,
    projection_digest: Digest,
    projection_cbor: Value,
}
pub struct VerifiedPtvJournalCandidate {
    projection: PtvPreparedProjection,
    candidate_id: String,
    original_cose: Vec<u8>,
    first_use_valid_until_ms: Option<u64>,
    verified_at_ms: u64,
}
impl VerifiedPtvJournalCandidate {
    pub fn verify(cose: &[u8], pin: &PtvCandidatePin, now_ms: u64) -> RuntimeResult<Self> {
        let verifier = Verifier::from_public_key_bytes(&pin.agent_public_key)?;
        let (claims, first_use_valid_until_ms) =
            match verifier.verify(Profile::PtvJournalSource, cose, 1_048_576) {
                Ok(bytes) => {
                    let durable: DurableClaims = ciborium::from_reader(bytes.as_slice())
                        .map_err(|_| RuntimeError::InvalidAuthorization)?;
                    if pc_policy_core::pc_cbor_1(&durable) != bytes
                        || durable.schema_digest != durable_schema_digest()
                    {
                        return Err(RuntimeError::InvalidAuthorization);
                    }
                    (durable, None)
                }
                Err(_) => {
                    let bytes = verifier.verify(Profile::PtvAdmissionCandidate, cose, 1_048_576)?;
                    let legacy: Claims = ciborium::from_reader(bytes.as_slice())
                        .map_err(|_| RuntimeError::InvalidAuthorization)?;
                    if pc_policy_core::pc_cbor_1(&legacy) != bytes
                        || legacy.schema_digest != schema_digest()
                        || now_ms < legacy.not_before_ms
                        || now_ms >= legacy.expires_at_ms
                    {
                        return Err(RuntimeError::InvalidAuthorization);
                    }
                    let until = legacy.expires_at_ms;
                    (
                        DurableClaims {
                            schema_digest: legacy.schema_digest,
                            participant_id: legacy.participant_id,
                            privacy_domain_id: legacy.privacy_domain_id,
                            runtime_target_id: legacy.runtime_target_id,
                            projection_digest: legacy.projection_digest,
                            projection_cbor: legacy.projection_cbor,
                        },
                        Some(until),
                    )
                }
            };
        let Value::Bytes(projection_bytes) = &claims.projection_cbor else {
            return Err(RuntimeError::InvalidAuthorization);
        };
        if claims.participant_id != pin.participant_id
            || claims.privacy_domain_id != pin.privacy_domain_id
            || claims.runtime_target_id != pin.runtime_target_id
            || Digest::of(projection_bytes) != claims.projection_digest
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let projection: PtvPreparedProjection = ciborium::from_reader(projection_bytes.as_slice())
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        if pc_policy_core::pc_cbor_1(&projection) != *projection_bytes {
            return Err(RuntimeError::CanonicalEncoding);
        }
        validate(&projection, pin, now_ms, first_use_valid_until_ms.is_some())?;
        let anchor = projection
            .mined_anchor
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if first_use_valid_until_ms.is_some_and(|until| until > anchor.valid_until_ms) {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let command = Uuid::try_parse(&projection.intent.command_id)
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
        if command.get_version_num() != 7 || command.get_variant() != uuid::Variant::RFC4122 {
            return Err(RuntimeError::InvalidAuthorization);
        }
        // Stable across transport retries, distinct for every committed source
        // observation. Retained canonical identity allocation remains Fact-owned.
        let mut id = crate::deployment::keccak(&pc_policy_core::pc_cbor_1(&(
            "openpc:ptv-journal-candidate-id:v1",
            &pin.participant_id,
            &pin.privacy_domain_id,
            &pin.runtime_target_id,
            &projection.intent.command_id,
            projection.sequence,
        )))
        .to_vec();
        id[..6].copy_from_slice(&command.as_bytes()[..6]);
        id[6] = (id[6] & 0x0f) | 0x70;
        id[8] = (id[8] & 0x3f) | 0x80;
        let candidate_id = Uuid::from_slice(&id[..16])
            .map_err(|_| RuntimeError::InvalidAuthorization)?
            .to_string();
        Ok(Self {
            projection,
            candidate_id,
            original_cose: cose.to_vec(),
            first_use_valid_until_ms,
            verified_at_ms: now_ms,
        })
    }
    /// Equality of immutable submission custody and canonical inclusion, allowing
    /// a later physical observation frame without changing the business intent.
    pub fn same_submission_and_inclusion(&self, other: &Self) -> bool {
        let a = &self.projection;
        let b = &other.projection;
        a.intent == b.intent
            && a.admission == b.admission
            && a.transaction == b.transaction
            && matches!((&a.mined_anchor, &b.mined_anchor), (Some(x), Some(y))
                if x.block_number == y.block_number && x.block_hash == y.block_hash
                && x.transaction_index == y.transaction_index && x.execution == y.execution)
    }
    pub fn projection(&self) -> &PtvPreparedProjection {
        &self.projection
    }
    pub fn candidate_id(&self) -> &str {
        &self.candidate_id
    }
    pub fn original_cose(&self) -> &[u8] {
        &self.original_cose
    }
    pub fn first_use_valid_until_ms(&self) -> Option<u64> {
        self.first_use_valid_until_ms
    }
    pub fn verified_at_ms(&self) -> u64 {
        self.verified_at_ms
    }
}
fn durable_schema_digest() -> Digest {
    Digest::of(include_bytes!(
        "../../../../schemas/canonical/ptv-journal-source-v1.json"
    ))
}
fn schema_digest() -> Digest {
    Digest::of(include_bytes!(
        "../../../../schemas/canonical/ptv-facts-v2.json"
    ))
}
fn validate(
    projection: &PtvPreparedProjection,
    pin: &PtvCandidatePin,
    now: u64,
    require_current_observation: bool,
) -> RuntimeResult<()> {
    let intent = &projection.intent;
    let admission = &projection.admission;
    let ptv = admission
        .ptv
        .as_ref()
        .ok_or(RuntimeError::InvalidAuthorization)?;
    ptv.validate_source(admission)
        .map_err(|_| RuntimeError::InvalidAuthorization)?;
    let anchor = projection
        .mined_anchor
        .as_ref()
        .ok_or(RuntimeError::InvalidAuthorization)?;
    if projection.sequence == 0
        || intent.version != 1
        || intent.participant_id != pin.participant_id
        || intent.privacy_domain_id != pin.privacy_domain_id
        || intent.target_runtime_id != pin.runtime_target_id
        || admission.owner.participant_id != pin.participant_id
        || admission.owner.privacy_domain_id != pin.privacy_domain_id
        || admission.target_runtime_id != pin.runtime_target_id
        || intent.runtime_binding_id != admission.runtime_binding_id
        || intent.admission_digest
            != admission
                .digest()
                .map_err(|_| RuntimeError::InvalidAuthorization)?
        || intent.viewer_admission_digest != ptv.digest()
        || intent.normalized_viewer_digest != ptv.normalized_viewer_digest
        || intent.external_request_digest != ptv.external_request_digest
        || intent.transaction_hash != ptv.transaction_hash
        || intent.transaction_hash != projection.transaction.transaction_hash
        || projection.sender_boundary.operation_id != intent.command_id
        || projection.sender_boundary.attempt_id != intent.attempt_id
        || !matches!(
            anchor.observation,
            crate::submission_status::ChainObservation::Included
                | crate::submission_status::ChainObservation::Safe
                | crate::submission_status::ChainObservation::Finalized
        )
        || anchor.execution == crate::submission_status::ExecutionOutcome::Unknown
        || now < anchor.observed_at_ms
        || anchor.observed_at_ms >= anchor.valid_until_ms
        || (require_current_observation && now >= anchor.valid_until_ms)
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(())
}
impl WriteJournal {
    pub fn signed_ptv_candidate_after(
        &self,
        after: u64,
        signer: &Signer,
        pin: &PtvCandidatePin,
        now_ms: u64,
    ) -> RuntimeResult<(u64, Option<Vec<u8>>)> {
        let (position, projection) = self.ptv_projection_after(after)?;
        let Some(projection) = projection else {
            return Ok((position, None));
        };
        // Mining creates a later physical journal frame, so scanning past an
        // unmined frame does not lose its future candidate or block other sends.
        // An actual emitted candidate requires a durable admission ACK before
        // advancing the producer cursor.
        let Some(_) = &projection.mined_anchor else {
            return Ok((position, None));
        };
        validate(&projection, pin, now_ms, false)?;
        let bytes = pc_policy_core::pc_cbor_1(&projection);
        let claims = DurableClaims {
            schema_digest: durable_schema_digest(),
            participant_id: pin.participant_id.clone(),
            privacy_domain_id: pin.privacy_domain_id.clone(),
            runtime_target_id: pin.runtime_target_id.clone(),
            projection_digest: Digest::of(&bytes),
            projection_cbor: Value::Bytes(bytes),
        };
        let cose = signer.sign(
            Profile::PtvJournalSource,
            &pc_policy_core::pc_cbor_1(&claims),
        )?;
        // A miswired deployment key cannot create a candidate for another pin.
        VerifiedPtvJournalCandidate::verify(&cose, pin, now_ms)?;
        Ok((position, Some(cose)))
    }
}
