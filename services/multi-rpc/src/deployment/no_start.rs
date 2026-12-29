//! Denial-only historical HANDOFF identity and native no-start proof.
//! Neither type is submission authority, a provider observation or a refund.
use super::{
    custody::{DeploymentHandoff, HANDOFF_PURPOSE},
    intent::PreparedDeploymentIntent,
    projection::ProjectionExpectation,
    rejection::ReservationRejection,
};
use crate::{signed_transaction::SignedTransaction, submission_operation::SubmissionOwner};
use pc_policy_core::deployment_policy::AdmittedDeploymentPolicy;
use pc_runtime_types::{
    Digest, PurposeSigner, PurposeVerifier, RuntimeError, RuntimeResult, SignedEnvelope,
    canonical_bytes,
};
use serde::{Deserialize, Serialize};

pub const PURPOSE: &str = "openpc:deployment-no-start-closure:v1";
pub const SCHEMA: &str = "PC-DEPLOYMENT-NO-START-CLOSURE-1";
pub const MAX_BYTES: usize = 16_384;

/// Only genuine Fleet-signed, independently reconstructed expired custody can
/// produce this value. It deliberately contains no serving capability.
#[derive(Clone, Debug)]
pub struct HistoricalHandoff {
    binding: ProjectionExpectation,
    handoff_digest: Digest,
    hard_deadline_ms: u64,
    peer_digest: Digest,
}

impl HistoricalHandoff {
    pub fn verify_expired(
        worker_public_key: &[u8],
        envelope_bytes: &[u8],
        prepared: &PreparedDeploymentIntent,
        publication: &AdmittedDeploymentPolicy,
        transaction: &SignedTransaction,
        now_ms: u64,
    ) -> RuntimeResult<Self> {
        if envelope_bytes.is_empty() || envelope_bytes.len() > MAX_BYTES {
            return Err(RuntimeError::BudgetExhausted);
        }
        let envelope: SignedEnvelope<DeploymentHandoff> =
            serde_json::from_slice(envelope_bytes).map_err(|_| RuntimeError::InvalidInput)?;
        // Fleet persists a sorted JSON value, while the native request decoder
        // restores the typed envelope. Both contain the same signed claims and
        // signature. Admit only those two canonical encodings, and derive one
        // typed identity without changing either retained original.
        let typed_bytes = canonical_bytes(&envelope)?;
        let stored_bytes = canonical_bytes(
            &serde_json::to_value(&envelope).map_err(|_| RuntimeError::InvalidInput)?,
        )?;
        if typed_bytes != envelope_bytes && stored_bytes != envelope_bytes {
            return Err(RuntimeError::CanonicalEncoding);
        }
        PurposeVerifier::from_sec1_bytes(HANDOFF_PURPOSE, worker_public_key)?.verify(&envelope)?;
        let claims = &envelope.claims;
        let context = prepared.context();
        // The indispensable initial scope is an original root HANDOFF. Chained
        // replacement recovery is separate; no predecessor is silently dropped.
        if claims.predecessor_command_id.is_some()
            || claims.handoff_at_ms < context.issued_at_ms
            || claims.handoff_at_ms >= claims.expires_at_ms
            || claims.expires_at_ms > context.expires_at_ms
            || now_ms < claims.expires_at_ms
            || [
                &claims.candidate_digest,
                &claims.authorization_evidence_digest,
                &claims.workload_peer_binding_digest,
                &claims.identity_vector_digest,
            ]
            .contains(&&Digest::of([]))
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let binding = prepared.historical_reservation_binding(
            publication,
            transaction,
            &claims.command_id,
            &claims.attempt_id,
        )?;
        if claims.reservation_binding_digest != Digest::of(canonical_bytes(&binding)?)
            || claims.publication_digest
                != Digest::of(canonical_bytes(
                    &serde_json::to_value(publication).map_err(|_| RuntimeError::InvalidInput)?,
                )?)
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(Self {
            binding: ReservationRejection::binding(
                prepared,
                transaction,
                &claims.command_id,
                &claims.attempt_id,
            )?,
            handoff_digest: Digest::of(typed_bytes),
            hard_deadline_ms: claims.expires_at_ms,
            peer_digest: claims.workload_peer_binding_digest.clone(),
        })
    }

    pub fn binding(&self) -> &ProjectionExpectation {
        &self.binding
    }

    pub fn verify_closure(
        &self,
        bytes: &[u8],
        agent_public_key: &[u8],
    ) -> RuntimeResult<NoStartClosure> {
        NoStartClosure::verify(
            bytes,
            agent_public_key,
            &self.binding,
            &self.handoff_digest,
            self.hard_deadline_ms,
        )
    }

    pub(crate) fn handoff_digest(&self) -> &Digest {
        &self.handoff_digest
    }

    pub(crate) fn hard_deadline_ms(&self) -> u64 {
        self.hard_deadline_ms
    }

    /// Current authenticated transport/Identity ownership is supplied by the
    /// native owner, never by a public JSON owner claim or an old certificate.
    pub fn verify_current_owner(
        &self,
        owner: &SubmissionOwner,
        peer_digest: &Digest,
        target: &str,
    ) -> RuntimeResult<()> {
        if owner != &self.binding.owner
            || peer_digest != &self.peer_digest
            || target != self.binding.target_runtime_id
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoStartClosure {
    schema: String,
    binding: ProjectionExpectation,
    handoff_digest: Digest,
    hard_deadline_ms: u64,
    observed_at_ms: u64,
    journal_sequence: u64,
    journal_predecessor_digest: Digest,
    reason: String,
}

impl NoStartClosure {
    /// Called only while the existing journal lock holds a verified never-
    /// STARTED history. The containing durable frame publishes these same bytes.
    pub(crate) fn sign(
        original: &HistoricalHandoff,
        sequence: u64,
        predecessor: Digest,
        now_ms: u64,
        signer: &PurposeSigner,
    ) -> RuntimeResult<Vec<u8>> {
        if now_ms < original.hard_deadline_ms || sequence == 0 {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let envelope = signer.sign(Self {
            schema: SCHEMA.into(),
            binding: original.binding.clone(),
            handoff_digest: original.handoff_digest.clone(),
            hard_deadline_ms: original.hard_deadline_ms,
            observed_at_ms: now_ms,
            journal_sequence: sequence,
            journal_predecessor_digest: predecessor,
            reason: "EXPIRED_HANDOFF_NOT_STARTED".into(),
        })?;
        if envelope.purpose != PURPOSE {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let bytes = canonical_bytes(&envelope)?;
        if bytes.len() > MAX_BYTES {
            return Err(RuntimeError::BudgetExhausted);
        }
        Ok(bytes)
    }

    pub fn verify(
        bytes: &[u8],
        agent_public_key: &[u8],
        expected: &ProjectionExpectation,
        original_handoff_digest: &Digest,
        original_hard_deadline_ms: u64,
    ) -> RuntimeResult<Self> {
        let claims = Self::read_signed(bytes, agent_public_key)?;
        if &claims.binding != expected
            || &claims.handoff_digest != original_handoff_digest
            || claims.hard_deadline_ms != original_hard_deadline_ms
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(claims)
    }

    /// Signature authentication only; consumers must additionally reconstruct
    /// the original binding before changing any Control reservation/result.
    pub fn read_signed(bytes: &[u8], agent_public_key: &[u8]) -> RuntimeResult<Self> {
        let envelope = Self::parse(bytes)?;
        PurposeVerifier::from_sec1_bytes(PURPOSE, agent_public_key)?.verify(&envelope)?;
        Ok(envelope.claims)
    }

    pub(crate) fn parse(bytes: &[u8]) -> RuntimeResult<SignedEnvelope<Self>> {
        if bytes.is_empty() || bytes.len() > MAX_BYTES {
            return Err(RuntimeError::BudgetExhausted);
        }
        let envelope: SignedEnvelope<Self> =
            serde_json::from_slice(bytes).map_err(|_| RuntimeError::InvalidInput)?;
        let claims = &envelope.claims;
        if canonical_bytes(&envelope)? != bytes
            || envelope.purpose != PURPOSE
            || claims.schema != SCHEMA
            || claims.reason != "EXPIRED_HANDOFF_NOT_STARTED"
            || claims.observed_at_ms < claims.hard_deadline_ms
            || claims.journal_sequence == 0
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(envelope)
    }

    pub fn binding(&self) -> &ProjectionExpectation {
        &self.binding
    }
    pub fn journal_sequence(&self) -> u64 {
        self.journal_sequence
    }
    pub fn journal_predecessor_digest(&self) -> &Digest {
        &self.journal_predecessor_digest
    }
    pub fn observed_at_ms(&self) -> u64 {
        self.observed_at_ms
    }
    pub fn observed_at(&self) -> RuntimeResult<String> {
        time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(self.observed_at_ms) * 1_000_000)
            .map_err(|_| RuntimeError::InvalidInput)?
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|_| RuntimeError::InvalidInput)
    }
}

#[cfg(test)]
pub(crate) fn test_original() -> (HistoricalHandoff, PurposeSigner) {
    test_original_encoding(false)
}

#[cfg(test)]
fn test_original_encoding(sorted: bool) -> (HistoricalHandoff, PurposeSigner) {
    let (publication, transaction, context) = super::tests::intent_tests::fixture();
    let prepared = PreparedDeploymentIntent::prepare(
        &publication,
        transaction.unsigned().clone(),
        context,
        1000,
    )
    .unwrap();
    let worker = PurposeSigner::from_secret_bytes(HANDOFF_PURPOSE, [7; 32]).unwrap();
    let command = "018f0000-0000-7000-8000-000000000801";
    let attempt = "018f0000-0000-7000-8000-000000000802";
    let binding = prepared
        .reservation_binding(&publication, &transaction, command, attempt, 1100)
        .unwrap();
    let envelope = worker
        .sign(DeploymentHandoff {
            predecessor_command_id: None,
            command_id: command.into(),
            attempt_id: attempt.into(),
            reservation_binding_digest: Digest::of(canonical_bytes(&binding).unwrap()),
            publication_digest: Digest::of(
                canonical_bytes(&serde_json::to_value(&publication).unwrap()).unwrap(),
            ),
            candidate_digest: Digest::of("candidate"),
            authorization_evidence_digest: Digest::of("authorization"),
            workload_peer_binding_digest: Digest::of("peer"),
            identity_vector_digest: Digest::of("identity"),
            handoff_at_ms: 1100,
            expires_at_ms: 1800,
        })
        .unwrap();
    let bytes = if sorted {
        canonical_bytes(&serde_json::to_value(&envelope).unwrap()).unwrap()
    } else {
        canonical_bytes(&envelope).unwrap()
    };
    let verify = |bytes: &[u8]| {
        HistoricalHandoff::verify_expired(
            &worker.verifier().sec1_bytes(),
            bytes,
            &prepared,
            &publication,
            &transaction,
            2000,
        )
    };
    let original = verify(&bytes).unwrap();
    let mut whitespace = bytes.clone();
    whitespace.push(b'\n');
    assert!(verify(&whitespace).is_err());
    let mut changed = serde_json::to_value(&envelope).unwrap();
    changed["claims"]["candidate_digest"] = serde_json::json!(Digest::of("foreign"));
    assert!(verify(&canonical_bytes(&changed).unwrap()).is_err());
    (
        original,
        PurposeSigner::from_secret_bytes(PURPOSE, [8; 32]).unwrap(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_start_canonical_handoff_encodings_share_one_signed_identity() {
        let (typed, signer) = test_original_encoding(false);
        let (stored, _) = test_original_encoding(true);
        assert_eq!(typed.binding(), stored.binding());
        assert_eq!(typed.handoff_digest(), stored.handoff_digest());
        let bytes = NoStartClosure::sign(&typed, 1, Digest::of("head"), 2000, &signer).unwrap();
        assert!(
            stored
                .verify_closure(&bytes, &signer.verifier().sec1_bytes())
                .is_ok()
        );
    }

    #[test]
    fn no_start_proof_is_purpose_owner_and_original_bound() {
        let (original, signer) = test_original();
        assert!(
            original
                .verify_current_owner(
                    &original.binding().owner,
                    &Digest::of("peer"),
                    &original.binding().target_runtime_id
                )
                .is_ok()
        );
        let mut foreign = original.binding().owner.clone();
        foreign.actor_principal_id = "foreign".into();
        assert!(
            original
                .verify_current_owner(
                    &foreign,
                    &Digest::of("peer"),
                    &original.binding().target_runtime_id
                )
                .is_err()
        );
        assert!(
            original
                .verify_current_owner(
                    &original.binding().owner,
                    &Digest::of("other peer"),
                    &original.binding().target_runtime_id
                )
                .is_err()
        );
        assert!(NoStartClosure::sign(&original, 1, Digest::of("head"), 1799, &signer).is_err());
        let bytes = NoStartClosure::sign(&original, 2, Digest::of("head"), 2000, &signer).unwrap();
        let claims = NoStartClosure::verify(
            &bytes,
            &signer.verifier().sec1_bytes(),
            original.binding(),
            original.handoff_digest(),
            original.hard_deadline_ms(),
        )
        .unwrap();
        assert_eq!(claims.journal_sequence(), 2);
        assert_eq!(claims.observed_at_ms(), 2000);
        let wrong = PurposeSigner::from_secret_bytes(PURPOSE, [9; 32]).unwrap();
        assert!(
            NoStartClosure::verify(
                &bytes,
                &wrong.verifier().sec1_bytes(),
                original.binding(),
                original.handoff_digest(),
                original.hard_deadline_ms()
            )
            .is_err()
        );
        let mut different = original.binding().clone();
        different.transaction_hash = "0x".to_owned() + &"ab".repeat(32);
        assert!(
            NoStartClosure::verify(
                &bytes,
                &signer.verifier().sec1_bytes(),
                &different,
                original.handoff_digest(),
                original.hard_deadline_ms()
            )
            .is_err()
        );
        let wrong_purpose = PurposeSigner::from_secret_bytes(HANDOFF_PURPOSE, [8; 32]).unwrap();
        assert!(
            NoStartClosure::sign(&original, 3, Digest::of("head"), 2000, &wrong_purpose).is_err()
        );
    }
}
