//! Sanitized transaction viewers and publication intent retained in the existing
//! submission journal. PREPARED tracking is not a mined fact or read permission.
use crate::{
    error::JournalError, journal::GovernedCommand, signed_transaction::SignedTransaction,
    submission_operation::SubmissionAdmission,
};
use pc_runtime_types::{ActorSubject, Digest};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvViewerSource {
    pub subject: ActorSubject,
    pub principal_id: String,
    pub identity_vector_digest: Digest,
    pub authority_source_digest: Digest,
    pub wallet_binding_ids: Vec<String>,
}

/// Current source metadata resolved by the runtime's eligibility/envelope owner.
/// This internal record is never deserialized from privateFor or RPC headers.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvAdmission {
    pub contract_source: pc_policy_core::ptv::PtvContractSource,
    pub recipient_policy: pc_policy_core::ptv::PtvRecipientPolicy,
    pub version: u8,
    pub sender: ActorSubject,
    pub additional_viewers: Vec<ActorSubject>,
    pub contract_source_digest: Digest,
    pub recipient_policy_digest: Digest,
    pub runtime_binding_revision: u64,
    pub contract_method_policy_id: String,
    pub contract_method_policy_revision: u64,
    pub normalized_viewers: Vec<ActorSubject>,
    pub viewer_sources: Vec<PtvViewerSource>,
    pub normalized_viewer_digest: Digest,
    pub external_request_digest: Digest,
    pub runtime_request_digest: Digest,
    pub transaction_hash: [u8; 32],
}

fn uuid(value: &str) -> bool {
    uuid::Uuid::try_parse(value).is_ok_and(|id| {
        id.get_version_num() == 7
            && id.get_variant() == uuid::Variant::RFC4122
            && id.to_string() == value
    })
}
fn digest(value: &Digest) -> bool {
    value.as_str().len() == 64
        && value
            .as_str()
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && value.as_str() != "0".repeat(64)
}
pub use pc_policy_core::ptv::ptv_viewer_digest;
impl PtvAdmission {
    pub fn digest(&self) -> Digest {
        Digest::of(pc_policy_core::pc_cbor_1(self))
    }

    pub(crate) fn validate(
        &self,
        admission: &SubmissionAdmission,
        command: &GovernedCommand,
    ) -> Result<(), JournalError> {
        self.validate_source(admission)?;
        if self.runtime_request_digest.as_str() != command.immutable_request_digest
            || format!(
                "0x{}",
                self.transaction_hash
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ) != command.request_or_transaction_hash
        {
            return Err(JournalError::IdentityMismatch);
        }
        Ok(())
    }
    pub fn validate_source(&self, admission: &SubmissionAdmission) -> Result<(), JournalError> {
        let fail = || JournalError::IdentityMismatch;
        self.contract_source.validate().map_err(|_| fail())?;
        self.recipient_policy
            .validate(&admission.owner.participant_id)
            .map_err(|_| fail())?;
        self.sender.validate().map_err(|_| fail())?;

        let normalized = self
            .normalized_viewers
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let additional = self
            .additional_viewers
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let expected = std::iter::once(self.sender.clone())
            .chain(additional.iter().cloned())
            .collect::<BTreeSet<_>>();
        if self.version != 2
            || additional.len() != self.additional_viewers.len()
            || additional.contains(&self.sender)
            || self.additional_viewers.windows(2).any(|p| p[0] >= p[1])
            || additional.iter().any(|s| s.validate().is_err())
            || expected.iter().cloned().collect::<Vec<_>>() != normalized
            || self.contract_source.digest() != self.contract_source_digest
            || self.recipient_policy.digest() != self.recipient_policy_digest
            || self.contract_source.contract_method_policy_id != self.contract_method_policy_id
            || self.contract_source.contract_method_policy_revision
                != self.contract_method_policy_revision
            || self.contract_source.runtime_binding_id != admission.runtime_binding_id
            || self.contract_source.runtime_binding_revision != self.runtime_binding_revision
            || Some(self.contract_source.contract_address) != admission.contract_address
            || Some(self.contract_source.selector) != admission.selector
            || admission.deployment.is_some()
            || admission.owner.actor_subject.as_ref() != Some(&self.sender)
            || admission.chain.is_none()
            || admission.contract_address.is_none()
            || admission.selector.is_none()
            || self.runtime_binding_revision == 0
            || self.contract_method_policy_revision == 0
            || !uuid(&self.contract_method_policy_id)
            || self.normalized_viewers.is_empty()
            || self.normalized_viewers.len() > pc_policy_core::ptv::MAX_ADDITIONAL_VIEWERS + 1
            || normalized != self.normalized_viewers
            || !normalized.contains(&self.sender)
            || additional.len() > self.recipient_policy.maximum_additional_recipients
            || normalized
                .iter()
                .any(|subject| self.recipient_policy.blocked_subjects.contains(subject))
            || self.viewer_sources.len() != normalized.len()
            || self.normalized_viewer_digest != ptv_viewer_digest(&normalized)
        {
            return Err(fail());
        }
        for value in [
            &self.contract_source_digest,
            &self.recipient_policy_digest,
            &self.external_request_digest,
            &self.runtime_request_digest,
            &self.normalized_viewer_digest,
        ] {
            if !digest(value) {
                return Err(fail());
            }
        }
        for (subject, source) in normalized.iter().zip(&self.viewer_sources) {
            source.subject.validate().map_err(|_| fail())?;
            if subject != &source.subject
                || !uuid(&source.principal_id)
                || !digest(&source.identity_vector_digest)
                || !digest(&source.authority_source_digest)
                || source.wallet_binding_ids.len() != usize::from(subject == &self.sender)
                || source.wallet_binding_ids.iter().any(|id| !uuid(id))
                || source
                    .wallet_binding_ids
                    .windows(2)
                    .any(|pair| pair[0] >= pair[1])
                || (subject == &self.sender
                    && (source.principal_id != admission.owner.actor_principal_id
                        || source.identity_vector_digest != admission.identity_vector_digest
                        || !source
                            .wallet_binding_ids
                            .contains(&admission.wallet_binding_id)))
            {
                return Err(fail());
            }
        }
        Ok(())
    }
    pub(crate) fn validate_transaction(
        &self,
        transaction: &SignedTransaction,
    ) -> Result<(), JournalError> {
        if &self.transaction_hash != transaction.hash()
            || transaction.destination() != Some(&self.contract_source.contract_address)
            || transaction.data().get(..4) != Some(self.contract_source.selector.as_slice())
        {
            return Err(JournalError::IdentityMismatch);
        }
        Ok(())
    }
}

/// Generated from the complete admission and Broker-owned provider request in
/// the same PREPARED frame, before sender-boundary genesis and fsync. There is
/// no separate outbox/journal commit and no second transaction broadcaster.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvPublicationIntent {
    pub version: u8,
    pub command_id: String,
    pub attempt_id: String,
    pub target_runtime_id: String,
    pub participant_id: String,
    pub privacy_domain_id: String,
    pub runtime_binding_id: String,
    pub admission_digest: Digest,
    pub viewer_admission_digest: Digest,
    pub normalized_viewer_digest: Digest,
    pub external_request_digest: Digest,
    pub provider_submission_digest: Digest,
    pub transaction_hash: [u8; 32],
}
impl PtvPublicationIntent {
    pub(crate) fn for_prepared(
        command: &GovernedCommand,
        admission: &SubmissionAdmission,
    ) -> Result<Option<Self>, JournalError> {
        let Some(ptv) = &admission.ptv else {
            return Ok(None);
        };
        ptv.validate(admission, command)?;
        Ok(Some(Self {
            version: 1,
            command_id: command.command_id.clone(),
            attempt_id: command.attempt_id.clone(),
            target_runtime_id: admission.target_runtime_id.clone(),
            participant_id: admission.owner.participant_id.clone(),
            privacy_domain_id: admission.owner.privacy_domain_id.clone(),
            runtime_binding_id: admission.runtime_binding_id.clone(),
            admission_digest: admission.digest()?,
            viewer_admission_digest: ptv.digest(),
            normalized_viewer_digest: ptv.normalized_viewer_digest.clone(),
            external_request_digest: ptv.external_request_digest.clone(),
            provider_submission_digest: Digest::parse(&command.submitted_bytes_digest)
                .map_err(|_| JournalError::IdentityMismatch)?,
            transaction_hash: ptv.transaction_hash,
        }))
    }
}
