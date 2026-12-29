//! Replay and attempt metadata share one durable commit. Raw provider bodies
//! remain with the response pipeline and are never written into this journal.
use pc_runtime_types::{
    DecisionEffect, Digest, LocalJournal, RuntimeError, RuntimeResult, canonical_bytes,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub enum ReadAttemptStatus {
    /// Admission is durable. Provider contact/completion is not established;
    /// restart must not turn this record into an automatic provider retry.
    Admitted,
    /// The process ended without a committed outcome. This says nothing about
    /// provider receipt and never authorizes a resend or response release.
    Interrupted,
    Completed {
        effect: DecisionEffect,
        pc_code: String,
        evidence_digest: Digest,
        response_digest: Digest,
    },
    EventQueryCompleted {
        effect: DecisionEffect,
        pc_code: String,
        evidence_digest: Digest,
        response_digest: Digest,
        provider_request_digest: Digest,
    },
    Failed {
        pc_code: String,
    },
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadAttemptMetadata {
    pub request_digest: Digest,
    pub decision_digest: Digest,
    pub generation_digest: Digest,
    pub provider_profile_id: String,
    pub capability_id: String,
    pub admitted_at_ms: u64,
    pub retain_until_ms: u64,
    pub status: ReadAttemptStatus,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrokerJournal {
    pub version: u32,
    pub target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_digest: Option<Digest>,
    pub sequence: u64,
    pub consumed: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub wallet_requests: BTreeMap<String, u64>,
    pub attempts: BTreeMap<String, ReadAttemptMetadata>,
}
impl BrokerJournal {
    pub fn empty(target_id: Option<String>) -> Self {
        Self {
            version: 2,
            predecessor_digest: None,
            target_id,
            sequence: 0,
            consumed: BTreeMap::new(),
            wallet_requests: BTreeMap::new(),
            attempts: BTreeMap::new(),
        }
    }
    pub fn open(
        directory: &Path,
        target_id: &str,
        capacity: usize,
    ) -> RuntimeResult<LocalJournal<Self>> {
        if target_id.is_empty() || capacity == 0 {
            return Err(RuntimeError::InvalidInput);
        }
        let mut store = LocalJournal::open_validated(
            directory,
            "broker",
            || Self::empty(Some(target_id.into())),
            |state: Option<&Self>| {
                if let Some(state) = state {
                    state.validate(target_id, capacity)?;
                    state.validate_archive(directory)?;
                }
                Ok(())
            },
        )?;
        let state = store.state()?;
        let mut recovered = state.clone();
        let mut changed = false;
        if recovered.version == 1 {
            recovered.predecessor_digest = store.retain_committed_snapshot()?;
            recovered.version = 2;
            changed = true;
        }
        for record in recovered.attempts.values_mut() {
            if record.status == ReadAttemptStatus::Admitted {
                record.status = ReadAttemptStatus::Interrupted;
                changed = true;
            }
        }
        if changed {
            store.commit(recovered)?;
        }
        Ok(store)
    }

    pub(crate) fn validate_archive(&self, directory: &Path) -> RuntimeResult<()> {
        if let Some(digest) = &self.predecessor_digest {
            let bytes = super::journal_upgrade::read_source(directory, digest)?;
            let old: Self =
                serde_json::from_slice(&bytes).map_err(|_| RuntimeError::InvalidInput)?;
            if old.version != 1
                || old.predecessor_digest.is_some()
                || old.target_id != self.target_id
                || old.sequence > self.sequence
            {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
        Ok(())
    }

    pub(crate) fn validate(&self, target_id: &str, capacity: usize) -> RuntimeResult<()> {
        let state = self;
        if !matches!(state.version, 1 | 2)
            || (state.version == 1 && state.predecessor_digest.is_some())
            || state.target_id.as_deref() != Some(target_id)
            || state.attempts.len() > capacity
            || state.consumed.len() > capacity
            || state.wallet_requests.len() > capacity
            || state.attempts.len() != state.consumed.len()
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        if state.wallet_requests.iter().any(|(key, expiry)| {
            key.len() != 64
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || *expiry == 0
        }) {
            return Err(RuntimeError::InvalidInput);
        }
        let mut capabilities = std::collections::BTreeSet::new();
        for (id, record) in &state.attempts {
            let sequence = id
                .strip_prefix("local-attempt-")
                .and_then(|s| u64::from_str_radix(s, 16).ok())
                .ok_or(RuntimeError::InvalidInput)?;
            if sequence == 0
                || sequence > state.sequence
                || id != &format!("local-attempt-{sequence:016x}")
                || !capabilities.insert(&record.capability_id)
                || record.provider_profile_id.is_empty()
                || record.admitted_at_ms >= record.retain_until_ms
                || state.consumed.get(&record.capability_id) != Some(&record.retain_until_ms)
            {
                return Err(RuntimeError::GenerationMismatch);
            }
            if state.version == 1
                && matches!(record.status, ReadAttemptStatus::EventQueryCompleted { .. })
            {
                return Err(RuntimeError::InvalidInput);
            }
            record.status.validate(id, &record.request_digest)?;
        }
        Ok(())
    }
}

impl ReadAttemptStatus {
    pub(crate) fn validate(&self, id: &str, request: &Digest) -> RuntimeResult<()> {
        match self {
            Self::Completed {
                effect,
                pc_code,
                evidence_digest,
                response_digest,
            } => {
                if *effect != DecisionEffect::AllowForward
                    || pc_code != pc_runtime_types::RUNTIME_SUCCESS_CODE
                    || *evidence_digest
                        != Self::completion_digest(id, request, response_digest, None)?
                {
                    return Err(RuntimeError::InvalidDigest);
                }
            }
            Self::EventQueryCompleted {
                effect,
                pc_code,
                evidence_digest,
                response_digest,
                provider_request_digest,
            } => {
                if Digest::parse(provider_request_digest.as_str())? != *provider_request_digest {
                    return Err(RuntimeError::InvalidDigest);
                }
                if *effect != DecisionEffect::AllowForward
                    || pc_code != pc_runtime_types::RUNTIME_SUCCESS_CODE
                    || *evidence_digest
                        != Self::completion_digest(
                            id,
                            request,
                            response_digest,
                            Some(provider_request_digest),
                        )?
                {
                    return Err(RuntimeError::InvalidDigest);
                }
            }
            Self::Failed { pc_code } if RuntimeError::from_local_code(pc_code).is_none() => {
                return Err(RuntimeError::InvalidInput);
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn completion_digest(
        id: &str,
        request: &Digest,
        response: &Digest,
        provider_request: Option<&Digest>,
    ) -> RuntimeResult<Digest> {
        Ok(Digest::of(match provider_request {
            Some(body) => canonical_bytes(&(
                "openpc:event-query-exchange:v1",
                id,
                request,
                body,
                response,
            ))?,
            None => canonical_bytes(&(id, request, response))?,
        }))
    }
}
