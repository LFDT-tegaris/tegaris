//! Offline, checksum-pinned enrichment of historical metadata completions.
//! No provider contact, new capability or business authority is created.
use crate::journal::{BrokerJournal, ReadAttemptStatus};
use pc_runtime_types::{Digest, LocalJournal, RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalUpgrade {
    pub source_digest: Digest,
    pub witnesses: Vec<CompletionWitness>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionWitness {
    pub attempt_id: String,
    pub provider_request_digest: Digest,
}
#[derive(Serialize)]
pub struct JournalUpgradeResult {
    pub version: u32,
    pub sequence: u64,
    pub attempts: usize,
    pub consumed: usize,
    pub metadata_completions: usize,
    pub applied: bool,
}
impl JournalUpgrade {
    fn project(
        &self,
        mut state: BrokerJournal,
        target: &str,
        capacity: usize,
    ) -> RuntimeResult<BrokerJournal> {
        if self.witnesses.len() > capacity || !matches!(state.version, 1 | 2) {
            return Err(RuntimeError::InvalidInput);
        }
        let old = state.version == 1;
        if old && state.predecessor_digest.is_some()
            || !old && state.predecessor_digest.as_ref() != Some(&self.source_digest)
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        let mut seen = BTreeSet::new();
        for witness in &self.witnesses {
            if !seen.insert(&witness.attempt_id) {
                return Err(RuntimeError::InvalidInput);
            }
            let record = state
                .attempts
                .get_mut(&witness.attempt_id)
                .ok_or(RuntimeError::InvalidInput)?;
            record.status = match &record.status {
                ReadAttemptStatus::Completed {
                    effect,
                    pc_code,
                    evidence_digest,
                    response_digest,
                } if old => {
                    // A generic completion cannot be reclassified by supplying an extra witness.
                    if record
                        .status
                        .validate(&witness.attempt_id, &record.request_digest)
                        .is_ok()
                    {
                        return Err(RuntimeError::InvalidInput);
                    }
                    ReadAttemptStatus::EventQueryCompleted {
                        effect: *effect,
                        pc_code: pc_code.clone(),
                        evidence_digest: evidence_digest.clone(),
                        response_digest: response_digest.clone(),
                        provider_request_digest: witness.provider_request_digest.clone(),
                    }
                }
                ReadAttemptStatus::EventQueryCompleted {
                    provider_request_digest,
                    ..
                } if !old && provider_request_digest == &witness.provider_request_digest => {
                    record.status.clone()
                }
                _ => return Err(RuntimeError::InvalidInput),
            };
        }
        if state.attempts.iter().any(|(id, r)| {
            matches!(r.status, ReadAttemptStatus::EventQueryCompleted { .. }) && !seen.contains(id)
        }) {
            return Err(RuntimeError::InvalidInput);
        }
        state.version = 2;
        state.predecessor_digest = Some(self.source_digest.clone());
        state.validate(target, capacity)?;
        Ok(state)
    }
}

pub(crate) fn read_source(directory: &Path, digest: &Digest) -> RuntimeResult<Vec<u8>> {
    if Digest::parse(digest.as_str())? != *digest {
        return Err(RuntimeError::InvalidDigest);
    }
    read_pinned(
        &directory.join(format!("broker.custody.{}.json", digest.as_str())),
        digest,
    )
}
fn read_pinned(path: &Path, digest: &Digest) -> RuntimeResult<Vec<u8>> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path).map_err(|_| RuntimeError::RuntimeUnavailable)?;
    if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
        return Err(RuntimeError::InvalidInput);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| RuntimeError::RuntimeUnavailable)?
        .take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RuntimeError::RuntimeUnavailable)?;
    if bytes.len() > 16 * 1024 * 1024 || Digest::of(&bytes) != *digest {
        return Err(RuntimeError::InvalidDigest);
    }
    Ok(bytes)
}

pub fn upgrade_journal(
    directory: &Path,
    target: &str,
    capacity: usize,
    input: &JournalUpgrade,
    apply: bool,
) -> RuntimeResult<JournalUpgradeResult> {
    if Digest::parse(input.source_digest.as_str())? != input.source_digest {
        return Err(RuntimeError::InvalidDigest);
    }
    for witness in &input.witnesses {
        if Digest::parse(witness.provider_request_digest.as_str())?
            != witness.provider_request_digest
        {
            return Err(RuntimeError::InvalidDigest);
        }
    }
    if target.is_empty() || capacity == 0 {
        return Err(RuntimeError::InvalidInput);
    }
    let project = |state: &BrokerJournal| -> RuntimeResult<BrokerJournal> {
        if state.version == 1 {
            read_pinned(&directory.join("broker.json"), &input.source_digest)?;
            input.project(state.clone(), target, capacity)
        } else {
            if state.predecessor_digest.as_ref() != Some(&input.source_digest) {
                return Err(RuntimeError::GenerationMismatch);
            }
            let original = serde_json::from_slice(&read_source(directory, &input.source_digest)?)
                .map_err(|_| RuntimeError::InvalidInput)?;
            input.project(original, target, capacity)?;
            state.validate(target, capacity)?;
            state.validate_archive(directory)?;
            Ok(state.clone())
        }
    };
    let initial: BrokerJournal = LocalJournal::read_committed(directory, "broker")?;
    let mut next = project(&initial)?;
    if apply {
        let mut store = LocalJournal::open_validated(
            directory,
            "broker",
            || BrokerJournal::empty(Some(target.into())),
            |state| {
                let state = state.ok_or(RuntimeError::InvalidInput)?;
                next = project(state)?;
                Ok(())
            },
        )?;
        if store.state()?.version == 1 {
            if store.retain_committed_snapshot()?.as_ref() != Some(&input.source_digest) {
                return Err(RuntimeError::InvalidDigest);
            }
            store.commit(next.clone())?;
        }
    }
    Ok(JournalUpgradeResult {
        version: next.version,
        sequence: next.sequence,
        attempts: next.attempts.len(),
        consumed: next.consumed.len(),
        metadata_completions: input.witnesses.len(),
        applied: apply,
    })
}
