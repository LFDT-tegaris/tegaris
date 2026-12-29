//! Denial-only frames share the original exclusive file lease, physical hash
//! chain and Broker mutex. No synthetic PREPARED, route or provider is created.
use super::*;
use crate::deployment::{
    no_start::{HistoricalHandoff, NoStartClosure},
    projection::ProjectionExpectation,
};
use pc_runtime_types::{Digest, PurposeSigner, RuntimeError, RuntimeResult};

const CLOSURE_DOMAIN: &str = "openpc:multi-rpc:write-journal:v2";
const CLOSURE_VERSION: u16 = 2;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ClosureRecord {
    command_id: String,
    method: String,
    request_or_transaction_hash: String,
    attempt_id: String,
    state: String,
    signed_no_start_proof: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClosureFrame {
    domain: String,
    version: u16,
    sequence: u64,
    predecessor_digest: String,
    record: ClosureRecord,
    record_digest: String,
}

#[derive(Serialize)]
struct ClosureMaterial<'a> {
    domain: &'a str,
    version: u16,
    sequence: u64,
    predecessor_digest: &'a str,
    record: &'a ClosureRecord,
}

impl ClosureFrame {
    fn material_digest(&self) -> Result<String, JournalError> {
        Ok(hex_digest(&serde_json::to_vec(&ClosureMaterial {
            domain: &self.domain,
            version: self.version,
            sequence: self.sequence,
            predecessor_digest: &self.predecessor_digest,
            record: &self.record,
        })?))
    }

    fn proof(&self) -> Result<Vec<u8>, JournalError> {
        let value = self
            .record
            .signed_no_start_proof
            .strip_prefix("0x")
            .filter(|s| !s.is_empty() && s.len().is_multiple_of(2))
            .ok_or(JournalError::Integrity)?;
        if value.len() > crate::deployment::no_start::MAX_BYTES * 2
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(JournalError::Integrity);
        }
        value
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| {
                u8::from_str_radix(
                    std::str::from_utf8(p).map_err(|_| JournalError::Integrity)?,
                    16,
                )
                .map_err(|_| JournalError::Integrity)
            })
            .collect()
    }

    pub(super) fn binding(&self) -> ProjectionExpectation {
        // This accessor is used only after decode/create validation.
        NoStartClosure::parse(&self.proof().expect("validated closure encoding"))
            .expect("validated closure structure")
            .claims
            .binding()
            .clone()
    }

    fn validate_structure(&self) -> Result<(), JournalError> {
        let bytes = self.proof()?;
        let claims = NoStartClosure::parse(&bytes)
            .map_err(|_| JournalError::Integrity)?
            .claims;
        let binding = claims.binding();
        if self.domain != CLOSURE_DOMAIN
            || self.version != CLOSURE_VERSION
            || self.record.method != "eth_sendRawTransaction"
            || self.record.state != "CLOSED_NO_START"
            || self.sequence != claims.journal_sequence()
            || self.predecessor_digest != claims.journal_predecessor_digest().as_str()
            || self.record.command_id != binding.command_id
            || self.record.attempt_id != binding.attempt_id
            || self.record.request_or_transaction_hash != binding.transaction_hash
            || self.material_digest()? != self.record_digest
        {
            return Err(JournalError::Integrity);
        }
        Ok(())
    }
}

pub(super) struct DecodedJournal {
    pub frames: Vec<JournalFrame>,
    pub latest: BTreeMap<String, JournalRecord>,
    pub closures: BTreeMap<String, ClosureFrame>,
    pub sequence: u64,
    pub head: String,
}

pub(super) fn decode_physical(bytes: &[u8]) -> Result<DecodedJournal, JournalError> {
    let mut decoded = DecodedJournal {
        frames: Vec::new(),
        latest: BTreeMap::new(),
        closures: BTreeMap::new(),
        sequence: 0,
        head: GENESIS_DIGEST.into(),
    };
    let mut seen = BTreeSet::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let end = offset.checked_add(4).ok_or(JournalError::Truncated)?;
        let size = u32::from_be_bytes(
            bytes
                .get(offset..end)
                .ok_or(JournalError::Truncated)?
                .try_into()
                .map_err(|_| JournalError::Truncated)?,
        ) as usize;
        if size == 0 || size > MAX_FRAME_BYTES {
            return Err(JournalError::Oversized);
        }
        let next = end.checked_add(size).ok_or(JournalError::Truncated)?;
        let encoded = bytes.get(end..next).ok_or(JournalError::Truncated)?;
        let header: serde_json::Value = serde_json::from_slice(encoded)?;
        let sequence = decoded
            .sequence
            .checked_add(1)
            .ok_or(JournalError::Integrity)?;
        let digest = match header.get("version").and_then(serde_json::Value::as_u64) {
            Some(1) => {
                let frame: JournalFrame = serde_json::from_slice(encoded)?;
                if frame.domain != DOMAIN || frame.version != VERSION {
                    return Err(JournalError::UnknownVersion);
                }
                if frame.sequence != sequence
                    || frame.predecessor_digest != decoded.head
                    || frame.record.event.digest()? != frame.record.event_digest
                    || hex_digest(&serde_json::to_vec(&DigestMaterial {
                        domain: &frame.domain,
                        version: frame.version,
                        sequence: frame.sequence,
                        predecessor_digest: &frame.predecessor_digest,
                        record: &frame.record,
                    })?) != frame.record_digest
                    || decoded.closures.values().any(|closed| {
                        closed.record.command_id == frame.record.command_id
                            || closed.record.request_or_transaction_hash
                                == frame.record.request_or_transaction_hash
                    })
                {
                    return Err(JournalError::Integrity);
                }
                super::ptv_delivery::validate_ack_source(&frame.record, &decoded.frames)?;
                validate_record(&mut decoded.latest, &frame.record)?;
                let digest = frame.record_digest.clone();
                decoded.frames.push(frame);
                digest
            }
            Some(2) => {
                let frame: ClosureFrame = serde_json::from_slice(encoded)?;
                frame.validate_structure()?;
                if frame.sequence != sequence
                    || frame.predecessor_digest != decoded.head
                    || decoded.latest.contains_key(&frame.record.command_id)
                    || decoded.frames.iter().any(|prior| {
                        prior.record.request_or_transaction_hash
                            == frame.record.request_or_transaction_hash
                    })
                    || decoded.closures.values().any(|prior| {
                        prior.record.request_or_transaction_hash
                            == frame.record.request_or_transaction_hash
                    })
                {
                    return Err(JournalError::Integrity);
                }
                let digest = frame.record_digest.clone();
                if decoded
                    .closures
                    .insert(frame.record.command_id.clone(), frame)
                    .is_some()
                {
                    return Err(JournalError::Integrity);
                }
                digest
            }
            _ => return Err(JournalError::UnknownVersion),
        };
        if !seen.insert(digest.clone()) {
            return Err(JournalError::Integrity);
        }
        decoded.sequence = sequence;
        decoded.head = digest;
        offset = next;
    }
    Ok(decoded)
}

impl WriteJournal {
    pub fn has_no_start_closures(&self) -> bool {
        !self.no_start_closures.is_empty()
    }

    pub fn next_no_start_closure(
        &self,
        after: u64,
    ) -> RuntimeResult<Option<(u64, String, Vec<u8>)>> {
        self.ensure_healthy()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        self.no_start_closures
            .values()
            .filter(|f| f.sequence > after)
            .min_by_key(|f| f.sequence)
            .map(|f| {
                Ok((
                    f.sequence,
                    f.record.command_id.clone(),
                    f.proof().map_err(|_| RuntimeError::RuntimeUnavailable)?,
                ))
            })
            .transpose()
    }

    pub(super) fn no_start_barrier(&self, command: &str, hash: &str) -> bool {
        self.no_start_closures.contains_key(command)
            || self
                .no_start_closures
                .values()
                .any(|f| f.record.request_or_transaction_hash == hash)
    }

    /// The initial supported suffix closes an original that never acquired ANY
    /// native journal entry. PREPARED/failed-prestart and replacement chains are
    /// intentionally not generalized here. Any such history remains observable.
    pub fn close_expired_unseen_deployment(
        &mut self,
        original: &HistoricalHandoff,
        signer: &PurposeSigner,
        now_ms: u64,
    ) -> RuntimeResult<Vec<u8>> {
        self.ensure_healthy()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let binding = original.binding();
        if let Some(cached) = self.no_start_closures.get(&binding.command_id) {
            let bytes = cached
                .proof()
                .map_err(|_| RuntimeError::RuntimeUnavailable)?;
            NoStartClosure::verify(
                &bytes,
                &signer.verifier().sec1_bytes(),
                binding,
                original.handoff_digest(),
                original.hard_deadline_ms(),
            )?;
            return Ok(bytes);
        }
        if self.latest_by_command.contains_key(&binding.command_id)
            || self
                .frames
                .iter()
                .any(|frame| frame.record.request_or_transaction_hash == binding.transaction_hash)
            || self.no_start_barrier(&binding.command_id, &binding.transaction_hash)
        {
            return Err(RuntimeError::WriteAmbiguity);
        }
        let sequence = self.next_sequence();
        let proof = NoStartClosure::sign(
            original,
            sequence,
            Digest::parse(self.physical_head.clone())?,
            now_ms,
            signer,
        )?;
        let mut frame = ClosureFrame {
            domain: CLOSURE_DOMAIN.into(),
            version: CLOSURE_VERSION,
            sequence,
            predecessor_digest: self.physical_head.clone(),
            record: ClosureRecord {
                command_id: binding.command_id.clone(),
                method: "eth_sendRawTransaction".into(),
                request_or_transaction_hash: binding.transaction_hash.clone(),
                attempt_id: binding.attempt_id.clone(),
                state: "CLOSED_NO_START".into(),
                signed_no_start_proof: crate::write_preflight::hex(&proof),
            },
            record_digest: String::new(),
        };
        frame.record_digest = frame
            .material_digest()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        frame
            .validate_structure()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let encoded = serde_json::to_vec(&frame).map_err(|_| RuntimeError::InvalidInput)?;
        if encoded.len() > MAX_FRAME_BYTES
            || self
                .file
                .metadata()
                .map_err(|_| RuntimeError::RuntimeUnavailable)?
                .len()
                .checked_add(encoded.len() as u64 + 4)
                .is_none_or(|s| s > MAX_JOURNAL_BYTES)
        {
            return Err(RuntimeError::BudgetExhausted);
        }
        self.persist_physical_frame(&encoded)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        self.physical_sequence = sequence;
        self.physical_head.clone_from(&frame.record_digest);
        self.no_start_closures
            .insert(binding.command_id.clone(), frame);
        self.poisoned = false;
        Ok(proof)
    }

    pub fn validate_no_start_trust(&self, target: &str, public_key: &[u8]) -> RuntimeResult<()> {
        self.ensure_healthy()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let verifier = pc_runtime_types::PurposeVerifier::from_sec1_bytes(
            crate::deployment::no_start::PURPOSE,
            public_key,
        )?;
        for frame in self.no_start_closures.values() {
            let bytes = frame
                .proof()
                .map_err(|_| RuntimeError::RuntimeUnavailable)?;
            let envelope = NoStartClosure::parse(&bytes)?;
            verifier.verify(&envelope)?;
            if envelope.claims.binding().target_runtime_id != target {
                return Err(RuntimeError::TargetIdentity);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployment::no_start::test_original;

    #[test]
    #[cfg(target_os = "linux")]
    fn no_start_append_failure_never_returns_a_proof_or_usable_authority() {
        let (original, signer) = test_original();
        let path = super::super::tests::temp_path("no-start-fsync-failure");
        let mut journal = WriteJournal::create_new(&path).unwrap();
        let real = std::mem::replace(
            &mut journal.file,
            OpenOptions::new().write(true).open("/dev/full").unwrap(),
        );
        assert!(
            journal
                .close_expired_unseen_deployment(&original, &signer, 2000)
                .is_err()
        );
        assert!(
            journal
                .close_expired_unseen_deployment(&original, &signer, 2001)
                .is_err()
        );
        assert!(
            journal
                .prepare(command("late", &original.binding().transaction_hash))
                .is_err()
        );
        assert!(journal.no_start_closures.is_empty());
        drop(journal);
        drop(real);
        assert_eq!(WriteJournal::open(&path).unwrap().frame_count(), 0);
    }

    #[test]
    fn no_start_closure_and_late_prepare_share_one_atomic_owner() {
        let (original, signer) = test_original();
        let path = super::super::tests::temp_path("no-start-concurrent");
        let journal = std::sync::Arc::new(std::sync::Mutex::new(
            WriteJournal::create_new(&path).unwrap(),
        ));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        std::thread::scope(|scope| {
            let j = journal.clone();
            let b = barrier.clone();
            let original = &original;
            let late = scope.spawn(move || {
                b.wait();
                j.lock()
                    .unwrap()
                    .prepare(command(
                        &original.binding().command_id,
                        &original.binding().transaction_hash,
                    ))
                    .is_ok()
            });
            barrier.wait();
            let closed = journal
                .lock()
                .unwrap()
                .close_expired_unseen_deployment(original, &signer, 2000)
                .is_ok();
            assert_ne!(
                closed,
                late.join().unwrap(),
                "exactly one boundary wins; never a closure after custody"
            );
        });
        drop(journal);
        assert_eq!(WriteJournal::open(&path).unwrap().frame_count(), 1);
    }

    fn command(id: &str, hash: &str) -> GovernedCommand {
        GovernedCommand {
            command_id: id.into(),
            method: "eth_sendRawTransaction".into(),
            immutable_request_digest: format!("request-{id}"),
            request_or_transaction_hash: hash.into(),
            submitted_bytes_digest: format!("bytes-{id}"),
            provider_profile_digest: "profile-a".into(),
            provider_instance_id: "provider-a".into(),
            attempt_id: "attempt-a".into(),
            anchor_digest: "anchor-1".into(),
            participant_id: "participant-1".into(),
            privacy_domain_id: "privacy-1".into(),
            correlation_id: "018f47a5-4a58-7b21-8f3a-222222222222".into(),
            occurred_at: "2026-09-02T00:00:00.000000Z".into(),
        }
    }

    #[test]
    fn closure_is_durable_idempotent_and_blocks_late_original_or_alias() {
        let (original, signer) = test_original();
        let path = super::super::tests::temp_path("no-start-durable");
        let mut journal = WriteJournal::create_new(&path).unwrap();
        // An unrelated legacy prefix is retained exactly.
        journal.prepare(command("unrelated", "other-hash")).unwrap();
        let prefix = std::fs::read(&path).unwrap();
        let proof = journal
            .close_expired_unseen_deployment(&original, &signer, 2000)
            .unwrap();
        assert_eq!(
            journal
                .close_expired_unseen_deployment(&original, &signer, 5000)
                .unwrap(),
            proof
        );
        assert_eq!(journal.frame_count(), 2);
        for id in [
            &original.binding().command_id,
            &"different-command".to_owned(),
        ] {
            assert!(
                journal
                    .prepare(command(id, &original.binding().transaction_hash))
                    .is_err()
            );
        }
        journal
            .prepare(command("after-closure", "another-hash"))
            .unwrap();
        assert!(std::fs::read(&path).unwrap().starts_with(&prefix));
        drop(journal);
        let mut reopened = WriteJournal::open(&path).unwrap();
        assert_eq!(reopened.frame_count(), 3);
        reopened
            .validate_no_start_trust(
                &original.binding().target_runtime_id,
                &signer.verifier().sec1_bytes(),
            )
            .unwrap();
        assert_eq!(
            reopened
                .close_expired_unseen_deployment(&original, &signer, 9000)
                .unwrap(),
            proof
        );
        assert!(
            reopened
                .prepare(command("late", &original.binding().transaction_hash))
                .is_err()
        );
        assert!(
            decode_frames(&std::fs::read(&path).unwrap()).is_err(),
            "legacy decoder fails closed on V2"
        );
    }

    #[test]
    fn any_prior_native_custody_prevents_the_unseen_closure() {
        let (original, signer) = test_original();
        for started in [false, true] {
            let path = super::super::tests::temp_path("no-start-race");
            let mut journal = WriteJournal::create_new(&path).unwrap();
            let prepared = journal
                .prepare(command(
                    &original.binding().command_id,
                    &original.binding().transaction_hash,
                ))
                .unwrap();
            if started {
                journal
                    .mark_started(prepared, "sender-boundary".into())
                    .unwrap();
            }
            let before = std::fs::read(&path).unwrap();
            assert_eq!(
                journal.close_expired_unseen_deployment(&original, &signer, 2000),
                Err(RuntimeError::WriteAmbiguity)
            );
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }

    #[test]
    fn mixed_closure_rejects_truncation_foreign_trust_and_unknown_version() {
        let (original, signer) = test_original();
        let path = super::super::tests::temp_path("no-start-integrity");
        let mut journal = WriteJournal::create_new(&path).unwrap();
        journal
            .close_expired_unseen_deployment(&original, &signer, 2000)
            .unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let wrong = PurposeSigner::from_secret_bytes(crate::deployment::no_start::PURPOSE, [9; 32])
            .unwrap();
        assert!(
            journal
                .validate_no_start_trust(
                    &original.binding().target_runtime_id,
                    &wrong.verifier().sec1_bytes()
                )
                .is_err()
        );
        assert!(
            journal
                .validate_no_start_trust("foreign", &signer.verifier().sec1_bytes())
                .is_err()
        );
        for n in [1, 3, bytes.len() - 1] {
            assert!(decode_physical(&bytes[..n]).is_err());
        }
        let mut value: serde_json::Value = serde_json::from_slice(&bytes[4..]).unwrap();
        value["version"] = 99.into();
        let bad = serde_json::to_vec(&value).unwrap();
        let mut framed = (bad.len() as u32).to_be_bytes().to_vec();
        framed.extend(bad);
        assert!(decode_physical(&framed).is_err());
    }
}
