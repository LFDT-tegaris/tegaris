//! Persistent V2 successor under the V1 writer's directory lock. The V1 file
//! is never rewritten by this owner. Content objects become state only through
//! the authenticated atomic successor pointer.
use super::sealed::Ciphertext;
use super::segmented::{SegmentReference, WorkingSetManifest};
use super::*;
use pc_runtime_types::evidence_storage::{
    EvidenceStorageProfile, MAXIMUM_WORKING_SET_BYTES, TRANSITION_RESERVATION_BYTES,
};

pub(super) const NAME: &str = "sealed-decisions-working-set";
const CONTEXT: &[u8] = b"openpc.rpc-evidence-working-set.v2";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WorkingState {
    pub manifest: WorkingSetManifest,
    pub state: Journal,
    /// Last transition needed to reconstruct each still-live decision.
    pub decision_sequences: std::collections::BTreeMap<String, u64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EncryptedWorkingState {
    binding: EvidenceSpoolBinding,
    encrypted: Ciphertext,
}

impl EncryptedWorkingState {
    fn context(binding: &EvidenceSpoolBinding) -> RuntimeResult<Vec<u8>> {
        canonical_bytes(&(CONTEXT, binding))
    }

    pub fn open(&self, key: &ring::aead::LessSafeKey) -> RuntimeResult<WorkingState> {
        self.binding.validate()?;
        let bytes = self.encrypted.open_bounded(
            key,
            &Self::context(&self.binding)?,
            MAXIMUM_WORKING_SET_BYTES,
        )?;
        let value: WorkingState =
            serde_json::from_slice(&bytes).map_err(|_| RuntimeError::InvalidDigest)?;
        value.validate()?;
        if value.manifest.binding != self.binding {
            return Err(RuntimeError::TargetIdentity);
        }
        Ok(value)
    }
}

impl WorkingState {
    /// Authenticate every retained content reference and the active index before
    /// restart recovery or deletion of interrupted physical copies.
    pub fn validate_retained(
        &self,
        directory: &Path,
        key: &ring::aead::LessSafeKey,
    ) -> RuntimeResult<()> {
        self.validate()?;
        let mut found = BTreeSet::new();
        for reference in &self.manifest.segments {
            let bytes = LocalJournal::<SealedChain>::read_immutable_blob(
                directory,
                &reference.content_digest,
            )?;
            let chain: SealedChain =
                serde_json::from_slice(&bytes).map_err(|_| RuntimeError::InvalidDigest)?;
            chain.verify_genesis(key)?;
            if chain.binding != self.manifest.binding
                || bytes.len() as u64 != reference.bytes
                || chain.records.len() as u64
                    != reference.through_sequence - reference.first_sequence + 1
            {
                return Err(RuntimeError::InvalidDigest);
            }
            let mut previous = reference.previous_record_digest.clone();
            let mut source_tail = None;
            for (offset, record) in chain.records.iter().enumerate() {
                let transition: Transition = record.open(&chain, key)?;
                if record.receipt.sequence != reference.first_sequence + offset as u64
                    || record.previous_segment_digest != previous
                    || record.receipt.record_id != transition.decision_id
                {
                    return Err(RuntimeError::InvalidDigest);
                }
                previous = Some(record.digest()?);
                source_tail = Some(Digest::of(canonical_bytes(&SourceRecord {
                    binding: &chain.binding,
                    legacy_digest: &chain.legacy_digest,
                    genesis: &chain.genesis,
                    record,
                })?));
                if self.decision_sequences.get(&transition.decision_id)
                    == Some(&record.receipt.sequence)
                {
                    let TransitionRecord::Decision(value) = transition.record else {
                        return Err(RuntimeError::InvalidDigest);
                    };
                    if self.state.records.get(&transition.decision_id) != Some(&value)
                        || !found.insert(transition.decision_id)
                    {
                        return Err(RuntimeError::InvalidDigest);
                    }
                }
            }
            if previous.as_ref() != Some(&reference.last_record_digest)
                || source_tail.as_ref() != Some(&reference.source_tail_digest)
            {
                return Err(RuntimeError::InvalidDigest);
            }
        }
        if found.len() != self.state.records.len() {
            return Err(RuntimeError::InvalidDigest);
        }
        Ok(())
    }

    pub fn read_committed(
        directory: &Path,
        binding: &EvidenceSpoolBinding,
        key: &ring::aead::LessSafeKey,
    ) -> RuntimeResult<Option<Self>> {
        match std::fs::symlink_metadata(directory.join(format!("{NAME}.json"))) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(RuntimeError::RuntimeUnavailable),
            Ok(_) => {}
        }
        let value =
            LocalJournal::<EncryptedWorkingState>::read_committed(directory, NAME)?.open(key)?;
        if &value.manifest.binding != binding {
            return Err(RuntimeError::TargetIdentity);
        }
        Ok(Some(value))
    }

    pub fn export(
        &self,
        directory: &Path,
        key: &ring::aead::LessSafeKey,
        after: u64,
        prior_digest: Option<&Digest>,
    ) -> RuntimeResult<Vec<SpoolExportRecord>> {
        self.validate()?;
        if after > self.manifest.last_sequence || (after == 0) != prior_digest.is_none() {
            return Err(RuntimeError::InvalidDigest);
        }
        let archived = self
            .manifest
            .archive
            .as_ref()
            .map_or(0, |a| a.through_sequence);
        if after < archived {
            return Err(RuntimeError::RuntimeUnavailable);
        }
        let mut prior_verified = after == 0;
        if let Some(archive) = &self.manifest.archive
            && after == archive.through_sequence
        {
            if Some(&archive.source_digest) != prior_digest {
                return Err(RuntimeError::InvalidDigest);
            }
            prior_verified = true;
        }
        let mut result = vec![];
        for reference in self
            .manifest
            .segments
            .iter()
            .filter(|s| s.through_sequence >= after)
        {
            let bytes = LocalJournal::<SealedChain>::read_immutable_blob(
                directory,
                &reference.content_digest,
            )?;
            let chain: SealedChain =
                serde_json::from_slice(&bytes).map_err(|_| RuntimeError::InvalidDigest)?;
            chain.verify_genesis(key)?;
            if chain.binding != self.manifest.binding
                || chain.records.len() as u64
                    != reference.through_sequence - reference.first_sequence + 1
            {
                return Err(RuntimeError::InvalidDigest);
            }
            let mut previous_record = reference.previous_record_digest.clone();
            if chain
                .records
                .last()
                .map(SealedRecord::digest)
                .transpose()?
                .as_ref()
                != Some(&reference.last_record_digest)
            {
                return Err(RuntimeError::InvalidDigest);
            }
            for (offset, record) in chain.records.iter().enumerate() {
                if record.receipt.sequence != reference.first_sequence + offset as u64
                    || record.previous_segment_digest != previous_record
                {
                    return Err(RuntimeError::InvalidDigest);
                }
                previous_record = Some(record.digest()?);
                if record.receipt.sequence < after {
                    continue;
                }
                let transition: Transition = record.open(&chain, key)?;
                if transition.decision_id != record.receipt.record_id {
                    return Err(RuntimeError::InvalidDigest);
                }
                let source_bytes = canonical_bytes(&SourceRecord {
                    binding: &chain.binding,
                    legacy_digest: &chain.legacy_digest,
                    genesis: &chain.genesis,
                    record,
                })?;
                let source_digest = Digest::of(&source_bytes);
                if record.receipt.sequence == after {
                    if Some(&source_digest) != prior_digest {
                        return Err(RuntimeError::InvalidDigest);
                    }
                    prior_verified = true;
                    continue;
                }
                if !prior_verified {
                    return Err(RuntimeError::InvalidDigest);
                }
                let expected = after
                    .checked_add(result.len() as u64 + 1)
                    .ok_or(RuntimeError::InvalidInput)?;
                if record.receipt.sequence != expected {
                    return Err(RuntimeError::InvalidDigest);
                }
                let (capsule_digest, reserved_at_ns, occurred_at_ns) =
                    transition.record.context(&record.receipt.admitted_at_ns);
                result.push(SpoolExportRecord {
                    sequence: record.receipt.sequence.to_string(),
                    decision_id: transition.decision_id,
                    capsule_digest,
                    reserved_at_ns,
                    occurred_at_ns,
                    source_digest,
                    source_bytes,
                    provenance: transition.record.provenance(&record.receipt),
                });
                if result.len() == 8 {
                    return Ok(result);
                }
            }
        }
        if !prior_verified {
            return Err(RuntimeError::InvalidDigest);
        }
        Ok(result)
    }

    pub fn receipt(
        &self,
        directory: &Path,
        id: &str,
    ) -> RuntimeResult<Option<EvidenceAdmissionReceipt>> {
        let Some(sequence) = self.decision_sequences.get(id) else {
            return Ok(None);
        };
        let reference = self
            .manifest
            .segments
            .iter()
            .find(|s| s.first_sequence <= *sequence && *sequence <= s.through_sequence)
            .ok_or(RuntimeError::InvalidDigest)?;
        let bytes =
            LocalJournal::<SealedChain>::read_immutable_blob(directory, &reference.content_digest)?;
        let chain: SealedChain =
            serde_json::from_slice(&bytes).map_err(|_| RuntimeError::InvalidDigest)?;
        let receipt = chain
            .records
            .get((*sequence - reference.first_sequence) as usize)
            .filter(|r| r.receipt.sequence == *sequence && r.receipt.record_id == id)
            .ok_or(RuntimeError::InvalidDigest)?
            .receipt
            .clone();
        Ok(Some(receipt))
    }

    pub fn commit_denial(
        &self,
        owner: &mut LocalJournal<SealedChain>,
        directory: &Path,
        key: &ring::aead::LessSafeKey,
        transition: &Transition,
    ) -> RuntimeResult<Self> {
        let mut next = self.clone();
        let mut obsolete = BTreeSet::new();
        if self
            .capacity_with_additional_slots(&self.state, 1)?
            .critical()
        {
            return Err(RuntimeError::EvidenceCapacity);
        }
        next.append_transition(owner, directory, key, transition, &mut obsolete)?;
        next.persist(owner, key)?;
        for digest in obsolete {
            if !next
                .manifest
                .segments
                .iter()
                .any(|s| s.content_digest == digest)
            {
                owner.remove_immutable_blob(&digest)?;
            }
        }
        Ok(next)
    }

    pub fn acknowledge_and_reclaim(
        &self,
        owner: &mut LocalJournal<SealedChain>,
        directory: &Path,
        key: &ring::aead::LessSafeKey,
        acknowledgement: &crate::decision_evidence::acknowledgement::VerifiedArchiveCheckpoint,
        now_ns: u64,
    ) -> RuntimeResult<Self> {
        self.validate()?;
        let checkpoint = acknowledgement.checkpoint();
        let through = checkpoint.sequence()?;
        let source = if let Some(prior) = self
            .manifest
            .archive
            .as_ref()
            .filter(|a| through <= a.through_sequence)
        {
            // Exact duplicates can retire records that expired since the first
            // acknowledgement; regression/conflict still fails below.
            prior.source_digest.clone()
        } else {
            let reference = self
                .manifest
                .segments
                .iter()
                .find(|s| s.first_sequence <= through && through <= s.through_sequence)
                .ok_or(RuntimeError::InvalidDigest)?;
            let bytes = LocalJournal::<SealedChain>::read_immutable_blob(
                directory,
                &reference.content_digest,
            )?;
            let chain: SealedChain =
                serde_json::from_slice(&bytes).map_err(|_| RuntimeError::InvalidDigest)?;
            chain.verify_genesis(key)?;
            if chain.binding != self.manifest.binding {
                return Err(RuntimeError::TargetIdentity);
            }
            let record = chain
                .records
                .get((through - reference.first_sequence) as usize)
                .filter(|r| r.receipt.sequence == through)
                .ok_or(RuntimeError::InvalidDigest)?;
            let _: Transition = record.open(&chain, key)?;
            Digest::of(canonical_bytes(&SourceRecord {
                binding: &chain.binding,
                legacy_digest: &chain.legacy_digest,
                genesis: &chain.genesis,
                record,
            })?)
        };
        let mut next = self.clone();
        next.manifest.acknowledge(acknowledgement, &source)?;
        let referenced: BTreeSet<_> = next
            .state
            .records
            .values()
            .filter(|r| r.valid_until_ns > now_ns)
            .flat_map(|record| match &record.status {
                DecisionEvidenceStatus::EventReadAggregate {
                    child_decision_ids, ..
                } => child_decision_ids.clone(),
                _ => vec![],
            })
            .collect();
        let expired: Vec<_> = next
            .state
            .records
            .iter()
            .filter(|(id, record)| {
                if referenced.contains(*id)
                    || record.valid_until_ns > now_ns
                    || next
                        .decision_sequences
                        .get(*id)
                        .is_none_or(|seq| *seq > through)
                {
                    return false;
                }
                if matches!(
                    record.status,
                    DecisionEvidenceStatus::SourceReadStarted { .. }
                        | DecisionEvidenceStatus::SourceReadReleased { .. }
                ) {
                    let window =
                        u64::from(super::super::source::MAXIMUM_SOURCE_RATE_WINDOW_MS) * 1_000_000;
                    return record
                        .reserved_at_ns
                        .checked_add(window)
                        .is_some_and(|end| end <= now_ns);
                }
                true
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            next.state.records.remove(&id);
            next.decision_sequences.remove(&id);
        }
        let pinned: BTreeSet<_> = next
            .manifest
            .segments
            .iter()
            .filter(|segment| {
                next.decision_sequences
                    .values()
                    .any(|seq| segment.first_sequence <= *seq && *seq <= segment.through_sequence)
            })
            .map(|segment| segment.content_digest.clone())
            .collect();
        let reclaimable: Vec<_> = next
            .manifest
            .reclaimable(&pinned)
            .map(|s| s.content_digest.clone())
            .collect();
        next.manifest
            .segments
            .retain(|s| !reclaimable.contains(&s.content_digest));
        // Never unlink before the acknowledgement and new active index are
        // atomically durable. An interrupted unlink leaves harmless extra bytes.
        next.persist(owner, key)?;
        for digest in reclaimable {
            owner.remove_immutable_blob(&digest)?;
        }
        Ok(next)
    }

    pub fn commit_changes(
        &self,
        owner: &mut LocalJournal<SealedChain>,
        directory: &Path,
        key: &ring::aead::LessSafeKey,
        next: Journal,
    ) -> RuntimeResult<Self> {
        self.validate()?;
        if next.version != self.state.version
            || next.target_id != self.state.target_id
            || self
                .state
                .records
                .keys()
                .any(|id| !next.records.contains_key(id))
        {
            return Err(RuntimeError::InvalidInput);
        }
        let pressure = self.capacity(&next)?;
        // Startup may record an unfinished reservation as interrupted using
        // its previously reserved completion space. It releases no response.
        let recovery_only = next.records.len() == self.state.records.len()
            && next.records.iter().all(|(id, record)| {
                self.state.records.get(id).is_some_and(|previous| {
                    if record == previous {
                        return true;
                    }
                    let mut interrupted = previous.clone();
                    interrupted.status = DecisionEvidenceStatus::Interrupted;
                    previous.status == DecisionEvidenceStatus::Reserved && *record == interrupted
                })
            });
        if pressure.critical() && !(recovery_only && pressure.used <= pressure.capacity) {
            return Err(RuntimeError::EvidenceCapacity);
        }
        let mut working = self.clone();
        let mut superseded = BTreeSet::new();
        for (id, evidence) in &next.records {
            let previous = self.state.records.get(id);
            if previous == Some(evidence) {
                continue;
            }
            let transition = Transition {
                decision_id: id.clone(),
                previous_record_digest: previous.map(canonical_bytes).transpose()?.map(Digest::of),
                record: TransitionRecord::Decision(evidence.clone()),
            };
            working.append_transition(owner, directory, key, &transition, &mut superseded)?;
            working
                .decision_sequences
                .insert(id.clone(), working.manifest.last_sequence);
        }
        working.state = next;
        working.persist(owner, key)?;
        // Replaced physical versions contain the exact same earlier ciphertext
        // records in the newly published version. They are not lost evidence.
        for digest in superseded {
            if !working
                .manifest
                .segments
                .iter()
                .any(|s| s.content_digest == digest)
            {
                owner.remove_immutable_blob(&digest)?;
            }
        }
        Ok(working)
    }

    fn empty_segment(
        owner: &LocalJournal<SealedChain>,
        key: &ring::aead::LessSafeKey,
    ) -> RuntimeResult<SealedChain> {
        let mut chain = owner.state()?.clone();
        chain.records.clear();
        chain.seal_head(key)?;
        Ok(chain)
    }

    fn append_transition(
        &mut self,
        owner: &mut LocalJournal<SealedChain>,
        directory: &Path,
        key: &ring::aead::LessSafeKey,
        transition: &Transition,
        superseded: &mut BTreeSet<Digest>,
    ) -> RuntimeResult<()> {
        let previous = self.manifest.segments.last().cloned();
        let mut chain = if let Some(reference) = &previous {
            let bytes = LocalJournal::<SealedChain>::read_immutable_blob(
                directory,
                &reference.content_digest,
            )?;
            serde_json::from_slice(&bytes).map_err(|_| RuntimeError::InvalidDigest)?
        } else {
            Self::empty_segment(owner, key)?
        };
        chain.verify_genesis(key)?;
        let sequence = self
            .manifest
            .last_sequence
            .checked_add(1)
            .ok_or(RuntimeError::EvidenceCapacity)?;
        let mut roll = previous.is_none()
            || chain.records.len() >= sealed::MAX_RECORDS
            || previous
                .as_ref()
                .is_some_and(|p| p.bytes >= self.manifest.profile.segment_bytes);
        if roll {
            chain = Self::empty_segment(owner, key)?;
        }
        let make_record = |chain: &SealedChain| {
            SealedRecord::seal_at(
                chain,
                &transition.decision_id,
                transition,
                key,
                sequence,
                self.manifest.last_record_digest.clone(),
            )
        };
        let mut record = make_record(&chain)?;
        chain.records.push(record.clone());
        chain.seal_head(key)?;
        let mut bytes = canonical_bytes(&chain)?;
        if bytes.len() as u64 > self.manifest.profile.segment_bytes && chain.records.len() > 1 {
            roll = true;
            chain = Self::empty_segment(owner, key)?;
            record = make_record(&chain)?;
            chain.records.push(record.clone());
            chain.seal_head(key)?;
            bytes = canonical_bytes(&chain)?;
        }
        if bytes.len() as u64 > self.manifest.profile.segment_bytes {
            return Err(RuntimeError::EvidenceCapacity);
        }
        let source_digest = Digest::of(canonical_bytes(&SourceRecord {
            binding: &chain.binding,
            legacy_digest: &chain.legacy_digest,
            genesis: &chain.genesis,
            record: &record,
        })?);
        let reference = SegmentReference {
            first_sequence: if roll {
                sequence
            } else {
                previous.as_ref().map_or(sequence, |r| r.first_sequence)
            },
            through_sequence: sequence,
            previous_record_digest: if roll {
                self.manifest.last_record_digest.clone()
            } else {
                previous
                    .as_ref()
                    .and_then(|r| r.previous_record_digest.clone())
            },
            last_record_digest: record.digest()?,
            content_digest: owner.put_immutable_blob(&bytes)?,
            source_tail_digest: source_digest.clone(),
            bytes: bytes.len() as u64,
        };
        if !roll && let Some(prior) = self.manifest.segments.pop() {
            superseded.insert(prior.content_digest);
        }
        self.manifest.segments.push(reference);
        self.manifest.last_sequence = sequence;
        self.manifest.last_record_digest = Some(record.digest()?);
        self.manifest.last_source_digest = Some(source_digest);
        Ok(())
    }

    pub fn capacity(&self, next: &Journal) -> RuntimeResult<pc_runtime_types::EvidenceCapacity> {
        self.capacity_with_additional_slots(next, 0)
    }

    fn capacity_with_additional_slots(
        &self,
        next: &Journal,
        additional: u64,
    ) -> RuntimeResult<pc_runtime_types::EvidenceCapacity> {
        // Count pending archive bytes and completion headroom, rather than
        // lifetime decisions. The encrypted active snapshot has its own bound.
        let now_ns = crate::target_state::wall_clock_ns()?;
        let changed = next
            .records
            .iter()
            .filter(|(id, value)| self.state.records.get(*id) != Some(*value))
            .count() as u64;
        let initial = changed
            .checked_add(additional)
            .ok_or(RuntimeError::EvidenceCapacity)?;
        let slots = next.records.values().try_fold(initial, |slots, record| {
            let needed = match record.status {
                DecisionEvidenceStatus::Reserved => 2,
                DecisionEvidenceStatus::SourceReadStarted { .. } => 1,
                DecisionEvidenceStatus::Committed {
                    effect: pc_runtime_types::DecisionEffect::AllowForward,
                    ..
                } if record.valid_until_ns > now_ns => 1,
                _ => 0,
            };
            slots
                .checked_add(needed)
                .ok_or(RuntimeError::EvidenceCapacity)
        })?;
        let reserved = slots
            .checked_mul(TRANSITION_RESERVATION_BYTES)
            .ok_or(RuntimeError::EvidenceCapacity)?;
        let mut pressure = self
            .manifest
            .profile
            .pressure(self.manifest.resident_bytes()?, reserved)?;
        let mut projected = self.clone();
        projected.state = next.clone();
        for id in next.records.keys() {
            projected
                .decision_sequences
                .entry(id.clone())
                .or_insert(u64::MAX);
        }
        let active_bytes = (canonical_bytes(&projected)?.len() as u64)
            .checked_add(
                slots
                    .checked_mul(sealed::MAX_RECORD_BYTES as u64)
                    .ok_or(RuntimeError::EvidenceCapacity)?,
            )
            .ok_or(RuntimeError::EvidenceCapacity)?;
        if u128::from(active_bytes) * u128::from(pressure.capacity)
            > u128::from(pressure.used) * u128::from(self.manifest.profile.working_set_bytes)
        {
            pressure.used = active_bytes;
            pressure.capacity = self.manifest.profile.working_set_bytes;
        }
        Ok(pressure)
    }

    pub fn validate(&self) -> RuntimeResult<()> {
        self.manifest.validate()?;
        if self.state.version != 1
            || self.state.target_id != self.manifest.binding.target_runtime_id
            || self.state.records.len() != self.decision_sequences.len()
            || self.state.records.keys().any(|id| {
                self.decision_sequences
                    .get(id)
                    .is_none_or(|seq| *seq == 0 || *seq > self.manifest.last_sequence)
            })
        {
            return Err(RuntimeError::InvalidDigest);
        }
        Ok(())
    }

    pub fn persist(
        &self,
        owner: &mut LocalJournal<SealedChain>,
        key: &ring::aead::LessSafeKey,
    ) -> RuntimeResult<()> {
        self.validate()?;
        let bytes = canonical_bytes(self)?;
        if bytes.len() as u64 > self.manifest.profile.working_set_bytes {
            return Err(RuntimeError::EvidenceCapacity);
        }
        let binding = self.manifest.binding.clone();
        let encrypted = Ciphertext::seal(key, &EncryptedWorkingState::context(&binding)?, &bytes)?;
        owner.commit_owned_successor(NAME, &EncryptedWorkingState { binding, encrypted })
    }

    pub fn from_v1(
        owner: &mut LocalJournal<SealedChain>,
        original_state: &Journal,
        legacy_ids: &BTreeSet<String>,
        profile: EvidenceStorageProfile,
    ) -> RuntimeResult<Self> {
        profile.validate()?;
        let predecessor_v1_digest = owner
            .retain_committed_snapshot()?
            .ok_or(RuntimeError::RuntimeUnavailable)?;
        let chain = owner.state()?.clone();
        let bytes = canonical_bytes(&chain)?;
        let content_digest = owner.put_immutable_blob(&bytes)?;
        let mut decision_sequences = std::collections::BTreeMap::new();
        for record in &chain.records {
            if original_state
                .records
                .contains_key(&record.receipt.record_id)
            {
                decision_sequences
                    .insert(record.receipt.record_id.clone(), record.receipt.sequence);
            }
        }
        let last = chain.records.last();
        let last_source_digest = last
            .map(|record| {
                canonical_bytes(&SourceRecord {
                    binding: &chain.binding,
                    legacy_digest: &chain.legacy_digest,
                    genesis: &chain.genesis,
                    record,
                })
                .map(Digest::of)
            })
            .transpose()?;
        let last_sequence = last.map_or(0, |r| r.receipt.sequence);
        let state = Journal {
            version: 1,
            target_id: original_state.target_id.clone(),
            records: original_state
                .records
                .iter()
                .filter(|(id, _)| !legacy_ids.contains(*id))
                .map(|(id, record)| (id.clone(), record.clone()))
                .collect(),
        };
        let manifest = WorkingSetManifest {
            version: super::segmented::VERSION.into(),
            binding: chain.binding.clone(),
            predecessor_v1_digest,
            profile,
            last_sequence,
            last_record_digest: last.map(SealedRecord::digest).transpose()?,
            last_source_digest: last_source_digest.clone(),
            archive: None,
            segments: if last_sequence == 0 {
                vec![]
            } else {
                vec![SegmentReference {
                    first_sequence: 1,
                    through_sequence: last_sequence,
                    content_digest,
                    previous_record_digest: None,
                    last_record_digest: last.ok_or(RuntimeError::InvalidDigest)?.digest()?,
                    source_tail_digest: last_source_digest.ok_or(RuntimeError::InvalidDigest)?,
                    bytes: bytes.len() as u64,
                }]
            },
        };
        let result = Self {
            manifest,
            state,
            decision_sequences,
        };
        result.validate()?;
        Ok(result)
    }
}
