//! Atomic final custody for a bounded original event query. Existing sealed
//! decision records supply its children; no parallel workflow store is created.
use super::*;
use pc_policy_core::event_stream::query::MAX_EVENT_READ_PARTITIONS;

impl DecisionEvidenceStore {
    pub(crate) fn complete_event_read(
        &self,
        active: &ActiveCapsuleLease<'_>,
        trace: &RequestTraceId,
        request_digest: Digest,
        plan_digest: Digest,
        children: &[(RequestTraceId, Digest, Option<Digest>)],
        compatible_capsules: &BTreeSet<Digest>,
        response: Option<&[u8]>,
        now_ns: u64,
    ) -> RuntimeResult<()> {
        active.revalidate(now_ns)?;
        if active.capsule().target_runtime_id != self.target_id
            || children.is_empty()
            || children.len() > MAX_EVENT_READ_PARTITIONS
            || response.is_some_and(|body| body.is_empty() || body.len() > 4 * 1024 * 1024)
        {
            return Err(RuntimeError::InvalidInput);
        }
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let mut next = guard.state()?.clone();
        if next.records.len() >= self.capacity {
            return Err(RuntimeError::EvidenceCapacity);
        }
        if next
            .records
            .values()
            .any(|record| record.trace_id.as_deref() == Some(trace.as_str()))
        {
            return Err(RuntimeError::Replay);
        }
        let capsule_digest = active.capsule().digest()?;
        if !compatible_capsules.contains(&capsule_digest) {
            return Err(RuntimeError::GenerationMismatch);
        }
        let mut ids = BTreeSet::new();
        let mut allowed = false;
        let mut valid_until_ns = active.expires_at_ns();
        for (child_trace, digest, child_response) in children {
            let mut matches = next
                .records
                .iter()
                .filter(|(_, record)| record.trace_id.as_deref() == Some(child_trace.as_str()));
            let (id, record) = matches.next().ok_or(RuntimeError::InvalidAuthorization)?;
            if matches.next().is_some()
                || guard.legacy_record(id)
                || !ids.insert(id.clone())
                || &record.request_digest != digest
                || !compatible_capsules.contains(&record.capsule_digest)
                || now_ns < record.reserved_at_ns
                || now_ns >= record.valid_until_ns
            {
                return Err(RuntimeError::InvalidAuthorization);
            }
            match &record.status {
                DecisionEvidenceStatus::Released {
                    pc_code,
                    response_digest,
                    ..
                } if pc_code == pc_runtime_types::RUNTIME_SUCCESS_CODE
                    && child_response.as_ref() == Some(response_digest) =>
                {
                    allowed = true
                }
                DecisionEvidenceStatus::Committed {
                    effect: DecisionEffect::DenyTerminal,
                    pc_code,
                    ..
                } if pc_code == RuntimeError::Denied.pc_code() && child_response.is_none() => {}
                _ => return Err(RuntimeError::InvalidAuthorization),
            }
            valid_until_ns = valid_until_ns.min(record.valid_until_ns);
        }
        if response.is_some() != allowed {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let effect = if allowed {
            DecisionEffect::AllowForward
        } else {
            DecisionEffect::DenyTerminal
        };
        let pc_code = if allowed {
            pc_runtime_types::RUNTIME_SUCCESS_CODE
        } else {
            RuntimeError::Denied.pc_code()
        };
        let id = uuid::Uuid::now_v7().to_string();
        if next.records.contains_key(&id) {
            return Err(RuntimeError::Replay);
        }
        next.records.insert(
            id,
            DecisionEvidence {
                trace_id: Some(trace.as_str().into()),
                request_digest,
                capsule_digest,
                reserved_at_ns: now_ns,
                valid_until_ns,
                status: DecisionEvidenceStatus::EventReadAggregate {
                    plan_digest,
                    child_decision_ids: ids.into_iter().collect(),
                    effect,
                    pc_code: pc_code.into(),
                    response_digest: response.map(Digest::of),
                    finalized_at_ns: now_ns,
                },
            },
        );
        if guard.capacity_after(&next, self.capacity)?.critical() {
            return Err(RuntimeError::EvidenceCapacity);
        }
        guard.commit(next)
    }
}
