//! Current PTV submission inputs from admitted method and Identity owners.
use super::*;
impl TargetStateLease<'_> {
    pub(crate) fn authorize_ptv_before_observation(
        &self,
        request: &pc_runtime_types::RuntimeRequest,
        grant: &WorkloadAuthorization,
    ) -> RuntimeResult<(u64, Digest)> {
        self.require_ptv_read(request, grant, None)?;
        let record = self.ptv_read_record(request)?.ok_or(RuntimeError::Denied)?;
        let source = &record.identity.chain_anchor;
        let chain = source
            .chain_id
            .parse()
            .map_err(|_| RuntimeError::InvalidInput)?;
        let hash = Digest::parse(
            source
                .block_hash
                .strip_prefix("0x")
                .ok_or(RuntimeError::InvalidDigest)?,
        )?;
        self.evaluate_visibility_in_context(
            request,
            grant,
            &openpc_fact_service::LocalFactContext {
                participant_id: self.captured.peer.participant_id(),
                privacy_domain_id: &self.captured.owner.privacy_domain_id,
                workload_id: self.captured.peer.workload_id(),
                chain_id: chain,
                block_number: source.block_height,
                block_hash: &hash,
            },
        )?;
        Ok((chain, hash))
    }
    pub(crate) fn ptv_read_record(
        &self,
        request: &pc_runtime_types::RuntimeRequest,
    ) -> RuntimeResult<Option<&openpc_fact_service::facts::FactRecord>> {
        let Some(read) = &request.visibility else {
            return Ok(None);
        };
        let hash = match &read.query {
            pc_runtime_types::VisibilityReadQuery::Transaction { hash }
            | pc_runtime_types::VisibilityReadQuery::Receipt { hash } => hash,
            pc_runtime_types::VisibilityReadQuery::Logs { .. }
            | pc_runtime_types::VisibilityReadQuery::Events { .. } => return Ok(None),
        };
        let Some(installed) = &self.ptv else {
            if self.policies.iter().any(|p| {
                p.configured_identity()
                    .is_ok_and(|p| p.ptv_recipient_policy().is_some())
            }) {
                return Err(RuntimeError::Denied);
            }
            return Ok(None);
        };
        let index = installed.index(&self.active)?;
        let record = index
            .lookup(hash, wall_clock_ns()? / 1_000_000)
            .ok_or(RuntimeError::Denied)?;
        let openpc_fact_service::facts::FactSubject::TransactionVisibility {
            runtime_binding_id,
            ..
        } = &record.identity.typed_subject
        else {
            return Err(RuntimeError::InvalidAuthorization);
        };
        if runtime_binding_id != &read.runtime_binding_id
            || record.identity.chain_anchor.block_height != read.block_number
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(Some(record))
    }
    pub(crate) fn require_ptv_read(
        &self,
        request: &pc_runtime_types::RuntimeRequest,
        grant: &WorkloadAuthorization,
        anchor: Option<&openpc_multi_rpc::route_witness::ChainAnchor>,
    ) -> RuntimeResult<()> {
        let Some(record) = self.ptv_read_record(request)? else {
            return Ok(());
        };
        let subject = self.captured.peer.subject();
        if grant
            .authorization
            .facts()
            .actor_subject
            .as_ref()
            .is_some_and(|actor| actor != &subject)
        {
            return Err(RuntimeError::Denied);
        }
        if !matches!(&record.value,openpc_fact_service::facts::FactObject::TransactionViewers{viewers,..} if viewers.binary_search(&subject).is_ok())
        {
            eprintln!(
                "{}",
                serde_json::json!({
                    "event":"ptv_audience_denied",
                    "traceId":self.captured.trace.as_str(),
                    "requestDigest":request.request_digest,
                    "capsuleDigest":self.captured.capsule_digest,
                })
            );
            return Err(RuntimeError::Denied);
        }
        if let Some(anchor) = anchor {
            let source = &record.identity.chain_anchor;
            if anchor.block_number != source.block_height
                || format!("0x{}", anchor.block_hash.as_str()) != source.block_hash
                || anchor.chain_id.to_string() != source.chain_id
            {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
        Ok(())
    }
}
impl CapturedRequestLease<'_> {
    pub(crate) fn ptv_submission(
        &self,
        grant: &WorkloadAuthorization,
    ) -> RuntimeResult<Option<openpc_multi_rpc::submission_ptv::PtvAdmission>> {
        if self.request.decoded.request().deployment.is_some() {
            return Ok(None);
        }
        let method = self.selected_policy()?;
        if method
            .configured_identity()?
            .ptv_recipient_policy()
            .is_none()
        {
            let envelope = crate::request_decode::strict_json_rpc_envelope(
                self.request.decoded.body(),
                self.request.decoded.body().len(),
            )?;
            if envelope["params"].as_array().is_some_and(|p| p.len() == 2) {
                return Err(RuntimeError::InvalidAuthorization);
            }
            return Ok(None);
        }
        let index = self
            .state
            .ptv
            .as_ref()
            .ok_or(RuntimeError::RuntimeUnavailable)?
            .index(&self.state.active)?;
        if !index.is_current(wall_clock_ns()? / 1_000_000) {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        let decoded = &self.request.decoded;
        let transaction = decoded
            .signed_transaction()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let sender = grant
            .authorization
            .facts()
            .actor_subject
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        Ok(Some(self.state.identities.human_transaction_audience(
            sender,
            &decoded.declared_ptv_viewers()?,
            grant.submission_wallet()?.id(),
            method,
            Digest::of(decoded.body()),
            decoded.request().request_digest.clone(),
            *transaction.hash(),
            wall_clock_ns()?,
        )?))
    }
}
