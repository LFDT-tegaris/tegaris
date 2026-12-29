//! The existing protected request pipeline accepts real Human wallet credentials
//! on its ordinary RPC endpoint. Administrative/internal entrypoints stay closed.
use super::*;
impl ProtectedTargetOwner {
    pub(super) fn begin_human_request(
        &self,
        generation: &EnvoyGeneration,
        headers: &[(String, Vec<u8>)],
        trace: &RequestTraceId,
    ) -> RuntimeResult<Box<dyn ProtectedRequest>> {
        let one = |name: &str, value: &[u8]| {
            headers.iter().filter(|(n, _)| n == name).count() == 1
                && headers
                    .iter()
                    .any(|(n, v)| n == name && v.as_slice() == value)
        };
        if !one(":method", b"POST")
            || !one(":path", b"/")
            || analysis::request_analysis_id(headers)?.is_some()
        {
            return Err(RuntimeError::Denied);
        }
        let captured = self.state.capture_human(headers, generation, trace)?;
        Ok(Box::new(TargetRequest {
            event_context: None,
            event_reads: self.event_reads.clone(),
            trace: trace.clone(),
            analysis_id: None,
            analysis_exporter: None,
            deployment_worker_key: None,
            deployment_close_signer: None,
            state: self.state.clone(),
            peer: None,
            captured: Some(Ok(captured)),
            assertion: None,
            request_id: None,
            route: None,
            submission_outcome: None,
            replacement: None,
            body: None,
            broker: self.broker.clone(),
            submissions: self.submissions.clone(),
            handoffs: self.handoffs.clone(),
            authority: self.authority.clone(),
            transport_evidence: self.transport_evidence.clone(),
            recorded_unbound_denial: None,
            decode: self.decode.clone(),
        }))
    }
}
