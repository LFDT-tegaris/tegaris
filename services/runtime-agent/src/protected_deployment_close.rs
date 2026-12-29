//! Private managed-close decoder. Original signed inputs are historical data;
//! only the current verified peer/Identity owner can request the native barrier.
use super::*;
use openpc_multi_rpc::{
    deployment::{
        custody::DeploymentHandoff,
        intent::PreparedDeploymentIntent,
        no_start::{HistoricalHandoff, PURPOSE},
    },
    signed_transaction::SignedTransaction,
};
use pc_policy_core::deployment_policy::AdmittedDeploymentPolicy;
use pc_runtime_types::{PurposeSigner, SignedEnvelope};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CloseUnstarted {
    schema_version: String,
    request_id: String,
    publication: AdmittedDeploymentPolicy,
    preparation_bytes: String,
    signed_transaction: String,
    handoff: SignedEnvelope<DeploymentHandoff>,
}

fn bytes(value: &str, maximum: usize) -> RuntimeResult<Vec<u8>> {
    let text = value.strip_prefix("0x").ok_or(RuntimeError::InvalidInput)?;
    if text.is_empty()
        || text.len() > maximum * 2
        || !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(RuntimeError::InvalidInput);
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            u8::from_str_radix(
                std::str::from_utf8(p).map_err(|_| RuntimeError::InvalidInput)?,
                16,
            )
            .map_err(|_| RuntimeError::InvalidInput)
        })
        .collect()
}

impl ProtectedTargetOwner {
    pub fn with_deployment_close_signer(mut self, key: [u8; 32]) -> RuntimeResult<Self> {
        let signer = PurposeSigner::from_secret_bytes(PURPOSE, key)?;
        self.submissions
            .as_ref()
            .ok_or(RuntimeError::Denied)?
            .validate_no_start_signer(&signer)?;
        self.deployment_close_signer = Some(Arc::new(signer));
        Ok(self)
    }
}

impl TargetRequest {
    pub(super) fn close_unstarted_deployment(&mut self, body: &[u8]) -> RuntimeResult<Vec<u8>> {
        if self.analysis_id.is_some()
            || self.route.is_some()
            || self.body.is_some()
            || body.len() > self.decode.maximum_request_bytes
        {
            return Err(RuntimeError::InvalidInput);
        }
        let value = openpc_multi_rpc::parse_strict_json(body, 64)
            .map_err(|_| RuntimeError::InvalidInput)?;
        let request: CloseUnstarted =
            serde_json::from_value(value).map_err(|_| RuntimeError::InvalidInput)?;
        if request.schema_version != "PC-DEPLOYMENT-CLOSE-UNSEEN-1"
            || request.request_id != request.handoff.claims.command_id
        {
            return Err(RuntimeError::InvalidInput);
        }
        let record = bytes(&request.preparation_bytes, 1_048_576)?;
        let transaction = SignedTransaction::decode(&bytes(&request.signed_transaction, 131_072)?)
            .map_err(|_| RuntimeError::InvalidInput)?;
        let prepared = PreparedDeploymentIntent::restore(&record, &request.publication)?;
        let original = HistoricalHandoff::verify_expired(
            self.deployment_worker_key
                .as_deref()
                .ok_or(RuntimeError::Denied)?,
            &canonical_bytes(&request.handoff)?,
            &prepared,
            &request.publication,
            &transaction,
            crate::target_state::wall_clock_ns()? / 1_000_000,
        )?;
        let captured = self.captured.take().ok_or(RuntimeError::Replay)??;
        let assertion = self
            .assertion
            .take()
            .ok_or(RuntimeError::InvalidAuthorization)??;
        let proof = captured.close_expired_unseen_deployment(
            self.submissions.as_deref().ok_or(RuntimeError::Denied)?,
            &original,
            &assertion,
            self.deployment_close_signer
                .as_deref()
                .ok_or(RuntimeError::Denied)?,
        )?;
        eprintln!(
            "{}",
            serde_json::json!({"event":"deployment_no_start_closure_durable","commandId":request.request_id,"traceId":self.trace.as_str(),"proofDigest":Digest::of(&proof),"broadcasts":0})
        );
        let response = canonical_bytes(&serde_json::json!({
            "schemaVersion":"PC-DEPLOYMENT-NO-START-CLOSURE-RESPONSE-1",
            "requestId":request.request_id,"runtimePermission":"NONE",
            "closureProof":format!("0x{}", proof.iter().map(|b|format!("{b:02x}")).collect::<String>()),
        }))?;
        if response.len() as u64 > self.decode.maximum_response_bytes {
            return Err(RuntimeError::BudgetExhausted);
        }
        self.body = Some(body.to_vec());
        self.request_id = Some(request.request_id);
        Ok(response)
    }
}
