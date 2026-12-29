//! Read only proof verification against original signed custody. Never emits
//! an executable capability or treats a missing journal as a terminal result.
use super::deployment_intent_command::decode;
use openpc_multi_rpc::{
    deployment::{
        intent::PreparedDeploymentIntent,
        no_start::{HistoricalHandoff, NoStartClosure, SCHEMA},
    },
    signed_transaction::SignedTransaction,
};
use pc_policy_core::deployment_policy::AdmittedDeploymentPolicy;
use pc_runtime_types::Digest;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Read {
    publication: AdmittedDeploymentPolicy,
    record_bytes: String,
    signed_transaction: String,
    handoff_bytes: String,
    worker_verification_key: String,
    verification_key: String,
    signed_bytes: String,
    command_id: String,
    attempt_id: String,
}
pub fn execute(value: Value) -> Result<Value, ()> {
    let input: Read = serde_json::from_value(value).map_err(|_| ())?;
    let bytes = decode(&input.signed_bytes)?;
    let key = decode(&input.verification_key)?;
    let signed = NoStartClosure::read_signed(&bytes, &key).map_err(|_| ())?;
    let prepared =
        PreparedDeploymentIntent::restore(&decode(&input.record_bytes)?, &input.publication)
            .map_err(|_| ())?;
    let transaction =
        SignedTransaction::decode(&decode(&input.signed_transaction)?).map_err(|_| ())?;
    let original = HistoricalHandoff::verify_expired(
        &decode(&input.worker_verification_key)?,
        &decode(&input.handoff_bytes)?,
        &prepared,
        &input.publication,
        &transaction,
        signed.observed_at_ms(),
    )
    .map_err(|_| ())?;
    let proof = original.verify_closure(&bytes, &key).map_err(|_| ())?;
    if proof.binding().command_id != input.command_id
        || proof.binding().attempt_id != input.attempt_id
    {
        return Err(());
    }
    let observed = proof.observed_at().map_err(|_| ())?;
    let digest = Digest::of(bytes);
    Ok(
        json!({"identity":SCHEMA,"authority":"NONE","resultDigest":digest,"sequence":proof.journal_sequence().to_string(),"observedAt":observed,
        "status":{"operationId":format!("urn:openpc:operation:{}",input.command_id),"signedTransactionHash":proof.binding().transaction_hash,"attemptId":input.attempt_id,"evidenceDigest":digest,"state":"REJECTED","truthState":"NOT_BROADCAST"},
        "outcome":{"attempt":null,"occurrence":null,"invalidation":null},"association":null}),
    )
}
