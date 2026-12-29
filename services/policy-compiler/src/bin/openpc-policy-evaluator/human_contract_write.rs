//! Prospective write validation reuses the actual EVM decoder. It needs neither
//! an RPC lease nor signing material and never broadcasts a transaction.
use openpc_multi_rpc::signed_transaction::UnsignedTransaction;
use pc_policy_core::{
    contract_simulation::ContractSimulationInput, identity_wallet_source::RuntimeWalletBinding,
};

fn bytes(value: &str) -> Result<Vec<u8>, String> {
    let raw = value
        .strip_prefix("0x")
        .ok_or("Unsigned transaction encoding rejected")?;
    if raw.is_empty()
        || raw.len() > pc_policy_core::transaction_policy::MAX_RAW_TRANSACTION_BYTES * 2
        || !raw.len().is_multiple_of(2)
        || !raw
            .bytes()
            .all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value))
    {
        return Err("Unsigned transaction encoding rejected".into());
    }
    raw.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|value| {
            std::str::from_utf8(value)
                .ok()
                .and_then(|value| u8::from_str_radix(value, 16).ok())
                .ok_or_else(|| "Unsigned transaction encoding rejected".to_owned())
        })
        .collect()
}
fn hex(value: &[u8]) -> String {
    format!(
        "0x{}",
        value
            .iter()
            .map(|value| format!("{value:02x}"))
            .collect::<String>()
    )
}

pub fn validate(input: &ContractSimulationInput) -> Result<(), String> {
    if input.actor.human_identity_subject_id.is_none() {
        if input.request.unsigned_transaction.is_some() || input.request.wallet_binding_id.is_some()
        {
            return Err("Unsigned human context required".into());
        }
        return Ok(());
    }
    if input.request.method != "eth_sendRawTransaction" {
        if input.request.unsigned_transaction.is_some() || input.request.wallet_binding_id.is_some()
        {
            return Err("Unexpected read transaction context".into());
        }
        return Ok(());
    }
    let encoded = input
        .request
        .unsigned_transaction
        .as_deref()
        .ok_or("Human write requires a complete unsigned transaction")?;
    let binding = input
        .request
        .wallet_binding_id
        .as_deref()
        .ok_or("Human sender wallet binding required")?;
    let raw = bytes(encoded)?;
    let transaction =
        UnsignedTransaction::decode(&raw).map_err(|_| "Unsigned transaction rejected")?;
    let matching = input
        .admitted
        .iter()
        .filter(|policy| policy.asset_id == input.request.contract_method_policy_id)
        .collect::<Vec<_>>();
    if matching.len() != 1 {
        return Err("Simulation method binding unavailable".into());
    }
    let policy = matching[0];
    let transaction_policy = policy
        .transaction_policy
        .as_ref()
        .ok_or("Transaction policy required")?;
    transaction
        .enforce_policy(transaction_policy)
        .map_err(|_| "Prospective transaction limits rejected")?;
    // Supported envelopes add at most 75 bytes for v/r/s plus list-header growth.
    // A conservative bound checks the eventual signed envelope without requiring
    // an early signature. Runtime independently verifies the actual signed bytes.
    const MAXIMUM_SIGNATURE_OVERHEAD: usize = 80;
    if raw
        .len()
        .checked_add(MAXIMUM_SIGNATURE_OVERHEAD)
        .is_none_or(|length| length > transaction_policy.maximum_raw_transaction_bytes)
        || policy.chain_id != transaction.chain_id().to_string()
        || hex(transaction.data()) != input.request.calldata
        || transaction.destination().is_none_or(|value| {
            !hex(value).eq_ignore_ascii_case(
                policy
                    .proxy_address
                    .as_deref()
                    .unwrap_or(&policy.contract_address),
            )
        })
    {
        return Err("Unsigned transaction differs from reviewed method binding".into());
    }
    let prediction = input
        .human_prediction
        .as_ref()
        .ok_or("Human authority source required")?;
    let wallets = prediction
        .wallet_bindings
        .iter()
        .filter(|value| {
            value
                .get("wallet_binding_id")
                .and_then(|value| value.as_str())
                == Some(binding)
        })
        .collect::<Vec<_>>();
    if wallets.len() != 1 {
        return Err("Human sender wallet unavailable".into());
    }
    let wallet = RuntimeWalletBinding::parse(wallets[0])
        .map_err(|_| "Human sender wallet source rejected")?;
    if !wallet.current_for(
        &input.document.participant_id,
        &input.document.privacy_domain_id,
        &prediction.principal_id,
        transaction.chain_id(),
    ) {
        return Err("Human sender wallet source rejected".into());
    }
    Ok(())
}
