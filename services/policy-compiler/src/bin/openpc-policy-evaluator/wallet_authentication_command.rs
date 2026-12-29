use pc_policy_core::{
    identity_human_prediction::{
        HumanAuthoritySelection, HumanPolicyPrediction, HumanRuntimeAuthorityRequest,
    },
    identity_wallet_source::RuntimeWalletBinding,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Input {
    prediction: HumanPolicyPrediction,
    wallet_binding_id: String,
    message: String,
    signature: String,
}

/// Source evaluation and address recovery only. Identity owns the stored
/// challenge, original expiry, one-use consumption and eventual lease issuance.
pub fn execute(value: Value) -> Result<Value, String> {
    let input: Input = serde_json::from_value(value).map_err(|_| "Wallet proof input rejected")?;
    let source = &input.prediction;
    let root = source
        .participant
        .get("id")
        .and_then(Value::as_str)
        .ok_or("Participant unavailable")?;
    let privacy = source
        .privacy
        .get("id")
        .and_then(Value::as_str)
        .ok_or("Privacy context unavailable")?;
    let (principal, selected) = source
        .runtime_roles_for(HumanRuntimeAuthorityRequest {
            participant: root,
            privacy,
            identity_subject: &source.identity_subject_id,
            assignment: None,
            selection: HumanAuthoritySelection::WalletAuthentication,
            resource: "",
            risk: "",
        })
        .map_err(|_| "Current human runtime authority unavailable")?;
    let wallets = source
        .wallet_bindings
        .iter()
        .filter(|value| {
            value.get("wallet_binding_id").and_then(Value::as_str) == Some(&input.wallet_binding_id)
        })
        .collect::<Vec<_>>();
    if wallets.len() != 1 {
        return Err("Wallet binding unavailable".into());
    }
    let wallet = RuntimeWalletBinding::parse(wallets[0]).map_err(|_| "Wallet source rejected")?;
    let chain = wallets[0]
        .get("chain_id")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or("Wallet chain rejected")?;
    if !wallet.current_for(root, privacy, &principal.id, chain) {
        return Err("Wallet binding unavailable".into());
    }
    let address = recover_address(&input.message, &input.signature)?;
    if &address != wallet.address() {
        return Err("Wallet proof binding rejected".into());
    }
    Ok(
        serde_json::json!({"identity":"OPENPC-WALLET-AUTHENTICATION-1","authority":"NONE",
      "principalId":principal.id,"identitySubjectId":source.identity_subject_id,"sourceDigest":source.source_digest,
      "validUntilNs":selected.valid_until_ns.to_string()}),
    )
}

fn recover_address(message: &str, signature: &str) -> Result<[u8; 20], String> {
    let signature = signature
        .strip_prefix("0x")
        .filter(|value| {
            value.len() == 130
                && value
                    .bytes()
                    .all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value))
        })
        .ok_or("Wallet signature rejected")?;
    let mut bytes = [0u8; 65];
    for (index, value) in bytes.iter_mut().enumerate() {
        *value = u8::from_str_radix(&signature[index * 2..index * 2 + 2], 16)
            .map_err(|_| "Wallet signature rejected")?;
    }
    pc_policy_core::wallet_rpc::recover_personal_sign(message, &bytes)
        .map_err(|_| "Wallet proof rejected".to_owned())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExplorerWalletProof {
    message: String,
    signature: String,
    wallet_address: String,
}

pub const EXPLORER_WALLET_SIGNATURE_COMMAND: &str = "VERIFY_EXPLORER_WALLET_SIGNATURE";

/// Explorer compares a signature to a challenge stored by Identity. This
/// primitive returns only proof of wallet control and issues no authority.
pub fn verify_explorer_signature(value: Value) -> Result<Value, String> {
    let input: ExplorerWalletProof =
        serde_json::from_value(value).map_err(|_| "Wallet proof input rejected")?;
    let address = recover_address(&input.message, &input.signature)?;
    let expected = format!("0x{}", crate::hex(&address));
    Ok(serde_json::json!({ "verified": input.wallet_address == expected }))
}
