//! Synthetic local-chain response with a valid 63-digit r quantity.
use serde_json::Value;
#[path = "../src/protected_target/visibility_response/signature_scalar.rs"]
mod signature_scalar;

fn transaction() -> Value {
    serde_json::from_str(include_str!("fixtures/ptv-legacy-short-signature.json")).unwrap()
}

#[test]
fn ptv_response_accepts_authenticated_short_and_padded_signature_integers() {
    let mut value = transaction();
    for padded in [false, true] {
        if padded {
            value["r"] = Value::String(format!(
                "0x0{}",
                value["r"].as_str().unwrap().trim_start_matches("0x")
            ));
        }
        openpc_multi_rpc::signed_transaction::SignedTransaction::from_rpc_response(&value).unwrap();
        signature_scalar::validate(&value["r"]).unwrap();
    }
}

#[test]
fn ptv_response_rejects_invalid_signature_encodings_and_forged_envelopes() {
    for invalid in ["0x", "0x0", "0x00", "0xgg", "0x01"] {
        let mut value = transaction();
        value["r"] = Value::String(invalid.into());
        assert!(signature_scalar::validate(&value["r"]).is_err());
    }
    let mut value = transaction();
    value["r"] = Value::String(format!("0x1{}", "0".repeat(64)));
    assert!(signature_scalar::validate(&value["r"]).is_err());
    let mut value = transaction();
    value["nonce"] = Value::String("0x253".into());
    assert!(
        openpc_multi_rpc::signed_transaction::SignedTransaction::from_rpc_response(&value).is_err()
    );
}
