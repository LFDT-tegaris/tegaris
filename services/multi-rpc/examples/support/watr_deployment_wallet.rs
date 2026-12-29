//! Test-wallet input only, not chain evidence or Tegaris authority. The explicit
//! WATR scope protects the supplied signing key from cross-chain negative tests.
use super::{SigningKey, hex, sign_with_fees};
use openpc_multi_rpc::signed_transaction::{SignedTransaction, create2_address};
use serde::Deserialize;
use serde_json::json;
use sha3::{Digest, Keccak256};
use std::io::Read;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Input {
    chain_id: u64,
    genesis_hash: String,
    factory_address: String,
    factory_code: String,
    nonce: u64,
    mechanism: Mechanism,
    salt: Option<String>,
    maximum_fee_per_gas: u64,
    priority_fee_per_gas: u64,
    gas_limit: u64,
}

#[derive(Clone, Copy, Deserialize)]
enum Mechanism {
    #[serde(rename = "CREATE")]
    Create,
    #[serde(rename = "CREATE2")]
    Create2,
}

fn bytes(value: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let value = value.strip_prefix("0x").ok_or("hex prefix required")?;
    if !value.len().is_multiple_of(2) || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hexadecimal input".into());
    }
    (0..value.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).map_err(Into::into))
        .collect()
}

pub(super) fn wallet(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.len() != 1 {
        return Err("public WATR input file required; the 32-byte key is read from stdin".into());
    }
    let input: Input = serde_json::from_slice(&std::fs::read(&args[0])?)?;
    if input.chain_id != 92870
        || input.genesis_hash
            != "0x99ec9708a9610794e9e0ecca917b475be4c5bb08e1dd27aa04998da4db4326d5"
        || input.factory_address != "0x6388d66f936abe7ecbea0582d27b7fbeeb5aede3"
        || input.gas_limit == 0
        || input.gas_limit > 300_000
        || input.maximum_fee_per_gas == 0
        || input.priority_fee_per_gas > input.maximum_fee_per_gas
        || u128::from(input.gas_limit) * u128::from(input.maximum_fee_per_gas)
            > 50_000_000_000_000_000
    {
        return Err("input exceeds the authorized WATR test-wallet scope".into());
    }
    let factory: [u8; 20] = bytes(&input.factory_address)?
        .try_into()
        .map_err(|_| "factory address size rejected")?;
    let factory_code = bytes(&input.factory_code)?;
    let factory_code_hash = hex(&Keccak256::digest(&factory_code));
    if factory_code_hash != "0x6646d562d87ab002956ab28828dfde726b0cefc1194358cd4d81940c359b0da1" {
        return Err("supplied factory code differs from the verified WATR input".into());
    }
    let init = [0x60, 1, 0x60, 12, 0x60, 0, 0x39, 0x60, 1, 0x60, 0, 0xf3, 0];
    let mut encoded = Vec::new();
    let (mechanism, signature, arguments, expected_address) = match input.mechanism {
        Mechanism::Create => {
            if input.salt.is_some() {
                return Err("CREATE cannot carry CREATE2 salt".into());
            }
            encoded.extend([0; 31]);
            encoded.push(32);
            ("CREATE", "deployCreate(bytes)", "INIT_CODE", None)
        }
        Mechanism::Create2 => {
            let salt: [u8; 32] = bytes(input.salt.as_deref().ok_or("CREATE2 salt required")?)?
                .try_into()
                .map_err(|_| "CREATE2 salt size rejected")?;
            encoded.extend(salt);
            encoded.extend([0; 31]);
            encoded.push(64);
            (
                "CREATE2",
                "deployCreate2(bytes32,bytes)",
                "SALT_INIT_CODE",
                Some(hex(&create2_address(&factory, &salt, &init)?)),
            )
        }
    };
    encoded.extend([0; 31]);
    encoded.push(init.len() as u8);
    encoded.extend(init);
    encoded.resize(encoded.len().next_multiple_of(32), 0);
    let mut data = Keccak256::digest(signature.as_bytes())[..4].to_vec();
    data.extend(encoded);
    // The parent process reads the local .env and pipes exactly these bytes.
    // Neither the key nor a mainnet-signed negative case is emitted.
    let mut secret = [0; 32];
    let mut stdin = std::io::stdin().lock();
    stdin.read_exact(&mut secret)?;
    if stdin.read(&mut [0; 1])? != 0 {
        secret.fill(0);
        return Err("exactly 32 signing-key bytes required".into());
    }
    let key = SigningKey::from_bytes((&secret).into());
    secret.fill(0);
    let key = key?;
    let raw = sign_with_fees(
        &key,
        input.chain_id,
        input.nonce,
        Some(&factory),
        &data,
        [
            input.priority_fee_per_gas,
            input.maximum_fee_per_gas,
            input.gas_limit,
        ],
    );
    let transaction = SignedTransaction::decode(&raw)?;
    println!(
        "{}",
        json!({
            "chainId":input.chain_id.to_string(),"networkId":"watr-testnet",
            "genesisDigest":format!("sha256:{}", &input.genesis_hash[2..]),
            "sender":hex(transaction.signer()),"nonce":input.nonce,
            "mechanism":mechanism,"canonicalSignature":signature,"arguments":arguments,
            "factoryAddress":input.factory_address,"factoryCode":input.factory_code,
            "factoryCodeHash":factory_code_hash,"initCode":hex(&init),
            "runtimeCodeHash":hex(&Keccak256::digest([0])),"calldata":hex(&data),
            "signedTransaction":hex(&raw),"transactionHash":hex(transaction.hash()),
            "signingPayload":hex(transaction.unsigned().bytes()),"expectedAddress":expected_address,
            "maximumFeePerGas":input.maximum_fee_per_gas.to_string(),
            "priorityFeePerGas":input.priority_fee_per_gas.to_string(),"gasLimit":input.gas_limit.to_string()
        })
    );
    Ok(())
}
