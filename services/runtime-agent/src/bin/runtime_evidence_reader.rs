//! Bounded off-path adapter over the authoritative spool and primary activation
//! receipt owners. Host worker configuration supplies paths, keys and scope.
use openpc_runtime_agent::{
    RuntimeWireVerifier,
    decision_evidence::{EvidenceSpoolBinding, read_spool_for_export},
};
use pc_runtime_types::Digest;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
#[path = "runtime_evidence_reader/refresh.rs"]
mod refresh;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Failure {
    Unavailable,
    Rejected,
}
impl Failure {
    // Closed diagnostics only: never format the underlying error or input.
    fn diagnostic(self) -> &'static [u8] {
        match self {
            Self::Unavailable => b"{\"version\":1,\"code\":\"UNAVAILABLE\"}\n",
            Self::Rejected => b"{\"version\":1,\"code\":\"REJECTED\"}\n",
        }
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(tag = "command", content = "value", deny_unknown_fields)]
enum Input {
    VerifyRefresh(refresh::RefreshInput),
    Read {
        directory: PathBuf,
        binding: EvidenceSpoolBinding,
        key_file: PathBuf,
        after_sequence: u64,
        prior_source_digest: Option<Digest>,
    },
    VerifyDeployment {
        target_runtime_id: String,
        signer_id: String,
        public_key_file: PathBuf,
        receipt: String,
        capsule_digest: Digest,
        contract_set_manifest_digest: Digest,
        complete_component_set_digest: Digest,
        stored_receipt_json: String,
        stored_receipt_digest: Digest,
    },
    VerifyObserved {
        target_runtime_id: String,
        signer_id: String,
        public_key_file: PathBuf,
        acknowledgement: String,
        capsule_digest: Digest,
        generation: String,
        agent_sequence: String,
    },
    VerifyActivations {
        target_runtime_id: String,
        signer_id: String,
        public_key_file: PathBuf,
        receipts: BTreeMap<String, String>,
        records: Vec<ExpectedActivation>,
    },
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ExpectedActivation {
    capsule_digest: Digest,
    reserved_at_ns: String,
}

fn hex(value: &str) -> Result<Vec<u8>, ()> {
    hex_bounded(value, 262_144)
}
fn hex_bounded(value: &str, maximum_bytes: usize) -> Result<Vec<u8>, ()> {
    if value.is_empty()
        || !value.len().is_multiple_of(2)
        || value.len() > maximum_bytes.saturating_mul(2)
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(());
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| ()))
        .collect()
}
fn key_file(path: &Path) -> Result<[u8; 32], Failure> {
    if !path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(Failure::Rejected);
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| Failure::Unavailable)?;
    if !metadata.is_file() || metadata.len() > 128 {
        return Err(Failure::Rejected);
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|_| Failure::Unavailable)?
        .take(129)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Unavailable)?;
    if bytes.len() > 128 {
        return Err(Failure::Rejected);
    }
    // UTF-8/hex rejection is not filesystem unavailability.
    let text = std::str::from_utf8(&bytes).map_err(|_| Failure::Rejected)?;
    hex(text.trim())
        .map_err(|_| Failure::Rejected)?
        .try_into()
        .map_err(|_| Failure::Rejected)
}
// Match the serving target's existing signed-observation transport horizon.
// This readback authenticates an observation; it grants no business permission.
const OBSERVATION_FRESHNESS_NS: u64 = 15_000_000_000;
fn require_observed_current(
    ack: &openpc_runtime_agent::RuntimeActivationAck,
    target: &str,
    signer: &str,
    capsule: &Digest,
    generation: u64,
    sequence: u64,
    now_ns: u64,
) -> Result<u64, Failure> {
    let expires = ack
        .acknowledged_at_ns
        .checked_add(OBSERVATION_FRESHNESS_NS)
        .ok_or(Failure::Rejected)?;
    if ack.target_runtime_id != target
        || ack.signer_id != signer
        || &ack.capsule_digest != capsule
        || ack.generation != generation
        || ack.agent_sequence != sequence
        || generation == 0
        || sequence == 0
        || ack.status != 1
        || ack.reason_code != "REQUEST_OBSERVED"
        || ack.acknowledged_at_ns == 0
        || ack.acknowledged_at_ns > now_ns
        || now_ns >= expires
    {
        return Err(Failure::Rejected);
    }
    Ok(expires)
}

fn execute(input: Input) -> Result<serde_json::Value, Failure> {
    match input {
        Input::VerifyRefresh(value) => refresh::verify(value),
        Input::Read {
            directory,
            binding,
            key_file: path,
            after_sequence,
            prior_source_digest,
        } => {
            if !directory.is_absolute() {
                return Err(Failure::Rejected);
            }
            let records = read_spool_for_export(
                &directory,
                &binding,
                key_file(&path)?,
                after_sequence,
                prior_source_digest.as_ref(),
            )
            // RuntimeUnavailable also represents malformed stored JSON and
            // unsafe storage shapes. Its cause is not classified by this API.
            .map_err(|_| Failure::Rejected)?;
            serde_json::to_value(records).map_err(|_| Failure::Rejected)
        }
        Input::VerifyDeployment {
            target_runtime_id,
            signer_id,
            public_key_file,
            receipt,
            capsule_digest,
            contract_set_manifest_digest,
            complete_component_set_digest,
            stored_receipt_json,
            stored_receipt_digest,
        } => {
            let public_key = key_file(&public_key_file)?;
            let verifier = RuntimeWireVerifier::from_public_key_bytes(&public_key)
                .map_err(|_| Failure::Rejected)?;
            let signed = verifier
                .verify_receipt(&hex(&receipt).map_err(|_| Failure::Rejected)?)
                .map_err(|_| Failure::Rejected)?;
            if signed.target_runtime_id != target_runtime_id
                || signed.signer_id != signer_id
                || signed.capsule_digest != capsule_digest
                || signed.contract_set_manifest_digest != contract_set_manifest_digest
                || signed.complete_component_set_digest != complete_component_set_digest
                || signed.status != 1
                || signed.reason_code != "ACTIVE_LOCAL"
            {
                return Err(Failure::Rejected);
            }
            // Parse the native JSON text here so u64 evidence never passes
            // through a lossy JavaScript Number before digest verification.
            let mut stored: serde_json::Value =
                serde_json::from_str(&stored_receipt_json).map_err(|_| Failure::Rejected)?;
            if Digest::of(serde_json::to_vec(&stored).map_err(|_| Failure::Rejected)?)
                != stored_receipt_digest
            {
                return Err(Failure::Rejected);
            }
            let object = stored.as_object_mut().ok_or(Failure::Rejected)?;
            if object.remove("activationReceiptCoseHex") != Some(serde_json::Value::String(receipt))
            {
                return Err(Failure::Rejected);
            }
            let capsule_generation = object
                .remove("capsuleGeneration")
                .and_then(|v| v.as_u64())
                .filter(|v| *v > 0)
                .ok_or(Failure::Rejected)?;
            let stored_signed: openpc_runtime_agent::TargetActivationReceipt =
                serde_json::from_value(stored).map_err(|_| Failure::Rejected)?;
            if stored_signed != signed {
                return Err(Failure::Rejected);
            }
            let mut safe_receipt = serde_json::to_value(&signed).map_err(|_| Failure::Rejected)?;
            safe_receipt["observed_at_ns"] = signed.observed_at_ns.to_string().into();
            safe_receipt["agent_sequence"] = signed.agent_sequence.to_string().into();
            // Installed evidence only: native currentness and business authority
            // remain with the durable deployment and live journal consumers.
            Ok(serde_json::json!({
                "verified":true,"authority":"NONE",
                "verificationKeyDigest":Digest::of(public_key),
                "storedReceiptDigest":stored_receipt_digest,
                "capsuleGeneration":capsule_generation.to_string(),
                "receipt":safe_receipt,
            }))
        }
        Input::VerifyObserved {
            target_runtime_id,
            signer_id,
            public_key_file,
            acknowledgement,
            capsule_digest,
            generation,
            agent_sequence,
        } => {
            let ordinal = |value: &str| -> Result<u64, Failure> {
                if value.is_empty()
                    || value.len() > 20
                    || value.starts_with('0')
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(Failure::Rejected);
                }
                value.parse().map_err(|_| Failure::Rejected)
            };
            let generation = ordinal(&generation)?;
            let agent_sequence = ordinal(&agent_sequence)?;
            let key = key_file(&public_key_file)?;
            let verifier =
                RuntimeWireVerifier::from_public_key_bytes(&key).map_err(|_| Failure::Rejected)?;
            let signed = hex(&acknowledgement).map_err(|_| Failure::Rejected)?;
            let ack = verifier
                .verify_ack(&signed)
                .map_err(|_| Failure::Rejected)?;
            let now_ns = u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| Failure::Unavailable)?
                    .as_nanos(),
            )
            .map_err(|_| Failure::Unavailable)?;
            let expires = require_observed_current(
                &ack,
                &target_runtime_id,
                &signer_id,
                &capsule_digest,
                generation,
                agent_sequence,
                now_ns,
            )?;
            let mut safe_ack = serde_json::to_value(&ack).map_err(|_| Failure::Rejected)?;
            for (field, value) in [
                ("generation", ack.generation),
                ("agent_sequence", ack.agent_sequence),
                ("acknowledged_at_ns", ack.acknowledged_at_ns),
            ] {
                safe_ack[field] = value.to_string().into();
            }
            Ok(serde_json::json!({"verified":true,"authority":"NONE",
                "verificationKeyDigest":Digest::of(key),
                "acknowledgementDigest":Digest::of(&signed),
                "observedAtNs":now_ns.to_string(),"expiresAtNs":expires.to_string(),
                "acknowledgement":safe_ack}))
        }
        Input::VerifyActivations {
            target_runtime_id,
            signer_id,
            public_key_file,
            receipts,
            records,
        } => {
            if records.is_empty() || records.len() > 8 || receipts.is_empty() || receipts.len() > 8
            {
                return Err(Failure::Rejected);
            }
            let public_key = key_file(&public_key_file)?;
            let verifier = RuntimeWireVerifier::from_public_key_bytes(&public_key)
                .map_err(|_| Failure::Rejected)?;
            let mut verified = BTreeMap::new();
            for (digest, bytes) in receipts {
                let receipt = verifier
                    .verify_receipt(&hex(&bytes).map_err(|_| Failure::Rejected)?)
                    .map_err(|_| Failure::Rejected)?;
                if receipt.target_runtime_id != target_runtime_id
                    || receipt.signer_id != signer_id
                    || receipt.capsule_digest.as_str() != digest
                    || receipt.status != 1
                    || receipt.reason_code != "ACTIVE_LOCAL"
                {
                    return Err(Failure::Rejected);
                }
                verified.insert(digest, receipt.observed_at_ns);
            }
            for record in records {
                if *verified
                    .get(record.capsule_digest.as_str())
                    .ok_or(Failure::Rejected)?
                    > record
                        .reserved_at_ns
                        .parse::<u64>()
                        .map_err(|_| Failure::Rejected)?
                {
                    return Err(Failure::Rejected);
                }
            }
            Ok(
                serde_json::json!({"verified":true,"authority":"NONE", "verificationKeyDigest": Digest::of(public_key)}),
            )
        }
    }
}
fn run(input: impl Read, stdout: &mut impl Write, stderr: &mut impl Write) -> u8 {
    // One refresh includes a bounded capsule and its historical base in the
    // lineage. Only this command needs the larger envelope; ordinary commands
    // retain their original two-MiB bound. No batching of refresh custody.
    const MAXIMUM_REFRESH_INPUT: usize = 5 * 1024 * 1024;
    let mut bytes = Vec::new();
    let result = input
        .take((MAXIMUM_REFRESH_INPUT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Rejected)
        .and({
            if bytes.len() > MAXIMUM_REFRESH_INPUT {
                Err(Failure::Rejected)
            } else {
                Ok(())
            }
        })
        .and_then(|_| serde_json::from_slice(&bytes).map_err(|_| Failure::Rejected))
        .and_then(|input| {
            if !matches!(&input, Input::VerifyRefresh(_)) && bytes.len() > 2_097_152 {
                return Err(Failure::Rejected);
            }
            execute(input)
        });
    let failure = match result {
        Ok(result) if writeln!(stdout, "{result}").is_ok() => return 0,
        Ok(_) => Failure::Rejected,
        Err(failure) => failure,
    };
    // A broken output pipe must not trigger panic diagnostics containing input.
    let _ = stderr.write_all(failure.diagnostic());
    1
}

fn main() -> ExitCode {
    ExitCode::from(run(
        io::stdin().lock(),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openpc_runtime_agent::decision_evidence::DecisionEvidenceStore;
    use openpc_runtime_agent::{RuntimeWireSigner, TargetActivationReceipt};
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    fn wire(bytes: &[u8]) -> (u8, Vec<u8>, Vec<u8>) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run(bytes, &mut stdout, &mut stderr);
        (exit, stdout, stderr)
    }

    fn assert_wire_failure(input: Input, expected: &[u8]) {
        let (exit, stdout, stderr) = wire(&serde_json::to_vec(&input).unwrap());
        assert_eq!(exit, 1);
        assert!(
            stdout.is_empty(),
            "failure must not look like an empty batch"
        );
        assert_eq!(stderr, expected);
        assert!(stderr.len() <= 128);
        assert_eq!(stderr.iter().filter(|&&byte| byte == b'\n').count(), 1);
    }

    fn assert_wire_success(input: Input, expected: serde_json::Value) {
        assert_eq!(
            wire(&serde_json::to_vec(&input).unwrap()),
            (0, format!("{expected}\n").into_bytes(), vec![])
        );
    }

    fn test_directory(prefix: &str) -> PathBuf {
        let root = std::env::var_os("OPENPC_LOCAL_RUNTIME_TMP_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .unwrap();
        let directory = root.join(format!("{prefix}-{}", uuid::Uuid::now_v7()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        directory
    }

    struct SpoolFixture {
        root: PathBuf,
        directory: PathBuf,
        binding: EvidenceSpoolBinding,
        key: PathBuf,
    }
    impl SpoolFixture {
        fn new() -> Self {
            let root = test_directory("native-spool-reader");
            let directory = root.join("spool");
            let binding = EvidenceSpoolBinding {
                participant_id: uuid::Uuid::now_v7().to_string(),
                privacy_domain_id: uuid::Uuid::now_v7().to_string(),
                target_runtime_id: "reader-runtime".into(),
                spool_id: "reader-spool".into(),
                key_id: "reader-key".into(),
            };
            drop(
                DecisionEvidenceStore::open_sealed(&directory, binding.clone(), [53; 32], 8)
                    .unwrap(),
            );
            let key = root.join("spool.key");
            Self {
                root,
                directory,
                binding,
                key,
            }
        }
        fn install_key(&self) {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&self.key)
                .unwrap();
            file.write_all("35".repeat(32).as_bytes()).unwrap();
            file.sync_all().unwrap();
        }
        fn request(&self, path: &Path) -> Input {
            Input::Read {
                directory: self.directory.clone(),
                binding: self.binding.clone(),
                key_file: path.to_owned(),
                after_sequence: 0,
                prior_source_digest: None,
            }
        }
    }
    impl Drop for SpoolFixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[test]
    fn missing_and_restored_reader_key_preserves_the_exact_committed_spool() {
        let f = SpoolFixture::new();
        let committed = f.directory.join("sealed-decisions.json");
        let original = fs::read(&committed).unwrap();
        let pending = f.directory.join("sealed-decisions.next");
        fs::write(&pending, b"off-path reader must not perform recovery").unwrap();
        // Key absence is not an empty result, successful export or new spool.
        assert_eq!(execute(f.request(&f.key)), Err(Failure::Unavailable));
        assert_wire_failure(
            f.request(&f.key),
            b"{\"version\":1,\"code\":\"UNAVAILABLE\"}\n",
        );
        assert_eq!(fs::read(&committed).unwrap(), original);
        f.install_key();
        assert_eq!(execute(f.request(&f.key)).unwrap(), serde_json::json!([]));
        assert_wire_success(f.request(&f.key), serde_json::json!([]));
        fs::remove_file(&f.key).unwrap();
        assert_eq!(execute(f.request(&f.key)), Err(Failure::Unavailable));
        assert_wire_failure(
            f.request(&f.key),
            b"{\"version\":1,\"code\":\"UNAVAILABLE\"}\n",
        );
        f.install_key();
        assert_eq!(execute(f.request(&f.key)).unwrap(), serde_json::json!([]));
        assert_wire_success(f.request(&f.key), serde_json::json!([]));
        assert_eq!(fs::read(&committed).unwrap(), original);
        assert_eq!(
            fs::read(&pending).unwrap(),
            b"off-path reader must not perform recovery"
        );
        assert!(!f.directory.join("decisions.json").exists());
    }

    #[test]
    fn rejected_key_inputs_scope_and_cursor_never_become_successful_empty_export() {
        let f = SpoolFixture::new();
        let original = fs::read(f.directory.join("sealed-decisions.json")).unwrap();
        assert_eq!(
            execute(f.request(Path::new("relative.key"))),
            Err(Failure::Rejected)
        );
        assert_eq!(execute(f.request(&f.root)), Err(Failure::Rejected));
        let nul_path = f.root.join("private\0key");
        for path in [
            Path::new("relative.key"),
            f.root.as_path(),
            nul_path.as_path(),
        ] {
            assert_wire_failure(f.request(path), b"{\"version\":1,\"code\":\"REJECTED\"}\n");
        }
        for bytes in [
            String::new(),
            "35".repeat(31),
            "35".repeat(33),
            "gg".repeat(32),
            "35".repeat(65),
            "36".repeat(32), // Well-formed but cryptographically wrong.
        ] {
            fs::write(&f.key, bytes).unwrap();
            assert_eq!(execute(f.request(&f.key)), Err(Failure::Rejected));
            assert_wire_failure(
                f.request(&f.key),
                b"{\"version\":1,\"code\":\"REJECTED\"}\n",
            );
            assert_eq!(
                fs::read(f.directory.join("sealed-decisions.json")).unwrap(),
                original
            );
        }
        fs::remove_file(&f.key).unwrap();
        f.install_key();
        let symlink = f.root.join("redirected.key");
        std::os::unix::fs::symlink(&f.key, &symlink).unwrap();
        assert_eq!(execute(f.request(&symlink)), Err(Failure::Rejected));
        assert_wire_failure(
            f.request(&symlink),
            b"{\"version\":1,\"code\":\"REJECTED\"}\n",
        );
        let mut binding = f.binding.clone();
        binding.privacy_domain_id = uuid::Uuid::now_v7().to_string();
        assert_eq!(
            execute(Input::Read {
                directory: f.directory.clone(),
                binding,
                key_file: f.key.clone(),
                after_sequence: 0,
                prior_source_digest: None,
            }),
            Err(Failure::Rejected)
        );
        for (after_sequence, prior_source_digest) in [
            (0, Some(Digest::of(b"invented"))),
            (1, None),
            (1, Some(Digest::of(b"invented"))),
        ] {
            assert_eq!(
                execute(Input::Read {
                    directory: f.directory.clone(),
                    binding: f.binding.clone(),
                    key_file: f.key.clone(),
                    after_sequence,
                    prior_source_digest,
                }),
                Err(Failure::Rejected)
            );
        }
        assert_eq!(execute(f.request(&f.key)).unwrap(), serde_json::json!([]));
        assert_eq!(
            fs::read(f.directory.join("sealed-decisions.json")).unwrap(),
            original
        );
    }

    #[test]
    fn malformed_input_and_key_encoding_emit_only_fixed_rejection() {
        for bytes in [
            b"private-malformed-input".to_vec(),
            vec![0xff],
            br#"{"command":"Unknown","value":{"key":"private-value"}}"#.to_vec(),
            vec![b' '; 2_097_153],
        ] {
            assert_eq!(
                wire(&bytes),
                (
                    1,
                    vec![],
                    b"{\"version\":1,\"code\":\"REJECTED\"}\n".to_vec()
                )
            );
        }
        let f = SpoolFixture::new();
        fs::write(&f.key, [0xff; 64]).unwrap();
        assert_wire_failure(
            f.request(&f.key),
            b"{\"version\":1,\"code\":\"REJECTED\"}\n",
        );
        fs::remove_file(&f.key).unwrap();
        f.install_key();
        let mut input = serde_json::to_value(f.request(&f.key)).unwrap();
        input["value"]["unexpected"] = "private-field".into();
        assert_eq!(
            wire(&serde_json::to_vec(&input).unwrap()),
            (
                1,
                vec![],
                b"{\"version\":1,\"code\":\"REJECTED\"}\n".to_vec()
            )
        );
    }

    #[test]
    fn ambiguous_spool_read_failures_remain_rejected_without_mutation() {
        let f = SpoolFixture::new();
        f.install_key();
        let committed = f.directory.join("sealed-decisions.json");
        let original = fs::read(&committed).unwrap();
        fs::remove_file(&committed).unwrap();
        assert_wire_failure(
            f.request(&f.key),
            b"{\"version\":1,\"code\":\"REJECTED\"}\n",
        );
        assert!(!committed.exists());
        fs::write(&committed, b"private-malformed-stored-state").unwrap();
        assert_wire_failure(
            f.request(&f.key),
            b"{\"version\":1,\"code\":\"REJECTED\"}\n",
        );
        assert_eq!(
            fs::read(&committed).unwrap(),
            b"private-malformed-stored-state"
        );
        fs::write(&committed, &original).unwrap();
        assert_wire_success(f.request(&f.key), serde_json::json!([]));
        assert_eq!(fs::read(&committed).unwrap(), original);
    }

    #[test]
    fn archive_activation_uses_primary_receipt_trust_exact_target_capsule_and_time() {
        let root = test_directory("rpc-source-trust");
        let key = root.join("agent-public.hex");
        let signer = RuntimeWireSigner::from_secret_bytes([71; 32]).unwrap();
        let hex_encode =
            |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        fs::write(&key, hex_encode(&signer.verifier().public_key_bytes())).unwrap();
        let capsule = Digest::of(b"actual-capsule");
        let receipt = TargetActivationReceipt {
            receipt_id: uuid::Uuid::now_v7().to_string(),
            target_runtime_id: "runtime-one".into(),
            capsule_digest: capsule.clone(),
            contract_set_manifest_digest: Digest::of(b"contracts"),
            complete_component_set_digest: Digest::of(b"components"),
            status: 1,
            reason_code: "ACTIVE_LOCAL".into(),
            observed_at_ns: 1_791_638_123_456_789_123,
            agent_sequence: 9_007_199_254_740_993,
            signer_id: "runtime-agent".into(),
        };
        let signed = hex_encode(&signer.sign_receipt(&receipt).unwrap());
        let request =
            |target: &str, expected: Digest, time: u64, bytes: &str| Input::VerifyActivations {
                target_runtime_id: target.into(),
                signer_id: "runtime-agent".into(),
                public_key_file: key.clone(),
                receipts: BTreeMap::from([(capsule.as_str().into(), bytes.into())]),
                records: vec![ExpectedActivation {
                    capsule_digest: expected,
                    reserved_at_ns: time.to_string(),
                }],
            };
        assert_eq!(
            execute(request(
                "runtime-one",
                capsule.clone(),
                receipt.observed_at_ns + 1,
                &signed
            ))
            .unwrap(),
            serde_json::json!({"verified":true,"authority":"NONE", "verificationKeyDigest": Digest::of(signer.verifier().public_key_bytes())})
        );
        fs::remove_file(&key).unwrap();
        assert_wire_failure(
            request(
                "runtime-one",
                capsule.clone(),
                receipt.observed_at_ns + 1,
                &signed,
            ),
            b"{\"version\":1,\"code\":\"UNAVAILABLE\"}\n",
        );
        fs::write(&key, hex_encode(&signer.verifier().public_key_bytes())).unwrap();
        assert_wire_success(
            request(
                "runtime-one",
                capsule.clone(),
                receipt.observed_at_ns + 1,
                &signed,
            ),
            serde_json::json!({"verified":true,"authority":"NONE", "verificationKeyDigest": Digest::of(signer.verifier().public_key_bytes())}),
        );
        assert!(
            execute(request(
                "foreign-runtime",
                capsule.clone(),
                receipt.observed_at_ns + 1,
                &signed
            ))
            .is_err()
        );
        assert!(
            execute(request(
                "runtime-one",
                Digest::of(b"foreign-capsule"),
                receipt.observed_at_ns + 1,
                &signed
            ))
            .is_err()
        );
        assert!(
            execute(request(
                "runtime-one",
                capsule.clone(),
                receipt.observed_at_ns - 1,
                &signed
            ))
            .is_err()
        );
        let mut rejected = receipt.clone();
        rejected.status = 2;
        assert!(
            execute(request(
                "runtime-one",
                capsule.clone(),
                receipt.observed_at_ns + 1,
                &hex_encode(&signer.sign_receipt(&rejected).unwrap())
            ))
            .is_err()
        );
        let wrong = RuntimeWireSigner::from_secret_bytes([72; 32]).unwrap();
        assert!(
            execute(request(
                "runtime-one",
                capsule.clone(),
                receipt.observed_at_ns + 1,
                &hex_encode(&wrong.sign_receipt(&receipt).unwrap())
            ))
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn deployment_receipt_checks_complete_manifests_and_primary_signature() {
        let root = test_directory("deployment-receipt");
        let key = root.join("agent-public.hex");
        let signer = RuntimeWireSigner::from_secret_bytes([73; 32]).unwrap();
        let hex_encode =
            |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        fs::write(&key, hex_encode(&signer.verifier().public_key_bytes())).unwrap();
        let receipt = TargetActivationReceipt {
            receipt_id: uuid::Uuid::now_v7().to_string(),
            target_runtime_id: "runtime-one".into(),
            capsule_digest: Digest::of(b"capsule"),
            contract_set_manifest_digest: Digest::of(b"contracts"),
            complete_component_set_digest: Digest::of(b"components"),
            status: 1,
            reason_code: "ACTIVE_LOCAL".into(),
            observed_at_ns: 1_791_638_123_456_789_123,
            agent_sequence: 9_007_199_254_740_993,
            signer_id: "runtime-agent".into(),
        };
        let stored = |value: &TargetActivationReceipt, bytes: &[u8]| {
            let mut result = serde_json::to_value(value).unwrap();
            result["activationReceiptCoseHex"] = hex_encode(bytes).into();
            result["capsuleGeneration"] = 3.into();
            result
        };
        let request = |value: &TargetActivationReceipt, bytes: &[u8]| Input::VerifyDeployment {
            target_runtime_id: value.target_runtime_id.clone(),
            signer_id: value.signer_id.clone(),
            public_key_file: key.clone(),
            receipt: hex_encode(bytes),
            capsule_digest: value.capsule_digest.clone(),
            contract_set_manifest_digest: value.contract_set_manifest_digest.clone(),
            complete_component_set_digest: value.complete_component_set_digest.clone(),
            stored_receipt_json: serde_json::to_string(&stored(value, bytes)).unwrap(),
            stored_receipt_digest: Digest::of(serde_json::to_vec(&stored(value, bytes)).unwrap()),
        };
        let bytes = signer.sign_receipt(&receipt).unwrap();
        let mut safe_receipt = serde_json::to_value(&receipt).unwrap();
        safe_receipt["observed_at_ns"] = receipt.observed_at_ns.to_string().into();
        safe_receipt["agent_sequence"] = receipt.agent_sequence.to_string().into();
        assert_wire_success(
            request(&receipt, &bytes),
            serde_json::json!({
                "verified":true,"authority":"NONE",
                "verificationKeyDigest":Digest::of(signer.verifier().public_key_bytes()),
                "storedReceiptDigest":Digest::of(serde_json::to_vec(&stored(&receipt, &bytes)).unwrap()),
                "capsuleGeneration":"3",
                "receipt":safe_receipt,
            }),
        );
        for field in 0..5 {
            let mut foreign = receipt.clone();
            match field {
                0 => foreign.target_runtime_id = "foreign".into(),
                1 => foreign.signer_id = "foreign".into(),
                2 => foreign.capsule_digest = Digest::of(b"foreign-capsule"),
                3 => foreign.contract_set_manifest_digest = Digest::of(b"foreign-contracts"),
                _ => foreign.complete_component_set_digest = Digest::of(b"foreign-components"),
            }
            assert_wire_failure(
                request(&foreign, &bytes),
                b"{\"version\":1,\"code\":\"REJECTED\"}\n",
            );
        }
        for field in 0..2 {
            let mut denied = receipt.clone();
            if field == 0 {
                denied.status = 2;
            } else {
                denied.reason_code = "INACTIVE".into();
            }
            assert_wire_failure(
                request(&receipt, &signer.sign_receipt(&denied).unwrap()),
                b"{\"version\":1,\"code\":\"REJECTED\"}\n",
            );
        }
        let foreign = RuntimeWireSigner::from_secret_bytes([74; 32]).unwrap();
        assert_wire_failure(
            request(&receipt, &foreign.sign_receipt(&receipt).unwrap()),
            b"{\"version\":1,\"code\":\"REJECTED\"}\n",
        );
        for field in 0..6 {
            let mut rejected = request(&receipt, &bytes);
            if let Input::VerifyDeployment {
                stored_receipt_json,
                stored_receipt_digest,
                ..
            } = &mut rejected
            {
                let mut value = stored(&receipt, &bytes);
                match field {
                    0 => *stored_receipt_digest = Digest::of(b"wrong-stored-digest"),
                    1 => value["observed_at_ns"] = (receipt.observed_at_ns - 1).into(),
                    2 => value["agent_sequence"] = (receipt.agent_sequence - 1).into(),
                    3 => value["capsuleGeneration"] = 0.into(),
                    4 => value["activationReceiptCoseHex"] = "00".into(),
                    _ => value["foreign"] = true.into(),
                }
                if field != 0 {
                    *stored_receipt_json = serde_json::to_string(&value).unwrap();
                    *stored_receipt_digest = Digest::of(serde_json::to_vec(&value).unwrap());
                }
            }
            assert_wire_failure(rejected, b"{\"version\":1,\"code\":\"REJECTED\"}\n");
        }
        let before = fs::read(&key).unwrap();
        assert_wire_failure(
            request(&receipt, b"forged"),
            b"{\"version\":1,\"code\":\"REJECTED\"}\n",
        );
        assert_eq!(fs::read(&key).unwrap(), before);
        fs::remove_file(&key).unwrap();
        assert_wire_failure(
            request(&receipt, &bytes),
            b"{\"version\":1,\"code\":\"UNAVAILABLE\"}\n",
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn observed_readback_requires_primary_signature_current_time_and_exact_generation() {
        let root = test_directory("observed-readback");
        let signer = RuntimeWireSigner::from_secret_bytes([81; 32]).unwrap();
        let key = root.join("agent-public.hex");
        let hex_encode =
            |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let original_key = hex_encode(&signer.verifier().public_key_bytes());
        fs::write(&key, &original_key).unwrap();
        let now = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        )
        .unwrap();
        let ack = openpc_runtime_agent::RuntimeActivationAck {
            ack_id: uuid::Uuid::now_v7().to_string(),
            target_runtime_id: uuid::Uuid::now_v7().to_string(),
            capsule_digest: Digest::of(b"observed-original-capsule"),
            generation: 9007199254740993,
            status: 1,
            reason_code: "REQUEST_OBSERVED".into(),
            acknowledged_at_ns: now,
            agent_sequence: 9007199254740995,
            signer_id: "original-agent".into(),
        };
        let request = |value: &openpc_runtime_agent::RuntimeActivationAck, bytes: &[u8]| {
            Input::VerifyObserved {
                target_runtime_id: ack.target_runtime_id.clone(),
                signer_id: ack.signer_id.clone(),
                public_key_file: key.clone(),
                acknowledgement: hex_encode(bytes),
                capsule_digest: ack.capsule_digest.clone(),
                generation: value.generation.to_string(),
                agent_sequence: ack.agent_sequence.to_string(),
            }
        };
        let signed = signer.sign_ack(&ack).unwrap();
        let output = execute(request(&ack, &signed)).unwrap();
        assert_eq!(output["authority"], "NONE");
        assert_eq!(output["acknowledgement"]["generation"], "9007199254740993");
        assert_eq!(
            output["acknowledgement"]["agent_sequence"],
            "9007199254740995"
        );
        assert_eq!(
            output["acknowledgementDigest"],
            Digest::of(&signed).as_str()
        );
        for fault in 0..7 {
            let mut changed = ack.clone();
            match fault {
                0 => changed.target_runtime_id = uuid::Uuid::now_v7().to_string(),
                1 => changed.signer_id = "foreign-agent".into(),
                2 => changed.capsule_digest = Digest::of(b"foreign-capsule"),
                3 => changed.agent_sequence += 1,
                4 => changed.status = 2,
                5 => changed.reason_code = "ACTIVE_LOCAL".into(),
                6 => changed.acknowledged_at_ns = now + 60_000_000_000,
                _ => unreachable!(),
            }
            assert_eq!(
                execute(request(&ack, &signer.sign_ack(&changed).unwrap())),
                Err(Failure::Rejected)
            );
        }
        let foreign = RuntimeWireSigner::from_secret_bytes([82; 32]).unwrap();
        assert_eq!(
            execute(request(&ack, &foreign.sign_ack(&ack).unwrap())),
            Err(Failure::Rejected)
        );
        let mut wrong_generation = request(&ack, &signed);
        if let Input::VerifyObserved { generation, .. } = &mut wrong_generation {
            *generation = (ack.generation + 1).to_string();
        }
        assert_eq!(execute(wrong_generation), Err(Failure::Rejected));
        assert_eq!(fs::read_to_string(&key).unwrap(), original_key);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn observed_currentness_excludes_exact_expiry_future_and_overflow() {
        let ack = openpc_runtime_agent::RuntimeActivationAck {
            ack_id: "ack".into(),
            target_runtime_id: "target".into(),
            capsule_digest: Digest::of(b"capsule"),
            generation: 1,
            status: 1,
            reason_code: "REQUEST_OBSERVED".into(),
            acknowledged_at_ns: 100,
            agent_sequence: 1,
            signer_id: "agent".into(),
        };
        let check = |value: &openpc_runtime_agent::RuntimeActivationAck, time| {
            require_observed_current(value, "target", "agent", &ack.capsule_digest, 1, 1, time)
        };
        assert_eq!(
            check(&ack, 100 + OBSERVATION_FRESHNESS_NS - 1),
            Ok(100 + OBSERVATION_FRESHNESS_NS)
        );
        assert_eq!(
            check(&ack, 100 + OBSERVATION_FRESHNESS_NS),
            Err(Failure::Rejected)
        );
        assert_eq!(check(&ack, 99), Err(Failure::Rejected));
        let mut overflow = ack.clone();
        overflow.acknowledged_at_ns = u64::MAX;
        assert_eq!(check(&overflow, u64::MAX), Err(Failure::Rejected));
    }
}
