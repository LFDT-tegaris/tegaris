//! Restricted deployment inputs for the live provider observation worker.
//! Files supply data, not qualification: their exact bytes are pinned by the
//! provider artifact in the governed active configuration.
use crate::read_block_authority::ReadBlockAuthority;
use crate::{
    provider_connection::{
        DestinationPolicy, EndpointDescriptor, LocalTlsMaterial, NetworkRange, ProviderConnection,
        ProviderTlsMaterial, Resolution, ServerTlsMaterial,
    },
    provider_connection::{
        PreparedEndpoint, websocket::PreparedWebsocket, websocket_probe::WssProbePlan,
    },
    provider_probe::HashPinnedCallProbePlan,
};
use pc_provider_api::ProviderProfileV1;
use pc_runtime_types::Digest;
mod test_validity;

/// Validate the startup-bound local testing exception before starting an owner.
pub fn initialize_test_validity() -> Result<(), String> {
    test_validity::configured().map(|_| ())
}
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Deserialize;
use std::{
    fs::File,
    io::Read,
    net::IpAddr,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Default, Deserialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum TlsAuthentication {
    #[default]
    Mutual,
    Server,
}
#[derive(Default, Deserialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum AdmissionScope {
    #[default]
    FullCorpus,
    BoundedQa,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ProbePlan {
    Http(HashPinnedCallProbePlan),
    Websocket(WssProbePlan),
}
impl ProbePlan {
    fn identity(&self) -> (u64, &Digest, &Digest) {
        match self {
            Self::Http(plan) => (plan.chain_id, &plan.genesis_hash, &plan.corpus_digest),
            Self::Websocket(plan) => (plan.chain_id, &plan.genesis_hash, &plan.corpus_digest),
        }
    }
    fn has_reorg_case(&self) -> bool {
        matches!(self, Self::Http(plan) if plan.noncanonical_block_hash.is_some())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    version: u32,
    participant_id: String,
    privacy_domain_id: String,
    endpoint: EndpointDescriptor,
    allowed_ranges: Vec<String>,
    private_network_ranges: Vec<String>,
    allow_ip_endpoint: bool,
    addresses: Vec<IpAddr>,
    connection_validity_ms: u64,
    roots_der: Vec<Vec<u8>>,
    #[serde(default)]
    client_chain_der: Vec<Vec<u8>>,
    #[serde(default)]
    tls_authentication: TlsAuthentication,
    #[serde(default)]
    admission_scope: AdmissionScope,
    server_certificate_digest: Digest,
    #[serde(default)]
    server_certificate_overlap_digest: Option<Digest>,
    probe: ProbePlan,
    #[serde(default, deserialize_with = "explicit_read_block_authority")]
    read_block_authority: Option<ReadBlockAuthority>,
}

fn explicit_read_block_authority<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ReadBlockAuthority>, D::Error> {
    ReadBlockAuthority::deserialize(deserializer).map(Some)
}

fn parse_source(bytes: &[u8]) -> Result<Source, String> {
    let source: Source =
        serde_json::from_slice(bytes).map_err(|_| "provider source structure rejected")?;
    if !matches!(
        (
            source.version,
            &source.probe,
            source.read_block_authority.is_some()
        ),
        (1, ProbePlan::Http(_), false)
            | (2, ProbePlan::Http(_), true)
            | (3, ProbePlan::Websocket(_), false)
    ) {
        return Err("provider source version or read authority rejected".into());
    }
    if let Some(authority) = &source.read_block_authority {
        authority
            .validate()
            .map_err(|_| "provider read block authority rejected")?;
    }
    Ok(source)
}

pub struct PreparedProbe {
    pub endpoint_id: String,
    pub connection: ProviderConnection,
    pub plan: HashPinnedCallProbePlan,
    pub read_block_authority: Option<ReadBlockAuthority>,
    pub valid_until_ms: u64,
}

pub struct PreparedWebsocketProbe {
    pub endpoint_id: String,
    pub connection: PreparedWebsocket,
    pub plan: WssProbePlan,
    pub valid_until_ms: u64,
}
struct PreparedSource {
    endpoint_id: String,
    endpoint: PreparedEndpoint,
    tls: ProviderTlsMaterial,
    plan: ProbePlan,
    read_block_authority: Option<ReadBlockAuthority>,
    valid_until_ms: u64,
}

fn read_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| "provider source unavailable")?
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "provider source unreadable")?;
    if bytes.is_empty() || bytes.len() as u64 > maximum {
        return Err("provider source size rejected".into());
    }
    Ok(bytes)
}

fn secret_id(reference: &str) -> Result<&str, String> {
    let id = reference
        .strip_prefix("urn:openpc:secret:")
        .ok_or("provider secret reference rejected")?;
    if id.len() != 36
        || id.bytes().enumerate().any(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b != b'-'
            } else {
                !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b)
            }
        })
        || id.as_bytes()[14] != b'7'
        || !b"89ab".contains(&id.as_bytes()[19])
    {
        return Err("provider secret reference rejected".into());
    }
    Ok(id)
}

pub fn now_ms() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_millis().try_into().ok())
        .ok_or_else(|| "provider clock unavailable".into())
}

fn prepare_source(
    directory: &Path,
    endpoint_secret_ref: &str,
    profile: &ProviderProfileV1,
    participant_id: &str,
    privacy_domain_id: &str,
    resolution_generation: u64,
) -> Result<PreparedSource, String> {
    let id = secret_id(endpoint_secret_ref)?;
    let bytes = read_bounded(&directory.join(format!("{id}.json")), 2 * 1024 * 1024)?;
    if format!("sha256:{}", Digest::of(&bytes).as_str()) != profile.configuration_digest {
        return Err("provider source commitment rejected".into());
    }
    let source = parse_source(&bytes)?;
    if source.participant_id != participant_id || source.privacy_domain_id != privacy_domain_id {
        return Err("provider source authority scope rejected".into());
    }
    let (chain_id, genesis_hash, corpus_digest) = source.probe.identity();
    if matches!(source.probe, ProbePlan::Websocket(_))
        != (profile.idempotency == pc_provider_api::IdempotencyClass::StatefulSession)
    {
        return Err("provider source transport/profile mismatch".into());
    }
    if !(30_000..=3_600_000).contains(&source.connection_validity_ms)
        || chain_id.to_string() != profile.chain_id
        || format!("sha256:{}", genesis_hash.as_str()) != profile.genesis_hash
        || format!("sha256:{}", corpus_digest.as_str()) != profile.corpus_digest
        || source.endpoint.credential_ref != profile.tls_credential_identity
        || source.allowed_ranges.len() > 64
        || source.private_network_ranges.len() > 64
    {
        return Err("provider source profile mismatch".into());
    }
    if let ProbePlan::Http(plan) = &source.probe {
        if profile
            .method_data_classes
            .iter()
            .any(|method| method.method == pc_policy_core::event_stream::LOGS_METHOD)
            && (plan.event_log.is_none()
                || plan.block_header.is_none()
                || source.read_block_authority.is_none())
        {
            return Err("provider logs corpus or read authority missing".into());
        }
    }
    // This opt-in pins the entire governed source: endpoint, scope, chain,
    // corpus, trust material, capabilities and explicit QA limitation. Unset
    // deployments retain full-corpus admission; runtime reads recheck it too.
    if source.admission_scope == AdmissionScope::BoundedQa {
        if profile.lifecycle != pc_provider_api::ProfileLifecycle::BoundedQa
            || !pc_provider_api::provider_profile_admission_enabled(profile)
            || source.probe.has_reorg_case()
        {
            return Err("provider bounded QA admission rejected".into());
        }
    } else if !source.probe.has_reorg_case()
        || profile.lifecycle == pc_provider_api::ProfileLifecycle::BoundedQa
    {
        return Err("provider full corpus missing historical reorg case".into());
    }
    let roots = source
        .roots_der
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let tls: ProviderTlsMaterial = match source.tls_authentication {
        TlsAuthentication::Mutual => {
            if source.server_certificate_overlap_digest.is_some()
                || source.client_chain_der.first().is_none_or(|cert| {
                    format!("sha256:{}", Digest::of(cert).as_str())
                        != profile.tls_credential_fingerprint
                })
            {
                return Err("provider client identity mismatch".into());
            }
            let key_id = secret_id(&source.endpoint.credential_ref)?;
            let key = read_bounded(&directory.join(format!("{key_id}.pk8")), 16 * 1024)?;
            LocalTlsMaterial {
                roots,
                client_chain: source
                    .client_chain_der
                    .into_iter()
                    .map(CertificateDer::from)
                    .collect(),
                client_key: PrivateKeyDer::try_from(key).map_err(|_| "provider key rejected")?,
                expected_server_certificate: source.server_certificate_digest,
            }
            .into()
        }
        TlsAuthentication::Server => {
            if !source.client_chain_der.is_empty()
                || profile.tls_credential_fingerprint
                    != format!("sha256:{}", source.server_certificate_digest.as_str())
                || source.server_certificate_overlap_digest.as_ref()
                    == Some(&source.server_certificate_digest)
            {
                return Err("provider server identity mismatch".into());
            }
            ServerTlsMaterial {
                roots,
                expected_server_certificate: source.server_certificate_digest,
                server_certificate_overlap: source.server_certificate_overlap_digest,
            }
            .into()
        }
    };
    let now = now_ms()?;
    let valid_until_ms = now
        .checked_add(test_validity::configured()?.unwrap_or(source.connection_validity_ms))
        .ok_or("provider source validity rejected")?;
    let parse_ranges = |values: &[String]| {
        values
            .iter()
            .map(|v| NetworkRange::parse(v))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "provider source egress rejected".to_owned())
    };
    let endpoint_id = source.endpoint.endpoint_id.clone();
    let policy = DestinationPolicy {
        allowed_ranges: parse_ranges(&source.allowed_ranges)?,
        private_network_ranges: parse_ranges(&source.private_network_ranges)?,
        allow_ip_endpoint: source.allow_ip_endpoint,
    };
    let resolution = Resolution {
        addresses: source.addresses,
        resolved_at_ms: now,
        valid_until_ms,
        generation: resolution_generation,
    };
    let endpoint = match &source.probe {
        ProbePlan::Http(_) => source.endpoint.prepare(&policy, resolution),
        ProbePlan::Websocket(_) => source.endpoint.prepare_websocket(&policy, resolution),
    }
    .map_err(|_| "provider endpoint preparation rejected")?;
    Ok(PreparedSource {
        endpoint_id,
        endpoint,
        tls,
        plan: source.probe,
        read_block_authority: source.read_block_authority,
        valid_until_ms,
    })
}

pub fn prepare(
    directory: &Path,
    endpoint_secret_ref: &str,
    profile: &ProviderProfileV1,
    participant_id: &str,
    privacy_domain_id: &str,
    resolution_generation: u64,
) -> Result<PreparedProbe, String> {
    let prepared = prepare_source(
        directory,
        endpoint_secret_ref,
        profile,
        participant_id,
        privacy_domain_id,
        resolution_generation,
    )?;
    let ProbePlan::Http(plan) = prepared.plan else {
        return Err("HTTP provider source required".into());
    };
    let mut connection = ProviderConnection::prepare(
        prepared.endpoint,
        prepared.tls,
        profile
            .limits
            .max_request_bytes
            .try_into()
            .map_err(|_| "provider request bound rejected")?,
        profile
            .limits
            .max_response_bytes
            .try_into()
            .map_err(|_| "provider response bound rejected")?,
    )
    .map_err(|_| "provider transport preparation rejected")?;
    // Only a lookup hint. Canonicality still requires a live number lookup.
    connection.read_hint = Some((plan.block_number, plan.block_hash.clone(), plan.state_root.clone()));
    Ok(PreparedProbe {
        endpoint_id: prepared.endpoint_id,
        connection,
        plan,
        read_block_authority: prepared.read_block_authority,
        valid_until_ms: prepared.valid_until_ms,
    })
}

pub fn prepare_websocket(
    directory: &Path,
    endpoint_secret_ref: &str,
    profile: &ProviderProfileV1,
    participant_id: &str,
    privacy_domain_id: &str,
    resolution_generation: u64,
) -> Result<PreparedWebsocketProbe, String> {
    let prepared = prepare_source(
        directory,
        endpoint_secret_ref,
        profile,
        participant_id,
        privacy_domain_id,
        resolution_generation,
    )?;
    let ProbePlan::Websocket(plan) = prepared.plan else {
        return Err("WSS provider source required".into());
    };
    if plan.network_id != profile.network_id {
        return Err("WSS provider network mismatch".into());
    }
    let connection = PreparedWebsocket::prepare(
        prepared.endpoint,
        prepared.tls,
        profile
            .limits
            .max_response_bytes
            .try_into()
            .map_err(|_| "provider response bound rejected")?,
    )
    .map_err(|_| "WSS transport preparation rejected")?;
    Ok(PreparedWebsocketProbe {
        endpoint_id: prepared.endpoint_id,
        connection,
        plan,
        valid_until_ms: prepared.valid_until_ms,
    })
}

pub fn prepare_matching_profile(
    directory: &Path,
    profile: &ProviderProfileV1,
    participant_id: &str,
    privacy_domain_id: &str,
    resolution_generation: u64,
) -> Result<PreparedProbe, String> {
    prepare(
        directory,
        &matching_reference(directory, profile)?,
        profile,
        participant_id,
        privacy_domain_id,
        resolution_generation,
    )
}

pub fn prepare_matching_websocket(
    directory: &Path,
    profile: &ProviderProfileV1,
    participant_id: &str,
    privacy_domain_id: &str,
    resolution_generation: u64,
) -> Result<PreparedWebsocketProbe, String> {
    prepare_websocket(
        directory,
        &matching_reference(directory, profile)?,
        profile,
        participant_id,
        privacy_domain_id,
        resolution_generation,
    )
}

fn matching_reference(directory: &Path, profile: &ProviderProfileV1) -> Result<String, String> {
    let mut matches = Vec::new();
    for (index, entry) in std::fs::read_dir(directory)
        .map_err(|_| "provider source directory unavailable")?
        .enumerate()
    {
        if index >= 128 {
            return Err("provider source directory capacity rejected".into());
        }
        let entry = entry.map_err(|_| "provider source directory unreadable")?;
        if !entry
            .file_type()
            .map_err(|_| "provider source metadata unavailable")?
            .is_file()
        {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "provider source name rejected")?;
        let Some(id) = name.strip_suffix(".json") else {
            continue;
        };
        if secret_id(&format!("urn:openpc:secret:{id}")).is_err() {
            continue;
        }
        let bytes = read_bounded(&entry.path(), 2 * 1024 * 1024)?;
        if format!("sha256:{}", Digest::of(&bytes).as_str()) == profile.configuration_digest {
            matches.push(format!("urn:openpc:secret:{id}"));
        }
    }
    let [reference] = matches.as_slice() else {
        return Err("unique committed provider source unavailable".into());
    };
    Ok(reference.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        process::{Command, Stdio},
    };

    #[tokio::test]
    async fn scoped_source_and_actual_key_are_required_before_preparation() {
        for deployment in ["0", "1"] {
            let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
            let scratch = std::env::var_os("OPENPC_TEST_TMP_ROOT")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| repository.join("../Agents/tmp"));
            let directory = scratch.join(format!(
                "provider-source-{}-{}",
                std::process::id(),
                now_ms().unwrap()
            ));
            fs::create_dir_all(&directory).unwrap();
            let bootstrap =
                repository.join("tests/integration/runtime-fixtures/rpc-provider-bootstrap.mjs");
            for mode in ["bootstrap", "source"] {
                let mut command = Command::new("node");
                command.env("OPENPC_LOCAL_RUNTIME_DEPLOYMENT_ONLY", deployment);
                command.arg(&bootstrap).arg(mode).arg(&directory);
                if mode == "source" {
                    command.arg("127.0.0.1");
                }
                assert!(
                    command
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .unwrap()
                        .success()
                );
            }
            let sources = directory.join("provider-probe-source");
            let profile: ProviderProfileV1 =
                serde_json::from_slice(&fs::read(sources.join("profile.json")).unwrap()).unwrap();
            pc_provider_api::validate_provider_profile(&profile).unwrap();
            let participant = "018f0000-0000-7000-8000-000000000101";
            let privacy = "018f0000-0000-7000-8000-000000000201";
            let reference = "urn:openpc:secret:018f0000-0000-7000-8000-000000000930";
            let result = prepare(&sources, reference, &profile, participant, privacy, 1);
            assert!(result.is_ok());
            for (participant, privacy) in [(privacy, privacy), (participant, participant)] {
                assert_eq!(
                    prepare(&sources, reference, &profile, participant, privacy, 2)
                        .err()
                        .unwrap(),
                    "provider source authority scope rejected"
                );
            }
            assert!(
                prepare(
                    &sources,
                    "urn:openpc:secret:../../credential",
                    &profile,
                    participant,
                    privacy,
                    2
                )
                .is_err()
            );
            let source = sources.join("018f0000-0000-7000-8000-000000000930.json");
            let mut bytes = fs::read(&source).unwrap();
            bytes.push(b' ');
            fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&source, bytes).unwrap();
            assert_eq!(
                prepare(&sources, reference, &profile, participant, privacy, 2)
                    .err()
                    .unwrap(),
                "provider source commitment rejected"
            );
            fs::remove_dir_all(directory).unwrap();
        }
    }
}

#[cfg(test)]
mod read_block_source_tests {
    use super::*;
    use serde_json::json;

    // Parser-only fixture: neither endpoint preparation nor qualification is claimed.
    fn source() -> serde_json::Value {
        let d = "11".repeat(32);
        json!({"version":1,"participant_id":"participant","privacy_domain_id":"privacy",
          "endpoint":{"endpoint_id":"endpoint","normalized_uri":"https://example.invalid",
            "reference_identity":"example.invalid","port":443,"path":"/","dns_policy_ref":"dns",
            "tls_policy_ref":"tls","credential_ref":"credential","egress_policy_ref":"egress","endpoint_generation":1},
          "allowed_ranges":[],"private_network_ranges":[],"allow_ip_endpoint":false,"addresses":[],
          "connection_validity_ms":30000,"roots_der":[],"server_certificate_digest":d,
          "probe":{"corpus_digest":d,"chain_id":42,"genesis_hash":d,"block_hash":d,
            "block_number":16,"state_root":d,"unknown_block_hash":d,"sender":vec![0u8;20],
            "target":vec![0u8;20],"calldata":[],"expected_result_digest":d,"expected_client_version_digest":d,
            "unknown_hash_error_code":-32000,"repeat_window":{"secs":0,"nanos":0},
            "per_request_timeout":{"secs":1,"nanos":0}}})
    }

    fn parsed(value: &serde_json::Value) -> Result<Source, String> {
        parse_source(&serde_json::to_vec(value).unwrap())
    }

    #[test]
    fn read_block_source_keeps_v1_closed_and_requires_explicit_v2_policy() {
        let original = source();
        assert!(parsed(&original).unwrap().read_block_authority.is_none());
        let mut v2 = original.clone();
        v2["version"] = json!(2);
        assert!(parsed(&v2).is_err());
        v2["read_block_authority"] =
            json!({"mode":"CANONICAL_RANGE","minimum_block":"17","maximum_block":"19"});
        let prepared = parsed(&v2).unwrap();
        assert_eq!(prepared.probe.block_number, 16);
        assert!(
            prepared
                .read_block_authority
                .unwrap()
                .require_number(18)
                .is_ok()
        );
        let mut legacy = v2.clone();
        legacy["version"] = json!(1);
        assert!(parsed(&legacy).is_err());
        v2["read_block_authority"] = serde_json::Value::Null;
        assert!(parsed(&v2).is_err());
        legacy = original.clone();
        legacy["read_block_authority"] = serde_json::Value::Null;
        assert!(parsed(&legacy).is_err());
        let mut future = original;
        future["version"] = json!(3);
        assert!(parsed(&future).is_err());
    }
}
