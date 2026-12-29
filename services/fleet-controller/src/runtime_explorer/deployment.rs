//! Consume the Explorer deployment that the current Control installation approved.
use super::{ApprovedExplorerTarget, explorer_tls};
use crate::runtime_target::TargetBootstrapManifest;
use base64ct::{Base64UrlUnpadded, Encoding};
use openpc_runtime_agent::{
    privacy_explorer::{
        contract_owner::ContractProfiles,
        event_bindings::{EventBindingInterval, ExplorerEventBindings},
        identity_observation::ExplorerIdentityPeer,
        reader_http::{ExplorerDeploymentApproval, ExplorerProofRegistration},
        reader_response::ReaderError,
        reader_owner::SummaryProfile,
        viewer_proof::{EXPLORER_REGISTRATION_VERSION, PROOF_OPERATION},
    },
    target_state::ExplorerServingRegistration,
};
use pc_policy_core::visibility_policy::{VisibilityMode, VisibilitySelector};
use pc_runtime_types::Digest;
use serde::Deserialize;
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::{
    collections::BTreeSet,
    future::Future,
    net::SocketAddr,
    num::{NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;

pub(super) const DEPLOYMENT_FILE: &str = "OPENPC_EXPLORER_DEPLOYMENT_FILE";
const MAXIMUM_INPUT_BYTES: u64 = 128 * 1024;
const MAXIMUM_MANIFEST_BYTES: usize = 64 * 1024;
const OWNER_DEADLINE: Duration = Duration::from_secs(2);
const APPROVAL_RECHECK: Duration = Duration::from_secs(1);
const NANOSECONDS_PER_MILLISECOND: u64 = 1_000_000;
const CONTROL_READER: &str = "openpc_source_control_reader";
const LOCAL_CONTROL_PORT: u16 = 5432;
const CONTROL_DATABASE: &str = "openpc_control";
const LOCAL_CONTROL_HOST: &str = "control-pg";
const LOCAL_CONTROL_CA: &str = "/run/openpc/explorer/target/ca.pem";
const LOCAL_CONTROL_PASSWORD: &str = "/run/secrets/source_control_db_password";
const MAXIMUM_CONNECTIONS: usize = 256;
const MAXIMUM_PENDING_RELEASES: usize = 4_096;
const READ_EFFECTIVE_ACCESS: &str = "ACT-POLICY_READ_EFFECTIVE_ACCESS-V1";
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Deserialize)]
struct Deployment {
    environment_id: String,
    registration: Registration,
    proof_public_key_digest: String,
    fleet_targets: Vec<Target>,
}

#[derive(Deserialize)]
struct Registration {
    version: u16,
    operation: String,
    registration_id: String,
    scope_id: String,
    chain_id: String,
    genesis_hash: String,
    client_id: String,
    redirect_uri: String,
    issuer: String,
    audience: String,
    signing_key_id: String,
    core_peer: String,
    ui_peer: String,
    session_peer: String,
    core_leaf_sha256: String,
    participants: Vec<ParticipantTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ParticipantTarget {
    participant_id: Uuid,
    privacy_domain_id: Uuid,
    target_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    target_id: Uuid,
    provider_id: String,
    network_id: String,
    listen: SocketAddr,
    reader_ca: PinnedFile,
    reader_certificate: PinnedFile,
    reader_key_path: PathBuf,
    identity_peer: String,
    identity_fingerprint: String,
    proof_spki_file: PathBuf,
    #[serde(default)]
    event_bindings: Vec<EventBindingInterval>,
    control_reader: ControlReader,
    contract_export: Option<Profile>,
    maximum_connections: NonZeroUsize,
    maximum_pending_releases: NonZeroUsize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlReader {
    host: String,
    port: u16,
    database: String,
    root_ca: PinnedFile,
    password_path: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedFile {
    file: PathBuf,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    selector: VisibilitySelector,
    purpose: String,
    mode: VisibilityMode,
    risk_class: String,
}

impl Profile {
    fn approved(self) -> Option<SummaryProfile> {
        (matches!(&self.selector, VisibilitySelector::Disclosure { .. })
            && self.purpose == openpc_runtime_agent::privacy_explorer::disclosure::EXPORT_PURPOSE
            && !self.risk_class.is_empty())
        .then_some(SummaryProfile {
            selector: self.selector,
            purpose: self.purpose,
            mode: self.mode,
            risk_class: self.risk_class,
        })
    }
}

fn read_bounded(path: &Path, maximum: usize) -> Option<Vec<u8>> {
    let source = path.canonicalize().ok()?;
    if !["/run/secrets", "/run/openpc", "/etc/openpc"]
        .iter()
        .any(|root| source.starts_with(root))
    {
        return None;
    }
    use std::io::Read;
    let input = std::fs::File::open(source).ok()?;
    let metadata = input.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > maximum as u64 {
        return None;
    }
    let mut bytes = Vec::new();
    input
        .take((maximum as u64).checked_add(1)?)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= maximum).then_some(bytes)
}

fn read_input(path: &Path) -> Option<Vec<u8>> {
    read_bounded(path, MAXIMUM_INPUT_BYTES as usize)
}

fn pinned(input: &PinnedFile) -> Option<Vec<u8>> {
    let bytes = read_input(&input.file)?;
    (input.digest == format!("sha256:{}", Digest::of(&bytes).as_str())).then_some(bytes)
}

fn fingerprint(value: &str) -> Option<[u8; 32]> {
    let bytes = Base64UrlUnpadded::decode_vec(value).ok()?;
    if Base64UrlUnpadded::encode_string(&bytes) != value {
        return None;
    }
    bytes.try_into().ok()
}

#[derive(Clone)]
pub(super) struct ReaderAuthority {
    pool: PgPool,
    environment: String,
    participant: Uuid,
    privacy: Uuid,
    deployment_digest: String,
    target: Uuid,
    chain: String,
    client: String,
    callback: String,
}

impl ReaderAuthority {
    async fn deadline_ns(&self) -> Option<u64> {
        let mut transaction = self.pool.begin().await.ok()?;
        sqlx::query(
            "select openpc.set_request_context('PARTICIPANT',$1::uuid,$2::uuid,uuidv7(),$3,true)",
        )
        .bind(self.participant)
        .bind(self.privacy)
        .bind(READ_EFFECTIVE_ACCESS)
        .execute(&mut *transaction)
        .await
        .ok()?;
        let value =
            sqlx::query_scalar::<_, Option<i64>>("select openpc.explorer_reader_deadline($1,$2,$3,$4,$5,$6)")
                .bind(&self.environment)
                .bind(&self.deployment_digest)
                .bind(self.target)
                .bind(&self.chain)
                .bind(&self.client)
                .bind(&self.callback)
                .fetch_one(&mut *transaction)
                .await
                .ok()??;
        transaction.commit().await.ok()?;
        u64::try_from(value)
            .ok()?
            .checked_mul(NANOSECONDS_PER_MILLISECOND)
    }

    pub(super) async fn until_inactive(self, original_deadline: u64) {
        loop {
            tokio::time::sleep(APPROVAL_RECHECK).await;
            let observed = tokio::time::timeout(OWNER_DEADLINE, self.deadline_ns())
                .await
                .ok()
                .flatten();
            let now = crate::runtime_target_service::wall_clock_ns();
            if !matches!((now, observed), (Ok(now), Some(until)) if now < until.min(original_deadline))
            {
                break;
            }
        }
    }
}

impl ExplorerDeploymentApproval for ReaderAuthority {
    fn require_current(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<(), ReaderError>> + Send + '_>> {
        Box::pin(async move {
            let unavailable = ReaderError::TemporarilyUnavailable;
            let deadline = self.deadline_ns().await.ok_or(unavailable)?;
            let now = crate::runtime_target_service::wall_clock_ns().map_err(|_| unavailable)?;
            if now >= deadline {
                return Err(unavailable);
            }
            Ok(())
        })
    }
}

pub(crate) async fn read_approved_target(
    manifest: &TargetBootstrapManifest,
) -> Option<Arc<ApprovedExplorerTarget>> {
    let path = std::env::var_os(DEPLOYMENT_FILE)?;
    let result =
        tokio::time::timeout(OWNER_DEADLINE, load_target(Path::new(&path), manifest)).await;
    result.ok().flatten().map(Arc::new)
}

async fn load_target(
    path: &Path,
    manifest: &TargetBootstrapManifest,
) -> Option<ApprovedExplorerTarget> {
    let bytes = read_bounded(path, MAXIMUM_MANIFEST_BYTES)?;
    let config: Deployment = serde_json::from_slice(&bytes).ok()?;
    let target_id = Uuid::parse_str(&manifest.target_runtime_id).ok()?;
    let registered_targets = config
        .registration
        .participants
        .iter()
        .map(|scope| scope.target_id)
        .collect::<BTreeSet<_>>();
    let configured_targets = config
        .fleet_targets
        .iter()
        .map(|target| target.target_id)
        .collect::<BTreeSet<_>>();
    let participants = config
        .registration
        .participants
        .iter()
        .map(|scope| scope.participant_id)
        .collect::<BTreeSet<_>>();
    if registered_targets != configured_targets
        || registered_targets.len() != config.registration.participants.len()
        || participants.len() != registered_targets.len()
        || configured_targets.len() != config.fleet_targets.len()
    {
        return None;
    }
    let mut targets = config
        .fleet_targets
        .into_iter()
        .filter(|target| target.target_id == target_id);
    let target = targets.next()?;
    if targets.next().is_some() {
        return None;
    }
    let registration = config.registration;
    if registration.registration_id.is_empty() { return None; }
    if registration.version != EXPLORER_REGISTRATION_VERSION
        || registration.operation != PROOF_OPERATION
    {
        return None;
    }
    let mut scopes = registration
        .participants
        .iter()
        .filter(|scope| scope.target_id == target_id);
    let scope = scopes.next()?;
    if scopes.next().is_some()
        || scope.participant_id.to_string() != manifest.participant_id
        || scope.privacy_domain_id.to_string() != manifest.privacy_domain_id
    {
        return None;
    }
    let core_leaf_fingerprint = fingerprint(&registration.core_leaf_sha256)?;
    let identity_fingerprint = fingerprint(&target.identity_fingerprint)?;
    let peers = [
        target.identity_peer.as_str(),
        registration.core_peer.as_str(),
        registration.ui_peer.as_str(),
        registration.session_peer.as_str(),
    ];
    if peers.iter().any(|peer| peer.is_empty())
        || peers.into_iter().collect::<BTreeSet<_>>().len() != peers.len()
        || identity_fingerprint == core_leaf_fingerprint
        || target.maximum_connections.get() > MAXIMUM_CONNECTIONS
        || target.maximum_pending_releases.get() > MAXIMUM_PENDING_RELEASES
    {
        return None;
    }
    let certificate = pinned(&target.reader_certificate)?;
    let private_key = read_input(&target.reader_key_path)?;
    let ca = pinned(&target.reader_ca)?;
    let tls = explorer_tls(&certificate, &private_key, &ca).ok()?;
    let spki = read_input(&target.proof_spki_file)?;
    if config.proof_public_key_digest != format!("sha256:{}", Digest::of(&spki).as_str()) {
        return None;
    }
    let proof_key = spki.strip_prefix(&ED25519_SPKI_PREFIX)?.try_into().ok()?;
    let genesis = Digest::parse(registration.genesis_hash.strip_prefix("0x")?).ok()?;
    let chain_id = registration.chain_id.parse::<NonZeroU64>().ok()?;
    if chain_id.to_string() != registration.chain_id {
        return None;
    }
    let credentials = target.control_reader;
    // The file awaiting approval cannot select its own approval database.
    let host = std::env::var("OPENPC_TARGET_SOURCE_CONTROL_HOST").unwrap_or_else(|_| LOCAL_CONTROL_HOST.into());
    let port = match std::env::var("OPENPC_TARGET_SOURCE_CONTROL_PORT") {
        Ok(value) => value.parse::<u16>().ok()?,
        Err(_) => LOCAL_CONTROL_PORT,
    };
    let password_path = std::env::var_os("OPENPC_TARGET_SOURCE_CONTROL_PASSWORD_FILE")
        .map(PathBuf::from).unwrap_or_else(|| LOCAL_CONTROL_PASSWORD.into());
    if credentials.host != host || credentials.port != port || credentials.database != CONTROL_DATABASE
        || credentials.password_path != password_path || credentials.root_ca.file != Path::new(LOCAL_CONTROL_CA)
    {
        return None;
    }
    let password = String::from_utf8(read_input(&credentials.password_path)?).ok()?;
    let control_reader = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(OWNER_DEADLINE)
        .connect_lazy_with(
            PgConnectOptions::new()
                .host(&credentials.host)
                .port(credentials.port)
                .database(&credentials.database)
                .username(CONTROL_READER)
                .password(password.trim())
                .ssl_mode(PgSslMode::VerifyFull)
                .ssl_root_cert_from_pem(pinned(&credentials.root_ca)?),
        );
    let authority = ReaderAuthority {
        pool: control_reader.clone(),
        environment: config.environment_id,
        participant: scope.participant_id,
        privacy: scope.privacy_domain_id,
        target: target_id,
        chain: registration.chain_id.clone(),
        client: registration.client_id.clone(),
        callback: registration.redirect_uri.clone(),
        deployment_digest: format!("sha256:{}", Digest::of(bytes).as_str()),
    };
    let valid_from_ns = crate::runtime_target_service::wall_clock_ns().ok()?;
    let valid_until_ns = authority.deadline_ns().await?;
    if valid_until_ns <= valid_from_ns {
        return None;
    }
    super::event_history::verify_transfers(
        &control_reader,
        scope.participant_id,
        scope.privacy_domain_id,
        &target.event_bindings,
    )
    .await?;
    let serving = ExplorerServingRegistration {
        registration_id: authority.deployment_digest.clone(),
        scope_id: registration.scope_id,
        genesis_digest: genesis,
        chain_id,
        target_id,
        valid_from_ns,
        valid_until_ns,
    };
    let event_bindings =
        Arc::new(ExplorerEventBindings::from_approved_intervals(target.event_bindings).ok()?);
    Some(ApprovedExplorerTarget {
        participant_id: manifest.participant_id.clone(),
        privacy_domain_id: manifest.privacy_domain_id.clone(),
        registration: serving,
        proof: ExplorerProofRegistration {
            issuer: registration.issuer,
            audience: registration.audience,
            client_id: registration.client_id,
            key_id: registration.signing_key_id,
            public_key: proof_key,
            core_peer: registration.core_peer,
            core_leaf_fingerprint,
        },
        identity_peer: ExplorerIdentityPeer {
            uri: target.identity_peer,
            fingerprint: identity_fingerprint,
        },
        listen: target.listen,
        tls,
        provider_id: target.provider_id,
        network_id: target.network_id,
        contract_profiles: ContractProfiles {
            export: match target.contract_export {
                Some(profile) => Some(profile.approved()?),
                None => None,
            },
        },
        event_bindings,
        control_contract_reader: control_reader,
        maximum_connections: target.maximum_connections,
        maximum_pending_releases: target.maximum_pending_releases,
        deployed_approval: authority,
    })
}
