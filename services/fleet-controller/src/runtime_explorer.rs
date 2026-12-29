//! HTTPS transport for a private reader constructed by verified target
//! bootstrap. This entrypoint opens no listener on the public RPC surface.
use openpc_runtime_agent::privacy_explorer::reader_http::{
    CoreClientCertificate, ExplorerHttp, ExplorerProofRegistration,
};
use openpc_runtime_agent::{
    privacy_explorer::{
        contract_owner::ContractProfiles,
        event_bindings::ExplorerEventBindings,
        identity_observation::ExplorerIdentityPeer,
        paging::ExplorerPaging,
        reader_owner::{ExplorerProviderSource, TegarisExplorerReader},
        release::ExplorerReleaseStore,
    },
    target_state::{ExplorerServingRegistration, TargetState},
};
use pc_runtime_types::RuntimeResult;
use rustls::{ProtocolVersion, ServerConfig};
use std::{future::Future, net::SocketAddr, num::NonZeroUsize, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinSet, time::timeout};
use tokio_rustls::TlsAcceptor;

mod contract_source;
pub(crate) mod deployment;
mod event_history;
use contract_source::ControlContractAbiOwner;

const EXPLORER_PROTOCOL: &[u8] = b"http/1.1";
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(2);

/// Material already approved by the deployment owner for this target.
pub struct ApprovedExplorerTarget {
    pub participant_id: String,
    pub privacy_domain_id: String,
    pub registration: ExplorerServingRegistration,
    pub proof: ExplorerProofRegistration,
    pub identity_peer: ExplorerIdentityPeer,
    pub listen: SocketAddr,
    pub tls: Arc<ServerConfig>,
    pub provider_id: String,
    pub network_id: String,
    pub contract_profiles: ContractProfiles,
    pub event_bindings: Arc<ExplorerEventBindings>,
    pub control_contract_reader: sqlx::PgPool,
    pub maximum_connections: NonZeroUsize,
    pub maximum_pending_releases: NonZeroUsize,
    deployed_approval: deployment::ReaderAuthority,
}

impl ApprovedExplorerTarget {
    pub(crate) async fn serve(
        self: Arc<Self>,
        state: Arc<TargetState>,
        provider: Arc<ExplorerProviderSource>,
    ) -> std::io::Result<()> {
        let paging = ExplorerPaging::new()
            .map_err(|_| std::io::Error::other("Explorer paging unavailable"))?;
        let listener = TcpListener::bind(self.listen).await?;
        let reader = Arc::new(ExplorerHttp {
            registration: self.proof.clone(),
            serving: self.registration.clone(),
            target: state,
            identity_peer: Some(self.identity_peer.clone()),
            owner: Arc::new(TegarisExplorerReader {
                provider,
                network_id: self.network_id.clone(),
                chain_id: self.registration.chain_id,
                genesis_hash: format!("0x{}", self.registration.genesis_digest.as_str()),
                contract_profiles: self.contract_profiles.clone(),
                event_bindings: self.event_bindings.clone(),
                named_history: Default::default(),
                contract_abi: Arc::new(ControlContractAbiOwner(
                    self.control_contract_reader.clone(),
                )),
                paging,
            }),
            deployment_approval: Arc::new(self.deployed_approval.clone()),
            releases: ExplorerReleaseStore::new(self.maximum_pending_releases),
        });
        let approval = self
            .deployed_approval
            .clone()
            .until_inactive(self.registration.valid_until_ns);
        serve_explorer(
            listener,
            self.tls.clone(),
            reader,
            self.maximum_connections,
            approval,
        )
        .await
    }
}

pub fn explorer_tls(
    certificate_pem: &[u8],
    server_key_pem: &[u8],
    core_ca_pem: &[u8],
) -> RuntimeResult<Arc<ServerConfig>> {
    crate::runtime_tls::client_authenticated_server_config(
        certificate_pem,
        server_key_pem,
        core_ca_pem,
        EXPLORER_PROTOCOL,
    )
}

/// The lifecycle owner supplies an admitted reader and its dedicated bound
/// listener and ends this future when the target loses serving authority.
pub async fn serve_explorer(
    listener: TcpListener,
    server: Arc<ServerConfig>,
    reader: Arc<ExplorerHttp>,
    maximum_connections: NonZeroUsize,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(server);
    let capacity = Arc::new(Semaphore::new(maximum_connections.get()));
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            _ = connections.join_next(), if !connections.is_empty() => {}
            incoming = listener.accept() => {
                let (socket, _) = incoming?;
                let Ok(permit) = capacity.clone().try_acquire_owned() else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let reader = reader.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(stream)) = timeout(HANDSHAKE_DEADLINE, acceptor.accept(socket)).await else {
                        return;
                    };
                    let session = stream.get_ref().1;
                    if session.protocol_version() != Some(ProtocolVersion::TLSv1_3)
                        || session.alpn_protocol().is_some_and(|protocol| protocol != EXPLORER_PROTOCOL)
                    {
                        return;
                    }
                    let Some(leaf) = session.peer_certificates().and_then(|certs| certs.first()) else {
                        return;
                    };
                    let Ok(peer) = CoreClientCertificate::from_authenticated_leaf(leaf.as_ref()) else {
                        return;
                    };
                    let _ = reader.serve_connection(peer, stream).await;
                });
            }
        }
    }
    connections.shutdown().await;
    Ok(())
}
