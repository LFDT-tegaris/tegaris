//! Real human actors from complete signed Identity content. Parsing does not
//! authenticate a request, consume its nonce or grant execution authority.
use super::*;
use crate::privacy_explorer::verified_wallets::{EXPLORER_WALLET_SOURCE, ExplorerVerifiedWallets};
use pc_policy_core::{
    identity_permissions::RuntimePermissions,
    wallet_rpc::{
        VerifiedWalletRpcLease, VerifiedWalletRpcRequest, WALLET_RPC_ISSUER,
        WALLET_RPC_REQUEST_PURPOSE, WALLET_RPC_TOKEN_TYPE, WalletRpcRequestProof, positive_u64,
        verify_wallet_rpc_request, wallet_address,
    },
};
use serde::Deserialize;
use serde_json::Value as Json;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WalletAuthenticationPolicy {
    purpose: String,
    signature: String,
    curve: String,
    hash: String,
    signer_id: String,
    lease_issuer: String,
    lease_token_type: String,
    request_purpose: String,
    request_proof_maximum_ms: u64,
}
pub struct InstalledHuman {
    identity_subject: String,
    pub(super) principal: Principal,
    principal_epoch: u64,
    participant_epoch: u64,
    pub(super) projection: VerifiedActorProjection,
    pub(super) permissions: RuntimePermissions,
    pub(super) wallets: WalletAssociations,
    explorer_wallets: Option<ExplorerVerifiedWallets>,
    pub(super) context: RuntimeIdentityContext,
    leases: BTreeMap<String, Json>,
    authentication: WalletAuthenticationPolicy,
    pub(super) source_expires_at_ns: u64,
}

/// Possession and signed current lease source only. The decision owner still
/// needs actual invocation/RPC/PTV policy and durable replay custody.
pub struct HumanWalletAuthentication {
    subject: pc_runtime_types::ActorSubject,
    principal_id: String,
    participant_epoch: u64,
    authority_vector_digest: [u8; 32],
    request: VerifiedWalletRpcRequest,
    valid_until_ns: u64,
}
pub(crate) enum HumanAuthorityQuery<'a> {
    Capability(&'a RuntimeInvocationAuthorityRequest<'a>),
    /// Current role scope only; exact RPC/disclosure policy still decides reads.
    VisibilityScope {
        resource_id: &'a str,
        risk_class: &'a str,
    },
}
impl HumanWalletAuthentication {
    pub fn subject(&self) -> &pc_runtime_types::ActorSubject {
        &self.subject
    }
    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }
    pub fn participant_epoch(&self) -> u64 {
        self.participant_epoch
    }
    pub fn authority_vector_digest(&self) -> &[u8; 32] {
        &self.authority_vector_digest
    }
    pub fn request(&self) -> &VerifiedWalletRpcRequest {
        &self.request
    }
    pub fn valid_until_ns(&self) -> u64 {
        self.valid_until_ns
    }
}
impl InstalledHuman {
    /// Resolve scope afresh from the current installed projection. The upgrade
    /// proof authenticates the connection once; it is never extended or reused
    /// as a long-lived HTTP request authorization.
    pub(crate) fn authorize_socket(
        &self,
        socket: &pc_policy_core::wallet_rpc::socket_authentication::AuthenticatedWalletSocket,
        resource_id: &str,
        risk_class: &str,
        now_ns: u64,
    ) -> RuntimeResult<super::RuntimeAuthorization> {
        socket.require_live(now_ns / 1_000_000)?;
        let lease_until = self.require_current_wallet_lease(socket.lease(), now_ns)?;
        let selected = self.permissions.select(&self.principal, |permission| {
            permission.permits_scope(
                &self.context.privacy_domain_id,
                resource_id,
                risk_class,
                now_ns,
            )
        })?;
        Ok(super::RuntimeAuthorization {
            participant_epoch: Some(self.participant_epoch),
            authorization: ValidatedInvocationAuthorization::try_new(InvocationAuthorization {
                actor_subject: Some(pc_runtime_types::ActorSubject::Human {
                    identity_subject_id: self.identity_subject.clone(),
                }),
                participant_id: self.context.participant_id.clone(),
                privacy_domain_id: self.context.privacy_domain_id.clone(),
                workload_id: String::new(),
                actor_principal_id: self.principal.id.clone(),
                roles: selected.roles.into_iter().collect(),
                approval: None,
                webauthn: None,
            })?,
            identity: openpc_pds::ActorIdentityBindings::HumanWallet(
                openpc_pds::HumanWalletIdentityBindings {
                    identity_subject_id: self.identity_subject.clone(),
                    principal_id: self.principal.id.clone(),
                    principal_epoch: self.principal_epoch,
                    participant_epoch: self.participant_epoch,
                    assurance_profile_digest: pc_policy_core::identity_profiles::r1_profile_digest(
                        true,
                        &self.authentication.signer_id,
                    ),
                    authority_vector_digest: *self.projection.authority_vector_digest(),
                    token_digest: *socket.lease().token_digest(),
                    authentication_evidence_digest: *socket.evidence_digest(),
                },
            ),
            valid_until_ns: selected.valid_until_ns.min(lease_until).min(
                socket
                    .expires_at_ms()
                    .checked_mul(1_000_000)
                    .ok_or(RuntimeError::InvalidAuthorization)?,
            ),
            wallet: None,
            authorized_at_ns: now_ns,
            groups: selected.groups,
        })
    }

    pub(crate) fn request_context(
        &self,
        external_request_digest: [u8; 32],
    ) -> openpc_pds::WalletRequestContext {
        openpc_pds::WalletRequestContext {
            external_request_digest,
            maximum_proof_ms: self.authentication.request_proof_maximum_ms,
        }
    }

    pub(crate) fn authorize_request(
        &self,
        peer: &crate::request_peer::HumanRequestPeer,
        body_digest: &[u8; 32],
        query: HumanAuthorityQuery<'_>,
        transaction: Option<&openpc_multi_rpc::signed_transaction::SignedTransaction>,
        now: u64,
    ) -> RuntimeResult<super::RuntimeAuthorization> {
        let authenticated =
            self.authenticate_wallet_request(&peer.lease, &peer.evidence.proof, body_digest, now)?;
        let selected = self
            .permissions
            .select(&self.principal, |permission| match &query {
                HumanAuthorityQuery::Capability(request) => permission.permits_runtime(
                    &self.context.privacy_domain_id,
                    request.capability,
                    request.resource_id,
                    request.risk_class,
                    now,
                ),
                HumanAuthorityQuery::VisibilityScope {
                    resource_id,
                    risk_class,
                } => permission.permits_scope(
                    &self.context.privacy_domain_id,
                    resource_id,
                    risk_class,
                    now,
                ),
            })?;
        if matches!(&query,HumanAuthorityQuery::Capability(request) if request.capability==InvocationCapability::SignedTransactionSubmission)
            && transaction.is_none()
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let wallet = transaction
            .map(|transaction| {
                let claims = peer.lease.claims();
                let wallet = self.wallets.for_transaction(transaction)?;
                if wallet.id() != claims.wallet_binding_id
                    || wallet.epoch().to_string() != claims.wallet_epoch
                    || transaction.chain_id().to_string() != claims.chain_id
                    || transaction.signer() != &wallet_address(&claims.wallet_address)?
                {
                    return Err(RuntimeError::InvalidAuthorization);
                }
                Ok(wallet)
            })
            .transpose()?;
        Ok(super::RuntimeAuthorization {
            participant_epoch: Some(self.participant_epoch),
            authorization: ValidatedInvocationAuthorization::try_new(InvocationAuthorization {
                actor_subject: Some(authenticated.subject().clone()),
                participant_id: self.context.participant_id.clone(),
                privacy_domain_id: self.context.privacy_domain_id.clone(),
                workload_id: String::new(),
                actor_principal_id: self.principal.id.clone(),
                roles: selected.roles.into_iter().collect(),
                approval: None,
                webauthn: None,
            })?,
            identity: openpc_pds::ActorIdentityBindings::HumanWallet(
                openpc_pds::HumanWalletIdentityBindings {
                    identity_subject_id: self.identity_subject.clone(),
                    principal_id: self.principal.id.clone(),
                    principal_epoch: self.principal_epoch,
                    participant_epoch: self.participant_epoch,
                    assurance_profile_digest: pc_policy_core::identity_profiles::r1_profile_digest(
                        true,
                        &self.authentication.signer_id,
                    ),
                    authority_vector_digest: *self.projection.authority_vector_digest(),
                    token_digest: *peer.lease.token_digest(),
                    authentication_evidence_digest: *authenticated.request().evidence_digest(),
                },
            ),
            valid_until_ns: selected.valid_until_ns.min(authenticated.valid_until_ns()),
            wallet,
            authorized_at_ns: now,
            groups: selected.groups,
        })
    }
    pub fn identity_subject_id(&self) -> &str {
        &self.identity_subject
    }
    pub fn principal_id(&self) -> &str {
        &self.principal.id
    }
    pub(crate) fn explorer_context(&self) -> &RuntimeIdentityContext {
        &self.context
    }

    pub(crate) fn select_explorer_resource_permissions(
        &self,
        resource: &str,
        risk: &str,
        now_ns: u64,
    ) -> RuntimeResult<pc_policy_core::identity_permissions::SelectedPermissions> {
        self.permissions.select(&self.principal, |grant| {
            grant.permits_scope(&self.context.privacy_domain_id, resource, risk, now_ns)
        })
    }

    pub fn select_runtime_permissions(
        &self,
        capability: InvocationCapability,
        resource: &str,
        risk: &str,
        now_ns: u64,
    ) -> RuntimeResult<pc_policy_core::identity_permissions::SelectedPermissions> {
        self.permissions.select(&self.principal, |grant| {
            grant.permits_runtime(
                &self.context.privacy_domain_id,
                capability,
                resource,
                risk,
                now_ns,
            )
        })
    }
    /// Recheck a previously authenticated socket's lease against the current
    /// installed source. This does not verify a new request or grant any role.
    pub(crate) fn require_current_wallet_lease(
        &self,
        lease: &VerifiedWalletRpcLease,
        now_ns: u64,
    ) -> RuntimeResult<u64> {
        // Signed snapshots retain inactive actors so revocation state remains
        // complete. Their presence is valid; authenticating them is not.
        if !self.principal.active || self.permissions.is_revoked(&self.principal.id) {
            return Err(RuntimeError::Denied);
        }
        let claims = lease.claims();
        let lease_until = claims
            .exp
            .checked_mul(1_000_000_000)
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if now_ns >= lease_until {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        if now_ns >= self.source_expires_at_ns
            || claims.sub != self.identity_subject
            || claims.principal_id != self.principal.id
            || claims.principal_epoch != self.principal_epoch.to_string()
            || claims.participant_epoch != self.participant_epoch.to_string()
            || claims.participant_id != self.context.participant_id
            || claims.privacy_domain_id != self.context.privacy_domain_id
            || claims.target_runtime_id != self.context.target_runtime_id
            || lease.issuer_key_id() != self.authentication.signer_id
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        lease.assert_current_source(
            self.leases
                .get(&claims.jti)
                .ok_or(RuntimeError::InvalidAuthorization)?,
        )?;
        self.wallets.require_binding(
            &claims.wallet_binding_id,
            positive_u64(&claims.wallet_epoch)?,
            positive_u64(&claims.chain_id)?,
            &wallet_address(&claims.wallet_address)?,
        )?;
        Ok(lease_until.min(self.source_expires_at_ns))
    }
    pub(crate) fn matches_active_explorer_identity(
        &self,
        principal: &str,
        participant: &str,
        privacy_domain: &str,
    ) -> bool {
        self.principal.id == principal
            && self.context.participant_id == participant
            && self.context.privacy_domain_id == privacy_domain
            && self.principal.active
            && !self.permissions.is_revoked(&self.principal.id)
    }

    pub(crate) fn explorer_installation_binding(
        &self,
        registration_id: &str,
        scope_id: &str,
        genesis: &Digest,
    ) -> RuntimeResult<[u8; 32]> {
        self.explorer_wallets
            .as_ref()
            .ok_or(RuntimeError::RuntimeUnavailable)?
            .installation
            .binding(registration_id, scope_id, genesis)
    }

    pub fn explorer_feature_enabled(
        &self,
        feature: crate::privacy_explorer::module_features::ExplorerFeature,
    ) -> RuntimeResult<bool> {
        self.explorer_wallets
            .as_ref()
            .ok_or(RuntimeError::RuntimeUnavailable)?
            .installation
            .feature_enabled(feature)
    }

    pub(crate) fn explorer_valid_until_ns(&self) -> u64 {
        self.source_expires_at_ns
    }

    pub(crate) fn explorer_wallet_epochs(
        &self,
        installation_binding: &[u8; 32],
        chain_id: u64,
        now_ns: u64,
    ) -> RuntimeResult<&BTreeMap<String, u64>> {
        if now_ns >= self.source_expires_at_ns {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        self.explorer_wallets
            .as_ref()
            .ok_or(RuntimeError::RuntimeUnavailable)?
            .binding_epochs(installation_binding, chain_id)
    }

    pub(crate) fn explorer_history_addresses(
        &self,
        installation_binding: &[u8; 32],
        chain_id: u64,
    ) -> RuntimeResult<&[[u8; 20]]> {
        self.explorer_wallets
            .as_ref()
            .ok_or(RuntimeError::RuntimeUnavailable)?
            .history_addresses(installation_binding, chain_id)
    }

    pub fn verified_explorer_wallets(
        &self,
        installation_binding: &[u8; 32],
        chain_id: u64,
        now_ns: u64,
    ) -> RuntimeResult<&[[u8; 20]]> {
        if now_ns >= self.source_expires_at_ns {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        self.explorer_wallets
            .as_ref()
            .ok_or(RuntimeError::RuntimeUnavailable)?
            .addresses(installation_binding, chain_id)
    }

    pub fn authenticate_wallet_request(
        &self,
        lease: &VerifiedWalletRpcLease,
        proof: &WalletRpcRequestProof,
        request_digest: &[u8; 32],
        now_ns: u64,
    ) -> RuntimeResult<HumanWalletAuthentication> {
        let rejected = |phase: &str, error: RuntimeError| {
            let issued = proof.issued_at_ms.parse::<u64>().ok();
            let expires = proof.expires_at_ms.parse::<u64>().ok();
            let now_ms = now_ns / 1_000_000;
            eprintln!(
                "{}",
                serde_json::json!({"event":"wallet_request_authentication_rejected",
                "phase":phase,"pcCode":error.pc_code(),"targetId":self.context.target_runtime_id,
                "requestDigest":pc_policy_core::wallet_rpc::hash_hex(request_digest),
                "nowMs":now_ms,"proofIssuedAtMs":issued,"proofExpiresAtMs":expires,
                "proofAgeMs":issued.map(|at|now_ms.saturating_sub(at)),
                "proofExpired":expires.map(|until|now_ms>=until),
                "leaseExpiresAtMs":lease.claims().exp.checked_mul(1000),
                "identitySourceExpiresAtMs":self.source_expires_at_ns/1_000_000,
                "maximumProofAgeMs":self.authentication.request_proof_maximum_ms})
            );
            error
        };
        self.require_current_wallet_lease(lease, now_ns)
            .map_err(|error| rejected("CURRENT_LEASE", error))?;
        let request = verify_wallet_rpc_request(
            proof,
            lease,
            request_digest,
            now_ns / 1_000_000,
            self.authentication.request_proof_maximum_ms,
        )
        .map_err(|error| rejected("EXACT_REQUEST_PROOF", error))?;
        let valid_until_ns = request
            .expires_at_ms()
            .checked_mul(1_000_000)
            .ok_or(RuntimeError::InvalidAuthorization)?
            .min(self.source_expires_at_ns);
        Ok(HumanWalletAuthentication {
            subject: pc_runtime_types::ActorSubject::Human {
                identity_subject_id: self.identity_subject.clone(),
            },
            principal_id: self.principal.id.clone(),
            participant_epoch: self.participant_epoch,
            authority_vector_digest: *self.projection.authority_vector_digest(),
            request,
            valid_until_ns,
        })
    }
}
pub(super) fn admit(
    projection: &VerifiedActorProjection,
    artifacts: &BTreeMap<Digest, Vec<u8>>,
    context: &RuntimeIdentityContext,
    profiles: &[RuntimeAuthorityProfile],
    source_expires_at_ns: u64,
) -> RuntimeResult<InstalledHuman> {
    if projection.actor_kind() != 0
        || projection.participant_context_digest() != &context.participant_context_digest()
        || !profiles.iter().any(|profile| {
            profile.profile_id() == pc_policy_core::identity_profiles::HUMAN_PROFILE_ID
                && profile.profile_version() == 1
        })
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let roles =
        source::canonical_json(content(artifacts, projection.role_assignment_set_digest())?)?;
    let roles = source::object(&roles)?;
    const ROLE_FIELDS: [&str; 12] = [
        "participant_id",
        "participant",
        "privacy_domain_id",
        "principal_id",
        "identity_subject_id",
        "membership",
        "rpc_leases",
        "wallet_rpc_authentication",
        "principal",
        "paths",
        "wallet_bindings",
        "revocations",
    ];
    let explorer_fields = usize::from(roles.contains_key(EXPLORER_WALLET_SOURCE));
    if roles.len() != ROLE_FIELDS.len() + explorer_fields
        || ROLE_FIELDS.iter().any(|field| !roles.contains_key(*field))
    {
        return Err(RuntimeError::InvalidInput);
    }
    let principal = Principal::parse(source::field(roles, "principal")?)?;
    let identity_subject = source::string(roles, "identity_subject_id")?.to_owned();
    let root = source::object(source::field(roles, "participant")?)?;
    source::keys(root, &["id", "state", "epoch"])?;
    let membership = source::object(source::field(roles, "membership")?)?;
    source::keys(
        membership,
        &["membership_id", "participant_id", "identity_subject_id"],
    )?;
    if principal.kind != "USER"
        || principal.participant != context.participant_id
        || source::string(roles, "participant_id")? != context.participant_id
        || source::string(roles, "privacy_domain_id")? != context.privacy_domain_id
        || source::string(roles, "principal_id")? != principal.id
        || (pc_runtime_types::ActorSubject::Human {
            identity_subject_id: identity_subject.clone(),
        })
        .validate()
        .is_err()
        || source::string(root, "id")? != context.participant_id
        || source::string(root, "state")? != "ACTIVE"
        || source::string(membership, "membership_id")? != principal.id
        || source::string(membership, "participant_id")? != context.participant_id
        || source::string(membership, "identity_subject_id")? != identity_subject
        || workload_actor_key_digest(&context.participant_id, &principal.id)?
            != *projection.actor_key_digest()
    {
        return Err(RuntimeError::TargetIdentity);
    }
    let authentication: WalletAuthenticationPolicy =
        serde_json::from_value(source::field(roles, "wallet_rpc_authentication")?.clone())
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
    if authentication.purpose != pc_policy_core::wallet_rpc::WALLET_RPC_AUTHENTICATION_PURPOSE
        || authentication.signature != "EIP191_PERSONAL_SIGN"
        || authentication.curve != "secp256k1"
        || authentication.hash != "keccak256"
        || authentication.lease_issuer != WALLET_RPC_ISSUER
        || authentication.lease_token_type != WALLET_RPC_TOKEN_TYPE
        || authentication.request_purpose != WALLET_RPC_REQUEST_PURPOSE
        || authentication.request_proof_maximum_ms == 0
        || !authentication
            .signer_id
            .strip_prefix("sha256:")
            .is_some_and(|value| Digest::parse(value).is_ok())
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let envelope = source::canonical_json(content(
        artifacts,
        projection.participant_envelope_digest(),
    )?)?;
    let permissions = RuntimePermissions::parse(
        envelope.as_array().ok_or(RuntimeError::InvalidInput)?,
        source::field(roles, "paths")?
            .as_array()
            .ok_or(RuntimeError::InvalidInput)?,
        source::field(roles, "revocations")?
            .as_array()
            .ok_or(RuntimeError::InvalidInput)?,
        &principal,
        &context.participant_id,
    )?;
    let wallets = WalletAssociations::parse(
        roles.get("wallet_bindings"),
        &context.participant_id,
        &context.privacy_domain_id,
        &principal.id,
    )?;
    // Malformed optional Explorer content closes that surface without
    // invalidating the independently admitted native RPC actor.
    let explorer_wallets = roles.get(EXPLORER_WALLET_SOURCE).and_then(|entry| {
        ExplorerVerifiedWallets::load(entry, context, &principal.id, &identity_subject, &wallets)
            .ok()
    });
    let raw_leases = source::field(roles, "rpc_leases")?
        .as_array()
        .filter(|values| values.len() <= 4096)
        .ok_or(RuntimeError::BudgetExhausted)?;
    let mut leases = BTreeMap::new();
    for lease in raw_leases {
        let lease_id = source::string(source::object(lease)?, "lease_id")?;
        if !uuid::Uuid::try_parse(lease_id).is_ok_and(|id| {
            id.get_version_num() == 7
                && id.get_variant() == uuid::Variant::RFC4122
                && id.to_string() == lease_id
        }) || leases.insert(lease_id.to_owned(), lease.clone()).is_some()
        {
            return Err(RuntimeError::InvalidInput);
        }
    }
    let principal_epoch = source::unsigned(
        source::object(source::field(roles, "principal")?)?,
        "authority_epoch",
    )?;
    Ok(InstalledHuman {
        identity_subject,
        principal,
        principal_epoch,
        participant_epoch: source::unsigned(root, "epoch")?,
        projection: projection.clone(),
        permissions,
        wallets,
        explorer_wallets,
        context: context.clone(),
        leases,
        authentication,
        source_expires_at_ns,
    })
}
