//! Fresh human identity for the Explorer reader. Native RPC authentication and
//! policy evaluation retain their existing request boundary.
use super::*;
use crate::{identity_state::InstalledHuman, privacy_explorer::viewer_proof::ExplorerViewer};
use std::{collections::BTreeMap, num::NonZeroU64};
use uuid::Uuid;

const EXPLORER_FACT_BUDGET_MS: u64 = 150;
const NANOS_PER_MILLISECOND: u64 = 1_000_000;
const NANOS_PER_SECOND: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExplorerIdentityRejection {
    SignInRequired,
    WalletRequired,
    ProofExpired,
    AccessDenied,
    Unavailable,
}

pub struct ExplorerIdentityScope {
    pub human_id: Uuid,
    pub principal_id: Uuid,
    pub participant_id: Uuid,
    pub privacy_domain_id: Uuid,
}

#[derive(Clone)]
pub struct ExplorerServingRegistration {
    pub registration_id: String,
    pub scope_id: String,
    pub genesis_digest: Digest,
    pub chain_id: NonZeroU64,
    pub target_id: Uuid,
    pub valid_from_ns: u64,
    pub valid_until_ns: u64,
}

impl ExplorerServingRegistration {
    pub fn require_current(&self, now_ns: u64) -> RuntimeResult<()> {
        if self.valid_from_ns == 0 || now_ns < self.valid_from_ns || now_ns >= self.valid_until_ns {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        Ok(())
    }
}

pub struct ExplorerWalletObservation {
    pub identity_snapshot_digest: Digest,
    pub capsule_generation: u64,
    pub activated_at_ns: u64,
    pub valid_until_ns: u64,
    pub wallet_binding_epochs: BTreeMap<String, u64>,
}

pub(crate) struct ExplorerInstallationObservation {
    pub identity_snapshot_digest: Digest,
    pub binding: [u8; 32],
    pub generation: u64,
    pub activated_at_ns: u64,
    pub valid_until_ns: u64,
}

pub struct ExplorerIdentityLease<'a> {
    target: &'a TargetState,
    active: ActiveCapsuleLease<'a>,
    identities: InstalledWorkloadIdentities,
    human_id: String,
    installation_binding: [u8; 32],
    chain_id: NonZeroU64,
    authority_expires_at_ns: u64,
}

impl TargetState {
    pub(crate) fn observe_explorer_installation(
        &self,
        registration: &ExplorerServingRegistration,
        participant_id: Uuid,
        privacy_domain_id: Uuid,
    ) -> RuntimeResult<ExplorerInstallationObservation> {
        let now = wall_clock_ns()?;
        registration.require_current(now)?;
        let active = self
            .agent
            .acquire_fresh_active_capsule(&self.protected_class_set, now)?;
        let participant = participant_id.to_string();
        let privacy = privacy_domain_id.to_string();
        if active.capsule().target_runtime_id != registration.target_id.to_string()
            || self.privacy_domain_id != privacy
        {
            return Err(RuntimeError::TargetIdentity);
        }
        if active.denies_any_scope([
            format!("urn:openpc:participant:{participant}").as_str(),
            format!("urn:openpc:privacy-domain:{privacy}").as_str(),
        ]) {
            return Err(RuntimeError::Denied);
        }
        let (identities, _) = self
            .identity
            .admit_identity(active.capsule(), active.artifacts()?)?;
        let mut binding = None;
        let mut expiry = active.expires_at_ns().min(registration.valid_until_ns);
        for human in identities.explorer_humans(now)?.filter(|human| {
            human.matches_active_explorer_identity(human.principal_id(), &participant, &privacy)
        }) {
            let current = human.explorer_installation_binding(
                &registration.registration_id,
                &registration.scope_id,
                &registration.genesis_digest,
            )?;
            if binding.is_some_and(|prior| prior != current) {
                return Err(RuntimeError::GenerationMismatch);
            }
            binding = Some(current);
            expiry = expiry.min(human.explorer_valid_until_ns());
        }
        let now = wall_clock_ns()?;
        active.revalidate(now)?;
        if expiry <= now {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        Ok(ExplorerInstallationObservation {
            identity_snapshot_digest: active.capsule().identity_snapshot_manifest_digest.clone(),
            binding: binding.ok_or(RuntimeError::RuntimeUnavailable)?,
            generation: active.capsule().generation,
            activated_at_ns: active.explorer_activated_at_ns(&self.agent)?,
            valid_until_ns: expiry,
        })
    }

    /// For the authenticated Identity readback owner, not the Explorer Core.
    /// Derive verified binding revisions from the current installed snapshot.
    pub fn observe_explorer_wallets(
        &self,
        scope: &ExplorerIdentityScope,
        registration: &ExplorerServingRegistration,
        expected_binding: &[u8; 32],
    ) -> RuntimeResult<ExplorerWalletObservation> {
        let now = wall_clock_ns()?;
        registration.require_current(now)?;
        let active = self
            .agent
            .acquire_fresh_active_capsule(&self.protected_class_set, now)?;
        if active.capsule().target_runtime_id != registration.target_id.to_string()
            || self.privacy_domain_id != scope.privacy_domain_id.to_string()
        {
            return Err(RuntimeError::TargetIdentity);
        }
        let (identities, _) = self
            .identity
            .admit_identity(active.capsule(), active.artifacts()?)?;
        let human_id = scope.human_id.to_string();
        let principal = scope.principal_id.to_string();
        let human = identities.human(&human_id, now)?;
        if !human.matches_active_explorer_identity(
            &principal,
            &scope.participant_id.to_string(),
            &self.privacy_domain_id,
        ) {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let binding = human.explorer_installation_binding(
            &registration.registration_id,
            &registration.scope_id,
            &registration.genesis_digest,
        )?;
        if &binding != expected_binding {
            return Err(RuntimeError::GenerationMismatch);
        }
        if explorer_identity_denied(
            &active,
            scope.participant_id,
            scope.privacy_domain_id,
            &principal,
            &human_id,
        ) {
            return Err(RuntimeError::Denied);
        }
        let now = wall_clock_ns()?;
        active.revalidate(now)?;
        Ok(ExplorerWalletObservation {
            identity_snapshot_digest: active.capsule().identity_snapshot_manifest_digest.clone(),
            capsule_generation: active.capsule().generation,
            activated_at_ns: active.explorer_activated_at_ns(&self.agent)?,
            valid_until_ns: active
                .expires_at_ns()
                .min(human.explorer_valid_until_ns())
                .min(registration.valid_until_ns),
            wallet_binding_epochs: human
                .explorer_wallet_epochs(expected_binding, registration.chain_id.get(), now)?
                .clone(),
        })
    }

    /// Recompute the binding from the signed module installation and required
    /// release versions in the current capsule. Compare it with the approved
    /// listener registration before comparing the caller's proof.
    pub fn acquire_explorer_identity(
        &self,
        viewer: &ExplorerViewer,
        registration: &ExplorerServingRegistration,
    ) -> Result<ExplorerIdentityLease<'_>, ExplorerIdentityRejection> {
        use ExplorerIdentityRejection::*;
        let now = wall_clock_ns().map_err(|_| Unavailable)?;
        registration.require_current(now).map_err(|_| Unavailable)?;
        let active = self
            .agent
            .acquire_fresh_active_capsule(&self.protected_class_set, now)
            .map_err(|_| Unavailable)?;
        if active.capsule().target_runtime_id != registration.target_id.to_string()
            || self.privacy_domain_id != viewer.privacy_domain_id.to_string()
        {
            return Err(SignInRequired);
        }
        let (identities, _) = self
            .identity
            .admit_identity(
                active.capsule(),
                active.artifacts().map_err(|_| Unavailable)?,
            )
            .map_err(|_| Unavailable)?;
        let human_id = viewer.human_id.to_string();
        let human = identities
            .human(&human_id, now)
            .map_err(|error| match error {
                RuntimeError::InvalidAuthorization => SignInRequired,
                _ => Unavailable,
            })?;
        let principal = viewer.principal_id.to_string();
        if !human.matches_active_explorer_identity(
            &principal,
            &viewer.participant_id.to_string(),
            &self.privacy_domain_id,
        ) {
            return Err(SignInRequired);
        }
        let installation_binding = human
            .explorer_installation_binding(
                &registration.registration_id,
                &registration.scope_id,
                &registration.genesis_digest,
            )
            .map_err(|_| Unavailable)?;
        if installation_binding != viewer.installation_binding {
            return Err(SignInRequired);
        }
        if explorer_identity_denied(
            &active,
            viewer.participant_id,
            viewer.privacy_domain_id,
            &principal,
            &human_id,
        ) {
            return Err(AccessDenied);
        }
        let wallets = human
            .verified_explorer_wallets(&installation_binding, registration.chain_id.get(), now)
            .map_err(|_| Unavailable)?;
        if wallets.is_empty() {
            return Err(WalletRequired);
        }
        let now = wall_clock_ns().map_err(|_| Unavailable)?;
        active.revalidate(now).map_err(|_| Unavailable)?;
        viewer
            .check_expiry(now / NANOS_PER_SECOND)
            .map_err(|_| ProofExpired)?;
        let proof_expires_at_ns = viewer
            .expires_at
            .checked_mul(NANOS_PER_SECOND)
            .ok_or(SignInRequired)?;
        Ok(ExplorerIdentityLease {
            target: self,
            active,
            identities,
            human_id,
            installation_binding,
            chain_id: registration.chain_id,
            authority_expires_at_ns: proof_expires_at_ns.min(registration.valid_until_ns),
        })
    }
}

fn explorer_identity_denied(
    active: &ActiveCapsuleLease<'_>,
    participant: Uuid,
    privacy_domain: Uuid,
    principal: &str,
    human: &str,
) -> bool {
    active.denies_any_scope([
        format!("urn:openpc:participant:{participant}").as_str(),
        format!("urn:openpc:privacy-domain:{privacy_domain}").as_str(),
        format!("urn:openpc:principal:{principal}").as_str(),
        format!("urn:openpc:user:{human}").as_str(),
    ])
}

pub struct ExplorerInstalledPolicies {
    pub(crate) requires_ptv_index: bool,
    pub methods: Vec<ValidatedInvocationPolicy>,
    pub visibility: Vec<pc_policy_core::visibility_policy::VisibilityPolicy>,
    pub visibility_resources: Vec<pc_policy_core::visibility_policy::AdmittedVisibilityResource>,
    pub required_facts: Vec<FactReference>,
}

impl ExplorerIdentityLease<'_> {
    pub fn human(&self) -> RuntimeResult<&InstalledHuman> {
        let now = wall_clock_ns()?;
        self.active.revalidate(now)?;
        if now >= self.authority_expires_at_ns {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        self.identities.human(&self.human_id, now)
    }

    pub fn installed_policies(&self) -> RuntimeResult<ExplorerInstalledPolicies> {
        let human = self.human()?;
        let context = human.explorer_context();
        let subject = pc_runtime_types::ActorSubject::Human {
            identity_subject_id: self.human_id.clone(),
        };
        let capsule = self.active.capsule();
        let (policies, _) = self
            .target
            .invocation
            .admit_policies(capsule, self.active.artifacts()?)?;
        let methods = policies
            .policies_for_actor(
                &context.participant_id,
                &subject,
                &context.privacy_domain_id,
                capsule,
            )?
            .to_vec();
        let required_facts = policies
            .required_facts_for_actor(
                &context.participant_id,
                &subject,
                &context.privacy_domain_id,
                capsule,
            )?
            .to_vec();
        Ok(ExplorerInstalledPolicies {
            requires_ptv_index: policies.requires_ptv_index,
            methods,
            visibility: policies.visibility_policies,
            visibility_resources: policies.visibility_resources,
            required_facts,
        })
    }

    pub fn installed_explorer_routing(&self) -> RuntimeResult<InstalledRoutingAuthority> {
        self.human()?;
        self.target
            .routing
            .admit_active(&self.active)
            .map(|(routing, _)| routing)
    }

    pub(crate) fn explorer_fact_lease(&self, facts: &[FactReference]) -> RuntimeResult<FactLease> {
        if facts.is_empty() {
            return Ok(FactLease::no_publication());
        }
        let human = self.human()?;
        let context = human.explorer_context();
        let (state, _) = self
            .target
            .facts
            .admit_fact_state(self.active.capsule(), self.active.artifacts()?)?;
        acquire_fact_references(
            &self.active,
            &state,
            &self.target.fact_reader,
            facts,
            &[],
            (&context.participant_id, &context.privacy_domain_id),
            EXPLORER_FACT_BUDGET_MS,
        )
    }

    pub(crate) fn explorer_external_event_condition(
        &self,
        condition: &pc_policy_core::fact_condition::FactCondition,
        log: &pc_policy_core::event_stream::record::EventLog,
    ) -> RuntimeResult<crate::privacy_explorer::reader_owner::EventConditionResult> {
        use pc_policy_core::event_stream::record::quantity;
        // The native relationship selector is specifically a workload UUID.
        // Only external observations have an actor-independent scope here.
        if !matches!(
            condition,
            pc_policy_core::fact_condition::FactCondition::ExternalObservation { .. }
        ) {
            return Err(RuntimeError::ResponseWithheld);
        }
        let human = self.human()?;
        let scope = human.explorer_context();
        let (height, hash, _, log_index) = log.occurrence()?;
        let block_hash = Digest::parse(
            hash.strip_prefix("0x")
                .ok_or(RuntimeError::ResponseWithheld)?,
        )?;
        let lease = self.explorer_fact_lease(std::slice::from_ref(condition.fact()))?;
        let (facts, _) = self
            .target
            .facts
            .admit_fact_state(self.active.capsule(), self.active.artifacts()?)?;
        let allowed = facts.condition_at_occurrence(
            &self.active,
            condition,
            &openpc_fact_service::LocalFactContext {
                participant_id: &scope.participant_id,
                privacy_domain_id: &scope.privacy_domain_id,
                workload_id: "",
                chain_id: self.chain_id.get(),
                block_number: height,
                block_hash: &block_hash,
            },
            quantity(&log.transaction_index)?,
            log_index,
        )?;
        lease
            .revalidate()
            .map_err(crate::fact_lease::runtime_error)?;
        let expires = lease
            .snapshots()
            .first()
            .ok_or(RuntimeError::ResponseWithheld)?
            .fresh_until_ms;
        let valid_until_ns = u64::try_from(expires)
            .ok()
            .and_then(|ms| ms.checked_mul(NANOS_PER_MILLISECOND))
            .ok_or(RuntimeError::ResponseWithheld)?;
        Ok(
            crate::privacy_explorer::reader_owner::EventConditionResult {
                allowed,
                valid_until_ns,
            },
        )
    }

    pub fn installed_ptv(&self) -> RuntimeResult<Option<crate::ptv_custody::InstalledPtvState>> {
        self.human()?;
        let Some(owner) = &self.target.ptv else {
            return Ok(None);
        };
        Ok(owner
            .admit_ptv_state(
                self.active.capsule(),
                self.active.artifacts()?,
                wall_clock_ns()?,
            )?
            .map(|(state, _)| state))
    }

    pub(crate) fn history_wallets(&self) -> RuntimeResult<&[[u8; 20]]> {
        self.human()?.explorer_history_addresses(&self.installation_binding, self.chain_id.get())
    }

    pub fn verified_wallets(&self) -> RuntimeResult<&[[u8; 20]]> {
        let human = self.human()?;
        human.verified_explorer_wallets(
            &self.installation_binding,
            self.chain_id.get(),
            wall_clock_ns()?,
        )
    }

    pub fn active(&self) -> &ActiveCapsuleLease<'_> {
        &self.active
    }
}
