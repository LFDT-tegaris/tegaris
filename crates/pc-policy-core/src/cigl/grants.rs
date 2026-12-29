//! Deny-first matching of an installed profile's grant rows. Profile publication,
//! trusted frame-to-interaction classification and base-method authorization are
//! required by callers; this module cannot turn trace data into authority.
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub mod dependencies;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum GrantSubject {
    Role { id: String },
    User { id: String },
    Group { id: String },
    Workload { id: String },
    Participant { id: String },
    AnyAuthenticated {},
}
impl GrantSubject {
    fn validate(&self) -> RuntimeResult<()> {
        let id = match self {
            Self::Role { id }
            | Self::User { id }
            | Self::Group { id }
            | Self::Workload { id }
            | Self::Participant { id } => id,
            Self::AnyAuthenticated {} => return Ok(()),
        };
        if identifier(id) {
            Ok(())
        } else {
            Err(RuntimeError::InvalidInput)
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InteractionSurface {
    EthCall,
    EthEstimateGas,
    PrepareWrite,
    RawSubmission,
    DeploymentConstructor,
    RuntimeWriteTrace,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GrantEffect {
    Allow,
    Deny,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GrantStatus {
    Active,
    Disabled,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InteractionGrant {
    pub grant_id: String,
    /// Shared target-method authority, independent of profile/edge identity.
    /// The publisher includes every applicable current allow and deny row.
    pub runtime_binding_id: String,
    pub selector: [u8; 4],
    pub subject: GrantSubject,
    pub surface: InteractionSurface,
    pub effect: GrantEffect,
    pub status: GrantStatus,
}
impl InteractionGrant {
    /// Structural validation only. Current subject resolution and governed
    /// source provenance belong to the publication and identity owners.
    pub fn validate(&self) -> RuntimeResult<()> {
        if !identifier(&self.grant_id) || !identifier(&self.runtime_binding_id) {
            return Err(RuntimeError::InvalidInput);
        }
        self.subject.validate()
    }

    /// Key-sorted JSON identity shared with the public source store. This is
    /// independent of Rust struct field ordering and carries no authority.
    pub fn digest(&self) -> RuntimeResult<Digest> {
        self.validate()?;
        pc_runtime_types::canonical_bytes(
            &serde_json::to_value(self).map_err(|_| RuntimeError::InvalidInput)?,
        )
        .map(Digest::of)
    }
}

/// Loaded with the active policy/configuration artifacts. The outer owner must
/// verify those artifact digests and retain the current generation fence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InteractionGrantSet {
    pub profile_id: String,
    pub profile_revision: u64,
    pub profile_digest: Digest,
    pub participant_id: String,
    pub privacy_domain_id: String,
    pub status: GrantStatus,
    pub grants: Vec<InteractionGrant>,
}

pub struct GrantScope<'a> {
    pub profile_id: &'a str,
    pub profile_revision: u64,
    pub profile_digest: &'a Digest,
    pub participant_id: &'a str,
    pub privacy_domain_id: &'a str,
    pub surface: InteractionSurface,
}

pub const READ_RESTRICTION_SCOPE_PREFIX: &str = "urn:openpc:cigl:read-restriction:";

/// Deny-only keys in the existing signed emergency overlay. The base
/// activation remains the same across verified data-only descendants.
pub fn read_restriction_key(
    base: &Digest,
    binding: &str,
    selector: [u8; 4],
    revoked_allow: Option<&str>,
) -> RuntimeResult<String> {
    if !identifier(binding) || revoked_allow.is_some_and(|id| !identifier(id)) {
        return Err(RuntimeError::InvalidInput);
    }
    let digest = Digest::of(pc_runtime_types::canonical_bytes(&(
        "openpc.cigl.read-restriction.v1",
        base,
        binding,
        selector,
        InteractionSurface::EthCall,
        revoked_allow,
    ))?);
    Ok(format!(
        "{READ_RESTRICTION_SCOPE_PREFIX}{}",
        digest.as_str()
    ))
}

pub const WRITE_RESTRICTION_SCOPE_PREFIX: &str = "urn:openpc:cigl:write-restriction:";

fn write_restriction_key(base: &Digest, grant: &InteractionGrant) -> RuntimeResult<String> {
    grant.validate()?;
    let digest = Digest::of(pc_runtime_types::canonical_bytes(&(
        "openpc.cigl.raw-submission-restriction.v1",
        base,
        &grant.runtime_binding_id,
        grant.selector,
        InteractionSurface::RawSubmission,
        &grant.grant_id,
    ))?);
    Ok(format!("{WRITE_RESTRICTION_SCOPE_PREFIX}{}", digest.as_str()))
}

#[derive(Clone, Copy)]
pub struct GrantRestrictions<'a> {
    pub base_activation: &'a Digest,
    pub deny_keys: &'a BTreeSet<String>,
}

/// Compute only the restrictions needed to keep evaluating the old signed
/// grant set safely. That set continues to supply all positive authority.
pub fn restrict_stale_grants(
    base: &Digest,
    installed: &[InteractionGrant],
    current: &[InteractionGrant],
    scoped_writes: bool,
) -> RuntimeResult<Option<BTreeSet<String>>> {
    let active = |grant: &&InteractionGrant| grant.status == GrantStatus::Active;
    let old: BTreeMap<_, _> = installed
        .iter()
        .filter(active)
        .map(|grant| (grant.grant_id.as_str(), grant))
        .collect();
    let new: BTreeMap<_, _> = current
        .iter()
        .filter(active)
        .map(|grant| (grant.grant_id.as_str(), grant))
        .collect();
    let mut keys = BTreeSet::new();
    for (&id, &grant) in &old {
        if new.get(id) == Some(&grant) {
            continue;
        }
        if scoped_writes && grant.surface == InteractionSurface::RawSubmission {
            // Removed permissions take effect immediately. An installed DENY
            // remains in force until the approved replacement is activated.
            if grant.effect == GrantEffect::Allow {
                keys.insert(write_restriction_key(base, grant)?);
            }
            continue;
        }
        if grant.surface != InteractionSurface::EthCall {
            return Ok(None);
        }
        if grant.effect == GrantEffect::Allow {
            keys.insert(read_restriction_key(
                base,
                &grant.runtime_binding_id,
                grant.selector,
                Some(id),
            )?);
        }
    }
    for (&id, &grant) in &new {
        if old.get(id) == Some(&grant) {
            continue;
        }
        if scoped_writes && grant.surface == InteractionSurface::RawSubmission {
            grant.validate()?;
            // A caller can hold multiple roles. Suppress every installed path
            // to this downstream method until the signed DENY is installed.
            if grant.effect == GrantEffect::Deny {
                for allowed in old.values().filter(|prior| {
                    prior.surface == grant.surface && prior.effect == GrantEffect::Allow
                        && prior.runtime_binding_id == grant.runtime_binding_id
                        && prior.selector == grant.selector
                }) {
                    keys.insert(write_restriction_key(base, allowed)?);
                }
            }
            continue;
        }
        if grant.surface != InteractionSurface::EthCall {
            return Ok(None);
        }
        if grant.effect == GrantEffect::Deny {
            keys.insert(read_restriction_key(
                base,
                &grant.runtime_binding_id,
                grant.selector,
                None,
            )?);
        }
    }
    Ok(Some(keys))
}

/// Produced by matching a trusted frame to a reviewed profile and installed
/// method registration. The interaction ID labels evidence, not grant authority.
pub struct RequiredMethodInteraction<'a> {
    pub interaction_id: &'a str,
    pub runtime_binding_id: &'a str,
    pub selector: [u8; 4],
}

/// Implement only at an authenticated identity owner. Each subject uses its own
/// current resolver; a missing/unavailable resolution is an error, not a wildcard.
pub trait CurrentInteractionSubjects {
    /// The composed invocation evaluator requires the same authenticated facts
    /// used by subject resolution. A standalone lookup cannot supply them.
    fn invocation_authorization(
        &self,
    ) -> RuntimeResult<&crate::invocation::ValidatedInvocationAuthorization> {
        Err(RuntimeError::InvalidAuthorization)
    }
    fn participant_id(&self) -> &str;
    fn privacy_domain_id(&self) -> &str;
    fn require_current(&self, now_ns: u64) -> RuntimeResult<()>;
    fn matches(&self, subject: &GrantSubject) -> RuntimeResult<bool>;
}

#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MatchedInteraction {
    pub interaction_id: String,
    pub grant_ids: Vec<String>,
}

fn identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && value.bytes().all(|b| b.is_ascii_graphic())
}

impl InteractionGrantSet {
    pub fn validate(&self) -> RuntimeResult<()> {
        if [
            &self.profile_id,
            &self.participant_id,
            &self.privacy_domain_id,
        ]
        .into_iter()
        .any(|id| !identifier(id))
            || self.profile_revision == 0
            || self.profile_digest == Digest::of([])
            || self.grants.len() > 4096
        {
            return Err(RuntimeError::InvalidInput);
        }
        let mut ids = BTreeSet::new();
        for grant in &self.grants {
            grant.validate()?;
            if !ids.insert(&grant.grant_id) {
                return Err(RuntimeError::InvalidInput);
            }
        }
        Ok(())
    }

    /// CIGL-C01/02/06/10. Every required interaction must match an active allow;
    /// every applicable active deny defeats it, independent of row/frame order.
    /// This result alone is not an invocation decision or permission to disclose.
    pub fn match_required(
        &self,
        required_interactions: &[RequiredMethodInteraction<'_>],
        scope: &GrantScope<'_>,
        subjects: &impl CurrentInteractionSubjects,
        now_ns: u64,
    ) -> RuntimeResult<Vec<MatchedInteraction>> {
        self.match_restricted_interactions(
            required_interactions,
            scope,
            subjects,
            now_ns,
            None,
            None,
        )
    }

    pub fn match_read_role(
        &self,
        required: RequiredMethodInteraction<'_>,
        scope: &GrantScope<'_>,
        subjects: &impl CurrentInteractionSubjects,
        now_ns: u64,
        common_roles: &mut BTreeSet<String>,
    ) -> RuntimeResult<Vec<MatchedInteraction>> {
        if scope.surface != InteractionSurface::EthCall {
            return Err(RuntimeError::InvalidAuthorization);
        }
        self.match_restricted_interactions(
            &[required],
            scope,
            subjects,
            now_ns,
            Some(common_roles),
            None,
        )
    }

    pub fn match_restricted_interactions(
        &self,
        required_interactions: &[RequiredMethodInteraction<'_>],
        scope: &GrantScope<'_>,
        subjects: &impl CurrentInteractionSubjects,
        now_ns: u64,
        mut common_roles: Option<&mut BTreeSet<String>>,
        restrictions: Option<&GrantRestrictions<'_>>,
    ) -> RuntimeResult<Vec<MatchedInteraction>> {
        if (common_roles.is_some() && scope.surface != InteractionSurface::EthCall)
            || (restrictions.is_some()
                && !matches!(scope.surface, InteractionSurface::EthCall | InteractionSurface::RawSubmission))
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        self.validate()?;
        subjects.require_current(now_ns)?;
        if self.status != GrantStatus::Active
            || self.profile_id != scope.profile_id
            || self.profile_revision != scope.profile_revision
            || &self.profile_digest != scope.profile_digest
            || self.participant_id != scope.participant_id
            || self.privacy_domain_id != scope.privacy_domain_id
            || subjects.participant_id() != scope.participant_id
            || subjects.privacy_domain_id() != scope.privacy_domain_id
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        if required_interactions.len() > 2048
            || required_interactions.iter().any(|required| {
                !identifier(required.interaction_id) || !identifier(required.runtime_binding_id)
            })
        {
            return Err(RuntimeError::InvalidInput);
        }
        let mut by_interaction: BTreeMap<(&str, [u8; 4]), Vec<&InteractionGrant>> = BTreeMap::new();
        for grant in &self.grants {
            if grant.status == GrantStatus::Active && grant.surface == scope.surface {
                by_interaction
                    .entry((&grant.runtime_binding_id, grant.selector))
                    .or_default()
                    .push(grant);
            }
        }
        let mut matches = Vec::with_capacity(required_interactions.len());
        for required in required_interactions {
            if scope.surface == InteractionSurface::EthCall
                && let Some(restrictions) = restrictions
                && restrictions.deny_keys.contains(&read_restriction_key(
                    restrictions.base_activation,
                    required.runtime_binding_id,
                    required.selector,
                    None,
                )?)
            {
                return Err(RuntimeError::Denied);
            }
            let mut allowed = BTreeSet::new();
            let mut granted_roles = BTreeSet::new();
            for grant in by_interaction
                .get(&(required.runtime_binding_id, required.selector))
                .into_iter()
                .flatten()
            {
                let applicable = match (&common_roles, &grant.subject) {
                    (Some(_), GrantSubject::User { id }) => {
                        subjects
                            .invocation_authorization()?
                            .facts()
                            .actor_principal_id
                            == *id
                    }
                    _ => subjects.matches(&grant.subject)?,
                };
                if applicable {
                    if grant.effect == GrantEffect::Deny {
                        return Err(RuntimeError::Denied);
                    }
                    if let Some(restrictions) = restrictions {
                        let key = match scope.surface {
                            InteractionSurface::EthCall => read_restriction_key(
                                restrictions.base_activation, &grant.runtime_binding_id,
                                grant.selector, Some(&grant.grant_id),
                            )?,
                            InteractionSurface::RawSubmission => write_restriction_key(
                                restrictions.base_activation, grant,
                            )?,
                            _ => return Err(RuntimeError::InvalidAuthorization),
                        };
                        if restrictions.deny_keys.contains(&key) {
                            continue;
                        }
                    }
                    if let Some(roles) = common_roles.as_ref() {
                        let GrantSubject::Role { id } = &grant.subject else {
                            continue;
                        };
                        if !roles.contains(id) {
                            continue;
                        }
                        granted_roles.insert(id.clone());
                    }
                    allowed.insert(grant.grant_id.clone());
                }
            }
            if allowed.is_empty() {
                return Err(RuntimeError::Denied);
            }
            if let Some(roles) = common_roles.as_deref_mut() {
                roles.retain(|role| granted_roles.contains(role));
            }
            matches.push(MatchedInteraction {
                interaction_id: required.interaction_id.into(),
                grant_ids: allowed.into_iter().collect(),
            });
        }
        subjects.require_current(now_ns)?;
        Ok(matches)
    }
}

#[cfg(test)]
mod tests;
