use super::module_features::{ExplorerFeature, ExplorerModuleState};
use pc_module_sdk::generated::{
    INSTALL_EDGES, INSTALL_ORDER, MODULE_IDS, PRIVACY_EXPLORER_MODULE_ID,
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult, canonical_bytes};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};
use uuid::Uuid;

const BINDING_FORMAT: &str = "explorer-binding.v1";
const MAXIMUM_IDENTIFIER_BYTES: usize = 128;

pub struct ExplorerInstallationScope<'a> {
    pub registration_id: &'a str,
    pub scope_id: &'a str,
    pub chain_id: NonZeroU64,
    pub genesis_digest: &'a Digest,
    pub participant_id: Uuid,
    pub privacy_domain_id: Uuid,
    pub target_id: Uuid,
}

pub struct VerifiedInstallationMember<'a> {
    pub module_id: &'a str,
    pub installation_id: Uuid,
    pub revision: NonZeroU64,
    pub manifest_digest: &'a Digest,
    pub configuration_digest: &'a Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublishedInstallation {
    registration_id: String,
    scope_id: String,
    genesis_hash: String,
    members: Vec<(String, String, String, String, String)>,
    features: BTreeMap<String, ExplorerModuleState>,
}

pub(crate) struct VerifiedPublishedInstallation {
    registration_id: String,
    scope_id: String,
    genesis: Digest,
    binding: [u8; 32],
    features: BTreeMap<String, ExplorerModuleState>,
}

impl PublishedInstallation {
    pub(crate) fn verify(
        self,
        participant: &str,
        privacy: &str,
        target: &str,
        chain: u64,
    ) -> RuntimeResult<VerifiedPublishedInstallation> {
        let id = |value: &str| {
            Uuid::parse_str(value)
                .ok()
                .filter(|id| id.to_string() == value)
                .ok_or(RuntimeError::InvalidInput)
        };
        let digest = |prefix, value: &str| {
            Digest::parse(
                value
                    .strip_prefix(prefix)
                    .ok_or(RuntimeError::InvalidDigest)?,
            )
        };
        let genesis = digest("0x", &self.genesis_hash)?;
        let scope = ExplorerInstallationScope {
            registration_id: &self.registration_id,
            scope_id: &self.scope_id,
            chain_id: NonZeroU64::new(chain).ok_or(RuntimeError::InvalidInput)?,
            genesis_digest: &genesis,
            participant_id: id(participant)?,
            privacy_domain_id: id(privacy)?,
            target_id: id(target)?,
        };
        if self.members.len() > MODULE_IDS.len()
            || self
                .features
                .keys()
                .any(|id| !MODULE_IDS.contains(&id.as_str()))
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let mut values = Vec::with_capacity(self.members.len());
        for (module, installation, revision, manifest, config) in &self.members {
            let positive = revision
                .parse::<NonZeroU64>()
                .map_err(|_| RuntimeError::InvalidInput)?;
            if positive.to_string() != *revision {
                return Err(RuntimeError::InvalidInput);
            }
            values.push((
                module.as_str(),
                id(installation)?,
                positive,
                digest("sha256:", manifest)?,
                digest("sha256:", config)?,
            ));
        }
        let members = values
            .iter()
            .map(
                |(id, installation, revision, manifest, config)| VerifiedInstallationMember {
                    module_id: id,
                    installation_id: *installation,
                    revision: *revision,
                    manifest_digest: manifest,
                    configuration_digest: config,
                },
            )
            .collect::<Vec<_>>();
        let binding = explorer_installation_binding(&scope, &members)?;
        let binding = crate::capsule::digest(&binding)?
            .as_bytes()
            .and_then(|bytes| bytes.as_slice().try_into().ok())
            .ok_or(RuntimeError::InvalidDigest)?;
        Ok(VerifiedPublishedInstallation {
            registration_id: self.registration_id,
            scope_id: self.scope_id,
            genesis,
            binding,
            features: self.features,
        })
    }
}

impl VerifiedPublishedInstallation {
    pub(crate) fn binding(
        &self,
        registration: &str,
        scope: &str,
        genesis: &Digest,
    ) -> RuntimeResult<[u8; 32]> {
        if self.registration_id != registration
            || self.scope_id != scope
            || &self.genesis != genesis
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(self.binding)
    }

    pub(crate) fn feature_enabled(&self, feature: ExplorerFeature) -> RuntimeResult<bool> {
        feature.allowed(|module| {
            self.features
                .get(module)
                .copied()
                .unwrap_or(ExplorerModuleState::Unavailable)
        })
    }

    pub(super) fn matches_binding(&self, expected: &[u8; 32]) -> bool {
        &self.binding == expected
    }
}

fn valid_identifier(input: &str) -> bool {
    input.len() <= MAXIMUM_IDENTIFIER_BYTES
        && input
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && input
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn require_catalog_closure(members: &[VerifiedInstallationMember<'_>]) -> RuntimeResult<()> {
    // The generated ordering already places each required provider before its
    // dependent. Traverse it backwards to collect the whole closure once.
    let mut required = BTreeSet::from([PRIVACY_EXPLORER_MODULE_ID]);
    for module in INSTALL_ORDER.iter().rev() {
        if required.contains(module) {
            required.extend(
                INSTALL_EDGES
                    .iter()
                    .filter_map(|(_, from, to)| (to == module).then_some(*from)),
            );
        }
    }
    let actual = members
        .iter()
        .map(|member| member.module_id)
        .collect::<BTreeSet<_>>();
    if members.len() != actual.len()
        || !required.is_subset(&actual)
        || actual.iter().any(|id| !MODULE_IDS.contains(id))
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(())
}

/// Hash the already verified installation and dependency closure. A digest
/// alone cannot assert that the installation, target or dependencies exist.
pub fn explorer_installation_binding(
    scope: &ExplorerInstallationScope<'_>,
    members: &[VerifiedInstallationMember<'_>],
) -> RuntimeResult<Digest> {
    if !valid_identifier(scope.registration_id)
        || !valid_identifier(scope.scope_id)
        || members.is_empty()
        || members
            .iter()
            .any(|member| !valid_identifier(member.module_id))
    {
        return Err(RuntimeError::InvalidInput);
    }
    require_catalog_closure(members)?;
    let mut ordered = members.iter().collect::<Vec<_>>();
    ordered.sort_unstable_by_key(|member| member.module_id);
    let entries = ordered
        .into_iter()
        .map(|member| {
            (
                member.module_id,
                member.installation_id.hyphenated().to_string(),
                member.revision.to_string(),
                format!("sha256:{}", member.manifest_digest.as_str()),
                format!("sha256:{}", member.configuration_digest.as_str()),
            )
        })
        .collect::<Vec<_>>();
    let encoded = canonical_bytes(&(
        BINDING_FORMAT,
        scope.registration_id,
        scope.scope_id,
        scope.chain_id.to_string(),
        format!("0x{}", scope.genesis_digest.as_str()),
        scope.participant_id.hyphenated().to_string(),
        scope.privacy_domain_id.hyphenated().to_string(),
        scope.target_id.hyphenated().to_string(),
        entries,
    ))?;
    Ok(Digest::of(encoded))
}
