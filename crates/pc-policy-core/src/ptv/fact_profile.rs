//! Governed Broker-journal admission inputs. Profile bytes describe the source;
//! they never authenticate a producer or establish current source readiness.
use crate::invocation::{
    ActiveInvocationConfigurationV1, ConfigurationArtifactKind, ConfigurationArtifactV1,
    decode_exact, encode_exact,
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvFactProvider {
    pub provider_profile_id: String,
    pub provider_profile_digest: Digest,
}

/// Exact confirmations profile used by the current PTV observation owner.
/// No universal confirmation depth or provider quorum is inferred.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvFactFinality {
    pub rule_id: String,
    pub confirmations: u32,
    pub required_observations: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PtvFactAdmissionProfile {
    pub version: u8,
    pub profile_id: String,
    pub participant_id: String,
    pub privacy_domain_id: String,
    pub runtime_target_id: String,
    pub fact_producer_workload_id: String,
    pub chain_id: String,
    pub network_id: String,
    pub genesis_digest: Digest,
    pub providers: Vec<PtvFactProvider>,
    pub finality: PtvFactFinality,
    /// Mandatory approved profile value, never an execution-lease duration.
    pub maximum_staleness_ms: u64,
}

fn valid_digest(value: &Digest) -> bool {
    Digest::parse(value.as_str()).as_ref() == Ok(value)
}

impl PtvFactAdmissionProfile {
    pub fn validate(&self) -> RuntimeResult<()> {
        let uuid = crate::semantics::uuid_v7;
        if !matches!(self.version, 1 | 2)
            || [
                &self.profile_id,
                &self.participant_id,
                &self.privacy_domain_id,
                &self.runtime_target_id,
            ]
            .iter()
            .any(|id| !uuid(id))
            || !self
                .fact_producer_workload_id
                .strip_prefix("urn:openpc:workload:")
                .is_some_and(uuid)
            || !self
                .finality
                .rule_id
                .strip_prefix("urn:openpc:finality-rule:")
                .is_some_and(uuid)
            || !self
                .chain_id
                .parse::<u64>()
                .is_ok_and(|id| id > 0 && id.to_string() == self.chain_id)
            || self.network_id.is_empty()
            || self.network_id.len() > 256
            || self.network_id.chars().any(char::is_control)
            || self.maximum_staleness_ms == 0
            || self.maximum_staleness_ms > 9_007_199_254_740_991
            || self.providers.is_empty()
            || self.providers.len() > 16
            || self.finality.confirmations == 0
            || self.finality.confirmations > i32::MAX as u32
            || self.finality.required_observations == 0
            || usize::from(self.finality.required_observations) > self.providers.len()
            || [&self.genesis_digest]
                .iter()
                .any(|digest| !valid_digest(digest))
            || self.providers.iter().any(|provider| {
                !uuid(&provider.provider_profile_id)
                    || !valid_digest(&provider.provider_profile_digest)
            })
            || self
                .providers
                .windows(2)
                .any(|pair| pair[0].provider_profile_id >= pair[1].provider_profile_id)
        {
            return Err(RuntimeError::InvalidInput);
        }
        let digests = self
            .providers
            .iter()
            .map(|provider| &provider.provider_profile_digest)
            .collect::<std::collections::BTreeSet<_>>();
        if digests.len() != self.providers.len() {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(())
    }

    pub fn to_cbor(&self) -> RuntimeResult<Vec<u8>> {
        self.validate()?;
        encode_exact(self)
    }

    pub fn from_cbor(bytes: &[u8]) -> RuntimeResult<Self> {
        let profile: Self = decode_exact(bytes)?;
        profile.validate()?;
        Ok(profile)
    }

    /// Qualification can renew artifact digests, never provider identities or admission rules.
    pub fn permits_renewal(&self, current: &Self) -> bool {
        if self.validate().is_err()
            || current.validate().is_err()
            || self.providers.len() != current.providers.len()
        {
            return false;
        }
        let mut rebound = self.clone();
        for (old, new) in rebound.providers.iter_mut().zip(&current.providers) {
            if old.provider_profile_id != new.provider_profile_id {
                return false;
            }
            old.provider_profile_digest = new.provider_profile_digest.clone();
        }
        rebound == *current
    }

    pub fn artifact(&self) -> RuntimeResult<ConfigurationArtifactV1> {
        let payload_cbor = self.to_cbor()?;
        Ok(ConfigurationArtifactV1 {
            artifact_id: self.profile_id.clone(),
            artifact_kind: ConfigurationArtifactKind::PtvFactAdmissionProfile,
            artifact_digest: Digest::of(&payload_cbor),
            payload_cbor,
        })
    }

    /// Resolve exact configuration bytes only. The Fact owner must separately
    /// hold current governance, credential and qualified-provider fences.
    pub fn resolve(
        configuration: &ActiveInvocationConfigurationV1,
        profile_id: &str,
    ) -> RuntimeResult<Self> {
        let mut entries = configuration.resource_artifacts.iter().filter(|artifact| {
            artifact.artifact_kind == ConfigurationArtifactKind::PtvFactAdmissionProfile
                && artifact.artifact_id == profile_id
        });
        let artifact = entries.next().ok_or(RuntimeError::InvalidInput)?;
        if entries.next().is_some()
            || Digest::of(&artifact.payload_cbor) != artifact.artifact_digest
        {
            return Err(RuntimeError::InvalidDigest);
        }
        let profile = Self::from_cbor(&artifact.payload_cbor)?;
        if profile.profile_id != profile_id {
            return Err(RuntimeError::InvalidInput);
        }
        for selected in &profile.providers {
            let mut providers = configuration.resource_artifacts.iter().filter(|entry| {
                entry.artifact_kind == ConfigurationArtifactKind::ProviderProfile
                    && entry.artifact_id == selected.provider_profile_id
            });
            let provider = providers.next().ok_or(RuntimeError::InvalidInput)?;
            if providers.next().is_some()
                || provider.artifact_digest != selected.provider_profile_digest
                || Digest::of(&provider.payload_cbor) != provider.artifact_digest
            {
                return Err(RuntimeError::InvalidDigest);
            }
            let decoded = pc_provider_api::decode_provider_profile_pc_cbor(&provider.payload_cbor)
                .map_err(|_| RuntimeError::InvalidInput)?;
            pc_provider_api::validate_provider_profile(&decoded)
                .map_err(|_| RuntimeError::InvalidInput)?;
            let genesis = decoded
                .genesis_hash
                .strip_prefix("sha256:")
                .or_else(|| decoded.genesis_hash.strip_prefix("0x"))
                .unwrap_or(&decoded.genesis_hash);
            if decoded.chain_id != profile.chain_id
                || decoded.network_id != profile.network_id
                || Digest::parse(genesis).as_ref() != Ok(&profile.genesis_digest)
            {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
        Ok(profile)
    }
}
