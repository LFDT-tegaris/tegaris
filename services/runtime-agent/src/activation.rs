//! Canonical capsule custody uses the same exclusive, fsynced target journal.
use crate::{
    ArtifactComponent, RuntimeAgent, RuntimeCapsule, RuntimeWireSigner, RuntimeWireVerifier,
    TargetActivationReceipt, journal::JournalStore,
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Arc,
};

mod data_snapshot;
mod preparation_snapshot;

/// Installed by the runtime's artifact owners. Neither RPC input nor artifact
/// metadata can supply a successful schema/semantic/ABI admission result.
pub trait ArtifactAdmission: Send + Sync {
    /// Host-only early release of an independently reconciled no-effect
    /// preparation. The ordinary owner stays closed. This never admits a new
    /// capsule, changes old bytes, grants serving, or supplies an ACK.
    fn release_failed_preparation(
        &self,
        _capsule: &RuntimeCapsule,
        _signed_digest: &Digest,
        _disposition: Option<&crate::target_disposition::RetainedDispositionCustody>,
        _now_ns: u64,
    ) -> RuntimeResult<bool> {
        Ok(false)
    }

    fn validate(&self, component: &ArtifactComponent, bytes: &[u8]) -> RuntimeResult<()>;

    fn validate_component_in_bundle(
        &self,
        _capsule: &RuntimeCapsule,
        component: &ArtifactComponent,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<BTreeSet<Digest>> {
        self.validate(
            component,
            artifacts
                .get(&component.content_digest)
                .ok_or(RuntimeError::InvalidInput)?,
        )?;
        Ok(BTreeSet::from([component.content_digest.clone()]))
    }

    /// Return the complete content closure actually verified by the installed
    /// owners. The custody owner rejects any omitted or unreferenced bytes.
    /// Only invoked after the native owner verifies signed policy ancestry.
    fn validate_data_refresh_bundle(
        &self,
        _approved_base: &RuntimeCapsule,
        _current: &RuntimeCapsule,
        _artifacts: &BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<BTreeSet<Digest>> {
        Err(RuntimeError::InvalidAuthorization)
    }

    fn validate_bundle(
        &self,
        capsule: &RuntimeCapsule,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<BTreeSet<Digest>> {
        let mut verified = BTreeSet::new();
        for component in &capsule.artifact_components {
            verified.extend(self.validate_component_in_bundle(capsule, component, artifacts)?);
        }
        Ok(verified)
    }
}
#[derive(Clone)]
pub struct CapsuleTrust {
    pub target_id: String,
    pub fleet_id: String,
    pub fleet_signer_id: String,
    pub agent_signer_id: String,
    pub contract_set_manifest_digest: Digest,
    pub schema_registry_digest: Digest,
    pub cose_purpose_registry_digest: Digest,
    pub complete_component_set_digest: Digest,
}
pub(crate) struct WireOwner {
    pub(crate) trust: CapsuleTrust,
    pub(crate) verifier: RuntimeWireVerifier,
    pub(crate) signer: RuntimeWireSigner,
    admission: Arc<dyn ArtifactAdmission>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Custody {
    pub signed_capsule: Vec<u8>,
    pub artifacts: BTreeMap<Digest, Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_lineage: Option<crate::data_refresh::DataRefreshLineage>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Activation {
    pub custody: Custody,
    pub receipt: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_token: Option<Vec<u8>>,
}
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CanonicalJournal {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_data_refresh: Option<crate::data_refresh::DataRefreshLineage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_data_refresh: Option<crate::data_refresh::DataRefreshLineage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_disposition: Option<crate::target_disposition::JournalDisposition>,
    #[serde(default)]
    pub freshness_lease: Option<Vec<u8>>,
    #[serde(default)]
    pub emergency_overlay: Option<crate::emergency::InstalledOverlay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocation_overlay: Option<crate::emergency::InstalledOverlay>,
    pub sequence: u64,
    pub prepared: Option<Custody>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_preparations: Vec<Vec<u8>>,
    pub active: Option<Activation>,
    pub previous: Option<Activation>,
    pub receipts: Vec<Vec<u8>>,
}

/// Authenticated material for an expired preparation that never became active.
/// The caller must retain this agent's exclusive journal custody until its
/// disposition commits. This observation never grants activation authority.
pub struct ExpiredPreparationNoEffect {
    capsule: RuntimeCapsule,
    signed_capsule: Vec<u8>,
    predecessor_receipt: Vec<u8>,
    predecessor_capsule: RuntimeCapsule,
    disposition: Option<crate::target_disposition::RetainedDispositionCustody>,
}
impl ExpiredPreparationNoEffect {
    pub fn predecessor_capsule(&self) -> &RuntimeCapsule {
        &self.predecessor_capsule
    }
    pub fn retained_disposition(
        &self,
    ) -> Option<&crate::target_disposition::RetainedDispositionCustody> {
        self.disposition.as_ref()
    }
    pub fn capsule(&self) -> &RuntimeCapsule {
        &self.capsule
    }
    pub fn signed_capsule(&self) -> &[u8] {
        &self.signed_capsule
    }
    pub fn predecessor_receipt(&self) -> &[u8] {
        &self.predecessor_receipt
    }
}
impl WireOwner {
    pub(crate) fn sign_ack(&self, ack: &crate::RuntimeActivationAck) -> RuntimeResult<Vec<u8>> {
        self.signer.sign_ack(ack)
    }

    pub(crate) fn validate(&self, custody: &Custody) -> RuntimeResult<RuntimeCapsule> {
        verify_custody(
            &self.trust,
            &self.verifier,
            self.admission.as_ref(),
            custody,
        )
    }
    pub(crate) fn validate_activation(
        &self,
        activation: &Activation,
    ) -> RuntimeResult<TargetActivationReceipt> {
        let capsule = self.validate(&activation.custody)?;
        verify_activation(
            &self.trust,
            &self.verifier,
            &self.signer.verifier(),
            &capsule,
            activation,
        )
    }
}

fn verify_custody(
    t: &CapsuleTrust,
    verifier: &RuntimeWireVerifier,
    admission: &dyn ArtifactAdmission,
    custody: &Custody,
) -> RuntimeResult<RuntimeCapsule> {
    let capsule = verifier.verify_capsule(&custody.signed_capsule)?;
    if capsule.target_runtime_id != t.target_id
        || capsule.fleet_id != t.fleet_id
        || capsule.signer_id != t.fleet_signer_id
        || capsule.contract_set_manifest_digest != t.contract_set_manifest_digest
        || capsule.schema_registry_digest != t.schema_registry_digest
        || capsule.cose_purpose_registry_digest != t.cose_purpose_registry_digest
        || capsule.complete_component_set_digest != t.complete_component_set_digest
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    for (digest, bytes) in &custody.artifacts {
        if Digest::of(bytes) != *digest {
            return Err(RuntimeError::InvalidDigest);
        }
    }
    for component in &capsule.artifact_components {
        let bytes = custody
            .artifacts
            .get(&component.content_digest)
            .ok_or(RuntimeError::InvalidInput)?;
        if bytes.len() as u64 != component.size_bytes
            || Digest::of(bytes) != component.content_digest
        {
            return Err(RuntimeError::InvalidDigest);
        }
    }
    let verified = if let Some(lineage) = &custody.policy_lineage {
        let (base, _) = lineage.verify_historical_base(verifier, &capsule)?;
        admission.validate_data_refresh_bundle(&base, &capsule, &custody.artifacts)?
    } else {
        admission.validate_bundle(&capsule, &custody.artifacts)?
    };
    if verified != custody.artifacts.keys().cloned().collect() {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(capsule)
}

fn verify_activation(
    trust: &CapsuleTrust,
    fleet: &RuntimeWireVerifier,
    agent: &RuntimeWireVerifier,
    capsule: &RuntimeCapsule,
    activation: &Activation,
) -> RuntimeResult<TargetActivationReceipt> {
    let receipt = agent.verify_receipt(&activation.receipt)?;
    if receipt.target_runtime_id != trust.target_id
        || receipt.signer_id != trust.agent_signer_id
        || receipt.capsule_digest != capsule.digest()?
        || receipt.contract_set_manifest_digest != capsule.contract_set_manifest_digest
        || receipt.complete_component_set_digest != capsule.complete_component_set_digest
        || receipt.reason_code != "ACTIVE_LOCAL"
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    if let Some(signed) = &activation.activation_token {
        let token = fleet.verify_activation_token(signed)?;
        if token.target_runtime_id != receipt.target_runtime_id
            || token.desired_generation_digest != receipt.capsule_digest
            || token.expected_previous_generation_digest != capsule.previous_capsule_digest
            || token.issued_at_ns > receipt.observed_at_ns
            || token.expires_at_ns <= receipt.observed_at_ns
        {
            return Err(RuntimeError::GenerationMismatch);
        }
    }
    Ok(receipt)
}
impl RuntimeAgent {
    pub fn expired_preparation_no_effect(
        &self,
        capsule_id: &str,
        predecessor: &Digest,
        policy: &Digest,
        now_ns: u64,
    ) -> RuntimeResult<Option<ExpiredPreparationNoEffect>> {
        self.inspect_preparation(Some(capsule_id), predecessor, Some(policy), Some(now_ns))
    }

    /// Authenticated historical data under the existing exclusive journal writer.
    /// The business owner must resolve the returned capsule to its exact failed
    /// work. This neither retires custody nor clears suspension or serving gates.
    pub fn expired_preparation_no_effect_for_predecessor(
        &self,
        predecessor: &Digest,
        policy: &Digest,
        now_ns: u64,
    ) -> RuntimeResult<Option<ExpiredPreparationNoEffect>> {
        self.inspect_preparation(None, predecessor, Some(policy), Some(now_ns))
    }

    /// Resolve the old preparation's own policy for the Fleet failure owner.
    /// The returned custody still requires reconciliation against its exact
    /// failed work, and cannot authorize the next activation.
    pub fn preparation_custody_for_reconciliation(
        &self,
        predecessor: &Digest,
    ) -> RuntimeResult<Option<ExpiredPreparationNoEffect>> {
        self.inspect_preparation(None, predecessor, None, None)
    }

    fn preparation_released(
        owner: &WireOwner,
        state: &CanonicalJournal,
        prepared: &Custody,
        capsule: &RuntimeCapsule,
        now_ns: u64,
    ) -> RuntimeResult<bool> {
        let Some(active) = &state.active else {
            return Ok(false);
        };
        let active_receipt = owner.validate_activation(active)?;
        let digest = capsule.digest()?;
        if active_receipt.status != 1
            || capsule.previous_capsule_digest.as_ref() != Some(&active_receipt.capsule_digest)
            || state.receipts.iter().any(|signed| {
                owner
                    .signer
                    .verifier()
                    .verify_receipt(signed)
                    .is_ok_and(|r| r.capsule_digest == digest)
            })
        {
            return Ok(false);
        }
        let disposition = state
            .target_disposition
            .as_ref()
            .map(|d| d.retained_custody())
            .transpose()?
            .flatten();
        owner.admission.release_failed_preparation(
            capsule,
            &Digest::of(&prepared.signed_capsule),
            disposition.as_ref(),
            now_ns,
        )
    }

    fn inspect_preparation(
        &self,
        capsule_id: Option<&str>,
        predecessor: &Digest,
        policy: Option<&Digest>,
        expiry_check: Option<u64>,
    ) -> RuntimeResult<Option<ExpiredPreparationNoEffect>> {
        let owner = self.wire()?;
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let state = guard
            .state()?
            .canonical
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        let active = state
            .active
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        let receipt = owner.validate_activation(active)?;
        if receipt.status != 1 || &receipt.capsule_digest != predecessor {
            return Ok(None);
        }
        let signed = match &state.prepared {
            Some(prepared) => &prepared.signed_capsule,
            // Exact-work reconciliation may also prove cancellation. Never
            // infer release of a live preparation from another retired entry.
            None if expiry_check.is_none() || capsule_id.is_some() => match state.retired_preparations.last() {
                Some(retired) => retired,
                None => return Ok(None),
            },
            None => return Ok(None),
        };
        let capsule = match &state.prepared {
            Some(prepared) => owner.validate(prepared)?,
            None => owner.verifier.verify_capsule(signed)?,
        };
        if capsule_id.is_some_and(|wanted| capsule.capsule_id != wanted)
            || policy.is_some_and(|policy| &capsule.policy_bundle_digest != policy)
            || capsule.previous_capsule_digest.as_ref() != Some(predecessor)
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        if state.prepared.is_none() && capsule_id.is_some() {
            if state.prepared_data_refresh.is_some() || capsule.target_runtime_id != owner.trust.target_id {
                return Err(RuntimeError::GenerationMismatch);
            }
            let digest = capsule.digest()?;
            for signed in &state.receipts {
                if owner.signer.verifier().verify_receipt(signed)?.capsule_digest == digest {
                    return Err(RuntimeError::InvalidTransition);
                }
            }
        }
        if state.prepared.is_some() && let Some(now_ns) = expiry_check
            && now_ns < capsule.hard_expiry_ns
            && !Self::preparation_released(owner, state, state.prepared.as_ref().ok_or(RuntimeError::GenerationMismatch)?, &capsule, now_ns)?
        {
            // Writer custody alone does not retire a still-valid preparation.
            return Ok(None);
        }
        Ok(Some(ExpiredPreparationNoEffect {
            capsule,
            signed_capsule: signed.clone(),
            predecessor_receipt: active.receipt.clone(),
            predecessor_capsule: owner.validate(&active.custody)?,
            disposition: state
                .target_disposition
                .as_ref()
                .map(|value| value.retained_custody())
                .transpose()?
                .flatten(),
        }))
    }

    /// Cancel only the exact local, pre-token preparation. The coordinator
    /// holds its issuance lock. Keep the signed bytes as a replay barrier.
    pub fn cancel_unissued_preparation(&self, digest: &Digest) -> RuntimeResult<()> {
        let owner = self.wire()?;
        let mut guard = self.journal.lock().map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let mut journal = guard.state()?.clone();
        let state = journal.canonical.as_mut().ok_or(RuntimeError::GenerationMismatch)?;
        let prepared = state.prepared.as_ref().ok_or(RuntimeError::GenerationMismatch)?;
        if state.prepared_data_refresh.is_some() || owner.validate(prepared)?.digest()? != *digest {
            return Err(RuntimeError::GenerationMismatch);
        }
        for signed in &state.receipts {
            if owner.signer.verifier().verify_receipt(signed)?.capsule_digest == *digest {
                return Err(RuntimeError::InvalidTransition);
            }
        }
        state.retired_preparations.push(prepared.signed_capsule.clone());
        self.receipt_capacity.admit(&state.retired_preparations)?;
        state.prepared = None;
        guard.commit(journal)
    }

    /// The host configuration owner calls this after proving terminal unstarted
    /// work under its source fences and verifying its successor's native ACK.
    /// Retirement cannot promote a capsule or open serving admission.
    pub fn retire_reconciled_preparation(
        &self,
        proof: &ExpiredPreparationNoEffect,
        withdrawal_revision: u64,
    ) -> RuntimeResult<()> {
        let owner = self.wire()?;
        let mut guard = self.journal.lock().map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let mut journal = guard.state()?.clone();
        let state = journal.canonical.as_mut().ok_or(RuntimeError::GenerationMismatch)?;
        let active = state.active.as_ref().ok_or(RuntimeError::GenerationMismatch)?;
        let disposition = state.target_disposition.as_ref().ok_or(RuntimeError::InvalidAuthorization)?;
        let retained = disposition.retained_custody()?.ok_or(RuntimeError::InvalidAuthorization)?;
        if active.receipt != proof.predecessor_receipt
            || retained.observed_revision() != withdrawal_revision
            || proof.disposition.as_ref().is_none_or(|proof| {
                proof.signed_delivery() != retained.signed_delivery()
                    || proof.signed_acknowledgement() != retained.signed_acknowledgement()
            })
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        if state.prepared.is_none() && state.retired_preparations.contains(&proof.signed_capsule) {
            return Ok(());
        }
        let prepared = state.prepared.as_ref().ok_or(RuntimeError::GenerationMismatch)?;
        if prepared.signed_capsule != proof.signed_capsule || state.prepared_data_refresh.is_some() {
            return Err(RuntimeError::GenerationMismatch);
        }
        let digest = owner.validate(prepared)?.digest()?;
        for signed in &state.receipts {
            if owner.signer.verifier().verify_receipt(signed)?.capsule_digest == digest {
                return Err(RuntimeError::InvalidTransition);
            }
        }
        state.retired_preparations.push(prepared.signed_capsule.clone());
        self.receipt_capacity.admit(&state.retired_preparations)?;
        state.prepared = None;
        guard.commit(journal)
    }

    /// Read authenticated immutable source bytes while the target retains its
    /// exclusive writer lock. This neither installs state nor establishes live
    /// request freshness. The caller pins the observed capsule under its source
    /// fences; a concurrent generation change must reject that pin.
    #[allow(clippy::too_many_arguments)]
    pub fn read_canonical_sources<T>(
        trust: &CapsuleTrust,
        fleet_public_key: &[u8],
        agent_public_key: &[u8],
        directory: &Path,
        expected_capsule: &Digest,
        admission: &dyn ArtifactAdmission,
        read: impl FnOnce(&RuntimeCapsule, &BTreeMap<Digest, Vec<u8>>) -> RuntimeResult<T>,
    ) -> RuntimeResult<T> {
        Self::read_canonical_activation(
            trust,
            fleet_public_key,
            agent_public_key,
            directory,
            Some(expected_capsule),
            admission,
            |capsule, artifacts, _, _| read(capsule, artifacts),
        )
    }

    /// Same authenticated source read with the retained activation proof for
    /// exact occurrence/xDS reconciliation. It never repeats the target effect.
    #[allow(clippy::too_many_arguments)]
    pub fn read_canonical_activation<T>(
        trust: &CapsuleTrust,
        fleet_public_key: &[u8],
        agent_public_key: &[u8],
        directory: &Path,
        expected_capsule: Option<&Digest>,
        admission: &dyn ArtifactAdmission,
        read: impl FnOnce(&RuntimeCapsule, &BTreeMap<Digest, Vec<u8>>, &[u8], &[u8]) -> RuntimeResult<T>,
    ) -> RuntimeResult<T> {
        Self::read_canonical_activation_with_restrictions(
            trust,
            fleet_public_key,
            agent_public_key,
            directory,
            expected_capsule,
            admission,
            |capsule, artifacts, token, receipt, _| read(capsule, artifacts, token, receipt),
        )
    }

    /// The same atomic historical activation snapshot, including independently
    /// authenticated committed restrictions. This neither renews their expiry
    /// nor opens the journal writer or grants current serving permission.
    #[allow(clippy::too_many_arguments)]
    pub fn read_canonical_activation_with_restrictions<T>(
        trust: &CapsuleTrust,
        fleet_public_key: &[u8],
        agent_public_key: &[u8],
        directory: &Path,
        expected_capsule: Option<&Digest>,
        admission: &dyn ArtifactAdmission,
        read: impl FnOnce(
            &RuntimeCapsule,
            &BTreeMap<Digest, Vec<u8>>,
            &[u8],
            &[u8],
            Option<(&[u8], &[u8])>,
        ) -> RuntimeResult<T>,
    ) -> RuntimeResult<T> {
        Self::read_canonical_activation_custody(
            trust,
            fleet_public_key,
            agent_public_key,
            directory,
            expected_capsule,
            admission,
            |capsule, artifacts, token, receipt, restrictions, _, _| {
                read(capsule, artifacts, token, receipt, restrictions)
            },
        )
    }

    /// Historical activation and retained denial custody from the same atomic read.
    /// Consumers must authenticate disposition signatures and their Control head.
    pub fn read_canonical_activation_with_disposition<T>(
        trust: &CapsuleTrust,
        fleet_public_key: &[u8],
        agent_public_key: &[u8],
        directory: &Path,
        expected_capsule: Option<&Digest>,
        admission: &dyn ArtifactAdmission,
        read: impl FnOnce(
            &RuntimeCapsule,
            &BTreeMap<Digest, Vec<u8>>,
            &[u8],
            &[u8],
            Option<(&[u8], &[u8])>,
            Option<(&[u8], &[u8])>,
            Option<crate::target_disposition::RetainedDispositionCustody>,
            Option<&crate::data_refresh::DataRefreshLineage>,
        ) -> RuntimeResult<T>,
    ) -> RuntimeResult<T> {
        Self::read_canonical_activation_custody(
            trust,
            fleet_public_key,
            agent_public_key,
            directory,
            expected_capsule,
            admission,
            |capsule, artifacts, token, receipt, restrictions, active, state| {
                if active.custody.policy_lineage != state.active_data_refresh {
                    return Err(RuntimeError::GenerationMismatch);
                }
                let disposition = state
                    .target_disposition
                    .as_ref()
                    .map(|value| value.retained_custody())
                    .transpose()?
                    .flatten();
                read(
                    capsule,
                    artifacts,
                    token,
                    receipt,
                    restrictions,
                    state
                        .allocation_overlay
                        .as_ref()
                        .map(|value| (value.signed.as_slice(), value.keys.as_slice())),
                    disposition,
                    active.custody.policy_lineage.as_ref(),
                )
            },
        )
    }

    /// Passive authenticated custody for normal source refresh. Uses the existing
    /// atomic journal reader; never waits on a running target or opens a writer.
    pub fn read_canonical_data_snapshot(
        trust: &CapsuleTrust,
        fleet_public_key: &[u8],
        agent_public_key: &[u8],
        directory: &Path,
        expected_capsule: &Digest,
        admission: &dyn ArtifactAdmission,
    ) -> RuntimeResult<crate::data_refresh::ActiveDataSnapshot> {
        let fleet = RuntimeWireVerifier::from_public_key_bytes(fleet_public_key)?;
        Self::read_canonical_activation_custody(
            trust,
            fleet_public_key,
            agent_public_key,
            directory,
            Some(expected_capsule),
            admission,
            |capsule, _, _, _, _, active, state| {
                crate::data_refresh::custody_snapshot(capsule.clone(), active, state, &fleet)
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn read_canonical_activation_custody<T>(
        trust: &CapsuleTrust,
        fleet_public_key: &[u8],
        agent_public_key: &[u8],
        directory: &Path,
        expected_capsule: Option<&Digest>,
        admission: &dyn ArtifactAdmission,
        read: impl FnOnce(
            &RuntimeCapsule,
            &BTreeMap<Digest, Vec<u8>>,
            &[u8],
            &[u8],
            Option<(&[u8], &[u8])>,
            &Activation,
            &CanonicalJournal,
        ) -> RuntimeResult<T>,
    ) -> RuntimeResult<T> {
        let journal = JournalStore::read_committed(directory, "activation")?;
        if journal.target_id != trust.target_id
            || journal.version != 1
            || journal.sequence != 0
            || journal.active.is_some()
            || !journal.prepared.is_empty()
            || !journal.receipts.is_empty()
            || !journal.consumed.is_empty()
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        let state = journal
            .canonical
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        let active = state
            .active
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        if active.activation_token.is_none() {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let fleet = RuntimeWireVerifier::from_public_key_bytes(fleet_public_key)?;
        let agent = RuntimeWireVerifier::from_public_key_bytes(agent_public_key)?;
        let capsule = verify_custody(trust, &fleet, admission, &active.custody)?;
        let receipt = verify_activation(trust, &fleet, &agent, &capsule, active)?;
        if expected_capsule.is_some_and(|expected| &receipt.capsule_digest != expected)
            || receipt.status != 1
            || receipt.agent_sequence != state.sequence
            || !state.receipts.contains(&active.receipt)
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        if let Some(installed) = &state.allocation_overlay {
            let (overlay, keys) =
                fleet.verify_emergency_overlay_keys(&installed.signed, &installed.keys)?;
            if overlay.fleet_id != trust.fleet_id
                || overlay.signer_id != trust.fleet_signer_id
                || overlay.overlay_id != format!("allocation-ceiling:{}", trust.target_id)
                || keys
                    .iter()
                    .any(|key| !key.starts_with(pc_runtime_types::allocation::SCOPE_PREFIX))
            {
                return Err(RuntimeError::TargetIdentity);
            }
        }
        let restrictions = state
            .emergency_overlay
            .as_ref()
            .map(|installed| {
                let (overlay, _) =
                    fleet.verify_emergency_overlay_keys(&installed.signed, &installed.keys)?;
                if overlay.fleet_id != trust.fleet_id
                    || overlay.signer_id != trust.fleet_signer_id
                    || overlay.overlay_id.starts_with("allocation-ceiling:")
                {
                    return Err(RuntimeError::TargetIdentity);
                }
                Ok((installed.signed.as_slice(), installed.keys.as_slice()))
            })
            .transpose()?;
        read(
            &capsule,
            &active.custody.artifacts,
            active
                .activation_token
                .as_deref()
                .ok_or(RuntimeError::InvalidAuthorization)?,
            &active.receipt,
            restrictions,
            active,
            state,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_canonical(
        trust: CapsuleTrust,
        fleet_public_key: &[u8],
        receipt_key: [u8; 32],
        replay_capacity: usize,
        artifact_capacity_bytes: u64,
        directory: &Path,
        admission: Arc<dyn ArtifactAdmission>,
    ) -> RuntimeResult<Self> {
        Self::try_open_canonical(
            trust,
            fleet_public_key,
            receipt_key,
            replay_capacity,
            artifact_capacity_bytes,
            directory,
            admission,
        )?
        .ok_or(RuntimeError::RuntimeUnavailable)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_canonical_with_receipt_capacity(
        trust: CapsuleTrust,
        fleet_public_key: &[u8],
        receipt_key: [u8; 32],
        receipt_capacity: crate::ReceiptReplayCapacity,
        artifact_capacity_bytes: u64,
        directory: &Path,
        admission: Arc<dyn ArtifactAdmission>,
    ) -> RuntimeResult<Self> {
        Self::try_open_canonical_with_receipt_capacity(
            trust,
            fleet_public_key,
            receipt_key,
            receipt_capacity,
            artifact_capacity_bytes,
            directory,
            admission,
        )?
        .ok_or(RuntimeError::RuntimeUnavailable)
    }

    /// Return None only while another process owns the journal. Invalid
    /// storage, custody and trust remain errors and must not be retried as busy.
    #[allow(clippy::too_many_arguments)]
    pub fn try_open_canonical(
        trust: CapsuleTrust,
        fleet_public_key: &[u8],
        receipt_key: [u8; 32],
        replay_capacity: usize,
        artifact_capacity_bytes: u64,
        directory: &Path,
        admission: Arc<dyn ArtifactAdmission>,
    ) -> RuntimeResult<Option<Self>> {
        Self::try_open_canonical_with_receipt_capacity(
            trust,
            fleet_public_key,
            receipt_key,
            crate::ReceiptReplayCapacity::new(
                replay_capacity,
                crate::receipt_capacity::MAXIMUM_RECEIPT_REPLAY_BYTES,
            )?,
            artifact_capacity_bytes,
            directory,
            admission,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_open_canonical_with_receipt_capacity(
        trust: CapsuleTrust,
        fleet_public_key: &[u8],
        receipt_key: [u8; 32],
        receipt_capacity: crate::ReceiptReplayCapacity,
        artifact_capacity_bytes: u64,
        directory: &Path,
        admission: Arc<dyn ArtifactAdmission>,
    ) -> RuntimeResult<Option<Self>> {
        receipt_capacity.validate()?;
        if trust.fleet_id.is_empty()
            || trust.fleet_signer_id.is_empty()
            || trust.agent_signer_id.is_empty()
        {
            return Err(RuntimeError::InvalidInput);
        }
        let Some(store) = JournalStore::try_open(directory, "activation", || {
            crate::journal::Journal::empty(trust.target_id.clone())
        })?
        else {
            return Ok(None);
        };
        if trust.target_id.is_empty() || artifact_capacity_bytes == 0 {
            return Err(RuntimeError::InvalidInput);
        }
        let agent = Self {
            target_id: trust.target_id.clone(),
            legacy: None,
            capacity: receipt_capacity.maximum_count,
            receipt_capacity,
            artifact_capacity_bytes,
            journal: std::sync::Mutex::new(store),
            request_observed: std::sync::Mutex::new(None),
            disposition_owner: std::sync::OnceLock::new(),
            wire: Some(WireOwner {
                trust,
                verifier: RuntimeWireVerifier::from_public_key_bytes(fleet_public_key)?,
                signer: RuntimeWireSigner::from_secret_bytes(receipt_key)?,
                admission,
            }),
        };
        agent.validate_canonical_journal()?;
        Ok(Some(agent))
    }
    pub(crate) fn wire(&self) -> RuntimeResult<&WireOwner> {
        self.wire.as_ref().ok_or(RuntimeError::InvalidAuthorization)
    }
    fn validate_canonical_journal(&self) -> RuntimeResult<()> {
        let owner = self.wire()?;
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let journal = guard.state()?;
        if journal.target_id != self.target_id
            || journal.version != 1
            || journal.sequence != 0
            || journal.active.is_some()
            || !journal.prepared.is_empty()
            || !journal.receipts.is_empty()
            || !journal.consumed.is_empty()
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        let Some(state) = &journal.canonical else {
            return Ok(());
        };
        if let Some(lease) = &state.freshness_lease {
            owner.verify_lease_identity(lease)?;
        }
        if let Some(overlay) = &state.emergency_overlay {
            owner.verify_overlay(overlay)?;
        }
        if let Some(overlay) = &state.allocation_overlay {
            owner.verify_allocation_overlay(overlay)?;
        }
        if state.active.is_some() != (state.sequence > 0) || state.receipts.len() > self.capacity {
            return Err(RuntimeError::GenerationMismatch);
        }
        if let Some(active) = &state.active {
            let receipt = owner.validate_activation(active)?;
            if receipt.agent_sequence != state.sequence || !state.receipts.contains(&active.receipt)
            {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
        if let Some(previous) = &state.previous {
            let previous_receipt = owner.validate_activation(previous)?;
            let active = owner.validate(
                &state
                    .active
                    .as_ref()
                    .ok_or(RuntimeError::GenerationMismatch)?
                    .custody,
            )?;
            if previous_receipt.agent_sequence.checked_add(1) != Some(state.sequence)
                || active.previous_capsule_digest.as_ref() != Some(&previous_receipt.capsule_digest)
            {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
        if let Some(prepared) = &state.prepared {
            owner.validate(prepared)?;
        }
        let mut sequences = BTreeSet::new();
        for bytes in &state.receipts {
            let receipt = owner.signer.verifier().verify_receipt(bytes)?;
            if receipt.target_runtime_id != self.target_id
                || receipt.signer_id != owner.trust.agent_signer_id
                || receipt.agent_sequence > state.sequence
                || !sequences.insert(receipt.agent_sequence)
            {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
        crate::data_refresh::validate_journal_lineage(owner, state)?;
        self.admit_custody_capacity(state)
    }
    fn admit_custody_capacity(&self, state: &CanonicalJournal) -> RuntimeResult<()> {
        self.receipt_capacity.admit(&state.receipts)?;
        let mut content = BTreeMap::new();
        for custody in state
            .prepared
            .iter()
            .chain(state.active.iter().map(|a| &a.custody))
            .chain(state.previous.iter().map(|a| &a.custody))
        {
            for (digest, bytes) in &custody.artifacts {
                content.insert(digest, bytes.len() as u64);
            }
        }
        let total = content.values().try_fold(0u64, |sum, size| {
            sum.checked_add(*size).ok_or(RuntimeError::ReplayCapacity)
        })?;
        if total > self.artifact_capacity_bytes {
            eprintln!("runtime_artifact_capacity_exceeded requiredBytes={total} capacityBytes={}", self.artifact_capacity_bytes);
            return Err(RuntimeError::ReplayCapacity);
        }
        Ok(())
    }
    pub fn prepare_capsule(
        &self,
        signed_capsule: Vec<u8>,
        artifacts: BTreeMap<Digest, Vec<u8>>,
        now_ns: u64,
    ) -> RuntimeResult<Digest> {
        self.prepare_capsule_with_lineage(signed_capsule, artifacts, now_ns, None)
    }
    pub(crate) fn prepare_capsule_with_lineage(
        &self,
        signed_capsule: Vec<u8>,
        artifacts: BTreeMap<Digest, Vec<u8>>,
        now_ns: u64,
        policy_lineage: Option<crate::data_refresh::DataRefreshLineage>,
    ) -> RuntimeResult<Digest> {
        let owner = self.wire()?;
        let custody = Custody {
            signed_capsule,
            artifacts,
            policy_lineage: policy_lineage.clone(),
        };
        let capsule = owner.validate(&custody)?;
        if now_ns < capsule.not_before_ns || now_ns >= capsule.hard_expiry_ns {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        let digest = capsule.digest()?;
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let mut journal = guard.state()?.clone();
        let state = journal
            .canonical
            .get_or_insert_with(CanonicalJournal::default);
        let mut retained = Vec::new();
        for signed in &state.retired_preparations {
            let retired = owner.verifier.verify_capsule(signed)?;
            if retired.digest()? == digest {
                return Err(RuntimeError::Replay);
            }
            if now_ns < retired.hard_expiry_ns {
                retained.push(signed.clone());
            }
        }
        state.retired_preparations = retained;
        let active = state
            .active
            .as_ref()
            .map(|a| owner.validate(&a.custody))
            .transpose()?;
        if capsule.previous_capsule_digest
            != active.as_ref().map(RuntimeCapsule::digest).transpose()?
            || active
                .as_ref()
                .is_some_and(|a| capsule.generation <= a.generation)
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        let previous = state
            .prepared
            .as_ref()
            .map(|prepared| owner.validate(prepared))
            .transpose()?;
        let previous_digest = previous.as_ref().map(RuntimeCapsule::digest).transpose()?;
        let mut previous_effect = false;
        // Verify the retained receipts once for both replay and staging checks.
        for signed in &state.receipts {
            let receipt = owner.signer.verifier().verify_receipt(signed)?;
            if receipt.capsule_digest == digest {
                return Err(RuntimeError::Replay);
            }
            previous_effect |= previous_digest.as_ref() == Some(&receipt.capsule_digest);
        }
        if let (Some(prepared), Some(previous)) = (&state.prepared, previous) {
            if prepared.signed_capsule == custody.signed_capsule {
                return Ok(digest);
            }
            // Data refresh has no independent configuration-work intent to
            // cancel. A newer candidate can supersede staging, never an effect.
            // Both ancestry checks occur under the activation journal mutex.
            let data_successor = match (&prepared.policy_lineage, &policy_lineage, &active) {
                (Some(_), None, Some(_)) => {
                    // A signed configuration may win the same successor slot
                    // as an unfinished background refresh. Verify the data
                    // lineage against the still-active predecessor and fence
                    // any late refresh token in this same journal commit.
                    crate::data_refresh::validate_journal_lineage(owner, state)?;
                    if previous_effect
                        || capsule.capsule_id == previous.capsule_id
                        || capsule.generation != previous.generation
                        || capsule.issued_at_ns <= previous.issued_at_ns
                    {
                        return Err(RuntimeError::GenerationMismatch);
                    }
                    if now_ns < previous.hard_expiry_ns {
                        state.retired_preparations.push(prepared.signed_capsule.clone());
                        self.receipt_capacity.admit(&state.retired_preparations)?;
                    }
                    true
                }
                (Some(old), Some(new), Some(active)) => {
                    old.verify_historical_base(&owner.verifier, &previous)?;
                    new.verify_historical_base(&owner.verifier, &capsule)?;
                    crate::data_refresh::validate_same_policy_data_refresh(active, &previous)?;
                    crate::data_refresh::validate_same_policy_data_refresh(active, &capsule)?;
                    old.base_signed_capsule() == new.base_signed_capsule()
                        && old.base_activation_token() == new.base_activation_token()
                        && state.prepared_data_refresh.as_ref() == Some(old)
                        && capsule.generation == previous.generation
                        && capsule.issued_at_ns > previous.issued_at_ns
                        && !previous_effect
                }
                _ => false,
            };
            // An interrupted ACK/activation sequence may leave custody that
            // can no longer activate. A fresh signed preparation may replace
            // it atomically, preserving active lineage and generation order.
            // A still-valid preparation remains exclusively owned.
            if (now_ns < previous.hard_expiry_ns
                && !data_successor
                && !Self::preparation_released(owner, state, prepared, &previous, now_ns)?)
                || capsule.generation < previous.generation
            {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
        state.prepared = Some(custody);
        state.prepared_data_refresh = policy_lineage;
        self.admit_custody_capacity(state)?;
        guard.commit(journal)?;
        Ok(digest)
    }
    /// Reuse only the exact signed preparation for an unchanged successor.
    /// The producer may have a newer clock sample, but cannot alter any source,
    /// artifact or generation binding, shorten the admitted upper bound, or
    /// renew the original custody. This read neither activates nor clears denial.
    pub fn retained_preparation_for_retry(
        &self,
        candidate: &RuntimeCapsule,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
        now_ns: u64,
    ) -> RuntimeResult<Option<(RuntimeCapsule, Vec<u8>)>> {
        let owner = self.wire()?;
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let Some(prepared) = guard
            .state()?
            .canonical
            .as_ref()
            .and_then(|state| state.prepared.as_ref())
        else {
            return Ok(None);
        };
        let original = owner.validate(prepared)?;
        if now_ns < original.not_before_ns || now_ns >= original.hard_expiry_ns {
            return Ok(None);
        }
        let state = guard
            .state()?
            .canonical
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        // Different data-only staging is never the original configuration
        // work. prepare_capsule_with_lineage rechecks it before replacement.
        if prepared.policy_lineage.is_some() && original.capsule_id != candidate.capsule_id {
            return Ok(None);
        }
        if Self::preparation_released(owner, state, prepared, &original, now_ns)? {
            return Ok(None);
        }
        if candidate.issued_at_ns > now_ns
            || candidate.not_before_ns > now_ns
            || candidate.hard_expiry_ns < original.hard_expiry_ns
            || artifacts != &prepared.artifacts
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        let mut comparable = candidate.clone();
        comparable.issued_at_ns = original.issued_at_ns;
        comparable.not_before_ns = original.not_before_ns;
        comparable.hard_expiry_ns = original.hard_expiry_ns;
        if comparable != original {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(Some((original, prepared.signed_capsule.clone())))
    }

    /// Recover custody for a restarted controller without preparing an old
    /// generation again. Validate both the supplied closure and durable owner;
    /// neither a historical receipt nor a matching caller digest is sufficient.
    pub fn recover_active_capsule(
        &self,
        signed_capsule: Vec<u8>,
        artifacts: BTreeMap<Digest, Vec<u8>>,
        now_ns: u64,
    ) -> RuntimeResult<Digest> {
        let policy_lineage = {
            let guard = self
                .journal
                .lock()
                .map_err(|_| RuntimeError::RuntimeUnavailable)?;
            guard
                .state()?
                .canonical
                .as_ref()
                .and_then(|state| state.active.as_ref())
                .and_then(|active| active.custody.policy_lineage.clone())
        };
        let custody = Custody {
            signed_capsule,
            artifacts,
            policy_lineage,
        };
        let capsule = self.wire()?.validate(&custody)?;
        if now_ns < capsule.not_before_ns || now_ns >= capsule.hard_expiry_ns {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        let digest = capsule.digest()?;
        self.with_active_capsule(|active, artifacts| {
            if active.digest()? != digest || artifacts != &custody.artifacts {
                return Err(RuntimeError::GenerationMismatch);
            }
            Ok(digest)
        })
    }
    /// Component-only activation retained for custody regressions. Deployed
    /// targets must use `activate_capsule_authorized`.
    #[doc(hidden)]
    #[cfg(test)]
    pub(crate) fn activate_capsule(
        &self,
        expected: &Digest,
        now_ns: u64,
    ) -> RuntimeResult<Vec<u8>> {
        self.activate_capsule_inner(expected, None, None, now_ns)
    }

    /// Verify the C17 one-use Fleet token before the atomic target-local switch.
    /// A token is bound to the exact target, capsule, xDS version, predecessor,
    /// occurrence and validity interval; only its original retry replays receipt.
    pub fn activate_capsule_authorized(
        &self,
        signed_token: &[u8],
        now_ns: u64,
    ) -> RuntimeResult<Vec<u8>> {
        let token = self
            .wire()?
            .verifier
            .verify_activation_token(signed_token)?;
        if token.target_runtime_id != self.target_id {
            return Err(RuntimeError::TargetIdentity);
        }
        self.activate_capsule_inner(
            &token.desired_generation_digest,
            Some((signed_token, &token)),
            None,
            now_ns,
        )
    }

    /// Data refresh commits its exact freshness lease with the activation receipt.
    /// A second clock check or journal write must not strand a committed effect.
    pub fn activate_data_refresh_authorized(
        &self,
        signed_token: &[u8],
        freshness: &[u8],
        now_ns: u64,
    ) -> RuntimeResult<Vec<u8>> {
        let token = self
            .wire()?
            .verifier
            .verify_activation_token(signed_token)?;
        if token.target_runtime_id != self.target_id {
            return Err(RuntimeError::TargetIdentity);
        }
        self.activate_capsule_inner(
            &token.desired_generation_digest,
            Some((signed_token, &token)),
            Some(freshness),
            now_ns,
        )
    }

    fn activate_capsule_inner(
        &self,
        expected: &Digest,
        authorization: Option<(&[u8], &crate::RuntimeActivationToken)>,
        freshness: Option<&[u8]>,
        now_ns: u64,
    ) -> RuntimeResult<Vec<u8>> {
        let owner = self.wire()?;
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let mut journal = guard.state()?.clone();
        let state = journal
            .canonical
            .as_mut()
            .ok_or(RuntimeError::GenerationMismatch)?;
        if let Some(active) = &state.active {
            let receipt = owner.signer.verifier().verify_receipt(&active.receipt)?;
            if receipt.capsule_digest == *expected {
                return match (&active.activation_token, authorization) {
                    (Some(installed), Some((presented, _))) if installed == presented => {
                        Ok(active.receipt.clone())
                    }
                    (None, None) => Ok(active.receipt.clone()),
                    _ => Err(RuntimeError::Replay),
                };
            }
        }
        if let Some((_, token)) = authorization
            && (now_ns < token.issued_at_ns || now_ns >= token.expires_at_ns)
        {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        let custody = state
            .prepared
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        let capsule = owner.validate(custody)?;
        if capsule.digest()? != *expected {
            return Err(RuntimeError::GenerationMismatch);
        }
        if now_ns < capsule.not_before_ns || now_ns >= capsule.hard_expiry_ns {
            return Err(RuntimeError::ExpiredAuthorization);
        }
        if let Some(signed) = freshness {
            let lease = owner.verify_lease_identity(signed)?;
            if now_ns < lease.issued_at_ns || now_ns >= lease.expires_at_ns {
                return Err(RuntimeError::ExpiredAuthorization);
            }
            if lease.expires_at_ns > capsule.hard_expiry_ns
                || lease.minimum_emergency_generation < capsule.emergency_deny_generation
                || state
                    .prepared_data_refresh
                    .as_ref()
                    .is_none_or(|lineage| lineage.capsule_digest() != expected)
            {
                return Err(RuntimeError::InvalidAuthorization);
            }
            if let Some(previous) = &state.freshness_lease {
                let previous_lease = owner.verify_lease_identity(previous)?;
                if previous != signed
                    && (lease.lease_generation <= previous_lease.lease_generation
                        || lease.issued_at_ns < previous_lease.issued_at_ns
                        || lease.minimum_emergency_generation
                            < previous_lease.minimum_emergency_generation)
                {
                    return Err(RuntimeError::GenerationMismatch);
                }
            }
            state.freshness_lease = Some(signed.to_vec());
        }
        let active = state
            .active
            .as_ref()
            .map(|a| owner.validate(&a.custody))
            .transpose()?;
        if capsule.previous_capsule_digest
            != active.as_ref().map(RuntimeCapsule::digest).transpose()?
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        if let Some((_, token)) = authorization
            && (token.expected_previous_generation_digest != capsule.previous_capsule_digest
                || token.occurrence_id.is_empty()
                || token.xds_version_digest.as_str().is_empty())
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        let retention_ns = super::RECEIPT_REPLAY_WINDOW_MS * 1_000_000;
        let mut retained = Vec::new();
        for bytes in &state.receipts {
            let receipt = owner.signer.verifier().verify_receipt(bytes)?;
            if now_ns < receipt.observed_at_ns.saturating_add(retention_ns) {
                retained.push(bytes.clone());
            }
        }
        if retained.len() >= self.capacity {
            return Err(RuntimeError::ReplayCapacity);
        }
        let sequence = state
            .sequence
            .checked_add(1)
            .ok_or(RuntimeError::ReplayCapacity)?;
        let receipt = owner.signer.sign_receipt(&TargetActivationReceipt {
            receipt_id: uuid::Uuid::now_v7().to_string(),
            target_runtime_id: self.target_id.clone(),
            capsule_digest: expected.clone(),
            contract_set_manifest_digest: capsule.contract_set_manifest_digest,
            complete_component_set_digest: capsule.complete_component_set_digest,
            status: 1,
            reason_code: "ACTIVE_LOCAL".into(),
            observed_at_ns: now_ns,
            agent_sequence: sequence,
            signer_id: owner.trust.agent_signer_id.clone(),
        })?;
        retained.push(receipt.clone());
        state.receipts = retained;
        state.sequence = sequence;
        // Compatible authenticated data refresh preserves established admission
        // under the same verified source. It cannot establish closed admission;
        // signed capsule and freshness bounds are checked on every acquisition.
        let retain_current = state
            .prepared_data_refresh
            .as_ref()
            .is_some_and(|lineage| lineage.capsule_digest() == expected)
            && self
                .require_disposition_current(state)
                .is_ok_and(|until| until.is_some());
        if !retain_current {
            self.invalidate_disposition_current()?;
        }
        state.active_data_refresh = state
            .prepared_data_refresh
            .take()
            .filter(|lineage| lineage.capsule_digest() == expected);
        state.previous = state.active.take();
        state.active = Some(Activation {
            custody: state
                .prepared
                .take()
                .ok_or(RuntimeError::GenerationMismatch)?,
            receipt: receipt.clone(),
            activation_token: authorization.map(|(signed, _)| signed.to_vec()),
        });
        if retain_current && self.require_disposition_current(state).is_err() {
            self.invalidate_disposition_current()?;
        }
        self.admit_custody_capacity(state)?;
        if let Err(error) = guard.commit(journal) {
            self.invalidate_disposition_current()?;
            return Err(error);
        }
        Ok(receipt)
    }

    /// Durable readback for the deployed RuntimeAgentService. The xDS version
    /// comes from the verified activation token retained in the active journal,
    /// never from current Envoy metadata or a caller-supplied generation.
    pub fn active_canonical_generation(&self) -> RuntimeResult<Option<(Digest, Digest, u64)>> {
        let owner = self.wire()?;
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let Some(state) = guard.state()?.canonical.as_ref() else {
            return Ok(None);
        };
        let Some(active) = &state.active else {
            return Ok(None);
        };
        let receipt = owner.validate_activation(active)?;
        let signed_token = active
            .activation_token
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let token = owner.verifier.verify_activation_token(signed_token)?;
        Ok(Some((
            receipt.capsule_digest,
            token.xds_version_digest,
            receipt.agent_sequence,
        )))
    }
    /// Reads verified artifact bytes under the activation fence. The callback
    /// cannot outlive the fence or observe a partly installed generation.
    pub fn with_active_capsule<T>(
        &self,
        read: impl FnOnce(&RuntimeCapsule, &BTreeMap<Digest, Vec<u8>>) -> RuntimeResult<T>,
    ) -> RuntimeResult<T> {
        let owner = self.wire()?;
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let active = guard
            .state()?
            .canonical
            .as_ref()
            .and_then(|v| v.active.as_ref())
            .ok_or(RuntimeError::GenerationMismatch)?;
        let capsule = owner.validate(&active.custody)?;
        read(&capsule, &active.custody.artifacts)
    }
    pub fn replay_canonical_receipts(&self) -> RuntimeResult<Vec<Vec<u8>>> {
        self.wire()?;
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        Ok(guard
            .state()?
            .canonical
            .as_ref()
            .map_or_else(Vec::new, |s| s.receipts.clone()))
    }
}
