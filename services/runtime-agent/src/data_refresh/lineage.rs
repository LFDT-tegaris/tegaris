//! Historical approved policy custody for repeated data-only descendants.
//! It never renews the base capsule or replaces a current Control disposition.
use super::*;
use crate::{
    RuntimeActivationToken,
    activation::{CanonicalJournal, WireOwner},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DataRefreshLineage {
    base_signed_capsule: Vec<u8>,
    base_activation_token: Vec<u8>,
    capsule_digest: Digest,
}
impl DataRefreshLineage {
    /// Construct ancestry metadata for a proposed successor. This verifies
    /// historical policy bytes, never preparation, activation or currentness.
    pub fn for_successor(
        verifier: &crate::RuntimeWireVerifier,
        base_signed_capsule: Vec<u8>,
        base_activation_token: Vec<u8>,
        next: &RuntimeCapsule,
    ) -> RuntimeResult<Self> {
        let lineage = Self {
            base_signed_capsule,
            base_activation_token,
            capsule_digest: next.digest()?,
        };
        lineage.verify_historical_base(verifier, next)?;
        Ok(lineage)
    }
    pub fn capsule_digest(&self) -> &Digest {
        &self.capsule_digest
    }
    pub fn base_signed_capsule(&self) -> &[u8] {
        &self.base_signed_capsule
    }
    pub fn base_activation_token(&self) -> &[u8] {
        &self.base_activation_token
    }
    fn verify(
        &self,
        owner: &WireOwner,
        current: &RuntimeCapsule,
    ) -> RuntimeResult<(RuntimeCapsule, RuntimeActivationToken)> {
        self.verify_historical_base(&owner.verifier, current)
    }
    /// Historical policy ancestry only. The caller separately verifies the
    /// actual current capsule/receipt and retains current Control authority.
    pub fn verify_historical_base(
        &self,
        verifier: &crate::RuntimeWireVerifier,
        current: &RuntimeCapsule,
    ) -> RuntimeResult<(RuntimeCapsule, RuntimeActivationToken)> {
        let base = verifier.verify_capsule(&self.base_signed_capsule)?;
        let token = verifier.verify_activation_token(&self.base_activation_token)?;
        if current.digest()? != self.capsule_digest
            || current.generation <= base.generation
            || current.issued_at_ns < base.issued_at_ns
            || current.previous_capsule_digest.is_none()
            || base.digest()? != token.desired_generation_digest
            || token.target_runtime_id != base.target_runtime_id
            || token.expected_previous_generation_digest != base.previous_capsule_digest
            || base
                .artifact_components
                .iter()
                .any(|component| component.component_id == PTV_INDEX_COMPONENT_ID)
                != current
                    .artifact_components
                    .iter()
                    .any(|component| component.component_id == PTV_INDEX_COMPONENT_ID)
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        validate_unchanged_policy(&base, current)?;
        Ok((base, token))
    }
}
pub(super) fn for_preparation(
    owner: &WireOwner,
    state: &CanonicalJournal,
    next: &RuntimeCapsule,
) -> RuntimeResult<DataRefreshLineage> {
    let active = state
        .active
        .as_ref()
        .ok_or(RuntimeError::GenerationMismatch)?;
    let previous = owner.validate(&active.custody)?;
    validate_same_policy_data_refresh(&previous, next)?;
    let mut lineage = if let Some(lineage) = &state.active_data_refresh {
        lineage.verify(owner, &previous)?;
        lineage.clone()
    } else {
        DataRefreshLineage {
            base_signed_capsule: active.custody.signed_capsule.clone(),
            base_activation_token: active
                .activation_token
                .clone()
                .ok_or(RuntimeError::InvalidAuthorization)?,
            capsule_digest: next.digest()?,
        }
    };
    lineage.capsule_digest = next.digest()?;
    lineage.verify(owner, next)?;
    Ok(lineage)
}
pub(crate) fn validate_journal_lineage(
    owner: &WireOwner,
    state: &CanonicalJournal,
) -> RuntimeResult<()> {
    if state
        .active
        .as_ref()
        .and_then(|active| active.custody.policy_lineage.as_ref())
        != state.active_data_refresh.as_ref()
        || state
            .prepared
            .as_ref()
            .and_then(|prepared| prepared.policy_lineage.as_ref())
            != state.prepared_data_refresh.as_ref()
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    if let Some(lineage) = &state.active_data_refresh {
        lineage.verify(
            owner,
            &owner.validate(
                &state
                    .active
                    .as_ref()
                    .ok_or(RuntimeError::GenerationMismatch)?
                    .custody,
            )?,
        )?;
    }
    if let Some(lineage) = &state.prepared_data_refresh {
        let next = owner.validate(
            state
                .prepared
                .as_ref()
                .ok_or(RuntimeError::GenerationMismatch)?,
        )?;
        lineage.verify(owner, &next)?;
        let previous = owner.validate(
            &state
                .active
                .as_ref()
                .ok_or(RuntimeError::GenerationMismatch)?
                .custody,
        )?;
        validate_same_policy_data_refresh(&previous, &next)?;
    }
    Ok(())
}
pub(crate) fn disposition_base(
    owner: &WireOwner,
    state: &CanonicalJournal,
) -> RuntimeResult<(RuntimeCapsule, RuntimeActivationToken)> {
    let active = state
        .active
        .as_ref()
        .ok_or(RuntimeError::GenerationMismatch)?;
    let current = owner.validate(&active.custody)?;
    match &state.active_data_refresh {
        Some(lineage) => lineage.verify(owner, &current),
        None => Ok((
            current,
            owner.verifier.verify_activation_token(
                active
                    .activation_token
                    .as_deref()
                    .ok_or(RuntimeError::InvalidAuthorization)?,
            )?,
        )),
    }
}
