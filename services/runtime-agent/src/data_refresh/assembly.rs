//! Assemble a candidate from authoritative replacement data. This cannot sign,
//! acknowledge, activate or grant serving authority.
use super::*;
use crate::ArtifactAdmission;

pub struct DataRefreshCandidate {
    pub capsule: RuntimeCapsule,
    pub artifacts: BTreeMap<Digest, Vec<u8>>,
}

#[allow(clippy::too_many_arguments)]
pub fn assemble_data_refresh(
    approved_base: &RuntimeCapsule,
    previous: &RuntimeCapsule,
    installed_artifacts: &BTreeMap<Digest, Vec<u8>>,
    replacement_components: Vec<ArtifactComponent>,
    replacement_artifacts: BTreeMap<Digest, Vec<u8>>,
    identity_manifest_digest: Digest,
    valid_until_ns: u64,
    now_ns: u64,
    admission: &dyn ArtifactAdmission,
) -> RuntimeResult<Option<DataRefreshCandidate>> {
    let mut replacements = BTreeMap::new();
    for component in replacement_components {
        if !(data_component(&component) || provider_component(&component))
            || replacements
                .insert(component.component_id.clone(), component)
                .is_some()
        {
            return Err(RuntimeError::InvalidInput);
        }
    }
    for required in [IDENTITY_SNAPSHOT_COMPONENT_ID] {
        if !replacements.contains_key(required) {
            return Err(RuntimeError::InvalidInput);
        }
    }
    let had_ptv = previous
        .artifact_components
        .iter()
        .any(|component| component.component_id == PTV_INDEX_COMPONENT_ID);
    if replacements.contains_key(PTV_INDEX_COMPONENT_ID) != had_ptv {
        return Err(RuntimeError::InvalidInput);
    }
    if replacements[IDENTITY_SNAPSHOT_COMPONENT_ID].semantic_digest != identity_manifest_digest {
        return Err(RuntimeError::InvalidDigest);
    }
    // Replacement is complete: absent old optional data components are removed.
    // Immutable policy/routing components keep their exact bytes and ordering.
    let mut next_components = Vec::new();
    for component in &previous.artifact_components {
        if provider_component(component) {
            next_components.push(
                replacements
                    .remove(&component.component_id)
                    .unwrap_or_else(|| component.clone()),
            );
        } else if data_component(component) {
            if let Some(next) = replacements.remove(&component.component_id) {
                next_components.push(next);
            }
        } else {
            next_components.push(component.clone());
        }
    }
    next_components.extend(replacements.into_values());
    if next_components == previous.artifact_components
        && identity_manifest_digest == previous.identity_snapshot_manifest_digest
    {
        // A fresh request/Control proof alone does not create a generation or
        // rewrite any previous expiry. The installed data heads are unchanged.
        return Ok(None);
    }
    if now_ns < previous.issued_at_ns || now_ns >= valid_until_ns {
        return Err(RuntimeError::ExpiredAuthorization);
    }
    let mut capsule = previous.clone();
    // A refresh always replaces retained custody, including the first capsule.
    capsule.lifecycle_mode = 2;
    capsule.capsule_id = uuid::Uuid::now_v7().to_string();
    capsule.generation = previous
        .generation
        .checked_add(1)
        .ok_or(RuntimeError::ReplayCapacity)?;
    capsule.previous_capsule_digest = Some(previous.digest()?);
    capsule.identity_snapshot_manifest_digest = identity_manifest_digest;
    capsule.issued_at_ns = now_ns;
    capsule.not_before_ns = now_ns.checked_add(1).ok_or(RuntimeError::InvalidInput)?;
    capsule.hard_expiry_ns = valid_until_ns;
    for component in &next_components {
        if provider_component(component) {
            match component.component_id.as_str() {
                "openpc.routing.snapshot" => {
                    capsule.routing_snapshot_digest = component.semantic_digest.clone()
                }
                "openpc.provider.certification" => {
                    capsule.provider_certification_registry_digest =
                        component.semantic_digest.clone()
                }
                _ => unreachable!("provider component identity checked"),
            }
        }
    }
    capsule.artifact_components = next_components;
    validate_same_policy_data_refresh(previous, &capsule)?;
    let mut artifacts = installed_artifacts.clone();
    for (digest, bytes) in replacement_artifacts {
        if Digest::of(&bytes) != digest {
            return Err(RuntimeError::InvalidDigest);
        }
        if artifacts.get(&digest).is_some_and(|old| old != &bytes) {
            return Err(RuntimeError::InvalidDigest);
        }
        artifacts.insert(digest, bytes);
    }
    let closure = admission.validate_data_refresh_bundle(approved_base, &capsule, &artifacts)?;
    // Do not accumulate replaced Identity documents or historical PTV shards in
    // each new bundle. Their original journal/publication custody remains intact.
    artifacts.retain(|digest, _| closure.contains(digest));
    Ok(Some(DataRefreshCandidate { capsule, artifacts }))
}
