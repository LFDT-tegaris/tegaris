//! Side-effect-free validation of one exact, already prepared replacement cohort.
//! Release trust, migration/comparison evidence and live authority are admitted
//! by Module Registry. This result cannot authorize a write or runtime call.
use pc_module_sdk::generated::MODULE_COUNT;
use crate::{module_lifecycle::Module, pc_cbor_1, pc_cbor_1_digest, semantics::uuid_v7};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Member {
    pub installation_id: String,
    pub expected_revision: String,
    pub module_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceBinding {
    pub installation_id: String,
    pub revision: String,
    pub module_id: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Evidence {
    pub migration_strategy: String,
    pub preservation_digest: String,
    pub comparison_digest: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Input {
    pub operation: String,
    pub participant_id: String,
    pub privacy_domain_id: String,
    pub authority_digest: String,
    pub expected_source_digest: String,
    pub expected_successor_digest: String,
    pub source_bindings: Vec<SourceBinding>,
    pub members: Vec<Member>,
    pub before: Vec<Module>,
    pub after: Vec<Module>,
    pub evidence: Evidence,
}

fn tagged_digest(value: &Value) -> String {
    format!("sha256:{}", hex(&pc_cbor_1_digest(value)))
}

fn digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|v| {
        v.len() == 64
            && v.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn decimal(value: &str) -> Option<u64> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn version(value: &str) -> Option<[u64; 3]> {
    let parts: Vec<_> = value.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut result = [0; 3];
    for (index, part) in parts.into_iter().enumerate() {
        if part != "0" && decimal(part).is_none() {
            return None;
        }
        result[index] = part.parse().ok()?;
    }
    Some(result)
}

fn visit<'a>(
    id: &'a str,
    nodes: &BTreeMap<&'a str, &'a Module>,
    visiting: &mut BTreeSet<&'a str>,
    visited: &mut BTreeSet<&'a str>,
) -> Result<(), String> {
    if visited.contains(id) {
        return Ok(());
    }
    if !visiting.insert(id) {
        return Err("successor dependency cycle".into());
    }
    let module = nodes.get(id).ok_or("missing successor node")?;
    let mut providers = BTreeMap::new();
    for edge in &module.dependencies {
        let provider = nodes
            .get(edge.module_id.as_str())
            .ok_or("missing successor dependency")?;
        if provider.version != edge.version
            || provider.manifest_digest != edge.manifest_digest
            || !provider.capabilities.contains(&edge.capability_id)
            || providers
                .insert(&edge.capability_id, &edge.module_id)
                .is_some_and(|prior| prior != &edge.module_id)
        {
            return Err("incompatible exact successor dependency".into());
        }
        visit(&edge.module_id, nodes, visiting, visited)?;
    }
    visiting.remove(id);
    visited.insert(id);
    Ok(())
}

fn graph(modules: &[Module]) -> Result<BTreeMap<&str, &Module>, String> {
    if modules.is_empty() || modules.len() > MODULE_COUNT {
        return Err("invalid successor graph size".into());
    }
    let nodes: BTreeMap<_, _> = modules.iter().map(|m| (m.module_id.as_str(), m)).collect();
    if nodes.len() != modules.len()
        || modules
            .windows(2)
            .any(|pair| pair[0].module_id >= pair[1].module_id)
    {
        return Err("successor graph identities must be unique and ordered".into());
    }
    for module in modules {
        if !module.module_id.starts_with("pc.")
            || version(&module.version).is_none()
            || ![
                &module.manifest_digest,
                &module.configuration_digest,
                &module.stack_lock_digest,
            ]
            .into_iter()
            .all(|v| digest(v))
            || module.stack_lock_digest != modules[0].stack_lock_digest
            || module.state != "ENABLED"
            || !module.active
            || module.generation == 0
            || module.active_manifest_digest.as_ref() != Some(&module.manifest_digest)
            || module
                .conflicts
                .iter()
                .any(|id| nodes.contains_key(id.as_str()))
            || module.capabilities.iter().collect::<BTreeSet<_>>().len()
                != module.capabilities.len()
        {
            return Err("invalid enabled successor snapshot".into());
        }
    }
    let mut visited = BTreeSet::new();
    for id in nodes.keys() {
        visit(id, &nodes, &mut BTreeSet::new(), &mut visited)?;
    }
    Ok(nodes)
}

/// Full-width generation stays a canonical decimal string in the shared snapshot
/// digest. This is also the TypeScript owner's PC-CBOR-1 DIGEST input contract.
fn snapshot(modules: &[Module]) -> Result<Value, String> {
    modules
        .iter()
        .map(|module| {
            let mut value = serde_json::to_value(module).map_err(|_| "module encoding failed")?;
            value
                .as_object_mut()
                .ok_or("module object required")?
                .insert(
                    "generation".into(),
                    Value::String(module.generation.to_string()),
                );
            Ok(value)
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
}

pub fn simulate(input: &Input) -> Result<Value, String> {
    if input.operation != "MOD-OP-UPGRADE"
        || !uuid_v7(&input.participant_id)
        || !uuid_v7(&input.privacy_domain_id)
        || input.members.is_empty()
        || input.members.len() > MODULE_COUNT
        || input.evidence.migration_strategy != "EXPAND_MIGRATE_CONTRACT"
        || ![
            &input.authority_digest,
            &input.expected_source_digest,
            &input.expected_successor_digest,
            &input.evidence.preservation_digest,
            &input.evidence.comparison_digest,
        ]
        .into_iter()
        .all(|v| digest(v))
    {
        return Err("incomplete exact successor preparation".into());
    }
    let before = graph(&input.before)?;
    let after = graph(&input.after)?;
    if before.keys().ne(after.keys()) {
        return Err("successor replacement cannot add or remove a module".into());
    }
    let members: BTreeMap<_, _> = input
        .members
        .iter()
        .map(|m| (m.module_id.as_str(), m))
        .collect();
    if members.len() != input.members.len()
        || input
            .members
            .iter()
            .map(|m| &m.installation_id)
            .collect::<BTreeSet<_>>()
            .len()
            != members.len()
        || input
            .members
            .windows(2)
            .any(|pair| pair[0].module_id >= pair[1].module_id)
    {
        return Err("duplicate or unordered successor cohort".into());
    }
    let bindings: BTreeMap<_, _> = input
        .source_bindings
        .iter()
        .map(|binding| (binding.module_id.as_str(), binding))
        .collect();
    if bindings.len() != input.source_bindings.len()
        || bindings.keys().ne(before.keys())
        || input
            .source_bindings
            .windows(2)
            .any(|pair| pair[0].module_id >= pair[1].module_id)
        || input.source_bindings.iter().any(|binding| {
            !uuid_v7(&binding.installation_id) || decimal(&binding.revision).is_none()
        })
        || input
            .source_bindings
            .iter()
            .map(|b| &b.installation_id)
            .collect::<BTreeSet<_>>()
            .len()
            != bindings.len()
    {
        return Err("incomplete current successor generation binding".into());
    }
    let mut successor_bindings = input.source_bindings.clone();
    let mut effects = Vec::new();
    for (id, old) in before {
        let next = after[id];
        if let Some(member) = members.get(id) {
            let revision =
                decimal(&member.expected_revision).ok_or("invalid successor revision")?;
            if !uuid_v7(&member.installation_id)
                || member.installation_id != bindings[id].installation_id
                || member.expected_revision != bindings[id].revision
                || revision == u64::MAX
                || version(&next.version) <= version(&old.version)
                || next.manifest_digest == old.manifest_digest
                || old.generation.checked_add(1) != Some(next.generation)
                || old
                    .capabilities
                    .iter()
                    .any(|capability| !next.capabilities.contains(capability))
            {
                return Err("invalid successor member transition".into());
            }
            let binding = successor_bindings
                .iter_mut()
                .find(|b| b.module_id == id)
                .ok_or("missing successor generation binding")?;
            binding.revision = (revision + 1).to_string();
            effects.push(json!({"moduleId":id,"installationId":member.installation_id,
                "beforeRevision":member.expected_revision,"afterRevision":(revision+1).to_string(),
                "beforeVersion":old.version,"afterVersion":next.version,
                "beforeManifestDigest":old.manifest_digest,"afterManifestDigest":next.manifest_digest,
                "beforeGeneration":old.generation.to_string(),"afterGeneration":next.generation.to_string()}));
        } else if serde_json::to_value(old).map_err(|_| "module encoding failed")?
            != serde_json::to_value(next).map_err(|_| "module encoding failed")?
        {
            return Err("unapproved successor graph change".into());
        }
    }
    if effects.len() != members.len()
        || tagged_digest(
            &json!({"modules":snapshot(&input.before)?,"bindings":input.source_bindings}),
        ) != input.expected_source_digest
        || tagged_digest(&json!({"modules":snapshot(&input.after)?,"bindings":successor_bindings}))
            != input.expected_successor_digest
    {
        return Err("successor cohort does not match prepared snapshots".into());
    }
    let value = serde_json::to_value(input).map_err(|_| "successor encoding failed")?;
    let result = json!({"identity":"PC-MODULE-SUCCESSOR-1/PC-CBOR-1",
        "authority":"SIMULATION_ONLY","runtimePermission":"NONE",
        "inputDigest":hex(&pc_cbor_1_digest(&value)),
        "sourceDigest":input.expected_source_digest,"successorDigest":input.expected_successor_digest,
        "effects":effects,"evidence":input.evidence});
    Ok(json!({"result":result,"inputBytes":hex(&pc_cbor_1(&value)),
        "resultBytes":hex(&pc_cbor_1(&result)),"resultDigest":hex(&pc_cbor_1_digest(&result))}))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
