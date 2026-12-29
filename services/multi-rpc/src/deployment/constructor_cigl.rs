//! Restricted constructor CIGL. It consumes the SAME complete trace pair as
//! CreationGuard; its selection and evidence are not grants or activation.
use super::{BoundDeployment, CreationInspection, CreationMechanism};
use pc_policy_core::{
    cigl::{
        TraceLimits,
        settings::{ConfiguredCiglSettings, GovernanceMode, SettingsScope, TraceProvider},
    },
    deployment_policy::{AdmittedDeploymentPolicy, DeploymentRouteDefinition},
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult, canonical_bytes};
use serde::{Deserialize, Serialize};

const GRAMMAR: &str = "RESTRICTED_SINGLE_CREATE_NO_EXTERNAL_INTERACTION_V1";
const FACTORY_CREATE_GRAMMAR: &str = "RESTRICTED_FACTORY_CREATE_NO_EXTERNAL_INTERACTION_V2";
const FACTORY_CREATE2_GRAMMAR: &str = "RESTRICTED_FACTORY_CREATE2_NO_EXTERNAL_INTERACTION_V2";

mod factory;

const MAX_TRACE_BYTES: u32 = 4 * 1024 * 1024;
const MAX_OPCODE_STEPS: usize = 25_000;

// Missing legacy fields stay absent. Explicit null must not normalize away
// into a different signed V1 document while being accepted by Rust alone.
fn deserialize_factory_mechanism<'de, D>(
    deserializer: D,
) -> Result<Option<CreationMechanism>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    CreationMechanism::deserialize(deserializer).map(Some)
}

/// Runtime derives this only from installed governed inputs. No Deserialize:
/// callers cannot assert that a settings/profile selection was validated.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestrictedConstructorSelectionV1 {
    grammar: &'static str,
    publication_digest: Digest,
    publication_source_digest: Digest,
    settings_digest: Digest,
    settings_source_digest: Digest,
    profile_digest: Digest,
    limits: TraceLimits,
}
impl RestrictedConstructorSelectionV1 {
    pub fn from_governed(
        publication: &AdmittedDeploymentPolicy,
        settings: &ConfiguredCiglSettings,
    ) -> RuntimeResult<Self> {
        publication
            .validate()
            .map_err(|_| RuntimeError::InvalidInput)?;
        settings.validate()?;
        let definition = &publication.definition;
        let configured = &settings.definition;
        let environment_matches = match &configured.scope {
            SettingsScope::AllChains {} => true,
            SettingsScope::Chain {
                chain_id,
                network_id,
                genesis_digest,
            } => {
                chain_id == &definition.chain_id
                    && network_id == &definition.network_id
                    && genesis_digest == &definition.genesis_digest
            }
        };
        if !environment_matches
            || settings.participant_id != publication.participant_id
            || settings.privacy_domain_id != publication.privacy_domain_id
            || configured.mode != GovernanceMode::HybridStrict
            || !configured.enforcement.deployment_constructors
            || !configured.enforcement.fail_closed
            || !configured.enforcement.reject_external_state_overrides
            || configured.trace_provider != TraceProvider::DebugTraceCall
            || !configured.post_mine.enabled
            || configured.post_mine.freeze_on_divergence
            || matches!(definition.route, DeploymentRouteDefinition::Create3 { .. })
            || definition.transaction_policy.maximum_value != [0; 32]
        {
            return Err(RuntimeError::Denied);
        }
        let grammar = match definition.route {
            DeploymentRouteDefinition::TransactionCreate => GRAMMAR,
            DeploymentRouteDefinition::Create { .. } => FACTORY_CREATE_GRAMMAR,
            DeploymentRouteDefinition::Create2 { .. } => FACTORY_CREATE2_GRAMMAR,
            DeploymentRouteDefinition::Create3 { .. } => return Err(RuntimeError::Denied),
        };
        let publication_digest = Digest::parse(definition_digest(&publication.definition_digest)?)?;
        let limits = TraceLimits {
            max_depth: configured.trace_limits.max_depth.min(16),
            max_frames: configured.trace_limits.max_frames.min(64),
            max_response_bytes: configured
                .trace_limits
                .max_response_bytes
                .min(MAX_TRACE_BYTES),
            timeout_ms: configured.trace_limits.timeout_ms.min(30_000),
        };
        limits.validate()?;
        if grammar != GRAMMAR && (limits.max_depth < 2 || limits.max_frames < 2) {
            return Err(RuntimeError::BudgetExhausted);
        }
        let publication_source_digest = Digest::of(canonical_bytes(&(
            "openpc:constructor-publication-source:v1",
            publication,
        ))?);
        let settings_source_digest = Digest::of(canonical_bytes(&(
            "openpc:constructor-settings-source:v1",
            settings,
        ))?);
        let profile_digest = Digest::of(canonical_bytes(&(
            "openpc:constructor-cigl-profile:v1",
            grammar,
            &publication_digest,
            &publication_source_digest,
            &settings.definition_digest,
            &settings_source_digest,
            &limits,
        ))?);
        Ok(Self {
            grammar,
            publication_digest,
            publication_source_digest,
            settings_digest: settings.definition_digest.clone(),
            settings_source_digest,
            profile_digest,
            limits,
        })
    }
    pub fn digest(&self) -> RuntimeResult<Digest> {
        canonical_bytes(&("openpc:constructor-cigl-selection:v1", self)).map(Digest::of)
    }
    pub fn limits(&self) -> TraceLimits {
        self.limits
    }
    pub fn profile_digest(&self) -> &Digest {
        &self.profile_digest
    }
    pub fn settings_digest(&self) -> &Digest {
        &self.settings_digest
    }
    pub fn validate_binding(&self, binding: &BoundDeployment) -> RuntimeResult<()> {
        let expected = match self.grammar {
            GRAMMAR => CreationMechanism::TransactionCreate,
            FACTORY_CREATE_GRAMMAR => CreationMechanism::Create,
            FACTORY_CREATE2_GRAMMAR => CreationMechanism::Create2,
            _ => return Err(RuntimeError::InvalidAuthorization),
        };
        if binding.mechanism != expected
            || binding.transaction_value != [0; 32]
            || binding.profile_digest != self.publication_digest
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(())
    }
}

fn definition_digest(value: &str) -> RuntimeResult<&str> {
    value
        .strip_prefix("sha256:")
        .ok_or(RuntimeError::InvalidDigest)
}

/// Durable minimized observation. Complete execution and zero interaction
/// counts are produced by strict inspectors, never defaulted from missing data.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConstructorCiglInspectionV1 {
    schema_version: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_factory_mechanism"
    )]
    factory_mechanism: Option<CreationMechanism>,
    selection_digest: Digest,
    profile_digest: Digest,
    settings_digest: Digest,
    binding_digest: Digest,
    interaction_path_digest: Digest,
    root_execution_complete: bool,
    root_frame_count: u32,
    root_creation_attempts: u32,
    child_creation_attempts: u32,
    forbidden_interaction_attempts: u32,
    opcode_steps: u32,
    call_trace_digest: Digest,
    opcode_trace_digest: Digest,
    runtime_code_hash: [u8; 32],
}
impl ConstructorCiglInspectionV1 {
    pub fn inspect(
        selection: &RestrictedConstructorSelectionV1,
        binding: &BoundDeployment,
        creation: &CreationInspection,
        call_trace: &[u8],
        opcode_trace: &[u8],
    ) -> RuntimeResult<Self> {
        let limits = selection.limits;
        let total = call_trace
            .len()
            .checked_add(opcode_trace.len())
            .ok_or(RuntimeError::BudgetExhausted)?;
        if total > limits.max_response_bytes as usize
            || call_trace.len() > MAX_TRACE_BYTES as usize
            || opcode_trace.len() > MAX_TRACE_BYTES as usize
        {
            return Err(RuntimeError::BudgetExhausted);
        }
        selection.validate_binding(binding)?;
        if creation.binding_digest() != &binding.digest()?
            || creation.call_trace_digest() != &Digest::of(call_trace)
            || creation.opcode_trace_digest() != &Digest::of(opcode_trace)
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        if binding.mechanism != CreationMechanism::TransactionCreate {
            return factory::inspect(selection, binding, creation, call_trace, opcode_trace);
        }
        // CreationGuard already cross-checked root identity, complete return,
        // opcodes, gas and exact runtime from these immutable bytes. CIGL adds
        // its own closed root/cross-contract grammar and governed budgets.
        let call =
            crate::parse_strict_json(call_trace, 40).map_err(|_| RuntimeError::ResponseWithheld)?;
        if call["type"] != "CREATE"
            || call
                .get("calls")
                .is_some_and(|calls| calls.as_array().is_none_or(|calls| !calls.is_empty()))
        {
            return Err(RuntimeError::Denied);
        }
        let trace = crate::parse_strict_json(opcode_trace, 8)
            .map_err(|_| RuntimeError::ResponseWithheld)?;
        let steps = trace["structLogs"]
            .as_array()
            .ok_or(RuntimeError::ResponseWithheld)?;
        if steps.is_empty() || steps.len() > MAX_OPCODE_STEPS {
            return Err(RuntimeError::BudgetExhausted);
        }
        for step in steps {
            if step["depth"].as_u64() != Some(1) {
                return Err(RuntimeError::Denied);
            }
            match step["op"].as_str().ok_or(RuntimeError::ResponseWithheld)? {
                "CALL" | "CALLCODE" | "DELEGATECALL" | "STATICCALL" | "CREATE" | "CREATE2"
                | "SELFDESTRUCT" | "SUICIDE" | "BALANCE" | "EXTCODESIZE" | "EXTCODEHASH"
                | "EXTCODECOPY" => return Err(RuntimeError::Denied),
                _ => {}
            }
        }
        let interaction_path_digest = Digest::of(canonical_bytes(&(
            GRAMMAR,
            binding.sender,
            creation.address(),
            binding.init_code_hash,
            binding.runtime_code_hash,
            binding.transaction_value,
        ))?);
        Ok(Self {
            schema_version: "PC-CONSTRUCTOR-CIGL-INSPECTION-1".into(),
            factory_mechanism: None,
            selection_digest: selection.digest()?,
            profile_digest: selection.profile_digest.clone(),
            settings_digest: selection.settings_digest.clone(),
            binding_digest: binding.digest()?,
            interaction_path_digest,
            root_execution_complete: true,
            root_frame_count: 1,
            root_creation_attempts: 1,
            child_creation_attempts: 0,
            forbidden_interaction_attempts: 0,
            opcode_steps: u32::try_from(steps.len()).map_err(|_| RuntimeError::BudgetExhausted)?,
            call_trace_digest: Digest::of(call_trace),
            opcode_trace_digest: Digest::of(opcode_trace),
            runtime_code_hash: binding.runtime_code_hash,
        })
    }
    pub fn digest(&self) -> RuntimeResult<Digest> {
        self.validate()?;
        canonical_bytes(&("openpc:constructor-cigl-inspection:v1", self)).map(Digest::of)
    }
    pub fn validate(&self) -> RuntimeResult<()> {
        let shape_matches = match (self.schema_version.as_str(), self.factory_mechanism) {
            ("PC-CONSTRUCTOR-CIGL-INSPECTION-1", None) => {
                self.root_creation_attempts == 1 && self.child_creation_attempts == 0
            }
            (
                "PC-CONSTRUCTOR-CIGL-INSPECTION-2",
                Some(CreationMechanism::Create | CreationMechanism::Create2),
            ) => self.root_creation_attempts == 0 && self.child_creation_attempts == 1,
            _ => false,
        };
        if !shape_matches
            || !self.root_execution_complete
            || self.root_frame_count != 1
            || self.forbidden_interaction_attempts != 0
            || self.opcode_steps == 0
            || self.opcode_steps as usize > MAX_OPCODE_STEPS
            || [
                &self.selection_digest,
                &self.profile_digest,
                &self.settings_digest,
                &self.binding_digest,
                &self.interaction_path_digest,
                &self.call_trace_digest,
                &self.opcode_trace_digest,
            ]
            .iter()
            .any(|digest| **digest == Digest::of([]))
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(())
    }
    pub fn validate_selection(
        &self,
        selection: &RestrictedConstructorSelectionV1,
    ) -> RuntimeResult<()> {
        self.validate()?;
        if self.selection_digest != selection.digest()?
            || self.profile_digest != selection.profile_digest
            || self.settings_digest != selection.settings_digest
            || !matches!(
                (self.factory_mechanism, selection.grammar),
                (None, GRAMMAR)
                    | (Some(CreationMechanism::Create), FACTORY_CREATE_GRAMMAR)
                    | (Some(CreationMechanism::Create2), FACTORY_CREATE2_GRAMMAR)
            )
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(())
    }
}

/// Versioned historical expectation retained by the native admission journal.
/// Its archived selection can inspect an original effect, never serve a new
/// request, issue a capability or re-authorize a submission after expiry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConstructorCiglExpectationV1 {
    schema_version: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_factory_mechanism"
    )]
    factory_mechanism: Option<CreationMechanism>,
    publication_digest: Digest,
    publication_source_digest: Digest,
    settings_digest: Digest,
    settings_source_digest: Digest,
    profile_digest: Digest,
    limits: TraceLimits,
    preflight: ConstructorCiglInspectionV1,
    preflight_witness_digest: Digest,
    anchor_digest: Digest,
    request_digest: Digest,
    transaction_hash: [u8; 32],
}
impl ConstructorCiglExpectationV1 {
    pub fn capture(
        selection: &RestrictedConstructorSelectionV1,
        inspection: &ConstructorCiglInspectionV1,
        binding: &BoundDeployment,
        preflight_witness_digest: Digest,
        anchor_digest: Digest,
        request_digest: Digest,
    ) -> RuntimeResult<Self> {
        selection.validate_binding(binding)?;
        inspection.validate_selection(selection)?;
        if inspection.binding_digest != binding.digest()? {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let expected = Self {
            schema_version: if inspection.factory_mechanism.is_some() {
                "PC-CONSTRUCTOR-CIGL-EXPECTATION-2"
            } else {
                "PC-CONSTRUCTOR-CIGL-EXPECTATION-1"
            }
            .into(),
            factory_mechanism: inspection.factory_mechanism,
            publication_digest: selection.publication_digest.clone(),
            publication_source_digest: selection.publication_source_digest.clone(),
            settings_digest: selection.settings_digest.clone(),
            settings_source_digest: selection.settings_source_digest.clone(),
            profile_digest: selection.profile_digest.clone(),
            limits: selection.limits,
            preflight: inspection.clone(),
            preflight_witness_digest,
            anchor_digest,
            request_digest,
            transaction_hash: binding.transaction_hash,
        };
        expected.validate()?;
        Ok(expected)
    }
    pub fn validate(&self) -> RuntimeResult<()> {
        self.limits.validate()?;
        let version_matches = matches!(
            (self.schema_version.as_str(), self.factory_mechanism),
            ("PC-CONSTRUCTOR-CIGL-EXPECTATION-1", None)
                | (
                    "PC-CONSTRUCTOR-CIGL-EXPECTATION-2",
                    Some(CreationMechanism::Create | CreationMechanism::Create2)
                )
        );
        if !version_matches
            || self.factory_mechanism != self.preflight.factory_mechanism
            || (self.factory_mechanism.is_some()
                && (self.limits.max_depth < 2 || self.limits.max_frames < 2))
            || self.limits.max_depth > 16
            || self.limits.max_frames > 64
            || self.limits.max_response_bytes > MAX_TRACE_BYTES
            || self.transaction_hash == [0; 32]
            || [
                &self.publication_digest,
                &self.publication_source_digest,
                &self.settings_digest,
                &self.settings_source_digest,
                &self.profile_digest,
                &self.preflight_witness_digest,
                &self.anchor_digest,
                &self.request_digest,
            ]
            .iter()
            .any(|digest| **digest == Digest::of([]))
        {
            return Err(RuntimeError::InvalidInput);
        }
        let selection = self.historical_selection();
        let profile = Digest::of(canonical_bytes(&(
            "openpc:constructor-cigl-profile:v1",
            selection.grammar,
            &self.publication_digest,
            &self.publication_source_digest,
            &self.settings_digest,
            &self.settings_source_digest,
            &self.limits,
        ))?);
        if profile != self.profile_digest {
            return Err(RuntimeError::InvalidAuthorization);
        }
        self.preflight.validate_selection(&selection)
    }
    // Private and observation-only: do not expose archived selection as a
    // current-governance constructor/profile selection at any serving boundary.
    fn historical_selection(&self) -> RestrictedConstructorSelectionV1 {
        RestrictedConstructorSelectionV1 {
            grammar: match self.factory_mechanism {
                Some(CreationMechanism::Create) => FACTORY_CREATE_GRAMMAR,
                Some(CreationMechanism::Create2) => FACTORY_CREATE2_GRAMMAR,
                _ => GRAMMAR,
            },
            publication_digest: self.publication_digest.clone(),
            publication_source_digest: self.publication_source_digest.clone(),
            settings_digest: self.settings_digest.clone(),
            settings_source_digest: self.settings_source_digest.clone(),
            profile_digest: self.profile_digest.clone(),
            limits: self.limits,
        }
    }
    pub fn digest(&self) -> RuntimeResult<Digest> {
        self.validate()?;
        canonical_bytes(&("openpc:constructor-cigl-expectation:v1", self)).map(Digest::of)
    }
    pub fn limits(&self) -> TraceLimits {
        self.limits
    }
    pub(crate) fn validate_admission(
        &self,
        constraints: &super::DeploymentConstraints,
        transaction: &crate::submission_operation::DeploymentTransactionIdentity,
        transaction_hash: &str,
        request_digest: &str,
        preflight_witness_digest: Option<&Digest>,
    ) -> RuntimeResult<()> {
        self.validate()?;
        if crate::write_preflight::hex(&self.transaction_hash) != transaction_hash
            || self.request_digest.as_str() != request_digest
            || preflight_witness_digest != Some(&self.preflight_witness_digest)
            || constraints.profile_digest != self.publication_digest
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let bound =
            BoundDeployment::for_observation(constraints, self.transaction_hash, transaction)?;
        if self.preflight.binding_digest != bound.digest()? {
            return Err(RuntimeError::InvalidAuthorization);
        }
        self.historical_selection().validate_binding(&bound)
    }
    pub(crate) fn compare_mined(
        &self,
        binding: &BoundDeployment,
        creation: &CreationInspection,
        call_trace: &[u8],
        opcode_trace: &[u8],
        block_hash: &Digest,
        block_number: u64,
    ) -> RuntimeResult<ConstructorCiglComparisonV1> {
        self.validate()?;
        if binding.transaction_hash != self.transaction_hash
            || binding.digest()? != self.preflight.binding_digest
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let mined = ConstructorCiglInspectionV1::inspect(
            &self.historical_selection(),
            binding,
            creation,
            call_trace,
            opcode_trace,
        )?;
        let comparison = ConstructorCiglComparisonV1 {
            schema_version: "PC-CONSTRUCTOR-CIGL-COMPARISON-1".into(),
            expectation_digest: self.digest()?,
            transaction_hash: self.transaction_hash,
            block_hash: block_hash.clone(),
            block_number: block_number.to_string(),
            expected_path_digest: self.preflight.interaction_path_digest.clone(),
            mined,
        };
        comparison.validate(self)?;
        Ok(comparison)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConstructorCiglComparisonV1 {
    schema_version: String,
    expectation_digest: Digest,
    transaction_hash: [u8; 32],
    block_hash: Digest,
    block_number: String,
    expected_path_digest: Digest,
    mined: ConstructorCiglInspectionV1,
}
impl ConstructorCiglComparisonV1 {
    pub fn matched(&self) -> bool {
        self.expected_path_digest == self.mined.interaction_path_digest
    }
    pub fn validate(&self, expected: &ConstructorCiglExpectationV1) -> RuntimeResult<()> {
        expected.validate()?;
        self.mined.validate()?;
        if self.schema_version != "PC-CONSTRUCTOR-CIGL-COMPARISON-1"
            || self.expectation_digest != expected.digest()?
            || self.transaction_hash != expected.transaction_hash
            || self.block_hash == Digest::of([])
            || !self
                .block_number
                .parse::<u64>()
                .is_ok_and(|number| number.to_string() == self.block_number)
            || self.expected_path_digest != expected.preflight.interaction_path_digest
            || self.mined.binding_digest != expected.preflight.binding_digest
            || self.mined.runtime_code_hash != expected.preflight.runtime_code_hash
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        self.mined
            .validate_selection(&expected.historical_selection())
    }
    pub fn block_matches(&self, hash: &Digest, number: u64) -> bool {
        &self.block_hash == hash && self.block_number == number.to_string()
    }
    pub fn digest(&self) -> RuntimeResult<Digest> {
        canonical_bytes(&("openpc:constructor-cigl-comparison:v1", self)).map(Digest::of)
    }
}

/// Purpose-separated projection member. Missing historical data is represented
/// by absence of this V2 member, never inferred as a successful constructor.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConstructorCiglResultV1 {
    schema_version: String,
    expectation: ConstructorCiglExpectationV1,
    comparison: Option<ConstructorCiglComparisonV1>,
    outcome: String,
}
impl ConstructorCiglResultV1 {
    pub fn capture(
        expectation: &ConstructorCiglExpectationV1,
        comparison: Option<&ConstructorCiglComparisonV1>,
    ) -> RuntimeResult<Self> {
        let result = Self {
            schema_version: "PC-CONSTRUCTOR-CIGL-RESULT-1".into(),
            expectation: expectation.clone(),
            comparison: comparison.cloned(),
            outcome: match comparison {
                Some(value) if value.matched() => "MATCHED",
                Some(_) => "DIVERGED",
                None => "PREFLIGHT_ONLY",
            }
            .into(),
        };
        result.validate()?;
        Ok(result)
    }
    pub fn validate(&self) -> RuntimeResult<()> {
        self.expectation.validate()?;
        if self.schema_version != "PC-CONSTRUCTOR-CIGL-RESULT-1" {
            return Err(RuntimeError::InvalidInput);
        }
        let outcome = match &self.comparison {
            Some(value) => {
                value.validate(&self.expectation)?;
                if value.matched() {
                    "MATCHED"
                } else {
                    "DIVERGED"
                }
            }
            None => "PREFLIGHT_ONLY",
        };
        if self.outcome != outcome {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(())
    }
    pub fn matched(&self) -> bool {
        self.comparison
            .as_ref()
            .is_some_and(|comparison| comparison.matched())
    }
    pub fn diverged(&self) -> bool {
        self.comparison
            .as_ref()
            .is_some_and(|comparison| !comparison.matched())
    }
    pub fn verify_publication(&self, publication: &AdmittedDeploymentPolicy) -> RuntimeResult<()> {
        self.validate()?;
        if self.expectation.publication_source_digest
            != Digest::of(canonical_bytes(&(
                "openpc:constructor-publication-source:v1",
                publication,
            ))?)
            || self.expectation.publication_digest
                != Digest::parse(definition_digest(&publication.definition_digest)?)?
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(())
    }
    pub fn transaction_matches(&self, hash: &str) -> bool {
        crate::write_preflight::hex(&self.expectation.transaction_hash) == hash
    }
    pub fn block_matches(&self, hash: &Digest, number: u64) -> bool {
        self.comparison
            .as_ref()
            .is_some_and(|comparison| comparison.block_matches(hash, number))
    }
}
