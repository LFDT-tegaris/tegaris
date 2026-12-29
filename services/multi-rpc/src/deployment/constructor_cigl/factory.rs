//! Closed factory variant. CreationGuard supplies independently checked exact
//! identities and opcode/frame concordance; this owner adds governed CIGL
//! budgets and excludes every interaction except the one admitted creation.
use super::*;

pub(super) fn inspect(
    selection: &RestrictedConstructorSelectionV1,
    binding: &BoundDeployment,
    creation: &CreationInspection,
    call_trace: &[u8],
    opcode_trace: &[u8],
) -> RuntimeResult<ConstructorCiglInspectionV1> {
    let limits = selection.limits;
    if limits.max_frames < 2 || limits.max_depth < 2 {
        return Err(RuntimeError::BudgetExhausted);
    }
    let call =
        crate::parse_strict_json(call_trace, 40).map_err(|_| RuntimeError::ResponseWithheld)?;
    let children = call["calls"]
        .as_array()
        .ok_or(RuntimeError::ResponseWithheld)?;
    let expected_child = match binding.mechanism {
        CreationMechanism::Create => "CREATE",
        CreationMechanism::Create2 => "CREATE2",
        _ => return Err(RuntimeError::Denied),
    };
    if call["type"] != "CALL"
        || children.len() != 1
        || children[0]["type"] != expected_child
        || children[0]
            .get("calls")
            .is_some_and(|calls| calls.as_array().is_none_or(|calls| !calls.is_empty()))
    {
        return Err(RuntimeError::Denied);
    }
    let trace =
        crate::parse_strict_json(opcode_trace, 8).map_err(|_| RuntimeError::ResponseWithheld)?;
    let steps = trace["structLogs"]
        .as_array()
        .ok_or(RuntimeError::ResponseWithheld)?;
    if steps.is_empty() || steps.len() > MAX_OPCODE_STEPS {
        return Err(RuntimeError::BudgetExhausted);
    }
    let mut creations = 0;
    let mut child_steps = 0;
    let mut previous_depth = 1;
    let mut previous_op = "";
    let mut child_completed = false;
    for step in steps {
        let depth = step["depth"]
            .as_u64()
            .ok_or(RuntimeError::ResponseWithheld)?;
        if !(1..=2).contains(&depth) {
            return Err(RuntimeError::Denied);
        }
        let op = step["op"].as_str().ok_or(RuntimeError::ResponseWithheld)?;
        if previous_depth == 2 && depth == 1 {
            if !matches!(previous_op, "RETURN" | "STOP") {
                return Err(RuntimeError::ResponseWithheld);
            }
            child_completed = true;
        }
        if depth == 2 {
            child_steps += 1;
        }
        previous_depth = depth;
        previous_op = op;
        match op {
            op @ ("CREATE" | "CREATE2") if depth == 1 && op == expected_child => creations += 1,
            "CALL" | "CALLCODE" | "DELEGATECALL" | "STATICCALL" | "CREATE" | "CREATE2"
            | "SELFDESTRUCT" | "SUICIDE" | "BALANCE" | "EXTCODESIZE" | "EXTCODEHASH"
            | "EXTCODECOPY" => return Err(RuntimeError::Denied),
            _ => {}
        }
    }
    if creations != 1 || child_steps == 0 || !child_completed {
        return Err(RuntimeError::Denied);
    }
    let interaction_path_digest = Digest::of(canonical_bytes(&(
        selection.grammar,
        binding.mechanism,
        binding.sender,
        binding.creator,
        binding.factory_code_hash,
        binding.calldata_hash,
        binding.salt,
        creation.address(),
        binding.init_code_hash,
        binding.runtime_code_hash,
        binding.transaction_value,
    ))?);
    Ok(ConstructorCiglInspectionV1 {
        schema_version: "PC-CONSTRUCTOR-CIGL-INSPECTION-2".into(),
        factory_mechanism: Some(binding.mechanism),
        selection_digest: selection.digest()?,
        profile_digest: selection.profile_digest.clone(),
        settings_digest: selection.settings_digest.clone(),
        binding_digest: binding.digest()?,
        interaction_path_digest,
        root_execution_complete: true,
        root_frame_count: 1,
        root_creation_attempts: 0,
        child_creation_attempts: 1,
        forbidden_interaction_attempts: 0,
        opcode_steps: u32::try_from(steps.len()).map_err(|_| RuntimeError::BudgetExhausted)?,
        call_trace_digest: Digest::of(call_trace),
        opcode_trace_digest: Digest::of(opcode_trace),
        runtime_code_hash: binding.runtime_code_hash,
    })
}
