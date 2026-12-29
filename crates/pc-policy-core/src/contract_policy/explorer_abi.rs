//! Closed ABI projection for definitions already authorized for Explorer.
use super::{
    AbiEvent, AbiParameter, CompileResult, abi_node, canonical_type, dimensions, event_fields,
    select_function,
};
use pc_runtime_types::RequestClass;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAXIMUM_TUPLE_LEVELS: usize = 8;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ExplorerMutability {
    Pure,
    View,
    Payable,
    Nonpayable,
}

impl ExplorerMutability {
    fn request_class(self) -> RequestClass {
        match self {
            Self::Pure | Self::View => RequestClass::Read,
            Self::Payable | Self::Nonpayable => RequestClass::Write,
        }
    }
}

#[derive(Serialize)]
pub struct PublicAbiParameter {
    name: String,
    #[serde(rename = "type")]
    parameter_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    components: Option<Vec<PublicAbiParameter>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    indexed: Option<bool>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum PublicAbiItem {
    Function {
        name: String,
        #[serde(rename = "stateMutability")]
        state_mutability: ExplorerMutability,
        inputs: Vec<PublicAbiParameter>,
        outputs: Vec<PublicAbiParameter>,
    },
    Event {
        name: String,
        anonymous: bool,
        inputs: Vec<PublicAbiParameter>,
    },
}

fn public_parameter(
    parameter: &AbiParameter,
    nested_tuples: usize,
    event_input: bool,
) -> CompileResult<PublicAbiParameter> {
    let (base, _) = dimensions(&parameter.parameter_type)?;
    let components = if base == "tuple" {
        if nested_tuples >= MAXIMUM_TUPLE_LEVELS {
            return Err("Explorer ABI tuple depth exceeded".into());
        }
        Some(
            parameter
                .components
                .as_deref()
                .ok_or("Explorer ABI tuple has no components")?
                .iter()
                .map(|part| public_parameter(part, nested_tuples + 1, false))
                .collect::<CompileResult<Vec<_>>>()?,
        )
    } else {
        if parameter.components.is_some() {
            return Err("Explorer ABI non-tuple parameter has components".into());
        }
        None
    };
    crate::invocation::validate_abi_type(&abi_node(parameter)?.abi, 0)
        .map_err(|_| "Explorer ABI parameter type rejected")?;
    Ok(PublicAbiParameter {
        name: parameter.name.clone().unwrap_or_default(),
        parameter_type: parameter.parameter_type.clone(),
        components,
        indexed: event_input.then(|| parameter._indexed.unwrap_or(false)),
    })
}

pub fn explorer_abi_function(
    approved_abi: &Value,
    authorized_signature: &str,
    authorized_class: RequestClass,
) -> CompileResult<PublicAbiItem> {
    let method = select_function(approved_abi, authorized_signature)?;
    let mutability: ExplorerMutability = serde_json::from_value(Value::String(
        method
            .state_mutability
            .ok_or("Explorer ABI method mutability unavailable")?,
    ))
    .map_err(|_| "Explorer ABI method mutability rejected")?;
    if mutability.request_class() != authorized_class {
        return Err("Explorer ABI method does not match its authorized operation".into());
    }
    let parameters = |values: &[AbiParameter]| {
        values
            .iter()
            .map(|parameter| public_parameter(parameter, 0, false))
            .collect::<CompileResult<Vec<_>>>()
    };
    Ok(PublicAbiItem::Function {
        name: method.name,
        state_mutability: mutability,
        inputs: parameters(&method.inputs)?,
        outputs: parameters(&method.outputs)?,
    })
}

pub fn explorer_abi_event(
    approved_abi: &Value,
    authorized_historical_signature: &str,
) -> CompileResult<PublicAbiItem> {
    event_fields(approved_abi, authorized_historical_signature)?;
    for item in approved_abi
        .as_array()
        .ok_or("Explorer ABI not available")?
    {
        let Ok(event) = serde_json::from_value::<AbiEvent>(item.clone()) else {
            continue;
        };
        if event.item_type != "event" {
            continue;
        }
        let canonical = event
            .inputs
            .iter()
            .map(canonical_type)
            .collect::<CompileResult<Vec<_>>>()?;
        if format!("{}({})", event.name, canonical.join(",")) != authorized_historical_signature {
            continue;
        }
        return Ok(PublicAbiItem::Event {
            name: event.name,
            anonymous: event._anonymous,
            inputs: event
                .inputs
                .iter()
                .map(|input| public_parameter(input, 0, true))
                .collect::<CompileResult<Vec<_>>>()?,
        });
    }
    Err("Explorer ABI event definition unavailable".into())
}
