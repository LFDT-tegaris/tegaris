//! Anonymous EVM call semantics, separate from authenticated workload identity.
//! Raw calldata remains ephemeral. These bindings grant neither observation nor
//! provider dispatch; the route owner retains current authority independently.
use super::TraceRoot;
use crate::{
    route_witness::{ChainAnchor, VerifiedChainAnchor},
    write_preflight::{data, hex, quantity_u64, rpc_hash},
};
use pc_runtime_types::{Digest, RequestClass, RuntimeError, RuntimeRequest, RuntimeResult};
use serde_json::{Value, json};

#[derive(Clone, Eq, PartialEq)]
enum ReadBlockSelector {
    Number(u64),
    Hash(Digest),
}
impl ReadBlockSelector {
    fn parse(value: &Value) -> RuntimeResult<Self> {
        if value.is_string() {
            return quantity_u64(value)
                .map(Self::Number)
                .map_err(|_| RuntimeError::InvalidInput);
        }
        let object = value.as_object().ok_or(RuntimeError::InvalidInput)?;
        if object.len() != 2 || object.get("requireCanonical") != Some(&Value::Bool(true)) {
            return Err(RuntimeError::InvalidInput);
        }
        let bytes = data(
            object.get("blockHash").ok_or(RuntimeError::InvalidInput)?,
            32,
        )?;
        if bytes.len() != 32 {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self::Hash(Digest::parse(&hex(&bytes)[2..])?))
    }
    fn intent_value(&self) -> Value {
        match self {
            Self::Number(number) => json!({"kind":"NUMBER", "value":number.to_string()}),
            Self::Hash(hash) => json!({"kind":"HASH", "value":rpc_hash(hash)}),
        }
    }
    fn require_anchor(&self, anchor: &ChainAnchor) -> RuntimeResult<()> {
        let matches = match self {
            Self::Number(number) => *number == anchor.block_number,
            Self::Hash(hash) => hash == &anchor.block_hash,
        };
        if matches {
            Ok(())
        } else {
            Err(RuntimeError::GenerationMismatch)
        }
    }
}

/// Decoder-owned intent. No Deserialize, Serialize or Debug implementation may
/// accidentally turn raw call inputs into durable analysis-job/audit fields.
#[derive(Clone)]
pub struct UnsignedCallIntentV1 {
    captured_request_digest: Digest,
    chain_id: u64,
    target: [u8; 20],
    calldata: Vec<u8>,
    selector: ReadBlockSelector,
}
impl UnsignedCallIntentV1 {
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Select only the captured public block. Canonicality is established by
    /// independently reading its number mapping on the same pinned connection.
    pub(super) fn block_lookup(&self) -> (&'static str, Value) {
        match &self.selector {
            ReadBlockSelector::Number(number) => (
                "eth_getBlockByNumber",
                json!([format!("0x{number:x}"), false]),
            ),
            ReadBlockSelector::Hash(hash) => ("eth_getBlockByHash", json!([rpc_hash(hash), false])),
        }
    }

    pub(super) fn require_anchor(&self, anchor: &ChainAnchor) -> RuntimeResult<()> {
        if self.chain_id != anchor.chain_id {
            return Err(RuntimeError::GenerationMismatch);
        }
        self.selector.require_anchor(anchor)
    }

    pub(super) fn require_selected_block(&self, number: u64, hash: &Digest) -> RuntimeResult<()> {
        let matches = match &self.selector {
            ReadBlockSelector::Number(expected) => *expected == number,
            ReadBlockSelector::Hash(expected) => expected == hash,
        };
        if matches {
            Ok(())
        } else {
            Err(RuntimeError::GenerationMismatch)
        }
    }

    pub fn capture(request: &RuntimeRequest, params: &Value) -> RuntimeResult<Self> {
        if request.method != "eth_call"
            || request.class != RequestClass::Read
            || request.deployment.is_some()
            || request.visibility.is_some()
            || request.computed_digest()? != request.request_digest
            || Digest::of(
                crate::rfc8785_canonical_bytes(params).map_err(|_| RuntimeError::InvalidInput)?,
            ) != request.params_digest
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let invocation = request.invocation.as_ref().ok_or(RuntimeError::Denied)?;
        let chain_id = invocation
            .chain_id
            .parse::<u64>()
            .map_err(|_| RuntimeError::InvalidInput)?;
        let params = params
            .as_array()
            .filter(|params| params.len() == 2)
            .ok_or(RuntimeError::InvalidInput)?;
        let call = params[0].as_object().ok_or(RuntimeError::InvalidInput)?;
        if call.len() != 2 || chain_id == 0 || chain_id.to_string() != invocation.chain_id {
            return Err(RuntimeError::InvalidInput);
        }
        // Match the public decoder's hexadecimal normalization, including
        // mixed-case addresses, before producing one normalized provider call.
        let read_data = |name: &str, maximum| {
            let text = call
                .get(name)
                .and_then(Value::as_str)
                .ok_or(RuntimeError::InvalidInput)?;
            data(&Value::String(text.to_ascii_lowercase()), maximum)
        };
        let target: [u8; 20] = read_data("to", 20)?
            .try_into()
            .map_err(|_| RuntimeError::InvalidInput)?;
        let calldata = read_data("data", 262_144)?;
        if target
            != invocation
                .proxy_address
                .unwrap_or(invocation.contract_address)
            || calldata != invocation.calldata
            || !invocation.nested_calls.is_empty()
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(Self {
            captured_request_digest: request.request_digest.clone(),
            chain_id,
            target,
            calldata,
            selector: ReadBlockSelector::parse(&params[1])?,
        })
    }
    /// The cross-language V1 intent is RFC8785 over this closed object. Chain,
    /// block number and gas quantities use strings, retaining integer precision.
    pub fn digest(&self) -> RuntimeResult<Digest> {
        crate::rfc8785_canonical_bytes(&json!({
            "domain":"openpc:eth-call-intent:v1",
            "executionContextVersion":"1.0",
            "chainId":self.chain_id.to_string(),
            "to":hex(&self.target),
            "data":hex(&self.calldata),
            "block":self.selector.intent_value(),
        }))
        .map(Digest::of)
        .map_err(|_| RuntimeError::InvalidInput)
    }
}

/// Exactly one normalized call object is shared by both tracers and eth_call.
/// Only a verified anchor enters the public constructor. Header provenance and
/// the certified block's gas limit are checked by the actual read observer.
pub struct UnsignedCallContextV1 {
    intent: UnsignedCallIntentV1,
    request_digest: Digest,
    anchor_digest: Digest,
    block_hash: Digest,
    gas_limit: u64,
}
impl UnsignedCallContextV1 {
    pub(super) fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    pub fn capture(
        intent: UnsignedCallIntentV1,
        request: &RuntimeRequest,
        anchor: &VerifiedChainAnchor,
        certified_block_gas_limit: u64,
    ) -> RuntimeResult<Self> {
        if request.computed_digest()? != request.request_digest {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Self::bind(
            intent,
            &request.request_digest,
            anchor.anchor(),
            certified_block_gas_limit,
        )
    }
    fn bind(
        intent: UnsignedCallIntentV1,
        request_digest: &Digest,
        anchor: &ChainAnchor,
        gas_limit: u64,
    ) -> RuntimeResult<Self> {
        intent.selector.require_anchor(anchor)?;
        if intent.chain_id != anchor.chain_id
            || gas_limit == 0
            || &intent.captured_request_digest != request_digest
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(Self {
            intent,
            request_digest: request_digest.clone(),
            anchor_digest: anchor.semantic_digest()?,
            block_hash: anchor.block_hash.clone(),
            gas_limit,
        })
    }
    pub fn call(&self) -> Value {
        json!({"from":hex(&[0;20]), "to":hex(&self.intent.target),
            "data":hex(&self.intent.calldata), "value":"0x0", "gasPrice":"0x0",
            "gas":format!("0x{:x}",self.gas_limit)})
    }
    pub fn params(&self) -> Value {
        json!([self.call(), {"blockHash":rpc_hash(&self.block_hash), "requireCanonical":true}])
    }
    pub fn trace_root(&self) -> TraceRoot<'_> {
        TraceRoot {
            sender: [0; 20],
            destination: Some(self.intent.target),
            creation_address: None,
            input: &self.intent.calldata,
            value: [0; 32],
            gas_limit: self.gas_limit,
        }
    }
    pub fn intent_digest(&self) -> RuntimeResult<Digest> {
        self.intent.digest()
    }
    pub fn digest(&self) -> RuntimeResult<Digest> {
        crate::rfc8785_canonical_bytes(&json!({
            "domain":"openpc:eth-call-context:v1", "intentDigest":self.intent.digest()?,
            "requestDigest":self.request_digest, "anchorDigest":self.anchor_digest,
            "params":self.params(),
        }))
        .map(Digest::of)
        .map_err(|_| RuntimeError::InvalidInput)
    }
    pub fn validate(
        &self,
        request: &RuntimeRequest,
        anchor: &VerifiedChainAnchor,
        now_ns: u64,
    ) -> RuntimeResult<()> {
        anchor.revalidate_time(now_ns)?;
        if request.method != "eth_call"
            || request.class != RequestClass::Read
            || request.computed_digest()? != self.request_digest
            || request.request_digest != self.request_digest
            || anchor.anchor().semantic_digest()? != self.anchor_digest
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        self.intent.selector.require_anchor(anchor.anchor())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn captured_request(params: &Value) -> RuntimeRequest {
        let mut request = RuntimeRequest {
            visibility: None,
            deployment: None,
            request_id: "read-1".into(),
            method: "eth_call".into(),
            params_digest: Digest::of(crate::rfc8785_canonical_bytes(params).unwrap()),
            transport: pc_runtime_types::Transport::Http,
            batch_index: 0,
            request_digest: Digest::of([]),
            class: RequestClass::Read,
            received_at_ms: 100,
            deadline_at_ms: 1_000,
            response_budget_bytes: 1024,
            invocation: Some(pc_runtime_types::ContractInvocation {
                chain_id: "92870".into(),
                network_id: "watr".into(),
                genesis_digest: Digest::of(b"genesis"),
                contract_address: [0x11; 20],
                proxy_address: None,
                implementation_address: None,
                code_digest: Digest::of(b"code"),
                implementation_code_digest: None,
                abi_digest: Digest::of(b"abi"),
                calldata: vec![0x3f, 0xa4, 0xf2, 0x45],
                nested_calls: vec![],
            }),
        };
        request.request_digest = request.computed_digest().unwrap();
        request
    }

    #[test]
    fn unsigned_capture_rejects_detached_params_targets_and_caller_supplied_nested_frames() {
        let params =
            json!([{"to":"0x1111111111111111111111111111111111111111","data":"0x3FA4F245"},"0x10"]);
        let request = captured_request(&params);
        assert_eq!(
            UnsignedCallIntentV1::capture(&request, &params)
                .unwrap()
                .digest()
                .unwrap(),
            intent().digest().unwrap()
        );
        let mut swapped = params.clone();
        swapped[0]["data"] = json!("0x00000000");
        assert!(UnsignedCallIntentV1::capture(&request, &swapped).is_err());
        let mut target = request.clone();
        target.invocation.as_mut().unwrap().contract_address = [0x22; 20];
        target.request_digest = target.computed_digest().unwrap();
        assert!(UnsignedCallIntentV1::capture(&target, &params).is_err());
        let mut nested = request.clone();
        let supplied = nested.invocation.clone().unwrap();
        nested
            .invocation
            .as_mut()
            .unwrap()
            .nested_calls
            .push(supplied);
        nested.request_digest = nested.computed_digest().unwrap();
        assert!(UnsignedCallIntentV1::capture(&nested, &params).is_err());
        let mut proxy = request;
        proxy.invocation.as_mut().unwrap().contract_address = [0x22; 20];
        proxy.invocation.as_mut().unwrap().proxy_address = Some([0x11; 20]);
        proxy.request_digest = proxy.computed_digest().unwrap();
        assert!(UnsignedCallIntentV1::capture(&proxy, &params).is_ok());
    }
    fn intent() -> UnsignedCallIntentV1 {
        UnsignedCallIntentV1 {
            captured_request_digest: Digest::of(b"request"),
            chain_id: 92870,
            target: [0x11; 20],
            calldata: vec![0x3f, 0xa4, 0xf2, 0x45],
            selector: ReadBlockSelector::Number(16),
        }
    }
    fn anchor() -> ChainAnchor {
        ChainAnchor {
            chain_environment_id: "watr".into(),
            chain_id: 92870,
            block_number: 16,
            block_hash: Digest::of(b"block16"),
            state_root: Digest::of(b"state16"),
            canonical_generation: 1,
            observed_at_ns: 100,
        }
    }
    // Cross-language hashing vector only; this is not acquired anchor authority.
    #[test]
    fn unsigned_context_cross_language_request_and_provider_body_vector() {
        let context = UnsignedCallContextV1 {
            intent: intent(),
            request_digest: Digest::of(b"request"),
            anchor_digest: Digest::of(b"anchor-context-vector"),
            block_hash: Digest::of(b"block16"),
            gas_limit: 30_000_001,
        };
        assert_eq!(
            context.digest().unwrap().as_str(),
            "fc9e11bf402077aa8dccb460610766bef585a57e0fe9157ee177412c5c48e3c8"
        );
        let provider = crate::rfc8785_canonical_bytes(&json!({"jsonrpc":"2.0","id":"read-context-vector","method":"eth_call","params":context.params()})).unwrap();
        assert_eq!(
            Digest::of(provider).as_str(),
            "fbc70a6f333498d253d6a9e41bdf5ea25b9dd3695a742654a9aac9124999e406"
        );
    }

    #[test]
    fn unsigned_context_preserves_anonymous_call_and_exact_selected_anchor() {
        let anchor = anchor();
        let context =
            UnsignedCallContextV1::bind(intent(), &Digest::of(b"request"), &anchor, 30_000_001)
                .unwrap();
        assert_eq!(
            context.params(),
            json!([{"from":"0x0000000000000000000000000000000000000000",
            "to":"0x1111111111111111111111111111111111111111", "data":"0x3fa4f245",
            "value":"0x0", "gasPrice":"0x0", "gas":"0x1c9c381"},
            {"blockHash":rpc_hash(&anchor.block_hash),"requireCanonical":true}])
        );
        assert_eq!(context.trace_root().sender, [0; 20]);
        assert_eq!(context.trace_root().input, [0x3f, 0xa4, 0xf2, 0x45]);
        assert!(
            UnsignedCallContextV1::bind(intent(), &Digest::of(b"request"), &anchor, 0).is_err()
        );
        assert!(
            UnsignedCallContextV1::bind(intent(), &Digest::of(b"substituted request"), &anchor, 1)
                .is_err()
        );
        let mut wrong = anchor.clone();
        wrong.block_number += 1;
        assert!(UnsignedCallContextV1::bind(intent(), &Digest::of(b"request"), &wrong, 1).is_err());
        wrong = anchor.clone();
        wrong.chain_id += 1;
        assert!(UnsignedCallContextV1::bind(intent(), &Digest::of(b"request"), &wrong, 1).is_err());
    }
    #[test]
    fn unsigned_intent_domain_binds_chain_target_input_and_original_selector() {
        let original = intent().digest().unwrap();
        for change in 0..4 {
            let mut changed = intent();
            match change {
                0 => changed.chain_id += 1,
                1 => changed.target[0] ^= 1,
                2 => changed.calldata[0] ^= 1,
                _ => changed.selector = ReadBlockSelector::Number(17),
            }
            assert_ne!(original, changed.digest().unwrap());
        }
        let mut hash = intent();
        hash.selector = ReadBlockSelector::Hash(anchor().block_hash);
        assert_ne!(original, hash.digest().unwrap());
        assert!(UnsignedCallContextV1::bind(hash, &Digest::of(b"request"), &anchor(), 1).is_ok());
    }

    #[test]
    fn unsigned_intent_matches_independent_javascript_canonical_vectors_and_large_integers() {
        // Generated independently with Node SHA256 over sorted ASCII-key JSON.
        // Every quantity is a string, so no JS safe-integer rounding is involved.
        assert_eq!(
            intent().digest().unwrap().as_str(),
            "dac80576d6bb6436f33c9589b30bb6dfd37820111dab76d9997aef181ebd4be2"
        );
        let mut by_hash = intent();
        by_hash.selector = ReadBlockSelector::Hash(Digest::parse("aa".repeat(32)).unwrap());
        assert_eq!(
            by_hash.digest().unwrap().as_str(),
            "7405b85c7f7ee4cfce5b551a2f6ee8531a5976815de7e9e6d1dcc21f01d4e563"
        );
        let mut large = intent();
        large.chain_id = 9_007_199_254_740_993;
        large.selector = ReadBlockSelector::Number(9_007_199_254_740_993);
        assert_eq!(
            large.digest().unwrap().as_str(),
            "b6f4d630ef131681162307d10497156248b76da48c8b351ff8134702588e1542"
        );
    }
    #[test]
    fn unsigned_selector_rejects_ambient_state_overrides_and_noncanonical_quantities() {
        for value in [
            json!("latest"),
            json!("pending"),
            json!("0x01"),
            json!("0x10000000000000000"),
            json!({"blockHash":rpc_hash(&Digest::of(b"x")),"requireCanonical":false}),
            json!({"blockHash":rpc_hash(&Digest::of(b"x")),"requireCanonical":true,"stateOverride":{}}),
        ] {
            assert!(ReadBlockSelector::parse(&value).is_err());
        }
        assert!(ReadBlockSelector::parse(&json!("0x10")).is_ok());
    }
}
