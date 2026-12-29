//! Exact deny-only allocation resource identities. Source owners derive these
//! from current approved allocations; runtime derives them from admitted code
//! bindings. A request cannot supply or omit its applicable allocation scope.
use crate::{Digest, RuntimeError, RuntimeResult, canonical_bytes};

pub const SCOPE_PREFIX: &str = "urn:openpc:allocation:";

/// The allocation owner can retire an installed legacy method alias without
/// revoking the adopted binding, its same-signature method, or receipt history.
pub fn method_binding_key(
    participant: &str,
    privacy: &str,
    binding: &str,
) -> RuntimeResult<String> {
    for id in [participant, privacy, binding] {
        if !uuid::Uuid::parse_str(id).is_ok_and(|u| u.to_string() == id) {
            return Err(RuntimeError::InvalidInput);
        }
    }
    let digest = Digest::of(canonical_bytes(&[
        "openpc.allocation-method-binding.v1",
        participant,
        privacy,
        binding,
    ])?);
    Ok(format!("{SCOPE_PREFIX}method-binding:{}", digest.as_str()))
}

pub struct AllocationBinding<'a> {
    pub participant: &'a str,
    pub privacy: &'a str,
    pub chain: &'a str,
    pub network: &'a str,
    pub genesis: &'a str,
    pub address: &'a str,
    pub code: &'a str,
    pub abi: &'a str,
}
#[derive(Clone, Copy)]
pub enum AllocationResourceKind {
    Method,
    Event,
}
impl AllocationBinding<'_> {
    /// A governed projection belongs to one allocation even when another
    /// retained binding has identical deployed code, ABI and signatures.
    pub fn key_for_binding(
        &self,
        binding: &str,
        kind: AllocationResourceKind,
        signature: &str,
    ) -> RuntimeResult<String> {
        if !uuid::Uuid::parse_str(binding).is_ok_and(|u| u.to_string() == binding) {
            return Err(RuntimeError::InvalidInput);
        }
        let physical = self.key(kind, signature)?;
        let digest = Digest::of(canonical_bytes(&[
            "openpc.allocation-bound-resource.v1",
            binding,
            physical.as_str(),
        ])?);
        Ok(format!("{SCOPE_PREFIX}bound-resource:{}", digest.as_str()))
    }

    pub fn key(&self, kind: AllocationResourceKind, signature: &str) -> RuntimeResult<String> {
        if signature.is_empty()
            || signature.len() > 4096
            || self.network.len() > 256
            || self.address.len() != 42
            || !self.address.starts_with("0x")
            || !self.address[2..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(RuntimeError::InvalidInput);
        }
        for id in [self.participant, self.privacy] {
            if !uuid::Uuid::parse_str(id).is_ok_and(|u| u.to_string() == id) {
                return Err(RuntimeError::InvalidInput);
            }
        }
        let raw = |value: &str| Digest::parse(value.strip_prefix("sha256:").unwrap_or(value));
        let genesis = raw(self.genesis)?;
        let code = raw(self.code)?;
        let abi = raw(self.abi)?;
        let kind = match kind {
            AllocationResourceKind::Method => "method",
            AllocationResourceKind::Event => "event",
        };
        let digest = Digest::of(canonical_bytes(&[
            "openpc.allocation-resource.v1",
            self.participant,
            self.privacy,
            self.chain,
            self.network,
            genesis.as_str(),
            self.address.to_ascii_lowercase().as_str(),
            code.as_str(),
            abi.as_str(),
            kind,
            signature,
        ])?);
        Ok(format!("{SCOPE_PREFIX}{kind}:{}", digest.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scopes_bind_tenant_binding_kind_and_exact_signature() {
        let digest = "11".repeat(32);
        let mut b = AllocationBinding {
            participant: "018f0000-0000-7000-8000-000000000101",
            privacy: "018f0000-0000-7000-8000-000000000201",
            chain: "1",
            network: "test",
            genesis: &digest,
            address: "0x1111111111111111111111111111111111111111",
            code: &digest,
            abi: &digest,
        };
        let method = b
            .key(AllocationResourceKind::Method, "set(address)")
            .unwrap();
        assert_ne!(
            method,
            b.key(AllocationResourceKind::Method, "set(uint256)")
                .unwrap()
        );
        assert_ne!(
            method,
            b.key(AllocationResourceKind::Event, "set(address)")
                .unwrap()
        );
        b.privacy = "018f0000-0000-7000-8000-000000000202";
        assert_ne!(
            method,
            b.key(AllocationResourceKind::Method, "set(address)")
                .unwrap()
        );
        assert!(method.len() < 160);
    }

    #[test]
    fn identical_physical_resources_keep_independent_allocation_ceilings() {
        let digest = "11".repeat(32);
        let b = AllocationBinding {
            participant: "018f0000-0000-7000-8000-000000000101",
            privacy: "018f0000-0000-7000-8000-000000000201",
            chain: "1",
            network: "test",
            genesis: &digest,
            address: "0x1111111111111111111111111111111111111111",
            code: &digest,
            abi: &digest,
        };
        let first = "018f0000-0000-7000-8000-000000000301";
        let second = "01a12210-0cc4-7189-beeb-be25521378fc";
        for kind in [
            AllocationResourceKind::Method,
            AllocationResourceKind::Event,
        ] {
            let key = b.key_for_binding(first, kind, "value()").unwrap();
            assert_ne!(key, b.key_for_binding(second, kind, "value()").unwrap());
            assert_ne!(key, b.key_for_binding(first, kind, "doNothing()").unwrap());
            assert_ne!(key, b.key(kind, "value()").unwrap());
            assert!(b.key_for_binding("invalid", kind, "value()").is_err());
            assert!(key.len() < 160);
        }
        assert_ne!(
            b.key_for_binding(first, AllocationResourceKind::Method, "value()")
                .unwrap(),
            b.key_for_binding(first, AllocationResourceKind::Event, "value()")
                .unwrap()
        );
    }
}
