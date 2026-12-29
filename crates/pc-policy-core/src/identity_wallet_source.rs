//! Closed public wallet-binding projection from the Identity owner. Parsing
//! establishes structure only; consumers authenticate and fence the source.
use crate::identity_source as source;
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde_json::Value;

pub struct RuntimeWalletBinding {
    id: String,
    participant: String,
    privacy: String,
    principal: String,
    chain: u64,
    address: [u8; 20],
    active: bool,
    epoch: u64,
    revision: u64,
}
impl RuntimeWalletBinding {
    pub fn parse(value: &Value) -> RuntimeResult<Self> {
        let record = source::object(value)?;
        source::keys(
            record,
            &[
                "wallet_binding_id",
                "participant_id",
                "privacy_domain_id",
                "subject_id",
                "chain_id",
                "wallet_address",
                "state",
                "binding_epoch",
                "row_version",
            ],
        )?;
        for field in [
            "wallet_binding_id",
            "participant_id",
            "privacy_domain_id",
            "subject_id",
        ] {
            if !crate::semantics::uuid_v7(source::string(record, field)?) {
                return Err(RuntimeError::InvalidInput);
            }
        }
        let chain = source::unsigned(record, "chain_id")?;
        let epoch = source::unsigned(record, "binding_epoch")?;
        let revision = source::unsigned(record, "row_version")?;
        let text = source::string(record, "wallet_address")?
            .strip_prefix("0x")
            .filter(|text| {
                text.len() == 40
                    && text
                        .bytes()
                        .all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value))
            })
            .ok_or(RuntimeError::InvalidInput)?;
        if chain == 0 || epoch == 0 || revision == 0 {
            return Err(RuntimeError::InvalidInput);
        }
        let mut address = [0u8; 20];
        for (index, byte) in address.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
                .map_err(|_| RuntimeError::InvalidInput)?;
        }
        let active = match source::string(record, "state")? {
            "ACTIVE" => true,
            "REVOKED" => false,
            _ => return Err(RuntimeError::InvalidInput),
        };
        Ok(Self {
            id: source::string(record, "wallet_binding_id")?.into(),
            participant: source::string(record, "participant_id")?.into(),
            privacy: source::string(record, "privacy_domain_id")?.into(),
            principal: source::string(record, "subject_id")?.into(),
            chain,
            address,
            active,
            epoch,
            revision,
        })
    }
    pub fn current_for(
        &self,
        participant: &str,
        privacy: &str,
        principal: &str,
        chain: u64,
    ) -> bool {
        self.active
            && self.participant == participant
            && self.privacy == privacy
            && self.principal == principal
            && self.chain == chain
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn address(&self) -> &[u8; 20] {
        &self.address
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
}
