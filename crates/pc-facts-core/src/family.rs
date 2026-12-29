//! Separate registered PTV semantics preserve the existing Fact schema tuples.
use crate::{FactSubject, SchemaIdentity};
use std::sync::LazyLock;

pub use pc_runtime_types::ptv_fact_schema::{
    PTV_CANDIDATE_SCHEMA_ID, PTV_FACT_SCHEMA_ID, PTV_SCHEMA_VERSION, PTV_SHARD_SCHEMA_ID,
    PTV_TRANSACTION_INDEX_PURPOSE, PTV_TRANSACTION_INDEX_SCHEMA_ID,
};
pub static PTV_SCHEMA_DIGEST_V2: LazyLock<[u8; 32]> = LazyLock::new(|| {
    crate::sha256(include_bytes!(
        "../../../schemas/canonical/ptv-facts-v2.json"
    ))
});
pub const PTV_SCHEMA_IDENTITIES: [SchemaIdentity; 4] = [
    SchemaIdentity::new(
        "PtvAdmissionCandidateV2",
        PTV_CANDIDATE_SCHEMA_ID,
        "openpc:ptv-admission-candidate:v2",
    ),
    SchemaIdentity::new("PtvFactV2", PTV_FACT_SCHEMA_ID, "openpc:ptv-fact:v2"),
    SchemaIdentity::new("PtvShardV2", PTV_SHARD_SCHEMA_ID, "openpc:ptv-shard:v2"),
    SchemaIdentity::new(
        "PtvTransactionIndexV2",
        PTV_TRANSACTION_INDEX_SCHEMA_ID,
        PTV_TRANSACTION_INDEX_PURPOSE,
    ),
];
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FactFamily {
    Common,
    Relationship,
    Ptv,
}
impl FactFamily {
    pub fn of(subject: &FactSubject) -> Self {
        match subject {
            FactSubject::Relationship { .. } => Self::Relationship,
            FactSubject::TransactionVisibility { .. } => Self::Ptv,
            FactSubject::ContractStateCall { .. } | FactSubject::ExternalDecision { .. } => {
                Self::Common
            }
        }
    }
    pub const fn candidate_schema(self) -> u32 {
        match self {
            Self::Common => crate::FACT_ADMISSION_CANDIDATE_SCHEMA_ID,
            Self::Relationship => crate::RELATIONSHIP_CANDIDATE_SCHEMA_ID,
            Self::Ptv => PTV_CANDIDATE_SCHEMA_ID,
        }
    }
    pub const fn record_schema(self) -> u32 {
        match self {
            Self::Common => crate::FACT_RECORD_SCHEMA_ID,
            Self::Relationship => crate::RELATIONSHIP_FACT_SCHEMA_ID,
            Self::Ptv => PTV_FACT_SCHEMA_ID,
        }
    }
    pub const fn shard_schema(self) -> u32 {
        match self {
            Self::Common => crate::FACT_SHARD_MANIFEST_SCHEMA_ID,
            Self::Relationship => crate::RELATIONSHIP_SHARD_SCHEMA_ID,
            Self::Ptv => PTV_SHARD_SCHEMA_ID,
        }
    }
    pub const fn schema_version(self) -> &'static str {
        match self {
            Self::Ptv => PTV_SCHEMA_VERSION,
            Self::Common | Self::Relationship => crate::FACT_SCHEMA_VERSION_V1,
        }
    }
    pub fn schema_digest(self) -> &'static [u8; 32] {
        match self {
            Self::Common => &crate::FACT_BRIDGE_SCHEMA_DIGEST_V1,
            Self::Relationship => &crate::RELATIONSHIP_SCHEMA_DIGEST_V1,
            Self::Ptv => &PTV_SCHEMA_DIGEST_V2,
        }
    }
    pub const fn from_candidate(schema: u32) -> Option<Self> {
        match schema {
            crate::FACT_ADMISSION_CANDIDATE_SCHEMA_ID => Some(Self::Common),
            crate::RELATIONSHIP_CANDIDATE_SCHEMA_ID => Some(Self::Relationship),
            PTV_CANDIDATE_SCHEMA_ID => Some(Self::Ptv),
            _ => None,
        }
    }
    pub const fn from_record(schema: u32) -> Option<Self> {
        match schema {
            crate::FACT_RECORD_SCHEMA_ID => Some(Self::Common),
            crate::RELATIONSHIP_FACT_SCHEMA_ID => Some(Self::Relationship),
            PTV_FACT_SCHEMA_ID => Some(Self::Ptv),
            _ => None,
        }
    }
}
