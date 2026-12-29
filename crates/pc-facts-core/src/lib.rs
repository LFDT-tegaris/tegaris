#![forbid(unsafe_code)]

//! Fact identities, admission validation and lifecycle rules.
//! The Fact service handles persistence, signing and publication.

mod admission;
mod catalog;
mod family;
pub use family::{
    FactFamily, PTV_CANDIDATE_SCHEMA_ID, PTV_FACT_SCHEMA_ID, PTV_SCHEMA_DIGEST_V2,
    PTV_SCHEMA_IDENTITIES, PTV_SHARD_SCHEMA_ID, PTV_TRANSACTION_INDEX_PURPOSE,
    PTV_TRANSACTION_INDEX_SCHEMA_ID,
};
mod identity;
pub mod ptv_index;
mod record;
mod state;

pub use admission::{
    AdmissionError, FactAdmissionCandidate, TrustedAdmissionContext, ValidatedAdmission,
    canonical_fact_digest, encode_pc_cbor, sha256, validate_admission, validate_pc_cbor,
};
pub use catalog::{
    FACT_ADMISSION_CANDIDATE_SCHEMA_ID, FACT_ADMISSION_GATES, FACT_BRIDGE_OPERATIONS,
    FACT_BRIDGE_SCHEMA_DIGEST_V1, FACT_RECORD_SCHEMA_ID, FACT_SCHEMA_IDENTITIES,
    FACT_SCHEMA_VERSION_V1, FACT_SHARD_MANIFEST_SCHEMA_ID, RELATIONSHIP_CANDIDATE_SCHEMA_ID,
    RELATIONSHIP_FACT_SCHEMA_ID, RELATIONSHIP_SCHEMA_DIGEST_V1, RELATIONSHIP_SCHEMA_IDENTITIES,
    RELATIONSHIP_SHARD_SCHEMA_ID, SchemaIdentity, fact_schema_identity, record_schema,
    record_schema_digest, validate_schema_identities,
};
pub use identity::{CanonicalFactIdentity, FactChainAnchor, FactObject, FactSubject, FactType};
pub use record::{FactCompletenessScope, FactGapState, FactRecord, fact_timestamp_from_ms};
pub use state::{
    AdmissionOutcome, CandidateState, CheckpointState, FactLifecycleState, FactQueryOutcome,
    FactReadinessState, LineageAction, RelationshipResult, replacement_is_admissible,
};

pub use pc_contracts::generated::openpc::facts::v1 as wire;

/// A fact is positive-eligible only at the exact finalized/ready intersection.
#[must_use]
pub const fn is_positive_eligible(
    lifecycle: FactLifecycleState,
    readiness: FactReadinessState,
) -> bool {
    matches!(lifecycle, FactLifecycleState::Finalized)
        && matches!(readiness, FactReadinessState::Ready)
}
