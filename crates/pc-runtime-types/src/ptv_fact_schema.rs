//! Shared identities for the separately versioned Fact Bridge PTV protocol.
pub const PTV_CANDIDATE_SCHEMA_ID: u32 = 21_305;
pub const PTV_FACT_SCHEMA_ID: u32 = 21_306;
pub const PTV_SHARD_SCHEMA_ID: u32 = 21_307;
pub const PTV_TRANSACTION_INDEX_SCHEMA_ID: u32 = 21_308;
pub const PTV_CANDIDATE_PURPOSE: &str = "openpc:ptv-admission-candidate:v2";
pub const PTV_TRANSACTION_INDEX_PURPOSE: &str = "openpc:ptv-transaction-index:v2";

/// Semantic version of the explicit-audience protocol, independent of its envelope.
pub const PTV_SCHEMA_VERSION: &str = "2.0.0";
pub const PTV_SCHEMA_MAJOR: u64 = 2;

/// Durable Broker provenance; independent of the expiring V2 Fact family.
pub const PTV_JOURNAL_SOURCE_SCHEMA_ID: u32 = 21_309;
pub const PTV_JOURNAL_SOURCE_PURPOSE: &str = "openpc:ptv-journal-source:v1";

/// Closed wire bounds, independent of RPC and event transport budgets.
pub const PTV_SOURCE_MAX_BYTES: usize = 1_048_576;
pub const PTV_RECEIPT_FACT_MAX_BYTES: usize = 1_048_576;
pub const PTV_RECEIPT_PROVENANCE_MAX_BYTES: usize = 131_072;
const fn base64_size(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}
pub const PTV_ADMISSION_REPLY_MAX_BYTES: usize = base64_size(PTV_SOURCE_MAX_BYTES)
    + base64_size(PTV_RECEIPT_FACT_MAX_BYTES)
    + base64_size(PTV_RECEIPT_PROVENANCE_MAX_BYTES)
    + 4096;

/// The covered index signs independent canonicality evidence over the original
/// admitted transaction records. Never interpret an older index as covered.
pub const PTV_COVERED_INDEX_SCHEMA_ID: u32 = 21_310;
pub const PTV_COVERED_INDEX_PURPOSE: &str = "openpc:ptv-covered-index:v1";
