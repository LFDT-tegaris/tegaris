#![forbid(unsafe_code)]

//! Provider and indexer contracts and their validation rules.

mod catalog;
mod execution;
mod model;
mod validation;

pub use catalog::{
    PROVIDER_PROFILE_SCHEMA_ID, PROVIDER_PROFILE_V2_IDENTITY, PROVIDER_PROFILE_V2_SCHEMA_VERSION,
    PROVIDER_SCHEMA_IDENTITIES, SchemaIdentity, provider_schema_identity,
    provider_schema_identity_exact, validate_schema_catalog,
};
pub use execution::RouteExecutionContractV1;
pub use model::*;
pub use validation::*;
