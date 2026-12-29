//! Explicit private transaction audiences. Identity, current scope and policy
//! authority are supplied by their owners; declarations alone grant nothing.
mod fact_profile;
mod human_recipients;
pub use fact_profile::{PtvFactAdmissionProfile, PtvFactFinality, PtvFactProvider};
mod recipient_policy;
pub use human_recipients::{HumanRecipientEvaluation, evaluate_human_default_recipients};
pub use recipient_policy::{
    PtvNamedSetReference, PtvRecipientPolicy, PtvSubject, ptv_viewer_digest,
};

/// Bounded explicit viewer declarations, excluding the authenticated sender.
pub const MAX_ADDITIONAL_VIEWERS: usize = 256;

/// Audience eligibility uses the read scope; it does not inherit the
/// transaction's write risk or grant any later disclosure permission.
pub const RECIPIENT_ELIGIBILITY_RISK: &str = "LOW";

mod contract_source;
pub use contract_source::PtvContractSource;
