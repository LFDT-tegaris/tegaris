//! Read requirements shared by source selection and governed route admission.
use pc_policy_core::visibility_policy::{AdmittedVisibilityResource, VisibilitySelector};
use pc_provider_api::ProviderProfileV1;

const CALL: (&str, &str) = ("eth_call", "STATE_CALL");

pub(super) fn visibility_read_method(
    selector: &VisibilitySelector,
) -> Option<(&'static str, &'static str)> {
    match selector {
        VisibilitySelector::Event { .. } => Some((pc_runtime_types::event::LOGS_METHOD, "EVENT_LOG")),
        VisibilitySelector::Transaction { .. } => Some(("eth_getTransactionByHash", "TRANSACTION")),
        VisibilitySelector::Receipt { .. } => Some(("eth_getTransactionReceipt", "RECEIPT")),
        _ => None,
    }
}

/// A partial profile is not a candidate for this read route. Two complete
/// candidates remain ambiguous; this predicate never chooses between them.
pub fn supports_read_requirements(
    profile: &ProviderProfileV1,
    has_calls: bool,
    visibility: &[AdmittedVisibilityResource],
) -> bool {
    let supports = |(method, class): (&str, &str)| {
        profile
            .method_data_classes
            .iter()
            .any(|entry| entry.method == method && entry.data_class == class)
    };
    (!has_calls || supports(CALL))
        && visibility
            .iter()
            .filter_map(|resource| visibility_read_method(&resource.selector))
            .all(supports)
}
