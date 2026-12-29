use pc_policy_core::ptv::PtvFactAdmissionProfile;

/// A method fixes admission rules and provider identities. Current configuration
/// owns their renewed artifact digests. This comparison grants no authority:
/// acquire_ptv separately resolves exact bytes and locks live qualifications;
/// the source pin must remain identical across detached observation/reacquisition.
pub(super) fn admission_rules_match(
    approved: &PtvFactAdmissionProfile,
    current: &PtvFactAdmissionProfile,
) -> bool {
    approved.permits_renewal(current)
}
