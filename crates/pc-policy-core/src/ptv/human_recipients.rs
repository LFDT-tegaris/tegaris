use super::{MAX_ADDITIONAL_VIEWERS, PtvRecipientPolicy, PtvSubject};
use crate::identity_human_prediction::{
    HumanAuthoritySelection, HumanPolicyPrediction, HumanRuntimeAuthorityRequest,
};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use std::collections::BTreeSet;

pub struct HumanRecipientEvaluation<'a> {
    pub participant: &'a str,
    pub privacy: &'a str,
    pub resource: &'a str,
    pub requested: &'a [PtvSubject],
    pub policy: &'a PtvRecipientPolicy,
    pub sender: &'a HumanPolicyPrediction,
    pub additional_sources: &'a [HumanPolicyPrediction],
}
/// Exact declared subjects only. No destination or wallet-address inference;
/// source eligibility never grants a write capability or a later RPC read.
pub fn evaluate_human_default_recipients(
    input: HumanRecipientEvaluation<'_>,
) -> RuntimeResult<Vec<PtvSubject>> {
    input.policy.validate(input.participant)?;
    if input.policy.named_set.is_some() || input.requested.len() > MAX_ADDITIONAL_VIEWERS {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let sender = PtvSubject::Human {
        identity_subject_id: input.sender.identity_subject_id.clone(),
    };
    let mut requested = BTreeSet::new();
    for subject in input.requested {
        subject.validate()?;
        if !matches!(subject, PtvSubject::Human { .. }) {
            return Err(RuntimeError::InvalidAuthorization);
        }
        requested.insert(subject.clone());
    }
    requested.insert(sender.clone());
    if requested.len() - 1 > input.policy.maximum_additional_recipients {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let sources = std::iter::once(input.sender).chain(input.additional_sources);
    let mut evaluated = BTreeSet::new();
    for source in sources {
        let subject = PtvSubject::Human {
            identity_subject_id: source.identity_subject_id.clone(),
        };
        if source.evaluated_at_ns != input.sender.evaluated_at_ns
            || !requested.contains(&subject)
            || !evaluated.insert(subject.clone())
        {
            return Err(RuntimeError::InvalidInput);
        }
        if !input.policy.requires_viewer_scope(&subject, &sender)? {
            continue;
        }
        let (_, selected) = source.runtime_roles_for(HumanRuntimeAuthorityRequest {
            participant: input.participant,
            privacy: input.privacy,
            identity_subject: &source.identity_subject_id,
            assignment: None,
            selection: HumanAuthoritySelection::RecipientEligibility,
            resource: input.resource,
            risk: super::RECIPIENT_ELIGIBILITY_RISK,
        })?;
        if !input
            .policy
            .permits_eligible_subject(&subject, &selected.roles)
        {
            return Err(RuntimeError::Denied);
        }
    }
    if evaluated != requested {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(requested.into_iter().collect())
}
