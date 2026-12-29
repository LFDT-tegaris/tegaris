//! Audience resolution from complete installed Identity. Public declarations
//! select subjects only; the active policy and scoped sources decide eligibility.
use super::*;
use openpc_multi_rpc::submission_ptv::{PtvAdmission, PtvViewerSource};
use pc_policy_core::{
    invocation::ValidatedInvocationPolicy,
    ptv::{MAX_ADDITIONAL_VIEWERS, PtvContractSource, PtvSubject},
};

impl InstalledWorkloadIdentities {
    pub(crate) fn human_transaction_audience(
        &self,
        sender: &PtvSubject,
        declared: &[PtvSubject],
        sender_wallet: &str,
        method: &ValidatedInvocationPolicy,
        external: Digest,
        runtime: Digest,
        transaction_hash: [u8; 32],
        now: u64,
    ) -> RuntimeResult<PtvAdmission> {
        let identity = method.configured_identity()?;
        let policy = identity
            .ptv_recipient_policy()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        policy.validate(&self.context.participant_id)?;
        if policy.named_set.is_some() || declared.len() > MAX_ADDITIONAL_VIEWERS {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let mut subjects = declared.iter().cloned().collect::<BTreeSet<_>>();
        subjects.insert(sender.clone());
        let additional_viewers = subjects
            .iter()
            .filter(|s| *s != sender)
            .cloned()
            .collect::<Vec<_>>();
        if additional_viewers.len() > policy.maximum_additional_recipients {
            return Err(RuntimeError::Denied);
        }
        let mut viewer_sources = Vec::new();
        for subject in &subjects {
            subject.validate()?;
            let PtvSubject::Human {
                identity_subject_id,
            } = subject
            else {
                return Err(RuntimeError::InvalidAuthorization);
            };
            let human = self.human(identity_subject_id, now)?;
            if human.context.participant_id != self.context.participant_id
                || human.context.privacy_domain_id != self.context.privacy_domain_id
                || now >= human.source_expires_at_ns
            {
                return Err(RuntimeError::ExpiredAuthorization);
            }
            if policy.requires_viewer_scope(subject, sender)? {
                let selected = human.permissions.select(&human.principal, |p| {
                    p.permits_scope(
                        &self.context.privacy_domain_id,
                        identity.runtime_binding_id(),
                        pc_policy_core::ptv::RECIPIENT_ELIGIBILITY_RISK,
                        now,
                    )
                })?;
                if !policy.permits_eligible_subject(subject, &selected.roles) {
                    return Err(RuntimeError::Denied);
                }
            }
            let to_digest = |bytes: &[u8; 32]| {
                Digest::parse(bytes.iter().map(|v| format!("{v:02x}")).collect::<String>())
            };
            viewer_sources.push(PtvViewerSource {
                subject: subject.clone(),
                principal_id: human.principal_id().into(),
                identity_vector_digest: to_digest(human.projection.authority_vector_digest())?,
                authority_source_digest: to_digest(human.projection.role_assignment_set_digest())?,
                wallet_binding_ids: if subject == sender {
                    vec![sender_wallet.into()]
                } else {
                    vec![]
                },
            });
        }
        let artifact = method.artifact();
        let revision = artifact
            .policy_version
            .split(':')
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v > 0)
            .ok_or(RuntimeError::InvalidInput)?;
        let (source_id, revision) = match &identity.ptv_source {
            Some(reference) => (
                reference.contract_method_policy_id.as_str(),
                reference
                    .revision
                    .parse::<u64>()
                    .map_err(|_| RuntimeError::InvalidInput)?,
            ),
            None => (identity.contract_method_policy_id(), revision),
        };
        let binding_revision = identity.runtime_binding_revision()?;
        let source = PtvContractSource {
            contract_method_policy_id: source_id.into(),
            contract_method_policy_revision: revision,
            runtime_binding_id: identity.runtime_binding_id().into(),
            runtime_binding_revision: binding_revision,
            contract_address: method.exposed_contract_address(),
            abi_digest: artifact.abi_digest.clone(),
            canonical_signature: artifact.canonical_signature.clone(),
            selector: artifact.selector,
        };
        source.validate()?;
        let viewers = subjects.into_iter().collect::<Vec<_>>();
        Ok(PtvAdmission {
            version: 2,
            sender: sender.clone(),
            additional_viewers,
            contract_source_digest: source.digest(),
            recipient_policy_digest: policy.digest(),
            runtime_binding_revision: binding_revision,
            contract_method_policy_id: source.contract_method_policy_id.clone(),
            contract_method_policy_revision: revision,
            normalized_viewer_digest: pc_policy_core::ptv::ptv_viewer_digest(&viewers),
            normalized_viewers: viewers,
            viewer_sources,
            external_request_digest: external,
            runtime_request_digest: runtime,
            transaction_hash,
            contract_source: source,
            recipient_policy: policy.clone(),
        })
    }
}
