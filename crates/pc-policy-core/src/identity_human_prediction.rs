//! Advisory human authority supplied by the fenced Identity owner. Parsing this
//! source never authenticates an RPC caller or issues execution authority.
use crate::{
    identity_permissions::{RuntimePermissions, SelectedPermissions},
    identity_source::{self as source, Principal},
    invocation_capability::InvocationCapability,
};
use pc_runtime_types::{RuntimeError, RuntimeResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HumanPolicyPrediction {
    pub participant: Value,
    pub privacy: Value,
    pub identity_subject_id: String,
    pub principal_id: String,
    pub membership: Value,
    pub principal: Value,
    pub paths: Vec<Value>,
    pub envelopes: Vec<Value>,
    pub revocations: Vec<Value>,
    pub wallet_bindings: Vec<Value>,
    pub source_digest: String,
    pub evaluated_at_ns: String,
}
pub struct HumanRuntimeAuthorityRequest<'a> {
    pub participant: &'a str,
    pub privacy: &'a str,
    pub identity_subject: &'a str,
    pub assignment: Option<&'a str>,
    pub selection: HumanAuthoritySelection,
    pub resource: &'a str,
    pub risk: &'a str,
}
#[derive(Clone, Copy)]
pub enum HumanAuthoritySelection {
    Invocation(InvocationCapability),
    VisibilityScope,
    RecipientEligibility,
    WalletAuthentication,
}
impl HumanPolicyPrediction {
    pub fn runtime_roles_for(
        &self,
        request: HumanRuntimeAuthorityRequest<'_>,
    ) -> RuntimeResult<(Principal, SelectedPermissions)> {
        let HumanRuntimeAuthorityRequest {
            participant,
            privacy,
            identity_subject,
            assignment,
            selection,
            resource,
            risk,
        } = request;
        let principal = Principal::parse(&self.principal)?;
        if matches!(selection, HumanAuthoritySelection::Invocation(_)) && assignment.is_none() {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let membership = source::object(&self.membership)?;
        source::keys(
            membership,
            &["membership_id", "participant_id", "identity_subject_id"],
        )?;
        let root = source::object(&self.participant)?;
        source::keys(root, &["id", "state", "epoch"])?;
        let domain = source::object(&self.privacy)?;
        source::keys(domain, &["id", "state", "version"])?;
        let now = self
            .evaluated_at_ns
            .parse::<u64>()
            .map_err(|_| RuntimeError::InvalidInput)?;
        if now == 0
            || now.to_string() != self.evaluated_at_ns
            || principal.kind != "USER"
            || principal.id != self.principal_id
            || principal.participant != participant
            || identity_subject != self.identity_subject_id
            || source::string(membership, "membership_id")? != principal.id
            || source::string(membership, "participant_id")? != participant
            || source::string(membership, "identity_subject_id")? != identity_subject
            || !crate::semantics::uuid_v7(identity_subject)
            || source::string(root, "id")? != participant
            || source::string(root, "state")? != "ACTIVE"
            || source::string(domain, "id")? != privacy
            || source::string(domain, "state")? != "ACTIVE"
            || self.source_digest.len() != 64
            || !self
                .source_digest
                .bytes()
                .all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value))
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        source::unsigned(root, "epoch")?;
        source::unsigned(domain, "version")?;
        for path in &self.paths {
            let first = path
                .as_array()
                .and_then(|path| path.first())
                .ok_or(RuntimeError::InvalidInput)?;
            let grant = source::object(source::field(source::object(first)?, "grant")?)?;
            source::field(grant, "runtime_role_scope")?;
        }
        let permissions = RuntimePermissions::parse(
            &self.envelopes,
            &self.paths,
            &self.revocations,
            &principal,
            participant,
        )?;
        let selected = permissions.select(&principal, |grant| match selection {
            HumanAuthoritySelection::Invocation(capability) => {
                grant.permits_runtime(privacy, capability, resource, risk, now)
            }
            HumanAuthoritySelection::RecipientEligibility
            | HumanAuthoritySelection::VisibilityScope => {
                grant.permits_scope(privacy, resource, risk, now)
            }
            HumanAuthoritySelection::WalletAuthentication => {
                grant.permits_wallet_authentication(privacy, now)
            }
        })?;
        if assignment.is_some_and(|assignment| !selected.dependencies.contains(assignment)) {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok((principal, selected))
    }
}
