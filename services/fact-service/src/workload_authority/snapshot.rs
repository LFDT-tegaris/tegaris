use super::snapshot_queries;
use super::*;
use ciborium::value::Value as Cbor;
use openpc_pds::{IdentityAssertionBindings, IdentitySnapshotTrust};
use pc_policy_core::{
    identity_context::{tuple_digest, workload_actor_key_digest},
    identity_permissions::{SelectedPermissions, WorkloadPermissions},
    identity_source::{self as source, Principal},
};
use serde_json::Value;
use sqlx::{Postgres, Transaction};
use std::collections::BTreeMap;

pub(crate) struct VerifiedWorkloadSource {
    pub principal: Principal,
    pub permissions: SelectedPermissions,
    pub roles: Value,
    pub envelopes: Value,
    pub expires_at_ns: u64,
}

impl AuthenticatedFactWorkload {
    pub(crate) async fn verify_snapshot(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        trust: &FactIdentityTrust,
        resource: &str,
        now_ns: u64,
    ) -> Result<VerifiedWorkloadSource> {
        let publication = &self.publication;
        let target = Uuid::parse_str(&self.context.target_runtime_id)
            .map_err(|_| WorkloadAuthorityError::Authority)?;
        let privacy = Uuid::parse_str(&self.context.privacy_domain_id)
            .map_err(|_| WorkloadAuthorityError::Authority)?;
        let row = snapshot_queries::read_publication(
            transaction,
            self.reply.participant_id,
            privacy,
            target,
            publication.snapshot_id,
        )
        .await?;
        let manifest_digest = prefixed_digest(&publication.manifest_digest)?;
        let expires_at_ns: u64 = row
            .expires_at_ns
            .parse()
            .map_err(|_| WorkloadAuthorityError::Authority)?;
        if row.manifest_digest != manifest_digest
            || row.profile_digest != trust.profile_digest
            || now_ns >= expires_at_ns
        {
            return Err(WorkloadAuthorityError::Expired);
        }
        let profile_evidence = if row.profile_registry_digest.is_some() {
            snapshot_queries::read_profiles(
                transaction,
                self.reply.participant_id,
                privacy,
                publication.snapshot_id,
            )
            .await?
        } else {
            vec![IdentityAssertionEvidence {
                payload_cbor: row.profile_payload,
                cose_sign1: row.profile_cose,
            }]
        };
        let (profiles, registry_digest) = trust
            .verifier
            .verify_r1_runtime_profiles(&profile_evidence, &trust.profile_digest, &trust.signer_id)
            .map_err(|_| WorkloadAuthorityError::Authority)?;
        if row
            .profile_registry_digest
            .as_ref()
            .is_some_and(|stored| stored.as_slice() != registry_digest)
        {
            return Err(WorkloadAuthorityError::Authority);
        }
        let rows = snapshot_queries::read_content(
            transaction,
            self.reply.participant_id,
            privacy,
            publication.snapshot_id,
        )
        .await?;
        let mut shards = Vec::new();
        let mut content = BTreeMap::new();
        for row in rows {
            let payload = row.payload;
            let digest = row.digest;
            if digest != pc_facts_core::sha256(&payload) {
                return Err(WorkloadAuthorityError::Authority);
            }
            match row.kind.as_str() {
                "SHARD" => shards.push(payload),
                "ROLE_ASSIGNMENTS" | "PARTICIPANT_ENVELOPES" => {
                    if content.insert(digest, payload).is_some() {
                        return Err(WorkloadAuthorityError::Authority);
                    }
                }
                _ => return Err(WorkloadAuthorityError::Authority),
            }
        }
        let verified = trust
            .verifier
            .verify_snapshot(
                &IdentityAssertionEvidence {
                    payload_cbor: row.manifest_payload,
                    cose_sign1: row.manifest_cose,
                },
                &shards,
                &IdentitySnapshotTrust {
                    manifest_digest,
                    target_scope_digest: self.context.target_scope_digest(),
                    release_profile_registry_digest: registry_digest,
                    signer_id: trust.signer_id.clone(),
                    profiles,
                    maximum_total_bytes: 4_456_448,
                },
                now_ns,
            )
            .map_err(|_| WorkloadAuthorityError::Authority)?;
        if verified.snapshot_id() != publication.snapshot_id.to_string()
            || verified.expires_at_ns() != expires_at_ns
        {
            return Err(WorkloadAuthorityError::Authority);
        }
        let actor_key = workload_actor_key_digest(
            &self.context.participant_id,
            &self.reply.principal_id.to_string(),
        )
        .map_err(|_| WorkloadAuthorityError::Authority)?;
        let actor = verified
            .actor(&actor_key)
            .ok_or(WorkloadAuthorityError::Authority)?;
        if actor.actor_kind() != 1
            || actor.participant_context_digest() != &self.context.participant_context_digest()
        {
            return Err(WorkloadAuthorityError::Authority);
        }
        let assertion = trust
            .verifier
            .verify(
                &self.assertion,
                &IdentityAssertionBindings {
                    actor_kind: 1,
                    sender_binding_kind: 2,
                    actor_key_digest: actor_key,
                    participant_context_digest: self.context.participant_context_digest(),
                    audience_digest: self.context.target_scope_digest(),
                    assurance_profile_digest: trust.profile_digest,
                    authority_vector_digest: *actor.authority_vector_digest(),
                    authentication_evidence_digest: tuple_digest(vec![
                        Cbor::Text("TLS1.3".into()),
                        Cbor::Text(self.reply.uri_san.clone()),
                        Cbor::Bytes(self.certificate_digest.to_vec()),
                        Cbor::Bytes(self.key_digest.to_vec()),
                    ]),
                    sender_credential_binding_digest: self.certificate_digest,
                },
                now_ns / 1_000_000,
            )
            .map_err(|_| WorkloadAuthorityError::Authority)?;
        if publication.expires_at_ns.parse::<u64>().ok() != Some(assertion.expires_at_ns())
            || assertion.expires_at_ns() > expires_at_ns {
            return Err(WorkloadAuthorityError::Authority);
        }
        let roles = read_content(&content, actor.role_assignment_set_digest())?;
        let envelopes = read_content(&content, actor.participant_envelope_digest())?;
        let parsed = parse_permissions(&roles, &envelopes, self, resource, now_ns)?;
        Ok(VerifiedWorkloadSource {
            principal: parsed.0,
            permissions: parsed.1,
            roles,
            envelopes,
            expires_at_ns: expires_at_ns.min(assertion.expires_at_ns()),
        })
    }
}

fn read_content(content: &BTreeMap<Vec<u8>, Vec<u8>>, digest: &[u8; 32]) -> Result<Value> {
    source::canonical_json(
        content
            .get(digest.as_slice())
            .ok_or(WorkloadAuthorityError::Authority)?,
    )
    .map_err(|_| WorkloadAuthorityError::Authority)
}

fn parse_permissions(
    roles: &Value,
    envelopes: &Value,
    workload: &AuthenticatedFactWorkload,
    resource: &str,
    now: u64,
) -> Result<(Principal, SelectedPermissions)> {
    let parse = || -> pc_runtime_types::RuntimeResult<_> {
        let roles = source::object(roles)?;
        source::keys(
            roles,
            &[
                "participant_id",
                "participant",
                "privacy_domain_id",
                "principal_id",
                "workload_id",
                "principal",
                "credentials",
                "paths",
                "wallet_bindings",
                "revocations",
            ],
        )?;
        let participant = source::object(source::field(roles, "participant")?)?;
        source::keys(participant, &["id", "state", "epoch"])?;
        let principal = Principal::parse(source::field(roles, "principal")?)?;
        if source::string(roles, "participant_id")? != workload.context.participant_id
            || source::string(roles, "privacy_domain_id")? != workload.context.privacy_domain_id
            || source::string(roles, "principal_id")? != principal.id
            || source::string(roles, "workload_id")? != workload.reply.workload_id
            || principal.id != workload.reply.principal_id.to_string()
            || principal.participant != workload.context.participant_id
            || principal.kind != "WORKLOAD"
            || source::string(participant, "id")? != workload.context.participant_id
            || source::string(participant, "state")? != "ACTIVE"
            || source::unsigned(participant, "epoch")?.to_string()
                != workload.reply.participant_epoch
        {
            return Err(pc_runtime_types::RuntimeError::Denied);
        }
        let permissions = WorkloadPermissions::parse(
            envelopes
                .as_array()
                .ok_or(pc_runtime_types::RuntimeError::InvalidInput)?,
            source::field(roles, "paths")?
                .as_array()
                .ok_or(pc_runtime_types::RuntimeError::InvalidInput)?,
            source::field(roles, "revocations")?
                .as_array()
                .ok_or(pc_runtime_types::RuntimeError::InvalidInput)?,
            &principal,
            &workload.context.participant_id,
        )?;
        let selected = permissions.select_workload_action(&principal, |p| {
            p.permits(
                &workload.context.privacy_domain_id,
                ACTION,
                resource,
                "STANDARD",
                now,
            )
        })?;
        Ok((principal, selected))
    };
    parse().map_err(|_| WorkloadAuthorityError::Authority)
}
