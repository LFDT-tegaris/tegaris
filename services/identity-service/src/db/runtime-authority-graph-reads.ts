import type { PoolClient } from 'pg';
import { currentPlatformEnvelopeSql } from './current-platform-envelope.js';
import type { TypedRuntimeEnvelopeBytes } from './typed-runtime-envelope-verification.js';
import type {
  SourceValue,
  AuthoritySource,
  PrincipalSource,
  CredentialSource,
  WalletBindingSource,
  HumanMembershipSource,
  RuntimeRoleSource,
} from '../domain/runtime-authority-sources.js';

/** Reads use the publication owner's existing client, scope and root fence. */
export async function readRuntimeAuthorityRoots(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
) {
  const roots = await client.query<{ participant: SourceValue; privacy: SourceValue }>(
    `select jsonb_build_object('id',p.participant_id,'state',p.state,'epoch',p.authority_epoch::text) participant,
            jsonb_build_object('id',d.privacy_domain_id,'state',d.state,'version',d.row_version::text) privacy
       from control.participant p join control.privacy_domain d on d.participant_id=p.participant_id
      where p.participant_id=$1 and p.state='ACTIVE' and d.privacy_domain_id=$2 and d.state='ACTIVE'`,
    [participantId, privacyDomainId],
  );
  return roots.rows;
}

export async function readRuntimePrincipals(client: PoolClient, participantId: string) {
  const result = await client.query<PrincipalSource>(
    `select principal_id id,kind,to_jsonb(p)-'created_at'-'updated_at'-'display_label'-'row_version'-'authority_epoch'
        ||jsonb_build_object('row_version',row_version::text,'authority_epoch',authority_epoch::text) source
       from control.principal p where participant_id=$1 order by principal_id limit 16385`,
    [participantId],
  );
  return result.rows;
}

/** Public stable identity and scoped membership only. Provider subjects,
 * email addresses, browser sessions and authenticator keys are never selected. */
export async function readRuntimeHumanMemberships(client: PoolClient, participantId: string) {
  const result = await client.query<HumanMembershipSource>(
    `select membership_id::text as "principalId",identity_subject_id::text as "identitySubjectId",
    jsonb_build_object('membership_id',membership_id,'identity_subject_id',identity_subject_id,'participant_id',participant_id) source
    from control.participant_membership where participant_id=$1 order by membership_id limit 16385`,
    [participantId],
  );
  return result.rows;
}
export async function readRuntimeRoles(client: PoolClient, participantId: string) {
  const result = await client.query<RuntimeRoleSource>(
    `select role_id as "roleId",jsonb_build_object(
    'role_id',role_id,'role_class',role_class,'state',state,'row_version',row_version::text,
    'runtime_capability_ids',runtime_capability_ids) source from control.authority_role
    where participant_id=$1 order by authority_role_id limit 16385`,
    [participantId],
  );
  return result.rows;
}

export async function readRuntimeWorkloadCredentials(client: PoolClient, participantId: string) {
  const result = await client.query<CredentialSource>(
    `select principal_id "principalId",audience "workloadId",
            jsonb_build_object('credential_id',credential_id,'principal_id',principal_id,'issuer',issuer,
              'subject',subject,'audience',audience,'state',state,'epoch',credential_epoch::text,
              'public_key_digest',encode(public_key_digest,'hex'),'fingerprint',encode(secret_fingerprint,'hex'),
              'valid_from',valid_from,'valid_until',valid_until,
              'valid_from_ns',(extract(epoch from valid_from)*1000000000)::numeric(20,0)::text,
              'valid_until_ns',(extract(epoch from valid_until)*1000000000)::numeric(20,0)::text,
              'valid_now',valid_from<=transaction_timestamp() and valid_until>transaction_timestamp()) source
       from control.credential where participant_id=$1 and kind='WORKLOAD_MTLS'
       order by credential_id limit 16385`,
    [participantId],
  );
  return result.rows;
}

export async function readRuntimeWalletBindings(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
) {
  const result = await client.query<WalletBindingSource>(
    `select subject_id "principalId",jsonb_build_object(
           'wallet_binding_id',wallet_binding_id,'participant_id',participant_id,
           'privacy_domain_id',privacy_domain_id,'subject_id',subject_id,
           'chain_id',chain_id::text,'wallet_address',wallet_address,'state',state,
           'binding_epoch',binding_epoch::text,'row_version',row_version::text) source
         from control.wallet_binding where participant_id=$1 and privacy_domain_id=$2
         order by wallet_binding_id limit 16385`,
    [participantId, privacyDomainId],
  );
  return result.rows;
}

/** Unexpired public lease state only; original secrets stay in their owners. */
export async function readRuntimeWalletRpcLeases(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
) {
  const result = await client.query<WalletBindingSource>(
    `select principal_id as "principalId",jsonb_build_object(
  'lease_id',lease_id,'participant_id',participant_id,'privacy_domain_id',privacy_domain_id,'principal_id',principal_id,
  'identity_subject_id',identity_subject_id,'principal_epoch',principal_epoch::text,'participant_epoch',participant_epoch::text,
  'target_runtime_id',target_runtime_id,'wallet_binding_id',wallet_binding_id,'wallet_epoch',wallet_epoch::text,
  'chain_id',chain_id::text,'wallet_address',wallet_address,'audience',audience,'token_digest',encode(token_digest,'hex'),
  'issued_at_ms',issued_at_ms::text,'expires_at_ms',expires_at_ms::text,'state',state,'lease_epoch',lease_epoch::text) source
  from control.wallet_rpc_lease where participant_id=$1 and privacy_domain_id=$2
   and expires_at_ms>floor(extract(epoch from transaction_timestamp())*1000)
  order by lease_id limit 16385`,
    [participantId, privacyDomainId],
  );
  return result.rows;
}

export async function readRuntimeAssignments(client: PoolClient, participantId: string) {
  const result = await client.query<AuthoritySource>(
    `select a.assignment_id id,a.principal_id "principalId",null::text "parentId",null::text "parentKind",
            a.authority_envelope_id "envelopeId",a.role_id "roleId",
            to_jsonb(a)-'created_at'-'updated_at'-'row_version'-'delegation_epoch'-'last_mutation_operation_id'
              ||jsonb_build_object('row_version',a.row_version::text,'delegation_epoch',a.delegation_epoch::text,
                'valid_from_ns',(extract(epoch from lower(a.valid_during))*1000000000)::numeric(20,0)::text,
                'valid_until_ns',(extract(epoch from upper(a.valid_during))*1000000000)::numeric(20,0)::text,
                'valid_now',a.valid_during @> transaction_timestamp())
              ||case when a.authority_group_id is null then '{}'::jsonb else
                jsonb_build_object('group_scope',member.scope) end source
       from control.assignment a
       left join lateral (
         select jsonb_build_object('group_id',g.authority_group_id,'principal_id',m.principal_id,
           'group_revision',g.row_version::text,'member_id',m.authority_group_member_id,
           'active',openpc.assignment_group_permits(g.participant_id,g.authority_group_id,a.principal_id,a.valid_during),
           'valid_from_ns',(extract(epoch from lower(m.valid_during))*1000000000)::numeric(20,0)::text,
           'valid_until_ns',(extract(epoch from upper(m.valid_during))*1000000000)::numeric(20,0)::text,
           'fresh_until_ns',(extract(epoch from least(d.fresh_until,
             d.observed_at+make_interval(secs=>c.external_group_freshness_seconds)))*1000000000)::numeric(20,0)::text) scope
          from control.authority_group g
          join control.authority_group_member m on m.participant_id=g.participant_id
           and m.authority_group_id=g.authority_group_id and m.principal_id=a.principal_id
           and m.state='ACTIVE' and m.valid_during @> a.valid_during
          left join control.directory_group_mapping d on d.participant_id=g.participant_id
           and d.authority_group_id=g.authority_group_id
          left join control.directory_connector c on c.participant_id=d.participant_id and c.connector_id=d.connector_id
         where g.participant_id=a.participant_id and g.authority_group_id=a.authority_group_id
         order by m.authority_group_member_id limit 1
       ) member on true
       where a.participant_id=$1 and a.state='ACTIVE' and a.valid_during @> transaction_timestamp()
       order by a.assignment_id limit 16385`,
    [participantId],
  );
  return result.rows;
}

export async function readRuntimeDelegations(client: PoolClient, participantId: string) {
  const result = await client.query<AuthoritySource>(
    `select delegation_id id,delegate_principal_id "principalId",
            coalesce(parent_assignment_id,parent_delegation_id)::text "parentId",
            case when parent_assignment_id is null then 'DELEGATION' else 'ASSIGNMENT' end "parentKind",
            null::text "envelopeId",null::text "roleId",
            to_jsonb(d)-'created_at'-'updated_at'-'row_version'-'delegation_epoch'-'last_mutation_operation_id'
              ||jsonb_build_object('row_version',row_version::text,'delegation_epoch',delegation_epoch::text,
                'valid_from_ns',(extract(epoch from lower(valid_during))*1000000000)::numeric(20,0)::text,
                'valid_until_ns',(extract(epoch from upper(valid_during))*1000000000)::numeric(20,0)::text,
                'valid_now',valid_during @> transaction_timestamp()) source
       from control.delegation d where participant_id=$1 and state='ACTIVE'
         and valid_during @> transaction_timestamp() order by delegation_id limit 16385`,
    [participantId],
  );
  return result.rows;
}

export async function readRuntimeEnvelopes(
  client: PoolClient,
  participantId: string,
  ids: string[],
) {
  const result = await client.query<
    TypedRuntimeEnvelopeBytes & { id: string; source: SourceValue }
  >(
    `select authority_envelope_id id,representation,semantic_cbor,semantic_digest,cose_sign1,to_jsonb(e)-'created_at'-'updated_at'-'row_version'-'authority_epoch'-'delegation_epoch'-'semantic_cbor'-'cose_sign1'-'last_mutation_operation_id'
       ||jsonb_build_object('row_version',row_version::text,'authority_epoch',authority_epoch::text,
         'delegation_epoch',delegation_epoch::text,
         'valid_from_ns',(extract(epoch from valid_from)*1000000000)::numeric(20,0)::text,
         'valid_until_ns',(extract(epoch from valid_until)*1000000000)::numeric(20,0)::text,
         'valid_now',valid_from<=transaction_timestamp() and (valid_until is null or valid_until>transaction_timestamp())
          and ${currentPlatformEnvelopeSql('e', true)}) source
       from control.authority_envelope e where participant_id=$1 and authority_envelope_id=any($2::uuid[]) order by authority_envelope_id limit 16385`,
    [participantId, ids],
  );
  return result.rows;
}

export async function readRuntimeRevocations(
  client: PoolClient,
  participantId: string,
  ids: string[],
) {
  const result = await client.query<{ targetId: string; source: SourceValue }>(
    `select target_id "targetId",to_jsonb(r)-'created_at'-'authority_epoch'
       ||jsonb_build_object('authority_epoch',authority_epoch::text,
         'effective_now',effective_at<=transaction_timestamp()) source
       from control.revocation r where participant_id=$1 and target_id=any($2::uuid[]) order by revocation_id limit 16385`,
    [participantId, ids],
  );
  return result.rows;
}

export async function readRuntimeNextTransition(client: PoolClient, participantId: string) {
  const transition = await client.query<{ ns: string | null }>(
    `select (extract(epoch from min(t))*1000000000)::numeric(20,0)::text ns from (
       select lower(valid_during) t from control.assignment where participant_id=$1
       union all select upper(valid_during) from control.assignment where participant_id=$1
       union all select lower(valid_during) from control.delegation where participant_id=$1
       union all select upper(valid_during) from control.delegation where participant_id=$1
       union all select valid_from from control.authority_envelope where participant_id=$1
       union all select valid_until from control.authority_envelope where participant_id=$1
       union all select valid_until from control.platform_runtime_ceiling where target_participant_id=$1
       -- Runtime enforces each signed wallet lease expiry on use, including live subscriptions.
       -- Lease issuance and revocation still change the published authority graph.
       union all select valid_from from control.credential where participant_id=$1 and kind='WORKLOAD_MTLS'
       union all select valid_until from control.credential where participant_id=$1 and kind='WORKLOAD_MTLS'
       union all select effective_at from control.revocation where participant_id=$1
       union all select lower(valid_during) from control.authority_group_member where participant_id=$1
       union all select upper(valid_during) from control.authority_group_member where participant_id=$1
       union all select least(d.fresh_until,d.observed_at+make_interval(secs=>c.external_group_freshness_seconds))
         from control.directory_group_mapping d join control.directory_connector c
           on c.participant_id=d.participant_id and c.connector_id=d.connector_id where d.participant_id=$1
     ) transitions where t>transaction_timestamp() and isfinite(t)`,
    [participantId],
  );
  return transition.rows[0]?.ns ?? null;
}

/** Historical rows invalidate prior scope versions even when a grant was created
 * and revoked between publications. Only fixed-size commitments leave SQL.
 * Bucket by UUID suffix to bound intermediate aggregates for long-lived users. */
export async function readRuntimeGrantRevisions(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
) {
  const result = await client.query<{ principal: string; revision: string }>(
    `with revisions as (
        select principal_id principal,assignment_id id,'a' kind,row_version revision
          from control.assignment where participant_id=$1 and $2=any(privacy_domain_ids)
        union all
        select delegate_principal_id,delegation_id,'d',row_version
          from control.delegation where participant_id=$1 and $2=any(privacy_domain_ids)
      ), buckets as (
        select principal, get_byte(uuid_send(id),15) bucket,
          sha256(convert_to(string_agg(kind||id::text||':'||revision::text,',' order by kind,id),'UTF8')) digest
        from revisions group by 1,2
      )
      select principal,encode(sha256(string_agg(digest,''::bytea order by bucket)),'hex') revision
        from buckets group by principal order by principal limit 16385`,
    [participantId, privacyDomainId],
  );
  return result.rows;
}
