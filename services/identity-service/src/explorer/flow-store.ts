import type { PoolClient } from 'pg';
import { ExplorerFlowProtocol } from './login-contract.js';
import { matchesExplorerClient, type ExplorerRegistration } from './registration.js';

type FlowContext = Pick<ExplorerRegistration, 'registration_id' | 'client_id' | 'scope_id'>;
type FlowCustody = { readonly flowDigest: Buffer; readonly custodyDigest: Buffer };

export async function createExplorerFlow(
  client: PoolClient,
  registration: ExplorerRegistration,
  request: Pick<ExplorerRegistration, 'client_id' | 'scope_id' | 'redirect_uri'>,
  input: FlowCustody & {
    readonly csrfDigest: Buffer;
    readonly sealedState: Buffer;
    readonly pkceChallenge: string;
  },
): Promise<Date | undefined> {
  if (!matchesExplorerClient(registration, request)) return undefined;
  const result = await client.query<{ expires_at: Date }>(
    `insert into control.explorer_login_flow
       (flow_id, custody_digest, csrf_digest, registration_id, client_id, scope_id,
        redirect_uri, state_sealed, pkce_s256, created_at, expires_at)
     values ($1,$2,$3,$4,$5,$6,$7,$8,$9,statement_timestamp(),
             statement_timestamp() + make_interval(secs => $10))
     returning expires_at`,
    [
      input.flowDigest,
      input.custodyDigest,
      input.csrfDigest,
      registration.registration_id,
      registration.client_id,
      registration.scope_id,
      registration.redirect_uri,
      input.sealedState,
      input.pkceChallenge,
      ExplorerFlowProtocol.flowLifetimeSeconds,
    ],
  );
  return result.rows[0]?.expires_at;
}

/** Persist the chosen context once, after Identity verified OIDC and the caller
 * resolved the current approved Explorer installation for that context.
 */
export async function bindVerifiedExplorerLogin(
  client: PoolClient,
  registration: FlowContext,
  input: FlowCustody & {
    readonly loginRef: string;
    readonly identitySubjectId: string;
    readonly participantId: string;
    readonly principalId: string;
    readonly privacyDomainId: string;
    readonly targetId: string;
    readonly explorerBinding: Buffer;
    readonly credentialId: string;
    readonly credentialRevision: string;
    readonly authenticationExpiresAt: Date;
  },
): Promise<boolean> {
  const result = await client.query(
    `with pending as (
       select flow_id
       from control.explorer_login_flow
       where flow_id = $1 and custody_digest = $2 and registration_id = $3
         and client_id = $4 and scope_id = $5 and login_ref is null and ended_at is null
         and expires_at > statement_timestamp()
       for update
     ), verified as (
       insert into control.explorer_verified_login
         (login_ref, identity_subject_id, participant_id, principal_id, credential_id,
          credential_revision, verified_at, expires_at)
       select $6, m.identity_subject_id, m.participant_id, m.membership_id, c.credential_id, c.row_version,
              statement_timestamp(), least($12::timestamptz, coalesce(c.valid_until, $12::timestamptz))
       from pending
       join control.participant_membership m on m.participant_id = $7
         and m.identity_subject_id = $8 and m.membership_id = $9
       join control.credential c on c.participant_id = m.participant_id and c.principal_id = m.membership_id
       join control.participant p on p.participant_id = m.participant_id and p.state = 'ACTIVE' and p.archived_at is null
       join control.principal u on u.participant_id = m.participant_id and u.principal_id = m.membership_id
         and u.kind = 'USER' and u.state = 'ACTIVE'
       join control.privacy_domain d on d.participant_id = m.participant_id and d.privacy_domain_id = $13
         and d.state = 'ACTIVE'
       where c.credential_epoch > 0 and c.credential_id = $10 and c.row_version = $11 and c.kind = 'OIDC_SUBJECT' and c.state = 'ACTIVE'
         and c.valid_from <= statement_timestamp()
         and least($12::timestamptz, coalesce(c.valid_until, $12::timestamptz)) > statement_timestamp()
       returning login_ref, identity_subject_id, participant_id, principal_id
     )
     update control.explorer_login_flow f
     set login_ref = v.login_ref, identity_subject_id = v.identity_subject_id,
         participant_id = v.participant_id, principal_id = v.principal_id,
         privacy_domain_id = $13, target_id = $14, explorer_binding = $15
     from pending, verified v where f.flow_id = pending.flow_id`,
    [
      input.flowDigest,
      input.custodyDigest,
      registration.registration_id,
      registration.client_id,
      registration.scope_id,
      input.loginRef,
      input.participantId,
      input.identitySubjectId,
      input.principalId,
      input.credentialId,
      input.credentialRevision,
      input.authenticationExpiresAt,
      input.privacyDomainId,
      input.targetId,
      input.explorerBinding,
    ],
  );
  return result.rowCount === 1;
}

/** The caller must recheck the chosen member, wallet and module before issuing. */
export async function issueExplorerCode(
  client: PoolClient,
  registration: FlowContext,
  input: FlowCustody & {
    readonly csrfDigest: Buffer;
    readonly codeDigest: Buffer;
    readonly explorerBinding: Buffer;
  },
): Promise<Date | undefined> {
  const result = await client.query<{ code_expires_at: Date }>(
    `update control.explorer_login_flow f
     set code_digest = $7,
         code_expires_at = least(f.expires_at, l.expires_at, statement_timestamp() + make_interval(secs => $9))
     from control.explorer_verified_login l
     where f.flow_id = $1 and f.custody_digest = $2 and f.csrf_digest = $3
       and f.registration_id = $4 and f.client_id = $5 and f.scope_id = $6
       and f.explorer_binding = $8 and f.login_ref = l.login_ref and f.code_digest is null
       and f.ended_at is null and f.expires_at > statement_timestamp()
       and l.ended_at is null and l.expires_at > statement_timestamp()
     returning f.code_expires_at`,
    [
      input.flowDigest,
      input.custodyDigest,
      input.csrfDigest,
      registration.registration_id,
      registration.client_id,
      registration.scope_id,
      input.codeDigest,
      input.explorerBinding,
      ExplorerFlowProtocol.codeLifetimeSeconds,
    ],
  );
  return result.rows[0]?.code_expires_at;
}

export async function rotateExplorerFlowCsrf(
  client: PoolClient,
  registration: FlowContext,
  custody: FlowCustody,
  csrfDigest: Buffer,
) {
  const result = await client.query<{
    readonly expires_at: Date;
    readonly login_ref: string | null;
    readonly participant_id: string | null;
    readonly principal_id: string | null;
    readonly identity_subject_id: string | null;
    readonly credential_id: string | null;
    readonly credential_revision: string | null;
    readonly privacy_domain_id: string | null;
    readonly target_id: string | null;
    readonly explorer_binding: Buffer | null;
  }>(
    `with rotated as (
       update control.explorer_login_flow set csrf_digest = $6
     where flow_id = $1 and custody_digest = $2 and registration_id = $3
       and client_id = $4 and scope_id = $5
       and expires_at > statement_timestamp() and consumed_at is null
       and ended_at is null and code_digest is null
       returning expires_at, login_ref, participant_id, principal_id, identity_subject_id,
         privacy_domain_id, target_id, explorer_binding
     ) select f.*, l.credential_id, l.credential_revision::text
       from rotated f left join control.explorer_verified_login l on l.login_ref = f.login_ref
       and l.ended_at is null and l.expires_at > statement_timestamp()
       and l.participant_id = f.participant_id and l.principal_id = f.principal_id
       and l.identity_subject_id = f.identity_subject_id`,
    [
      custody.flowDigest,
      custody.custodyDigest,
      registration.registration_id,
      registration.client_id,
      registration.scope_id,
      csrfDigest,
    ],
  );
  return result.rows[0];
}

/** Distinguish expiry only when the same browser also proves custody. */
export async function explorerFlowExpired(
  client: PoolClient,
  registration: FlowContext,
  custody: FlowCustody,
): Promise<boolean> {
  const result = await client.query(
    `select 1 from control.explorer_login_flow
     where flow_id = $1 and custody_digest = $2 and registration_id = $3
       and client_id = $4 and scope_id = $5 and expires_at <= statement_timestamp()`,
    [
      custody.flowDigest,
      custody.custodyDigest,
      registration.registration_id,
      registration.client_id,
      registration.scope_id,
    ],
  );
  return result.rowCount === 1;
}

export async function cancelExplorerFlow(
  client: PoolClient,
  registration: ExplorerRegistration,
  custody: FlowCustody,
  csrfDigest: Buffer,
) {
  const result = await client.query<{ state_sealed: Buffer }>(
    `update control.explorer_login_flow set ended_at = statement_timestamp()
     where flow_id = $1 and custody_digest = $2 and registration_id = $3
       and client_id = $4 and scope_id = $5 and csrf_digest = $6 and redirect_uri = $7
       and expires_at > statement_timestamp() and consumed_at is null and ended_at is null
     returning state_sealed`,
    [
      custody.flowDigest,
      custody.custodyDigest,
      registration.registration_id,
      registration.client_id,
      registration.scope_id,
      csrfDigest,
      registration.redirect_uri,
    ],
  );
  return result.rows[0]?.state_sealed;
}

export async function readExplorerConfirmationContext(
  client: Pick<PoolClient, 'query'>,
  registration: ExplorerRegistration,
  custody: FlowCustody,
  csrfDigest: Buffer,
) {
  const result = await client.query<{
    identity_subject_id: string;
    principal_id: string;
    participant_id: string;
    privacy_domain_id: string;
    target_id: string;
    explorer_binding: Buffer;
    credential_id: string;
    credential_revision: string;
    state_sealed: Buffer;
    expires_at: Date;
  }>(
    `select f.identity_subject_id, f.principal_id, f.participant_id, f.privacy_domain_id,
       f.target_id, f.explorer_binding, f.state_sealed, l.credential_id,
       l.credential_revision::text, least(f.expires_at, l.expires_at) as expires_at
     from control.explorer_login_flow f join control.explorer_verified_login l using (login_ref)
     where f.flow_id = $1 and f.custody_digest = $2 and f.registration_id = $3
       and f.client_id = $4 and f.scope_id = $5 and f.csrf_digest = $6 and f.redirect_uri = $7
       and f.code_digest is null and f.expires_at > statement_timestamp()
       and f.ended_at is null and l.ended_at is null and l.expires_at > statement_timestamp()
       and f.identity_subject_id = l.identity_subject_id and f.participant_id = l.participant_id
       and f.principal_id = l.principal_id`,
    [
      custody.flowDigest,
      custody.custodyDigest,
      registration.registration_id,
      registration.client_id,
      registration.scope_id,
      csrfDigest,
      registration.redirect_uri,
    ],
  );
  return result.rows[0];
}
