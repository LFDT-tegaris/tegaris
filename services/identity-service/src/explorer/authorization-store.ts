import type { PoolClient } from 'pg';
import type { ExplorerRegistration } from './registration.js';

type RegistrationContext = Pick<ExplorerRegistration, 'client_id' | 'scope_id' | 'registration_id'>;

/** The caller checks the current viewer, wallet and module binding in the
 * owning transaction before attempting exchange. Only an exact flow can issue
 * an authorization. A failed insert rolls back the consumption as well.
 */
export async function consumeExplorerCode(
  client: PoolClient,
  registration: RegistrationContext &
    Pick<ExplorerRegistration, 'redirect_uri' | 'chain_id' | 'genesis_hash'>,
  input: {
    readonly codeDigest: Buffer;
    readonly pkceChallenge: string;
    readonly explorerBinding: Buffer;
    readonly sid: string;
    readonly refreshDigest: Buffer;
    readonly idleExpiresAt: Date;
    readonly absoluteExpiresAt: Date;
  },
): Promise<boolean> {
  const result = await client.query(
    `with verified_login as (
       select l.login_ref, l.identity_subject_id, l.participant_id, l.principal_id, l.expires_at
       from control.explorer_login_flow f
       join control.explorer_verified_login l using (login_ref)
       where f.code_digest = $4 and l.ended_at is null and l.expires_at > statement_timestamp()
       for share of l
     ), consumed as (
       update control.explorer_login_flow f set consumed_at = statement_timestamp()
       from verified_login l
       where f.registration_id = $1 and f.client_id = $2 and f.scope_id = $3
         and f.code_digest = $4 and f.pkce_s256 = $5 and f.redirect_uri = $6
         and f.explorer_binding = $7 and f.consumed_at is null and f.ended_at is null
         and f.code_expires_at > statement_timestamp() and f.expires_at > statement_timestamp()
         and f.login_ref = l.login_ref and f.identity_subject_id = l.identity_subject_id
         and f.participant_id = l.participant_id and f.principal_id = l.principal_id
         and $13::timestamptz <= l.expires_at
       returning f.*
     )
     insert into control.explorer_authorization
       (sid, refresh_digest, registration_id, client_id, scope_id, login_ref, identity_subject_id,
        participant_id, principal_id, privacy_domain_id, target_id, explorer_binding, chain_id,
        genesis_hash, created_at, last_activity_at, idle_expires_at, absolute_expires_at)
     select $8, $9, registration_id, client_id, scope_id, login_ref, identity_subject_id,
            participant_id, principal_id, privacy_domain_id, target_id, explorer_binding, $10,
            $11, statement_timestamp(), statement_timestamp(), $12, $13
     from consumed`,
    [
      registration.registration_id,
      registration.client_id,
      registration.scope_id,
      input.codeDigest,
      input.pkceChallenge,
      registration.redirect_uri,
      input.explorerBinding,
      input.sid,
      input.refreshDigest,
      registration.chain_id,
      Buffer.from(registration.genesis_hash.slice(2), 'hex'),
      input.idleExpiresAt,
      input.absoluteExpiresAt,
    ],
  );
  return result.rowCount === 1;
}

/** Never moves an expired or ended authorization back into the active state.
 * This update and logout take the same authorization row lock.
 */
export async function renewExplorerAuthorization(
  client: PoolClient,
  registration: RegistrationContext,
  input: {
    readonly refreshDigest: Buffer;
    readonly explorerBinding: Buffer;
    readonly idleExpiresAt: Date;
  },
): Promise<boolean> {
  const result = await client.query(
    `with verified_login as (
       select l.login_ref, l.expires_at
       from control.explorer_authorization a
       join control.explorer_verified_login l using (login_ref)
       where a.refresh_digest = $4 and l.ended_at is null and l.expires_at > statement_timestamp()
       for share of l
     )
     update control.explorer_authorization a
     set last_activity_at = statement_timestamp(),
         idle_expires_at = least($6::timestamptz, a.absolute_expires_at, l.expires_at)
     from verified_login l
     where a.registration_id = $1 and a.client_id = $2 and a.scope_id = $3
       and a.refresh_digest = $4 and a.explorer_binding = $5 and a.login_ref = l.login_ref
       and a.ended_at is null and a.idle_expires_at > statement_timestamp()
       and a.absolute_expires_at > statement_timestamp() and $6::timestamptz > statement_timestamp()`,
    [
      registration.registration_id,
      registration.client_id,
      registration.scope_id,
      input.refreshDigest,
      input.explorerBinding,
      input.idleExpiresAt,
    ],
  );
  return result.rowCount === 1;
}

export async function endExplorerAuthorization(
  client: PoolClient,
  registration: RegistrationContext,
  refreshDigest: Buffer,
): Promise<void> {
  await client.query(
    `update control.explorer_authorization set ended_at = statement_timestamp()
     where registration_id = $1 and client_id = $2 and scope_id = $3
       and refresh_digest = $4 and ended_at is null`,
    [registration.registration_id, registration.client_id, registration.scope_id, refreshDigest],
  );
}

export async function endExplorerCode(
  client: PoolClient,
  registration: RegistrationContext,
  codeDigest: Buffer,
): Promise<void> {
  await client.query(
    `update control.explorer_login_flow set ended_at = statement_timestamp()
     where registration_id = $1 and client_id = $2 and scope_id = $3
       and code_digest = $4 and consumed_at is null and ended_at is null`,
    [registration.registration_id, registration.client_id, registration.scope_id, codeDigest],
  );
}
