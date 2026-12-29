import type { PoolClient } from 'pg';
import type { ExplorerRegistration } from './registration.js';

type SessionRegistration = Pick<ExplorerRegistration, 'registration_id' | 'client_id' | 'scope_id'>;

interface StoredViewerContext {
  identity_subject_id: string;
  principal_id: string;
  participant_id: string;
  privacy_domain_id: string;
  target_id: string;
  credential_id: string;
  credential_revision: string;
  explorer_binding: Buffer;
  verified_until: Date;
  current_time: Date;
}

export interface StoredExplorerAuthorization extends StoredViewerContext {
  sid: string;
  idle_expires_at: Date;
  absolute_expires_at: Date;
}

const boundViewerProjection = `l.identity_subject_id, l.principal_id, l.participant_id,
  c.privacy_domain_id, c.target_id, c.explorer_binding, l.credential_id,
  l.credential_revision::text, l.expires_at as verified_until,
  statement_timestamp() as current_time`;

const boundViewerConditions = `c.registration_id = $1 and c.client_id = $2 and c.scope_id = $3
 and c.identity_subject_id = l.identity_subject_id and c.participant_id = l.participant_id
 and c.principal_id = l.principal_id and c.ended_at is null
 and l.ended_at is null and l.expires_at > statement_timestamp()`;

const registrationParameters = (registration: SessionRegistration) => [
  registration.registration_id,
  registration.client_id,
  registration.scope_id,
];

export async function readExplorerExchangeContext(
  client: Pick<PoolClient, 'query'>,
  registration: SessionRegistration & Pick<ExplorerRegistration, 'redirect_uri'>,
  codeDigest: Buffer,
  codeChallenge: string,
) {
  const result = await client.query<StoredViewerContext>(
    `select ${boundViewerProjection}
     from control.explorer_login_flow c join control.explorer_verified_login l using (login_ref)
     where ${boundViewerConditions} and c.code_digest = $4 and c.pkce_s256 = $5 and c.redirect_uri = $6
       and c.consumed_at is null and c.expires_at > statement_timestamp()
       and c.code_expires_at > statement_timestamp()`,
    [...registrationParameters(registration), codeDigest, codeChallenge, registration.redirect_uri],
  );
  return result.rows[0];
}

export async function readExplorerRefreshContext(
  client: Pick<PoolClient, 'query'>,
  registration: SessionRegistration,
  refreshDigest: Buffer,
) {
  const result = await client.query<StoredExplorerAuthorization>(
    `select ${boundViewerProjection}, c.sid, c.idle_expires_at, c.absolute_expires_at
     from control.explorer_authorization c join control.explorer_verified_login l using (login_ref)
     where ${boundViewerConditions} and c.refresh_digest = $4
       and c.idle_expires_at > statement_timestamp() and c.absolute_expires_at > statement_timestamp()`,
    [...registrationParameters(registration), refreshDigest],
  );
  return result.rows[0];
}

export type ExplorerSessionContext = NonNullable<
  Awaited<ReturnType<typeof readExplorerExchangeContext>>
>;
