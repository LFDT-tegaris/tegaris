import type { PoolClient } from 'pg';
import type { ExplorerRegistration } from './registration.js';

type FlowContext = Pick<ExplorerRegistration, 'registration_id' | 'client_id' | 'scope_id'>;
type BrowserCustody = { flowDigest: Buffer; custodyDigest: Buffer };

const safePendingProviderFlow = `flow_id = $1 and custody_digest = $2 and registration_id = $3
  and client_id = $4 and scope_id = $5 and expires_at > statement_timestamp()
  and ended_at is null and login_ref is null and code_digest is null`;

const flowParameters = (registration: FlowContext, custody: BrowserCustody) => [
  custody.flowDigest,
  custody.custodyDigest,
  registration.registration_id,
  registration.client_id,
  registration.scope_id,
];

export async function readExplorerProviderState(
  client: PoolClient,
  registration: FlowContext,
  custody: BrowserCustody,
) {
  const result = await client.query<{ state_sealed: Buffer; csrf_digest: Buffer }>(
    `select state_sealed, csrf_digest from control.explorer_login_flow where ${safePendingProviderFlow}`,
    flowParameters(registration, custody),
  );
  return result.rows[0];
}

/** One successful browser start and one successful provider return can change
 * the encrypted state. The comparison also prevents a stale form from winning.
 */
export async function replaceExplorerProviderState(
  client: PoolClient,
  registration: FlowContext,
  custody: BrowserCustody,
  previous: Buffer,
  next: Buffer,
  csrfDigest: Buffer | null,
): Promise<boolean> {
  const result = await client.query(
    `update control.explorer_login_flow set state_sealed = $7
     where ${safePendingProviderFlow} and state_sealed = $6
       and ($8::bytea is null or csrf_digest = $8)`,
    [...flowParameters(registration, custody), previous, next, csrfDigest],
  );
  return result.rowCount === 1;
}

/** Only the request that won the provider claim can close that return. */
export async function endClaimedExplorerProviderReturn(
  client: PoolClient,
  registration: FlowContext,
  custody: BrowserCustody,
  claimedState: Buffer,
): Promise<boolean> {
  const result = await client.query(
    `update control.explorer_login_flow set ended_at = statement_timestamp()
     where ${safePendingProviderFlow} and state_sealed = $6`,
    [...flowParameters(registration, custody), claimedState],
  );
  return result.rowCount === 1;
}
