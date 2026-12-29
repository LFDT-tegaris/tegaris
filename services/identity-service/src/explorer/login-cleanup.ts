import type { PoolClient } from 'pg';

const expiryBatchSize = 100;

/** Cleanup never extends access. Each read checks expiry even if these records
 * have yet to be removed. Keep the login anchor until its dependents are gone.
 */
export async function cleanupExpiredExplorerLogins(client: PoolClient) {
  const authorizations = await client.query(
    `delete from control.explorer_authorization a using (
       select sid from control.explorer_authorization
       where absolute_expires_at <= statement_timestamp()
       order by absolute_expires_at, sid
       limit $1 for update skip locked
     ) expired where a.sid = expired.sid`,
    [expiryBatchSize],
  );
  const flows = await client.query(
    `delete from control.explorer_login_flow f using (
       select flow_id from control.explorer_login_flow
       where expires_at <= statement_timestamp()
       order by expires_at, flow_id
       limit $1 for update skip locked
     ) expired where f.flow_id = expired.flow_id`,
    [expiryBatchSize],
  );
  const logins = await client.query(
    `delete from control.explorer_verified_login l using (
       select login_ref from control.explorer_verified_login candidate
       where expires_at <= statement_timestamp()
         and not exists (select 1 from control.explorer_authorization a where a.login_ref = candidate.login_ref)
         and not exists (select 1 from control.explorer_login_flow f where f.login_ref = candidate.login_ref)
       order by expires_at, login_ref
       limit $1 for update skip locked
     ) expired where l.login_ref = expired.login_ref`,
    [expiryBatchSize],
  );
  return {
    authorizations: authorizations.rowCount ?? 0,
    flows: flows.rowCount ?? 0,
    logins: logins.rowCount ?? 0,
  };
}
