import type { PoolClient } from 'pg';
import {
  ConfigurationRepositoryError,
  configurationErrorCodes,
} from '../../../control-api/src/configuration/persistence/types.js';

/** Release writers take the global catalog before the Participant admission
 * fence, matching inventory readers. Never upgrade that fence after retaining
 * Participant rows: a reader can already hold the catalog while awaiting them.
 * Contention aborts the transaction without changing its approved intent. */
export async function lockModuleReleaseAdmission(
  client: PoolClient,
  scope: { readonly participantId: string; readonly privacyDomainId: string },
) {
  const result = await client.query<{ acquired: boolean }>(
    'select pg_try_advisory_xact_lock(hashtextextended($1,0)) acquired',
    ['module-release-catalog'],
  );
  if (result.rows[0]?.acquired !== true)
    throw new ConfigurationRepositoryError(configurationErrorCodes.conflict);
  await lockModuleAdmission(client, scope);
}

/** Acquired after authority rows and before lifecycle aggregates/version rows. */
export async function lockModuleAdmission(
  client: PoolClient,
  scope: { readonly participantId: string; readonly privacyDomainId: string },
  shared = false,
) {
  await client.query(
    shared
      ? 'select pg_advisory_xact_lock_shared(hashtextextended($1,0))'
      : 'select pg_advisory_xact_lock(hashtextextended($1,0))',
    [`module-admission:${scope.participantId}:${scope.privacyDomainId}`],
  );
}
