import type { PoolClient } from 'pg';
import { readRequiredParticipantModuleClosure } from '../../../module-registry/src/db/module-lifecycle-store.js';
import { ParticipantModuleState } from '../../../module-registry/src/domain/module-lifecycle.js';
import type { RetainedModuleReleaseVerifier } from '../../../module-registry/src/domain/module-release.js';
import { privacyExplorerFeatureModuleIds } from '../../../module-registry/src/generated/contracts.js';
import type { ExplorerRegistration } from './registration.js';

const FeatureModuleState = {
  VerifiedActive: 'verified_active',
  KnownInactive: 'known_inactive',
  Unavailable: 'unavailable',
} as const;

type FeatureModuleStatus = (typeof FeatureModuleState)[keyof typeof FeatureModuleState];
const featureModuleIds = [...new Set(Object.values(privacyExplorerFeatureModuleIds).flat())];

export async function readExplorerFeatureModules(
  client: PoolClient,
  scope: ExplorerRegistration['participants'][number],
  verify: RetainedModuleReleaseVerifier,
): Promise<Record<string, FeatureModuleStatus>> {
  const current = await client.query<{ module_id: string; state: string }>(
    `select v.module_id, i.state from control.module_installation i
       join control.module_version v using (module_version_id)
       where i.participant_id = $1 and i.privacy_domain_id = $2 and v.module_id = any($3::text[])`,
    [scope.participant_id, scope.privacy_domain_id, featureModuleIds],
  );
  const states: Record<string, FeatureModuleStatus> = {};
  for (const moduleId of featureModuleIds) {
    const matches = current.rows.filter((row) => row.module_id === moduleId);
    const state = matches[0]?.state;
    if (
      !state ||
      (matches.length === 1 &&
        (state === ParticipantModuleState.Registered || state === ParticipantModuleState.Installed))
    ) {
      states[moduleId] = FeatureModuleState.KnownInactive;
      continue;
    }
    states[moduleId] = FeatureModuleState.Unavailable;
    if (matches.length !== 1 || state !== ParticipantModuleState.Enabled) continue;
    // A bad optional release must not starve the unrelated scopes or native
    // Identity publication. The required module fence is already held.
    await client.query('savepoint explorer_optional_module');
    try {
      await readRequiredParticipantModuleClosure(
        client,
        scope.participant_id,
        scope.privacy_domain_id,
        moduleId,
        verify,
        true,
        true,
      );
      states[moduleId] = FeatureModuleState.VerifiedActive;
    } catch {
      await client.query('rollback to savepoint explorer_optional_module');
    }
    await client.query('release savepoint explorer_optional_module');
  }
  return states;
}
