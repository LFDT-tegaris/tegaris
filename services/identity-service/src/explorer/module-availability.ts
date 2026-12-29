import type { PoolClient } from 'pg';
import {
  lockParticipantModuleRead,
  readRequiredParticipantModuleClosure,
} from '../../../module-registry/src/db/module-lifecycle-store.js';
import { ParticipantModuleState } from '../../../module-registry/src/domain/module-lifecycle.js';
import type { RetainedModuleReleaseVerifier } from '../../../module-registry/src/domain/module-release.js';
import { privacyExplorerModuleId } from '../../../module-registry/src/generated/contracts.js';
import { explorerInstallationBinding, type ExplorerInstallationMember } from './module-binding.js';
import type { ExplorerRegistration } from './registration.js';

export const ExplorerModuleAvailability = {
  Absent: 'absent',
  Inactive: 'inactive',
  Unavailable: 'unavailable',
  VerifiedInstallation: 'verified-installation',
} as const;

type InstallationAvailability =
  | {
      status: Exclude<
        (typeof ExplorerModuleAvailability)[keyof typeof ExplorerModuleAvailability],
        typeof ExplorerModuleAvailability.VerifiedInstallation
      >;
    }
  | {
      status: typeof ExplorerModuleAvailability.VerifiedInstallation;
      binding: Buffer;
      members: readonly ExplorerInstallationMember[];
      committedAt: Date;
    };

const digest = (bytes: Buffer) => `sha256:${bytes.toString('hex')}`;

/** The caller must already hold a transaction with the exact scoped Identity
 * context. This reads the installation only. Serving-target adoption still
 * needs to be established before accepting the result for any Explorer action.
 */
export async function readExplorerInstallation(
  client: PoolClient,
  registration: ExplorerRegistration,
  scope: ExplorerRegistration['participants'][number],
  verify: RetainedModuleReleaseVerifier | undefined,
): Promise<InstallationAvailability> {
  if (
    !verify ||
    !registration.participants.some(
      (record) =>
        record.participant_id === scope.participant_id &&
        record.privacy_domain_id === scope.privacy_domain_id &&
        record.target_id === scope.target_id,
    )
  )
    return { status: ExplorerModuleAvailability.Unavailable };

  // Database failures escape so that the caller rolls back and cannot try
  // an older membership using the failed transaction.
  const context = await client.query<{ matches: boolean }>(
    `select openpc.assert_request_context(true),
       openpc.matches_participant($1) and openpc.matches_privacy($2) as matches`,
    [scope.participant_id, scope.privacy_domain_id],
  );
  if (context.rows[0]?.matches !== true) return { status: ExplorerModuleAvailability.Unavailable };
  await lockParticipantModuleRead(client, scope.participant_id, scope.privacy_domain_id);
  const result = await client.query<{ state: string; updated_at: Date }>(
    `select i.state, i.updated_at from control.module_installation i
     join control.module_version v using (module_version_id)
     where i.participant_id = $1 and i.privacy_domain_id = $2 and v.module_id = $3
     limit 2`,
    [scope.participant_id, scope.privacy_domain_id, privacyExplorerModuleId],
  );
  if (result.rows.length === 0) return { status: ExplorerModuleAvailability.Absent };
  if (result.rows.length !== 1) return { status: ExplorerModuleAvailability.Unavailable };
  const { state, updated_at } = result.rows[0]!;
  if (state === ParticipantModuleState.Registered || state === ParticipantModuleState.Installed) {
    return { status: ExplorerModuleAvailability.Inactive };
  }
  if (state !== ParticipantModuleState.Enabled) {
    return { status: ExplorerModuleAvailability.Unavailable };
  }
  const verified = await readRequiredParticipantModuleClosure(
    client,
    scope.participant_id,
    scope.privacy_domain_id,
    privacyExplorerModuleId,
    verify,
    true,
    true,
  );
  const modules: ExplorerInstallationMember[] = verified.map(
    ({ stored, release, configuration }) => [
      release.manifest.metadata.id,
      stored.moduleInstallationId,
      stored.revision,
      digest(release.manifestDigest),
      digest(configuration.digest),
    ],
  );
  return {
    status: ExplorerModuleAvailability.VerifiedInstallation,
    binding: explorerInstallationBinding(registration, scope, modules),
    members: modules,
    committedAt: updated_at,
  };
}
