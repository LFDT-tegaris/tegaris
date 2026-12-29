import type { PoolClient } from 'pg';
import {
  readRuntimeCeilingAdmission,
  selectRuntimeCeilingBound,
} from '../../../../packages/security-kernel/src/runtime-ceiling.js';
import type { EnvelopeProposal } from '../../../../packages/security-kernel/src/identity-envelope/types.js';
import type { readCurrentPlatformScope } from './platform-envelope-scope.js';
import { AuthorityFenceError } from './authority-fence.js';
import { selectCurrentRuntimeCeiling } from './runtime-ceiling-reads.js';
import {
  assertFactProducerCeilingFacet,
  runtimeCeilingPrivacyIds,
} from '../../../../packages/security-kernel/src/identity-envelope/scope-facets.js';

type CurrentRoot = Awaited<ReturnType<typeof readCurrentPlatformScope>>;
/** An explicit governed runtime contribution. Never merge its permission with
 * the administrative root or interpret missing ceiling state as permission. */
export async function runtimeCeilingRootForTarget(
  client: PoolClient,
  root: CurrentRoot,
  targetParticipantId: string,
  permission: Pick<EnvelopeProposal, 'usable' | 'grantable'>,
) {
  const privacyIds = runtimeCeilingPrivacyIds(permission);
  if (privacyIds.length !== 1) throw new AuthorityFenceError();
  const row = await selectCurrentRuntimeCeiling(client, {
    platformContextId: root.platformContextId,
    platformEpoch: root.platformAuthorityEpoch,
    targetParticipantId,
    targetPrivacyDomainId: privacyIds[0]!,
  });
  if (
    !row ||
    row.participantId !== root.ownerParticipantId ||
    row.privacyDomainId !== root.installationPrivacyDomainId ||
    row.platformDigest.toString('hex') !== root.platformAuthorityDigest.slice(7)
  )
    throw new AuthorityFenceError();
  try {
    const ceiling = readRuntimeCeilingAdmission(row);
    assertFactProducerCeilingFacet(ceiling.scope, targetParticipantId, privacyIds[0]!);
    return {
      ...root,
      grantable: selectRuntimeCeilingBound(ceiling, permission),
      platformAuthorityDigest: `sha256:${row.admissionDigest.toString('hex')}`,
    };
  } catch {
    throw new AuthorityFenceError();
  }
}
export async function runtimeCeilingRootForProposal(
  client: PoolClient,
  root: CurrentRoot,
  proposal: EnvelopeProposal,
) {
  const selected = await runtimeCeilingRootForTarget(
    client,
    root,
    proposal.participantId,
    proposal,
  );
  if (
    proposal.issuer.platformAuthorityDigest !== selected.platformAuthorityDigest ||
    proposal.issuer.platformAuthorityEpoch !== selected.platformAuthorityEpoch
  )
    throw new AuthorityFenceError();
  return selected;
}
