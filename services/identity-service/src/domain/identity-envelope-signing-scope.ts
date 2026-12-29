import { decodeEnvelopeProposal } from '@openpc/security-kernel';
import {
  assertFactProducerCeilingFacet,
  hasRuntimeScope,
  runtimeCeilingPrivacyIds,
} from '../../../../packages/security-kernel/src/identity-envelope/scope-facets.js';
import { AuthorityFenceError } from '../db/authority-fence.js';

/** Canonical 24034 signs with target-scoped trust; approval/journal ownership
 * stays with the issuer. A supplied target or the issuer's key is insufficient. */
export function envelopeSigningScope(
  owner: { participantId: string; privacyDomainId: string },
  stored: {
    bytes: Buffer;
    targetParticipantId: string;
    issuerAuthority: { durable: { grant: { privacyDomainId: string } } };
  },
) {
  const proposal = decodeEnvelopeProposal(stored.bytes);
  if (
    proposal.issuer.authority.participantId !== owner.participantId ||
    stored.issuerAuthority.durable.grant.privacyDomainId !== owner.privacyDomainId ||
    proposal.participantId !== stored.targetParticipantId
  )
    throw new AuthorityFenceError();
  if (proposal.participantId === owner.participantId) return { ...owner };
  const privacy = runtimeCeilingPrivacyIds(proposal);
  if (
    proposal.issuer.kind !== 'PLATFORM' ||
    proposal.issuance !== 'PLATFORM_ROOT' ||
    privacy.length !== 1
  )
    throw new AuthorityFenceError();
  const runtime = hasRuntimeScope(proposal.usable);
  for (const scope of [proposal.usable, proposal.grantable]) {
    const selected = runtime ? scope.runtime : scope.administration;
    if (
      hasRuntimeScope(scope) !== runtime ||
      selected.privacyDomainIds.length !== 1 ||
      selected.privacyDomainIds[0] !== privacy[0] ||
      (scope.administration.resourceIds.length === 0) !== runtime
    )
      throw new AuthorityFenceError();
    try {
      assertFactProducerCeilingFacet(scope, proposal.participantId, privacy[0]!);
    } catch {
      throw new AuthorityFenceError();
    }
  }
  return { participantId: proposal.participantId, privacyDomainId: privacy[0]! };
}
