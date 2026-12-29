import type { PoolClient } from 'pg';
import {
  authorityEnvelopeDigest,
  encodeEnvelopeProposal,
  type EnvelopeProposal,
} from '@openpc/security-kernel';
import { usesRuntimeCeiling } from '../../../../packages/security-kernel/src/identity-envelope/scope-facets.js';
import type { TypedEnvelopeCreateCandidate } from '../../../participant-service/src/contracts/envelope.js';
import {
  AuthorityFenceError,
  fenceBoundAuthorities,
  type BoundAuthority,
} from './authority-fence.js';
import type { EnvelopeGovernanceScope } from './identity-envelope-proposal.js';
import { captureFencedEnvelopeAuthority } from './identity-envelope-authority.js';
import {
  assertParticipantEnvelopeAdministrator,
  assertParticipantEnvelopeLimit,
} from './identity-envelope-participant-authority.js';

/** Initial local entitlement only. Administration authorizes the management
 * command; the existing admitted ceiling independently limits runtime grants.
 * The caller holds the ordinary candidate/approval and Participant fences. */
export async function captureParticipantRootEnvelopeProposal(
  client: PoolClient,
  owner: EnvelopeGovernanceScope,
  input: TypedEnvelopeCreateCandidate,
  targetEpoch: string,
  maker: BoundAuthority,
  checker: BoundAuthority,
) {
  if (
    input.issuance !== 'PARTICIPANT_ROOT' ||
    input.participantId !== owner.participantId ||
    input.platformScopeReplacementId !== undefined ||
    maker.principalId === checker.principalId ||
    [maker, checker].some(
      (actor) =>
        actor.actionIntentId !== 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1' ||
        actor.catalogOperationId !== 'ID-OP-ENVELOPE-CREATE' ||
        actor.resourceId !== input.envelopeId ||
        actor.privacyDomainId !== owner.privacyDomainId ||
        actor.participantEpoch !== targetEpoch,
    ) ||
    !usesRuntimeCeiling(input.usable) ||
    !usesRuntimeCeiling(input.grantable)
  )
    throw new AuthorityFenceError();
  for (const actor of [maker, checker]) {
    await assertParticipantEnvelopeAdministrator(client, owner, actor);
  }
  await fenceBoundAuthorities(client, owner.participantId, [maker, checker]);
  const limit = await assertParticipantEnvelopeLimit(client, owner, maker, input);
  await assertParticipantEnvelopeLimit(client, owner, checker, input, limit);
  const issuerAuthority = await captureFencedEnvelopeAuthority(
    client,
    owner.participantId,
    maker,
    true,
  );
  const proposal: EnvelopeProposal = {
    envelopeId: input.envelopeId,
    semanticRevision: '1',
    participantId: owner.participantId,
    participantEpoch: targetEpoch,
    authorityEpoch: targetEpoch,
    delegationEpoch: '0',
    issuance: 'PARTICIPANT_ROOT',
    usable: input.usable,
    grantable: input.grantable,
    issuer: {
      kind: 'PARTICIPANT',
      authority: issuerAuthority.binding,
      platformContextId: limit.platformContextId,
      platformAuthorityEpoch: limit.platformAuthorityEpoch,
      platformAuthorityDigest: limit.platformAuthorityDigest,
      parent: null,
    },
  };
  const bytes = encodeEnvelopeProposal(proposal);
  return { proposal, bytes, digest: authorityEnvelopeDigest(bytes), issuerAuthority };
}
