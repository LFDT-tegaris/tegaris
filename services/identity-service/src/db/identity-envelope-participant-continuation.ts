import { isDeepStrictEqual } from 'node:util';
import type { PoolClient } from 'pg';
import { decodeEnvelopeProposal } from '@openpc/security-kernel';
import {
  AuthorityFenceError,
  fenceBoundAuthorities,
  fenceDurableAuthorities,
  type BoundAuthority,
  type AuthorityFence,
} from './authority-fence.js';
import { captureFencedEnvelopeAuthority } from './identity-envelope-authority.js';
import {
  fenceEnvelopeProposalParticipants,
  type EnvelopeGovernanceScope,
  type StoredEnvelopeProposal,
} from './identity-envelope-proposal.js';
import {
  assertParticipantEnvelopeAdministrator,
  assertParticipantEnvelopeLimit,
  participantEnvelopeBusinessActor,
} from './identity-envelope-participant-authority.js';

/** Submission resolves an existing immutable local proposal. The original grant
 * remains current without reviving its old session; today's actor is fenced too. */
export async function fenceParticipantEnvelopeProposal(
  client: PoolClient,
  owner: EnvelopeGovernanceScope,
  stored: StoredEnvelopeProposal,
  current: BoundAuthority,
  makerMustMatch: boolean,
) {
  const proposal = decodeEnvelopeProposal(stored.bytes);
  const actor = participantEnvelopeBusinessActor(current, 'ID-OP-ENVELOPE-CREATE');
  if (
    proposal.issuance !== 'PARTICIPANT_ROOT' ||
    proposal.issuer.kind !== 'PARTICIPANT' ||
    stored.targetParticipantId !== owner.participantId ||
    proposal.participantId !== owner.participantId ||
    proposal.issuer.authority.participantId !== owner.participantId ||
    actor.resourceId !== stored.envelopeId ||
    (makerMustMatch && actor.principalId !== stored.makerPrincipalId)
  )
    throw new AuthorityFenceError();
  const epoch = await fenceEnvelopeProposalParticipants(client, owner, stored.targetParticipantId);
  if (epoch !== proposal.participantEpoch || epoch !== proposal.authorityEpoch)
    throw new AuthorityFenceError();
  await assertParticipantEnvelopeAdministrator(client, owner, actor);
  await fenceDurableAuthorities(client, owner.participantId, [stored.issuerAuthority.durable], {}, [
    actor,
  ]);
  await assertParticipantEnvelopeLimit(client, owner, actor, proposal, proposal.issuer);
  await fenceBoundAuthorities(client, owner.participantId, [actor]);
  const captured = await captureFencedEnvelopeAuthority(client, owner.participantId, actor, true);
  if (makerMustMatch && !isDeepStrictEqual(captured, stored.issuerAuthority))
    throw new AuthorityFenceError();
  return captured;
}

/** Activation retains immutable submission evidence and independently verifies
 * the current actors. It never treats an old approval as current authority. */
export async function fenceParticipantEnvelopeActivation(
  client: PoolClient,
  owner: EnvelopeGovernanceScope,
  stored: StoredEnvelopeProposal,
  currentMaker: BoundAuthority,
  currentChecker: BoundAuthority,
  dependencies: { authorities: readonly BoundAuthority[]; rows: AuthorityFence },
) {
  const proposal = decodeEnvelopeProposal(stored.bytes);
  const maker = participantEnvelopeBusinessActor(currentMaker, 'ID-OP-ENVELOPE-ACTIVATE');
  const checker = participantEnvelopeBusinessActor(currentChecker, 'ID-OP-ENVELOPE-ACTIVATE');
  if (
    owner.actionIntentId !== 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1' ||
    proposal.issuance !== 'PARTICIPANT_ROOT' ||
    proposal.issuer.kind !== 'PARTICIPANT' ||
    proposal.participantId !== owner.participantId ||
    stored.targetParticipantId !== owner.participantId ||
    proposal.issuer.authority.participantId !== owner.participantId ||
    stored.state !== 'APPROVED' ||
    stored.version !== '3' ||
    !stored.submissionMaker ||
    !stored.submissionChecker ||
    !stored.submissionCheckerAuthority ||
    maker.principalId === checker.principalId ||
    [maker, checker].some((actor) => actor.resourceId !== stored.envelopeId) ||
    !isDeepStrictEqual(stored.submissionMaker.authority, stored.issuerAuthority.binding) ||
    !isDeepStrictEqual(
      stored.submissionChecker.authority,
      stored.submissionCheckerAuthority.binding,
    )
  )
    throw new AuthorityFenceError();
  const epoch = await fenceEnvelopeProposalParticipants(client, owner, stored.targetParticipantId);
  if (epoch !== proposal.participantEpoch || epoch !== proposal.authorityEpoch)
    throw new AuthorityFenceError();
  for (const actor of [maker, checker])
    await assertParticipantEnvelopeAdministrator(client, owner, actor);
  await fenceDurableAuthorities(
    client,
    owner.participantId,
    [stored.issuerAuthority.durable, stored.submissionCheckerAuthority.durable],
    dependencies.rows,
    [...dependencies.authorities, maker, checker],
  );
  for (const actor of [maker, checker])
    await assertParticipantEnvelopeLimit(client, owner, actor, proposal, proposal.issuer);
  return {
    maker: await captureFencedEnvelopeAuthority(client, owner.participantId, maker, true),
    checker: await captureFencedEnvelopeAuthority(client, owner.participantId, checker, true),
  };
}
