import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import type { BootstrapCustodyRow } from './bootstrap-invitation.js';

export function initialAdministratorPairIntent(
  custody: BootstrapCustodyRow,
  invitationId: string,
  membershipId: string,
): string {
  return canonicalAuthorizationDigest({
    mandateId: custody.mandate_id,
    participantId: custody.participant_id,
    participantEpoch: custody.participant_epoch,
    custodyGeneration: custody.custody_generation,
    invitationId,
    membershipId,
    candidateDigest: `sha256:${custody.candidate_digest.toString('hex')}`,
    operation: 'INITIAL_ADMINISTRATOR_PAIR_CONFIRMATION',
  });
}
