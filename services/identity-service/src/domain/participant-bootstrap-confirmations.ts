import type { PoolClient } from 'pg';

import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { IdentityKernelError } from './identity-errors.js';
import { initialAdministratorConfirmationDigest } from './initial-participant-authority.js';

export async function readActiveBootstrapConfirmations(
  client: PoolClient,
  participantId: string,
  mandateId: string,
) {
  const confirmations = await client.query<{
    invitation_id: string;
    membership_id: string;
    credential_id: string;
    challenge_id: string;
    intent_digest: Buffer;
    challenge: string;
    assertion: string;
  }>(
    `select invitation_id,membership_id,credential_id,challenge_id,intent_digest,challenge,assertion
     from control.participant_bootstrap_invitee
     where participant_id=$1 and mandate_id=$2 and state='ACTIVE' order by position`,
    [participantId, mandateId],
  );
  if (confirmations.rowCount !== 2)
    throw new IdentityKernelError(onboardingErrors.invalidAuthentication);
  return confirmations.rows.map((confirmation) => ({
    membershipId: confirmation.membership_id,
    digest: initialAdministratorConfirmationDigest({
      invitationId: confirmation.invitation_id,
      membershipId: confirmation.membership_id,
      credentialId: confirmation.credential_id,
      challengeId: confirmation.challenge_id,
      intentDigest: `sha256:${confirmation.intent_digest.toString('hex')}`,
      challenge: confirmation.challenge,
      assertion: confirmation.assertion,
    }),
  }));
}
