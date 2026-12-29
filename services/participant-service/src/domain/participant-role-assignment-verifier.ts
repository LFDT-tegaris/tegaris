import type { InitialParticipantGrantVerifier } from '../../../identity-service/src/domain/initial-participant-authority-verifier.js';
import type { IdentityRuntimeVerifier } from '../../../identity-service/src/domain/identity-runtime-crypto.js';
import type { ParticipantRoleAssignmentRuntime } from './participant-role-assignment-commit.js';

/** Adapt the existing Identity trust port without giving Participant a private key. */
export function participantRoleAssignmentVerifier(
  identity: IdentityRuntimeVerifier,
  role: ParticipantRoleAssignmentRuntime,
): InitialParticipantGrantVerifier {
  return {
    verifyInitialParticipantAuthority: async (payload, signature) =>
      (await identity.verifyInitialParticipantAuthority?.(payload, signature)) === true,
    verifyParticipantAdministrationRoot: async (value, signature) =>
      (await identity.verifyParticipantAdministrationRoot?.(value, signature)) === true,
    verifyParticipantRoleGrant: async (value, signature) =>
      (await identity.verifyParticipantRoleGrant?.(value, signature)) === true,
    verifyParticipantInvitationRoleGrantV2: async (value, signature) =>
      (await identity.verifyParticipantInvitationRoleGrantV2?.(value, signature)) === true,
    verifyParticipantRoleAssignmentAuthority: async (value, signature) =>
      role.verifySigned(value, signature),
    verifyParticipantRoleAssignmentAuthorityV2: async (value, signature) =>
      role.verifySignedV2(value, signature),
    verifyCanonicalAssertion: async (payload, signature) =>
      (await identity.verifyCanonicalAssertion(payload, signature)) !== undefined,
  };
}
