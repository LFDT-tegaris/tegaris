/** Stable contract identifiers shared by the onboarding owners. */
export const onboardingOperations = {
  createParticipant: 'ID-OP-PARTICIPANT-CREATE',
  acceptInitialAdministrator: 'ID-OP-PARTICIPANT-FIRST-ADMIN-ACCEPT',
  rotateInitialAdministrator: 'ID-OP-PARTICIPANT-FIRST-ADMIN-ROTATE',
  revokeInitialAdministrator: 'ID-OP-PARTICIPANT-FIRST-ADMIN-REVOKE',
  createRole: 'ID-OP-ROLE-CREATE',
  archiveRole: 'ID-OP-ROLE-ARCHIVE',
  createInvitation: 'ID-OP-INVITATION-CREATE',
  resendInvitation: 'ID-OP-INVITATION-RESEND',
  revokeInvitation: 'ID-OP-INVITATION-REVOKE',
  createAssignment: 'ID-OP-ASSIGNMENT-CREATE',
  narrowAssignmentScope: 'ID-OP-ASSIGNMENT-NARROW-SCOPE',
  revokeAssignment: 'ID-OP-ASSIGNMENT-REVOKE',
  provisionPrincipal: 'ID-OP-PRINCIPAL-PROVISION',
  issueWorkload: 'ID-OP-WORKLOAD-ISSUE',
  rotateWorkload: 'ID-OP-WORKLOAD-ROTATE',
  activatePrincipal: 'ID-OP-PRINCIPAL-ACTIVATE',
  suspendPrincipal: 'ID-OP-PRINCIPAL-SUSPEND',
  removeMembership: 'ID-OP-MEMBERSHIP-REMOVE',
  issueDelegation: 'ID-OP-DELEGATION-ISSUE',
  revokeDelegation: 'ID-OP-DELEGATION-REVOKE',
  verifyWebAuthn: 'ID-OP-WEBAUTHN-VERIFY',
} as const;

export const onboardingActions = {
  createParticipant: 'ACT-PARTICIPANTS_CREATE_RESOURCE-V1',
  activateParticipant: 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1',
  updateParticipant: 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1',
  createMember: 'ACT-PARTICIPANT_CREATE_MEMBER-V1',
  createSession: 'ACT-IDENTITY_CREATE_SESSION-V1',
  deleteSession: 'ACT-IDENTITY_DELETE_SESSION-V1',
  readParticipant: 'ACT-PARTICIPANTS_READ_RESOURCE-V1',
  readParticipants: 'ACT-PARTICIPANTS_READ_COLLECTION-V1',
  readApproval: 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1',
  readApprovals: 'ACT-APPROVAL_REQUESTS_READ_COLLECTION-V1',
  readEffectiveAccess: 'ACT-POLICY_READ_EFFECTIVE_ACCESS-V1',
  createApproval: 'ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1',
  updateApproval: 'ACT-APPROVAL_REQUESTS_UPDATE_RESOURCE-V1',
  approveRequest: 'ACT-POLICY_APPROVE_REQUEST-V1',
} as const;

/** Digests identify the registered action semantics; retain them with the action ID. */
export const onboardingActionDigests = {
  updateApproval: 'sha256:dd2b80258905498007f0de87338d5044e8d7bb9b5d12d8336f28a67cdd9c2be9',
  readParticipant: 'sha256:73a4a8e0cc469d63163715b94ce3882d4a66e86e3d7799cb7089dd3c5aff8ad0',
  updateParticipant: 'sha256:bec5bb71e10db36e744f98a55dd6b54a0c42f9f55b73ac322a1de6e8592fd529',
  createMember: 'sha256:831ef2e7e3b05e92f8a950cfc4e8bdacb5463889654759aa1fd88c59da50513f',
  createApproval: 'sha256:c86183ee9e432405de0d145e007846fc9511a43bec274a055ad43b1ccbc207f9',
  approveRequest: 'sha256:460403d23ce1c8fb48362b045fb558200fb3ea7ab73469546730b067c1d63cd8',
} as const;

export const onboardingErrors = {
  staleAuthority: 'PC-IDENTITY-1001',
  invalidMutationAuthority: 'PC-AUTH-0005',
  invalidAuthentication: 'PC-AUTH-0002',
  invalidSession: 'PC-AUTH-0003',
  invalidAssignment: 'PC-IDENTITY-1002',
  unavailableAuthority: 'PC-IDENTITY-1004',
  makerCheckerSeparationFailed: 'PC-IDENTITY-1005',
  approvalNotAuthorized: 'PC-POLICY-2004',
  resourceNotFound: 'PC-IDENTITY-1008',
} as const;
