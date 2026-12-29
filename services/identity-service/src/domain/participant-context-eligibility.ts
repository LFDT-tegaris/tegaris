/** Platform operators use the Platform workspace. Participant access uses a
 * separately authorized Participant principal, even for the same OIDC identity. */
export function canSelectParticipantContext(principalKind: string): boolean {
  return principalKind !== 'PLATFORM_OPERATOR';
}
