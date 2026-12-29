import type { AuthenticatedActor, ParticipantKernel } from './participant-kernel.js';
import {
  grantApprovalSummaryAuthorizationLanes,
  type GrantApprovalSelector,
} from '../contracts/grant-approval-summary.js';

/** Coordinates bounded authorization; persistence and final custody remain with the owner. */
export async function readAuthorizedGrantApprovalSummaries(
  kernel: Pick<ParticipantKernel, 'grantApprovalSummaries' | 'fenceGrantApprovalSummaries'>,
  authenticated: AuthenticatedActor,
  participantId: string,
  privacyDomainId: string,
  selectors: readonly GrantApprovalSelector[],
  authorize: (
    resourceId: string,
    scope: 'ASSIGNMENTS' | 'OTHER',
  ) => Promise<AuthenticatedActor | undefined>,
) {
  const start = performance.now();
  const sources = await kernel.grantApprovalSummaries(
    authenticated,
    participantId,
    privacyDomainId,
    selectors,
  );
  const lookupEnd = performance.now();
  const authorizeSummary = async (source: (typeof sources)[number]) => {
    const authority = await authorize(source.resourceId, 'ASSIGNMENTS');
    if (!authority) return undefined;
    const authorities = [authority];
    if (source.requiresOther) {
      const full = await authorize(source.resourceId, 'OTHER');
      if (!full) return undefined;
      authorities.push(full);
    }
    return { source, authorities };
  };
  const admitted = [];
  for (let offset = 0; offset < sources.length; offset += grantApprovalSummaryAuthorizationLanes) {
    const batch = await Promise.all(
      sources.slice(offset, offset + grantApprovalSummaryAuthorizationLanes).map(authorizeSummary),
    );
    admitted.push(...batch.filter((item) => item !== undefined));
  }
  const authorizationEnd = performance.now();
  const current = await kernel.fenceGrantApprovalSummaries(
    authenticated,
    participantId,
    privacyDomainId,
    admitted,
  );
  const items = current.map(
    ({ resourceId: _resourceId, requiresOther: _requiresOther, ...summary }) => summary,
  );
  return {
    items,
    timings: {
      lookupMs: Math.round(lookupEnd - start),
      authorizationMs: Math.round(authorizationEnd - lookupEnd),
      fenceMs: Math.round(performance.now() - authorizationEnd),
      elapsedMs: Math.round(performance.now() - start),
    },
  };
}
