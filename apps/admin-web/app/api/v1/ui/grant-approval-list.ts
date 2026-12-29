import { z } from 'zod';
import { grantApprovalPagination } from '../../../../lib/workbench-shared/lib/grant-approval-pagination';
import type { NextRequest } from 'next/server';
import {
  grantApprovalSummary,
  grantApprovalSummaryLimit,
  grantApprovalListItem,
} from '../../../../../../services/participant-service/src/contracts/grant-approval-summary';
import { approvalPageSchema, isResponse, ownerJson, publicHeaders } from './local-governance-api';
import { responseIds, safeProblem, type IdentitySession, type LocalConfig } from './local-runtime';

const grantListErrors = {
  invalidInput: 'PC-DATA-6004',
  invalidProjection: 'PC-INTEGRATION-5001',
} as const;

/** Exact-attempt grant list; full reviews are read only through the detail path. */
export async function readGrantApprovalList(
  runtime: LocalConfig,
  session: IdentitySession,
  request: NextRequest,
  cursor: string | null,
  sessionContextMs = 0,
) {
  const start = performance.now();
  const ids = responseIds(request);
  const limit = z.coerce
    .number()
    .int()
    .min(1)
    .max(grantApprovalPagination.maxPageSize)
    .default(grantApprovalPagination.defaultPageSize)
    .safeParse(request.nextUrl.searchParams.get('limit') ?? undefined);
  if (!limit.success) return safeProblem(grantListErrors.invalidInput, request);
  const query = new URLSearchParams({
    limit: String(limit.data),
    sort: '-updatedAt',
    family: 'grant',
    ...(cursor ? { cursor } : {}),
  });
  const page = await ownerJson(
    await fetch(`${runtime.publicApiUrl}/api/v1/approval-requests?${query}`, {
      cache: 'no-store',
      signal: request.signal,
      headers: publicHeaders(runtime, session, ids),
    }).catch(() => undefined),
    approvalPageSchema,
    request,
  );
  if (isResponse(page)) return page;
  const pageEnd = performance.now();
  const selectors = page.items.map((item) => ({
    approvalRequestId: item.approvalRequestId.slice(-36),
    candidateDigest: item.candidateDigest,
  }));
  const response = selectors.length
    ? await ownerJson(
        await fetch(
          `${runtime.publicApiUrl}/v1/participants/${session.participantId}/approval-summaries?${new URLSearchParams(
            {
              family: 'grant',
              digests: selectors.map((s) => s.candidateDigest).join(','),
              approvalRequestIds: selectors.map((s) => s.approvalRequestId).join(','),
            },
          )}`,
          {
            cache: 'no-store',
            signal: request.signal,
            headers: {
              'X-Request-ID': ids.requestId,
              'X-Correlation-ID': ids.correlationId,
              'Authorization': `Bearer ${session.sessionToken}`,
              'OpenPC-Privacy-Domain-ID': `urn:openpc:privacy-domain:${session.privacyDomainId}`,
            },
          },
        ).catch(() => undefined),
        z.strictObject({ items: grantApprovalSummary.array().max(grantApprovalSummaryLimit) }),
        request,
      )
    : { items: [] };
  if (isResponse(response)) return response;
  const byId = new Map(response.items.map((item) => [item.approvalRequestId, item]));
  if (
    byId.size !== response.items.length ||
    response.items.some(
      (item) =>
        !selectors.some(
          (s) =>
            s.approvalRequestId === item.approvalRequestId &&
            s.candidateDigest === item.candidateDigest,
        ),
    )
  )
    return safeProblem(grantListErrors.invalidProjection, request);
  const approvals = page.items.flatMap((item) => {
    const summary = byId.get(item.approvalRequestId.slice(-36));
    return summary
      ? [
          grantApprovalListItem.parse({
            approvalRequestId: item.approvalRequestId,
            state: item.state,
            mutation: summary.mutation,
            kind: summary.kind,
            createdAt: item.createdAt,
          }),
        ]
      : [];
  });
  process.stderr.write(
    JSON.stringify({
      event: 'grant_approval_list_read_completed',
      requestId: ids.requestId,
      correlationId: ids.correlationId,
      sessionContextMs,
      requestedCount: page.items.length,
      returnedCount: approvals.length,
      approvalPageMs: Math.round(pageEnd - start),
      summaryMs: Math.round(performance.now() - pageEnd),
      elapsedMs: Math.round(performance.now() - start),
    }) + '\n',
  );
  return {
    approvals,
    nextCursor: page.nextCursor,
    completeness: approvals.length === page.items.length ? page.completeness : ('UNKNOWN' as const),
  };
}
