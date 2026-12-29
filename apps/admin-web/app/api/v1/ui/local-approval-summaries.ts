import { grantApprovalSummary } from '../../../../../../services/participant-service/src/contracts/grant-approval-summary';
import { z } from 'zod';
import type { NextRequest } from 'next/server';
import {
  approvalPageSchema,
  digestSchema,
  isResponse,
  ownerJson,
  publicHeaders,
} from './local-governance-api';
import { safeProblem, type IdentitySession, type LocalConfig } from './local-runtime';

const summarySchema = z.discriminatedUnion('family', [
  z.strictObject({
    family: z.literal('role'),
    candidateDigest: digestSchema,
    mutation: z.enum(['CREATE', 'ARCHIVE']),
    label: z.string().min(1).max(160),
  }),
  z.strictObject({
    family: z.literal('grant'),
    candidateDigest: digestSchema,
    mutation: grantApprovalSummary.shape.mutation,
    kind: z.enum(['assignment', 'delegation']),
    principalId: z.uuid(),
    roleId: z.uuid().nullable(),
  }),
]);

async function readSummaryOwner<T>(
  response: Response | undefined,
  schema: z.ZodType<T>,
  request: NextRequest,
  family: 'role' | 'grant',
  stage: 'approval-page' | 'proposal-summaries',
) {
  let ownerCode: string | undefined;
  if (response && !response.ok) {
    const problem = await response
      .clone()
      .json()
      .catch(() => undefined);
    const code = problem?.code ?? problem?.error?.code;
    if (typeof code === 'string' && /^[A-Z0-9-]{1,80}$/u.test(code)) ownerCode = code;
  }
  const result = await ownerJson(response, schema, request);
  if (isResponse(result))
    process.stderr.write(
      JSON.stringify({
        event: 'approval_summary_owner_read_failed',
        family,
        stage,
        reason: !response ? 'TRANSPORT' : response.ok ? 'RESPONSE_CONTRACT' : 'OWNER_RESPONSE',
        ownerStatus: response?.status ?? null,
        ownerCode,
        resultStatus: result.status,
      }) + '\n',
    );
  return result;
}

/** Read one bounded approval page, then disclose only proposals the owner permits this actor to read. */
export async function readApprovalSummaries(
  runtime: LocalConfig,
  session: IdentitySession,
  request: NextRequest,
  family: 'role' | 'grant',
  cursor: string | null,
) {
  const limit = z.coerce
    .number()
    .int()
    .min(1)
    .max(50)
    .default(25)
    .safeParse(request.nextUrl.searchParams.get('limit') ?? undefined);
  if (!limit.success) return safeProblem('PC-DATA-6004', request);
  const query = new URLSearchParams({
    limit: String(limit.data),
    sort: '-updatedAt',
    family,
  });
  if (cursor) query.set('cursor', cursor);
  const response = await fetch(`${runtime.publicApiUrl}/api/v1/approval-requests?${query}`, {
    cache: 'no-store',
    headers: publicHeaders(runtime, session),
  }).catch(() => undefined);
  const page = await readSummaryOwner(
    response,
    approvalPageSchema,
    request,
    family,
    'approval-page',
  );
  if (isResponse(page)) return page;
  if (!page.items.length)
    return {
      approvals: [],
      nextCursor: page.nextCursor,
      completeness: page.completeness,
    };
  const digests = [...new Set(page.items.map((item) => item.candidateDigest))];
  // At most two owner batches: every item still passes the owner's current
  // authorization/fenced read, without filling its four-connection DB pool.
  const split = Math.ceil(digests.length / 2);
  const batches = [digests.slice(0, split), digests.slice(split)].filter((batch) => batch.length);
  const candidateSchema = z.strictObject({
    items: z.array(z.record(z.string(), z.unknown())).max(50),
  });
  const results = await Promise.all(
    batches.map(async (batch) => {
      const summaryQuery = new URLSearchParams({ family, digests: batch.join(',') });
      const candidateResponse = await fetch(
        `${runtime.publicApiUrl}/v1/participants/${session.participantId}/approval-summaries?${summaryQuery}`,
        {
          cache: 'no-store',
          headers: {
            'Authorization': `Bearer ${session.sessionToken}`,
            'OpenPC-Privacy-Domain-ID': `urn:openpc:privacy-domain:${session.privacyDomainId}`,
          },
        },
      ).catch(() => undefined);
      const result = await readSummaryOwner(
        candidateResponse,
        candidateSchema,
        request,
        family,
        'proposal-summaries',
      );
      if (isResponse(result)) return result;
      if (result.items.some((item) => !batch.includes(String(item.candidateDigest))))
        return safeProblem('PC-INTEGRATION-5001', request);
      return result;
    }),
  );
  for (const result of results) {
    if (isResponse(result)) return result;
  }
  const candidates = {
    items: results.flatMap((result) => (isResponse(result) ? [] : result.items)),
  };
  const parsed = z
    .array(summarySchema)
    .safeParse(candidates.items.map((item) => ({ ...item, family })));
  if (
    !parsed.success ||
    parsed.data.some((item) => item.family !== family || !digests.includes(item.candidateDigest)) ||
    new Set(parsed.data.map((item) => item.candidateDigest)).size !== parsed.data.length
  ) {
    process.stderr.write(
      JSON.stringify({
        event: 'approval_summary_projection_rejected',
        family,
        stage: 'summary-projection',
        reason: !parsed.success ? 'RESPONSE_CONTRACT' : 'RELATIONSHIP_MISMATCH',
        itemCount: candidates.items.length,
        requestedCount: digests.length,
        issues: parsed.success
          ? []
          : parsed.error.issues
              .slice(0, 5)
              .map((issue) => ({ code: issue.code, path: issue.path })),
      }) + '\n',
    );
    return safeProblem('PC-INTEGRATION-5001', request);
  }
  const byDigest = new Map(parsed.data.map((item) => [item.candidateDigest, item]));
  const approvals = page.items.flatMap((item) => {
    const summary = byDigest.get(item.candidateDigest);
    return summary ? [{ ...item, summary }] : [];
  });
  return {
    approvals,
    nextCursor: page.nextCursor,
    completeness: approvals.length === page.items.length ? page.completeness : ('UNKNOWN' as const),
  };
}
