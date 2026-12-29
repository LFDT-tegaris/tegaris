import type { NextRequest } from 'next/server';
import {
  moduleSuccessorPreparationSchema,
  moduleSuccessorSelectionSchema,
} from '../../../../../../services/module-registry/src/module-successor-contract';
import { isResponse, ownerJson, publicHeaders } from './local-governance-api';
import { safeProblem, type IdentitySession, type LocalConfig } from './local-runtime';

/** The browser selects protected deployment evidence. Only the module owner
 * derives the current cohort, source generation and preservation references. */
export async function prepareModuleSuccessorReview(
  request: NextRequest,
  runtime: LocalConfig,
  session: IdentitySession,
  fields: Record<string, unknown>,
) {
  const selection = moduleSuccessorSelectionSchema.parse(fields);
  const query = new URLSearchParams({
    expectedRevision: selection.expectedRevision,
    comparisonDigest: selection.comparisonDigest,
  });
  const response = await fetch(
    `${runtime.publicApiUrl}/api/v1/modules/${encodeURIComponent(selection.targetRef)}/upgrade-candidate?${query}`,
    {
      cache: 'no-store',
      headers: publicHeaders(runtime, session),
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(30_000)]),
    },
  ).catch(() => undefined);
  const prepared = await ownerJson(response, moduleSuccessorPreparationSchema, request);
  if (isResponse(prepared)) return prepared;
  if (
    prepared.targetRef !== selection.targetRef ||
    prepared.expectedRevision !== selection.expectedRevision ||
    prepared.evidence.comparisonDigest !== selection.comparisonDigest
  )
    return safeProblem('PC-RUNTIME-3007', request);
  return prepared;
}
