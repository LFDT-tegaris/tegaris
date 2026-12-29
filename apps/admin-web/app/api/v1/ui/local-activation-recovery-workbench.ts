import { uiProblemCodes } from '@openpc/ui-shell';
import type { NextRequest } from 'next/server';
import { z } from 'zod';
import { activationRecoverySourceSchema } from '../../../../../../services/module-registry/src/policy-activation-recovery-contract';
import { isResponse, ownerJson, publicHeaders } from './local-governance-api';
import { safeProblem, type IdentitySession, type LocalConfig } from './local-runtime';

/** Selection is editable; custody is obtained only from the current owner. */
export async function prepareActivationRecoveryReview(
  request: NextRequest,
  runtime: LocalConfig,
  session: IdentitySession,
  fields: Record<string, unknown>,
) {
  const selection = z
    .strictObject({
      targetRef: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/u),
      expectedRevision: z.string().regex(/^[1-9][0-9]*$/u),
    })
    .parse(fields);
  const response = await fetch(
    `${runtime.publicApiUrl}/api/v1/activation-occurrences/${encodeURIComponent(selection.targetRef)}/recovery-preview`,
    {
      cache: 'no-store',
      headers: publicHeaders(runtime, session),
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(15000)]),
    },
  ).catch(() => undefined);
  const source = await ownerJson(response, activationRecoverySourceSchema, request);
  if (isResponse(source)) return source;
  if (
    source.targetRef !== selection.targetRef ||
    source.expectedRevision !== selection.expectedRevision
  )
    return safeProblem(uiProblemCodes.staleContext, request);
  return source;
}
