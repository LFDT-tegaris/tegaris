'use client';
import { z } from 'zod';
import {
  recoveryActor,
  recoveryCandidate,
  recoveryCaseReadback,
  recoveryMutation,
  recoveryStepUp,
} from './workbench-shared/lib/recovery-workflow';
export const recoveryApproval = z.object({
  approvalRequestId: z.string(),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  state: z.string(),
  revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/),
  makerSubjectRef: z.string(),
  checkerSubjectRef: z.string().nullable(),
  proposal: z.object({
    mutation: recoveryMutation,
    resourceId: z.uuid(),
    expectedRevision: z.string(),
    state: z.string(),
    expiresAt: z.string(),
    candidate: recoveryCandidate,
    approval: z.object({ reason: z.string().nullable() }).optional(),
  }),
  stepUp: recoveryStepUp,
  recoveryContext: recoveryCaseReadback.optional(),
});
export const recoveryApprovalPage = z.object({
  actor: recoveryActor,
  approvals: z.array(recoveryApproval),
  approvalListAccess: z.enum(['AVAILABLE', 'DENIED', 'NOT_REQUESTED']),
  nextCursor: z.string().nullable(),
  completeness: z.enum(['COMPLETE', 'UNKNOWN']),
});
function canonical(value: unknown): string {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonical(obj[key])}`)
    .join(',')}}`;
}
export async function recoveryHash(value: unknown) {
  const result = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(value)));
  return `sha256:${Array.from(new Uint8Array(result), (x) => x.toString(16).padStart(2, '0')).join('')}`;
}
