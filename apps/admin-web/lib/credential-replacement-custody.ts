'use client';
import { z } from 'zod';
import { simulationActor, sameSimulationActor, type SimulationActor } from './event-simulation';
import { savedCredentialReview } from './workbench-shared/lib/credential-workflow';

// Never remove a foreign or malformed record. A lost response does not prove failure.
export const credentialReplacementKey = 'openpc:credential-replacement:v1';
export const legacyCredentialReplacementKey = 'openpc:credential-workflow:v1';
export const credentialReplacementRecord = z.strictObject({
  actor: simulationActor,
  credentialId: z.uuid(),
  enrollmentId: z.uuid().optional(),
  review: savedCredentialReview.optional(),
  originalReviewToken: z.string().min(80).max(131072).optional(),
  pending: z.enum(['OPTIONS', 'PREPARE', 'SUBMIT', 'COMMIT', 'APPROVE']).optional(),
  approvalId: z.uuid().optional(),
  candidateDigest: z
    .string()
    .regex(/^sha256:[0-9a-f]{64}$/)
    .optional(),
  revision: z
    .string()
    .regex(/^(?:0|[1-9][0-9]*)$/)
    .optional(),
});
export type CredentialReplacementRecord = z.infer<typeof credentialReplacementRecord>;
export function credentialReplacementPresent() {
  try {
    return (
      localStorage.getItem(credentialReplacementKey) !== null ||
      localStorage.getItem(legacyCredentialReplacementKey) !== null
    );
  } catch {
    return true;
  }
}
export function readCredentialReplacement(actor: SimulationActor) {
  try {
    const raw = localStorage.getItem(credentialReplacementKey);
    const legacy = localStorage.getItem(legacyCredentialReplacementKey);
    if (legacy !== null) return { state: 'conflict' as const };
    if (raw === null) return { state: 'empty' as const };
    const parsed = credentialReplacementRecord.safeParse(JSON.parse(raw));
    if (!parsed.success || !sameSimulationActor(parsed.data.actor, actor))
      return { state: 'conflict' as const };
    return { state: 'saved' as const, value: parsed.data, raw };
  } catch {
    return { state: 'conflict' as const };
  }
}
export function saveCredentialReplacement(
  actor: SimulationActor,
  value: CredentialReplacementRecord,
  expectedRaw: string | null,
) {
  if (
    !sameSimulationActor(actor, value.actor) ||
    !credentialReplacementRecord.safeParse(value).success
  )
    throw Error('Invalid credential original');
  if (
    localStorage.getItem(legacyCredentialReplacementKey) !== null ||
    localStorage.getItem(credentialReplacementKey) !== expectedRaw
  )
    throw Error('Credential original changed');
  const next = JSON.stringify(value);
  localStorage.setItem(credentialReplacementKey, next);
  if (localStorage.getItem(credentialReplacementKey) !== next)
    throw Error('Credential original was not retained');
  return next;
}
