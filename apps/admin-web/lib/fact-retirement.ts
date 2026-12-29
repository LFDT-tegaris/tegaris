import { z } from 'zod';
const reference = z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/u);
const common = {
  candidateId: z.string().min(1),
  payloadBytes: z.string(),
  evidenceId: reference,
  retentionPolicyId: reference,
  hostDigest: z.string().regex(/^[0-9a-f]{64}$/u),
  archiveAcknowledgements: z.number().int().nonnegative(),
  nativeSourceCheck: z.literal('REQUIRED_AT_ADMISSION'),
};
export const factRetirementSummary = z.discriminatedUnion('class', [
  z.object({
    ...common,
    class: z.literal('ADMITTED_FACT'),
    factId: z.string(),
    factGenerationId: z.string(),
    canonicalGeneration: z.string(),
    signedFactDigest: z.string(),
  }),
  z.object({
    ...common,
    class: z.literal('CANDIDATE_PROJECTION'),
    generationId: z.string(),
    partitionId: z.string(),
    payloadDigest: z.string(),
  }),
]);
export type FactRetirementSummary = z.infer<typeof factRetirementSummary>;
export const factRetirementInput = z.object({
  evidenceId: reference,
  hostDigest: z.string().regex(/^[0-9a-f]{64}$/u),
  retentionPolicyId: reference,
});
export type FactRetirementInput = z.infer<typeof factRetirementInput>;
export function isFactRetirement(
  kind: string,
): kind is 'evidence-deletion-fact' | 'evidence-deletion-candidate' {
  return kind === 'evidence-deletion-fact' || kind === 'evidence-deletion-candidate';
}
