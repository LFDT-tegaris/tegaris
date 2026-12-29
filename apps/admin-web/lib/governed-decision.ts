import { z } from 'zod';
import { simulationActor } from './event-simulation';
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const reference = z
  .string()
  .regex(
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
  );
export const governedDecision = z.strictObject({
  actor: simulationActor,
  phase: z.literal('APPROVING'),
  approvalId: z.uuidv7(),
  candidateDigest: digest,
  revision: z.string().regex(/^(0|[1-9][0-9]*)$/u),
  makerSubjectRef: reference,
});
export type GovernedDecisionRecord = z.infer<typeof governedDecision>;
