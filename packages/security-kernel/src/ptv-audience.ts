import { z } from 'zod';

/** Public subject references only. Resolution never accepts caller-supplied roles or authority. */
export const ptvSubjectSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('HUMAN'), identitySubjectId: z.uuidv7() }),
  z.strictObject({
    kind: z.literal('WORKLOAD'),
    workloadId: z
      .string()
      .regex(
        /^urn:openpc:workload:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
      ),
  }),
]);
export type PtvSubjectReference = z.infer<typeof ptvSubjectSchema>;
export const maximumPtvAdditionalViewers = 256;
export const privateForSchema = z.array(ptvSubjectSchema).max(maximumPtvAdditionalViewers);

/** Parsing and normalization only; current scoped recipient eligibility is a separate owner check. */
export function normalizePrivateFor(value: unknown): PtvSubjectReference[] {
  const entries = privateForSchema.parse(value);
  const key = (subject: PtvSubjectReference) =>
    subject.kind === 'HUMAN'
      ? `HUMAN:${subject.identitySubjectId}`
      : `WORKLOAD:${subject.workloadId}`;
  const unique = new Map(entries.map((subject) => [key(subject), subject]));
  return [...unique].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, subject]) => subject);
}

/** Closed external second parameter, never forwarded as provider params. */
export const ptvSubmissionMetadataSchema = z.strictObject({ privateFor: privateForSchema });
