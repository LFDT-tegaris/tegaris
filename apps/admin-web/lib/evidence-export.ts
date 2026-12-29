import { z } from 'zod';
import { type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
export const evidenceExportDigest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
export const evidenceExportSequence = z
  .string()
  .regex(/^(0|[1-9][0-9]{0,19})$/u)
  .refine((value) => BigInt(value) <= 18446744073709551615n);
export const evidenceExportRange = z
  .object({
    streamId: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9:._-]{0,159}$/u),
    fromSequence: evidenceExportSequence,
    throughSequence: evidenceExportSequence,
    redactionProfileId: z.literal('pc.evidence.minimized-audit.v1'),
  })
  .strict()
  .refine(
    (value) =>
      BigInt(value.fromSequence) > 0n &&
      BigInt(value.throughSequence) >= BigInt(value.fromSequence) &&
      BigInt(value.throughSequence) - BigInt(value.fromSequence) < 128n,
  );
export const evidenceExportSelectionView = z
  .object({
    requestDigest: evidenceExportDigest,
    range: evidenceExportRange,
    records: z
      .array(
        z
          .object({
            evidenceId: z.string(),
            evidenceClass: z.string(),
            recordDigest: evidenceExportDigest,
            sequence: evidenceExportSequence,
            occurredAt: z.string(),
          })
          .passthrough(),
      )
      .min(1)
      .max(128),
  })
  .passthrough();
export const evidenceExportDetail = z
  .object({
    actor: z.object({ participantId: z.string(), privacyDomainId: z.string() }),
    actorKey: evidenceExportDigest,
    selected: z
      .object({
        evidenceExportId: z.string(),
        participantId: z.string(),
        requestDigest: evidenceExportDigest,
        revision: evidenceExportSequence,
        state: z.enum(['REQUESTED', 'RUNNING', 'SUCCEEDED', 'FAILED', 'BACKLOGGED']),
        outputDigest: evidenceExportDigest.nullable(),
      })
      .passthrough(),
    selection: evidenceExportSelectionView,
  })
  .passthrough();
export async function readEvidenceExport(actor: SimulationActor, id: string, signal: AbortSignal) {
  const response = await fetch(
    `/api/v1/ui/evidence-workbench?${new URLSearchParams({ exportId: id })}`,
    { cache: 'no-store', signal },
  );
  const value = evidenceExportDetail.parse(response.ok ? await response.json() : undefined);
  if (
    value.actor.participantId !== actor.participantId ||
    value.actor.privacyDomainId !== actor.privacyDomainId ||
    value.selected.evidenceExportId !== `urn:openpc:resource:${id}` ||
    value.selected.participantId !== `urn:openpc:participant:${actor.participantId}` ||
    value.selection.requestDigest !== value.selected.requestDigest
  )
    throw Error('Export scope changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value;
}
