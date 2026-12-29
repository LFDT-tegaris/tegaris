import { z } from 'zod';
import { type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';

export const deletionPlans = {
  'evidence-deletion': {
    query: 'deletionRecordId',
    field: 'evidenceId',
    label: 'Delete local evidence',
  },
  'evidence-deletion-batch': {
    query: 'deletionBatchRecordId',
    field: 'evidenceId',
    label: 'Delete local evidence batch',
  },
  'evidence-deletion-continuation': {
    query: 'deletionContinuationId',
    field: 'deletionJobId',
    label: 'Continue local evidence deletion',
  },
  'evidence-deletion-raw': {
    query: 'rawDeletionObjectId',
    field: 'objectRef',
    label: 'Delete protected proof',
  },
  'evidence-deletion-raw-continuation': {
    query: 'rawDeletionContinuationId',
    field: 'deletionJobId',
    label: 'Continue protected proof deletion',
  },
  'evidence-deletion-search': {
    query: 'searchProjectionRecordId',
    field: 'evidenceId',
    label: 'Delete search projection',
  },
  'evidence-deletion-normalized': {
    query: 'normalizedProjectionRecordId',
    field: 'evidenceId',
    label: 'Delete normalized projection',
  },
  'evidence-deletion-projection-continuation': {
    query: 'projectionContinuationId',
    field: 'deletionJobId',
    label: 'Continue projection deletion',
  },
} as const;
export type DeletionPlanKind = keyof typeof deletionPlans;
export function isDeletionPlanKind(kind: string): kind is DeletionPlanKind {
  return Object.hasOwn(deletionPlans, kind);
}
const responseSchema = z.object({
  actor: z.object({ participantId: z.string(), privacyDomainId: z.string() }),
  plan: z
    .object({
      eligible: z.boolean(),
      blockers: z.array(z.string()),
      selection: z
        .object({ participantId: z.string(), privacyDomainId: z.string() })
        .passthrough()
        .nullable(),
      beforeDigest: z
        .string()
        .regex(/^sha256:[0-9a-f]{64}$/u)
        .nullable(),
      continuationState: z.string().optional(),
    })
    .passthrough(),
});
export async function readDeletionPlan(
  actor: SimulationActor,
  kind: DeletionPlanKind,
  id: string,
  signal: AbortSignal,
) {
  const uuid = z.uuidv7().parse(id.replace(/^urn:openpc:resource:/u, ''));
  const response = await fetch(
    `/api/v1/ui/evidence-workbench?${new URLSearchParams({ [deletionPlans[kind].query]: uuid })}`,
    { cache: 'no-store', signal },
  );
  if (!response.ok) throw Error('Deletion plan unavailable');
  const { actor: owner, plan } = responseSchema.parse(await response.json());
  if (
    owner.participantId !== actor.participantId ||
    owner.privacyDomainId !== actor.privacyDomainId ||
    !plan.eligible ||
    plan.blockers.length ||
    !plan.selection ||
    !plan.beforeDigest ||
    (kind !== 'evidence-deletion' && plan.continuationState !== 'READY') ||
    plan.selection.participantId !== `urn:openpc:participant:${actor.participantId}` ||
    plan.selection.privacyDomainId !== actor.privacyDomainId
  )
    throw Error('Deletion plan unavailable');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return { selection: plan.selection, beforeDigest: plan.beforeDigest };
}
