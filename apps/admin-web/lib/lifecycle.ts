import { z } from 'zod';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';

export const lifecycleKinds = {
  approvals: {
    label: 'Approvals',
    singular: 'Approval',
    id: 'approvalRequestId',
    param: 'approvalId',
    detail: 'approval',
  },
  releases: {
    label: 'Releases',
    singular: 'Release',
    id: 'releaseBundleId',
    param: 'releaseId',
    detail: 'release',
  },
  activations: {
    label: 'Activations',
    singular: 'Activation',
    id: 'activationOccurrenceId',
    param: 'occurrenceId',
    detail: 'occurrence',
  },
} as const;
export type LifecycleKind = keyof typeof lifecycleKinds;
export function isLifecycleKind(value: string): value is LifecycleKind {
  return Object.hasOwn(lifecycleKinds, value);
}
export const resourceRef = z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/);
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const common = z.object({
  state: z.string().min(1),
  revision: z.string().min(1),
  createdAt: z.string().datetime().optional(),
  updatedAt: z.string().datetime().optional(),
});
export const approval = common.extend({
  approvalRequestId: resourceRef,
  candidateDigest: digest,
  makerSubjectRef: z.string(),
  checkerSubjectRef: z.string().nullable(),
});
export const release = common.extend({
  releaseBundleId: resourceRef,
  manifestDigest: digest,
  dependencyClosureDigest: digest,
});
export const activation = common.extend({
  activationOccurrenceId: resourceRef,
  releaseBundleId: resourceRef,
  targetGenerationDigest: digest,
  exactCohortDigest: digest,
  matchedTargetCount: z
    .string()
    .regex(/^(?:0|[1-9][0-9]*)$/)
    .optional(),
  totalTargetCount: z
    .string()
    .regex(/^(?:0|[1-9][0-9]*)$/)
    .optional(),
});
const recordSchemas = {
  approvals: approval,
  releases: release,
  activations: activation,
};
const listRow = common.extend({ updatedAt: z.string().datetime() }).passthrough();
const listPage = z.object({
  actor: simulationActor,
  items: z.array(listRow).max(25),
  nextCursor: z.string().nullable(),
  completeness: z.enum(['COMPLETE', 'UNKNOWN']),
  authorizedEmpty: z.boolean(),
});
const detailPage = z.object({
  actor: simulationActor,
  approval: approval.optional(),
  release: release.optional(),
  occurrence: activation.optional(),
  lifecycle: z
    .object({
      releaseBundleId: resourceRef,
      approval: approval.optional(),
      occurrence: activation.optional(),
    })
    .optional(),
});
async function read(params: URLSearchParams, signal: AbortSignal) {
  const response = await fetch(`/api/v1/ui/policy-release-workbench?${params}`, {
    cache: 'no-store',
    signal,
  });
  if (!response.ok)
    throw Error(
      response.status === 401 || response.status === 403
        ? 'Access could not be verified for this workspace.'
        : 'The policy lifecycle owner is unavailable.',
    );
  return response.json();
}
async function revalidateActor(actor: SimulationActor, signal: AbortSignal) {
  const response = await fetch('/api/v1/ui/local-session', {
    cache: 'no-store',
    signal,
  });
  if (!response.ok) throw Error('The active workspace could not be verified.');
  const current = z
    .object({
      authenticated: z.literal(true),
      contextMode: z.literal('PARTICIPANT'),
    })
    .and(simulationActor)
    .parse(await response.json());
  if (!sameSimulationActor(actor, current)) throw Error('The active workspace changed.');
}
export async function loadLifecyclePage(
  actor: SimulationActor,
  kind: LifecycleKind,
  cursor: string | null,
  signal: AbortSignal,
) {
  const params = new URLSearchParams({ collection: kind, limit: '10' });
  if (cursor) params.set('cursor', cursor);
  const page = listPage.parse(await read(params, signal));
  if (!sameSimulationActor(actor, page.actor)) throw Error('The active workspace changed.');
  const items = page.items.map((item) => {
    const reference = resourceRef.parse(item[lifecycleKinds[kind].id]);
    return { reference, state: item.state, updatedAt: item.updatedAt };
  });
  if (page.authorizedEmpty !== (items.length === 0))
    throw Error('The lifecycle page could not be verified.');
  await revalidateActor(actor, signal);
  return { ...page, items };
}
export async function loadLifecycleDetail(
  actor: SimulationActor,
  kind: LifecycleKind,
  id: string,
  signal: AbortSignal,
) {
  const params = new URLSearchParams({ [lifecycleKinds[kind].param]: id });
  if (kind === 'releases') params.set('lifecycle', 'true');
  const page = detailPage.parse(await read(params, signal));
  if (!sameSimulationActor(actor, page.actor)) throw Error('The active workspace changed.');
  const record = recordSchemas[kind].parse(page[lifecycleKinds[kind].detail]);
  if (record[lifecycleKinds[kind].id as keyof typeof record] !== `urn:openpc:resource:${id}`)
    throw Error('The requested record changed.');
  if (
    page.lifecycle &&
    (kind !== 'releases' ||
      page.lifecycle.releaseBundleId !== `urn:openpc:resource:${id}` ||
      (page.lifecycle.occurrence &&
        page.lifecycle.occurrence.releaseBundleId !== page.lifecycle.releaseBundleId))
  )
    throw Error('The lifecycle references could not be verified.');
  await revalidateActor(actor, signal);
  return { record, lifecycle: page.lifecycle };
}
