import { z } from 'zod';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { moduleLifecycleCandidate, type ModuleLifecycleKind } from './module-lifecycle-review';
import { readerAdmissionOriginal } from './reader-admission';

export const moduleLifecycleDraftKey = 'openpc:module-lifecycle-draft:v1';
export const moduleLifecycleHistoryPrefix = 'openpc:module-lifecycle-history:v1:';
const draft = z.strictObject({
  actor: simulationActor,
  sourceId: z.uuidv7(),
  kind: z.enum(['module-install', 'module-enable']),
  reason: z.string().max(1024),
});
export function readModuleLifecycleDraft() {
  const raw = localStorage.getItem(moduleLifecycleDraftKey);
  return raw === null ? null : draft.parse(JSON.parse(raw));
}
export function legacyModuleTransactionPresent(allowed?: {
  actor: SimulationActor;
  approvalId: string;
}) {
  try {
    for (const storage of [localStorage, sessionStorage])
      for (let i = 0; i < storage.length; i++) {
        const key = storage.key(i);
        if (!key?.startsWith('openpc:transaction-workbench:v1:modules')) continue;
        const raw = storage.getItem(key);
        if (raw === null) continue;
        const parsed = z
          .object({
            actor: simulationActor,
            value: z
              .object({
                kind: z.string().optional(),
                reviewToken: z.string().optional(),
                approvalId: z.string().optional(),
              })
              .passthrough(),
          })
          .safeParse(JSON.parse(raw));
        if (!parsed.success) return true;
        if (
          allowed &&
          sameSimulationActor(parsed.data.actor, allowed.actor) &&
          parsed.data.value.approvalId === allowed.approvalId &&
          ['module-install', 'module-enable'].includes(parsed.data.value.kind ?? '')
        )
          continue;
        if (parsed.data.value.reviewToken || parsed.data.value.approvalId) return true;
      }
    return false;
  } catch {
    return true;
  }
}

export function hasLegacyModuleApproval(actor: SimulationActor, approvalId: string) {
  try {
    for (const storage of [localStorage, sessionStorage])
      for (let i = 0; i < storage.length; i++) {
        const key = storage.key(i);
        if (!key?.startsWith('openpc:transaction-workbench:v1:modules')) continue;
        const raw = storage.getItem(key);
        if (!raw) continue;
        const parsed = z
          .object({
            actor: simulationActor,
            value: z.object({ approvalId: z.string().optional(), kind: z.string().optional() }),
          })
          .safeParse(JSON.parse(raw));
        if (
          parsed.success &&
          sameSimulationActor(parsed.data.actor, actor) &&
          parsed.data.value.approvalId === approvalId &&
          ['module-install', 'module-enable'].includes(parsed.data.value.kind ?? '')
        )
          return true;
      }
    return false;
  } catch {
    return false;
  }
}

/** Retain the exact old Workbench record before releasing its active slot. */
export function archiveLegacyModuleTransaction(actor: SimulationActor, approvalId: string) {
  for (const [name, storage] of [
    ['local', localStorage],
    ['session', sessionStorage],
  ] as const) {
    const keys = Array.from({ length: storage.length }, (_, i) => storage.key(i)).filter(
      (key): key is string => Boolean(key?.startsWith('openpc:transaction-workbench:v1:modules')),
    );
    for (const key of keys) {
      const raw = storage.getItem(key);
      if (raw === null) continue;
      const parsed = z
        .object({
          actor: simulationActor,
          value: z
            .object({
              kind: z.string().optional(),
              approvalId: z.string().optional(),
              reviewToken: z.string().optional(),
            })
            .passthrough(),
        })
        .safeParse(JSON.parse(raw));
      if (parsed.success && !parsed.data.value.approvalId && !parsed.data.value.reviewToken)
        continue;
      if (
        !parsed.success ||
        !sameSimulationActor(parsed.data.actor, actor) ||
        parsed.data.value.approvalId !== approvalId ||
        !['module-install', 'module-enable'].includes(parsed.data.value.kind ?? '')
      )
        throw Error('Other Workbench request remains');
      const history = `${moduleLifecycleHistoryPrefix}legacy:${name}:${encodeURIComponent(key)}:${approvalId}`;
      const prior = localStorage.getItem(history);
      if (prior !== null && prior !== raw) throw Error('Workbench history differs');
      if (prior === null) localStorage.setItem(history, raw);
      if (localStorage.getItem(history) !== raw || storage.getItem(key) !== raw)
        throw Error('Workbench original changed');
      storage.removeItem(key);
      if (storage.getItem(key) !== null) throw Error('Workbench original retained');
    }
  }
}
export function moduleLifecycleOriginalSchema(kind: ModuleLifecycleKind) {
  const action =
    kind === 'module-install' ? 'ACT-MODULE_CREATE_INSTALL-V1' : 'ACT-MODULE_ACTIVATE_RESOURCE-V1';
  return z.unknown().transform((value, context) => {
    const envelope = z
      .object({ candidate: moduleLifecycleCandidate })
      .passthrough()
      .safeParse(value);
    if (!envelope.success || envelope.data.candidate.actionIntentId !== action) {
      context.addIssue({ code: 'custom', message: 'Module original candidate changed' });
      return z.NEVER;
    }
    const original = readerAdmissionOriginal.safeParse({
      ...envelope.data,
      candidate: { ...envelope.data.candidate, actionIntentId: 'ACT-INDEXER_APPROVE_PROFILE-V1' },
    });
    if (!original.success) {
      context.addIssue({ code: 'custom', message: 'Module original custody changed' });
      return z.NEVER;
    }
    return { ...original.data, candidate: envelope.data.candidate };
  });
}
