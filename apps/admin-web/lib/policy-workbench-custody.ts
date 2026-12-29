import { z } from 'zod';
import { policyAuthorStorageKey } from './workbench-shared/components/policy-workflow-storage';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';

const digestPattern = /^sha256:[0-9a-f]{64}$/u;
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
export interface SavedPolicyAuthorState {
  readonly policySetId?: string;
  readonly semanticDocument?: string;
  readonly semanticVersion: string;
  readonly normalizedPolicyDigest: string;
  readonly dependencyClosureDigest: string;
  readonly policyVersionId: string;
  readonly createIdempotencyKey?: string;
  readonly createOperationId?: string;
  readonly createActionDigest?: string;
  readonly createRejectionTraceId?: string;
  readonly rejectedCreates?: readonly {
    readonly key: string;
    readonly body: string;
    readonly traceId: string;
  }[];
}

export function savedPolicyAuthorState(value: unknown): value is SavedPolicyAuthorState {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const saved = value as Record<string, unknown>;
  return (
    (saved.policySetId === undefined ||
      /^urn:openpc:policy-set:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
        String(saved.policySetId),
      )) &&
    /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/u.test(String(saved.semanticVersion)) &&
    ((typeof saved.semanticDocument === 'string' && saved.semanticDocument.length <= 1048576) ||
      (digestPattern.test(String(saved.normalizedPolicyDigest)) &&
        digestPattern.test(String(saved.dependencyClosureDigest)))) &&
    (uuidPattern.test(String(saved.policyVersionId)) ||
      (saved.policyVersionId === '' && typeof saved.createIdempotencyKey === 'string')) &&
    (saved.createRejectionTraceId === undefined ||
      (typeof saved.createIdempotencyKey === 'string' &&
        uuidPattern.test(String(saved.createRejectionTraceId)))) &&
    (saved.createActionDigest === undefined ||
      digestPattern.test(String(saved.createActionDigest))) &&
    (saved.createOperationId === undefined ||
      (z.uuidv7().safeParse(saved.createOperationId).success &&
        typeof saved.createIdempotencyKey === 'string' &&
        digestPattern.test(String(saved.createActionDigest)))) &&
    (saved.rejectedCreates === undefined ||
      (Array.isArray(saved.rejectedCreates) &&
        saved.rejectedCreates.length <= 16 &&
        saved.rejectedCreates.every(
          (item: unknown) =>
            !!item &&
            typeof item === 'object' &&
            /^policy-create-version-[A-Za-z0-9-]{16,128}$/u.test(
              String((item as Record<string, unknown>).key),
            ) &&
            typeof (item as Record<string, unknown>).body === 'string' &&
            String((item as Record<string, unknown>).body).length <= 1048576 &&
            uuidPattern.test(String((item as Record<string, unknown>).traceId)),
        ))) &&
    (saved.createIdempotencyKey === undefined ||
      /^policy-create-version-[A-Za-z0-9-]{16,128}$/u.test(String(saved.createIdempotencyKey)))
  );
}

/** A pending original must survive session changes and older Workbench handoffs. */
export function policyAuthorPendingPresent(): boolean {
  try {
    const raw = localStorage.getItem(policyAuthorStorageKey);
    if (raw === null) return false;
    const stored = z
      .object({ actor: simulationActor, value: z.unknown() })
      .safeParse(JSON.parse(raw));
    return (
      !stored.success ||
      !savedPolicyAuthorState(stored.data.value) ||
      Boolean(stored.data.value.createIdempotencyKey)
    );
  } catch {
    return true;
  }
}

/** Check the Workbench's actual saved-state contract without deleting the record. */
export function policyAuthorStateConflict(actor: SimulationActor): boolean {
  try {
    const storage = globalThis.localStorage;
    if (!storage) return true;
    const raw = storage.getItem(policyAuthorStorageKey);
    if (raw === null) return false;
    const saved = z
      .object({ actor: simulationActor, value: z.unknown() })
      .safeParse(JSON.parse(raw));
    return (
      !saved.success ||
      !sameSimulationActor(saved.data.actor, actor) ||
      !savedPolicyAuthorState(saved.data.value)
    );
  } catch {
    return true;
  }
}

export function createBody(draft: SavedPolicyAuthorState): string {
  return JSON.stringify({
    policySetId: draft.policySetId,
    semanticVersion: draft.semanticVersion,
    ...(draft.semanticDocument !== undefined
      ? { semanticDocument: JSON.parse(draft.semanticDocument) as unknown }
      : {
          normalizedPolicyDigest: draft.normalizedPolicyDigest,
          dependencyClosureDigest: draft.dependencyClosureDigest,
        }),
    reason: 'Create the policy version authored in Workbench.',
  });
}

export function readSavedPolicy(actor: SimulationActor): SavedPolicyAuthorState | undefined {
  if (policyAuthorStateConflict(actor)) return undefined;
  try {
    const raw = localStorage.getItem(policyAuthorStorageKey);
    if (!raw) return undefined;
    const value = z
      .object({ actor: simulationActor, value: z.unknown() })
      .parse(JSON.parse(raw)).value;
    return savedPolicyAuthorState(value) ? value : undefined;
  } catch {
    return undefined;
  }
}
export function writeSavedPolicy(
  actor: SimulationActor,
  value: SavedPolicyAuthorState,
  expectedRaw?: string | null,
): boolean {
  try {
    if (
      policyAuthorStateConflict(actor) ||
      !savedPolicyAuthorState(value) ||
      (expectedRaw !== undefined && localStorage.getItem(policyAuthorStorageKey) !== expectedRaw)
    )
      return false;
    const raw = JSON.stringify({ actor, value });
    localStorage.setItem(policyAuthorStorageKey, raw);
    return localStorage.getItem(policyAuthorStorageKey) === raw;
  } catch {
    return false;
  }
}
