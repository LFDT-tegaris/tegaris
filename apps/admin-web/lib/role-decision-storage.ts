import { z } from 'zod';
import { policyWorkflowPrivacyRevision } from './workbench-shared/components/policy-workflow-storage';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
export { policyWorkflowPrivacyRevision };
export type PolicyWorkflowActorBinding = SimulationActor;
export const roleApprovalStorageKey = 'openpc:role-approval-attempt:v1';

export function roleApprovalStateConflict<T>(
  actor: SimulationActor,
  valid: (value: unknown) => value is T,
): boolean {
  try {
    const raw = localStorage.getItem(roleApprovalStorageKey);
    if (raw === null) return false;
    const saved = z
      .object({ actor: simulationActor, value: z.unknown() })
      .safeParse(JSON.parse(raw));
    return (
      !saved.success || !sameSimulationActor(saved.data.actor, actor) || !valid(saved.data.value)
    );
  } catch {
    return true;
  }
}
export function readBoundPolicyState<T>(
  key: string,
  actor: SimulationActor,
  valid: (value: unknown) => value is T,
): T | undefined {
  try {
    if (key !== roleApprovalStorageKey || roleApprovalStateConflict(actor, valid)) return undefined;
    const raw = localStorage.getItem(key);
    if (!raw) return undefined;
    const saved = z.object({ actor: simulationActor, value: z.unknown() }).parse(JSON.parse(raw));
    return valid(saved.value) ? saved.value : undefined;
  } catch {
    return undefined;
  }
}
export function writeBoundPolicyState<T>(
  key: string,
  actor: SimulationActor,
  value: T,
  valid: (value: unknown) => value is T,
): boolean {
  try {
    if (key !== roleApprovalStorageKey || !valid(value) || roleApprovalStateConflict(actor, valid))
      return false;
    localStorage.setItem(key, JSON.stringify({ actor, value }));
    return true;
  } catch {
    return false;
  }
}
