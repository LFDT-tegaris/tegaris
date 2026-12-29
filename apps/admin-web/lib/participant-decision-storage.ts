import { z } from 'zod';
import { policyWorkflowPrivacyRevision } from './workbench-shared/components/policy-workflow-storage';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
export { policyWorkflowPrivacyRevision };
export type PolicyWorkflowActorBinding = SimulationActor;
export type ApprovalFamily = 'group' | 'invitation' | 'principal' | 'workload';
export const approvalStorageKey = (family: ApprovalFamily) =>
  `openpc:${family}-approval-attempt:v1`;
const isApprovalKey = (key: string) =>
  key === approvalStorageKey('group') ||
  key === approvalStorageKey('invitation') ||
  key === approvalStorageKey('principal') ||
  key === approvalStorageKey('workload');

export function approvalStateConflict<T>(
  actor: SimulationActor,
  valid: (value: unknown) => value is T,
  key: string,
): boolean {
  try {
    const raw = localStorage.getItem(key);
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
    if (!isApprovalKey(key) || approvalStateConflict(actor, valid, key)) return undefined;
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
    if (!isApprovalKey(key) || !valid(value) || approvalStateConflict(actor, valid, key))
      return false;
    localStorage.setItem(key, JSON.stringify({ actor, value }));
    return true;
  } catch {
    return false;
  }
}
