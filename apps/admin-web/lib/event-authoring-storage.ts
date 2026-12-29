import { z } from 'zod';
import {
  eventPolicyAuthorStorageKey,
  eventPolicyEditorStorageKey,
  policyWorkflowPrivacyRevision,
} from './workbench-shared/components/policy-workflow-storage';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { eventPolicyStateConflict } from './event-workbench-custody';
export {
  eventPolicyAuthorStorageKey,
  eventPolicyEditorStorageKey,
  policyWorkflowPrivacyRevision,
  eventPolicyStateConflict,
};
export type PolicyWorkflowActorBinding = SimulationActor;
const supported = (key: string) =>
  key === eventPolicyAuthorStorageKey || key === eventPolicyEditorStorageKey;
export function readBoundPolicyState<T>(
  key: string,
  actor: SimulationActor,
  valid: (value: unknown) => value is T,
): T | undefined {
  try {
    if (!supported(key) || eventPolicyStateConflict(key, actor, valid)) return undefined;
    const raw = localStorage.getItem(key);
    if (!raw) return undefined;
    const value = z
      .object({ actor: simulationActor, value: z.unknown() })
      .parse(JSON.parse(raw)).value;
    return valid(value) ? value : undefined;
  } catch {
    return undefined;
  }
}
export function writeBoundPolicyState<T>(
  key: string,
  actor: SimulationActor,
  value: T,
  valid: (value: unknown) => value is T,
  expectedRaw?: string | null,
): boolean {
  try {
    if (
      !supported(key) ||
      !valid(value) ||
      eventPolicyStateConflict(key, actor, valid) ||
      (expectedRaw !== undefined && localStorage.getItem(key) !== expectedRaw)
    )
      return false;
    const raw = JSON.stringify({ actor, value });
    localStorage.setItem(key, raw);
    return localStorage.getItem(key) === raw;
  } catch {
    return false;
  }
}
export function clearBoundPolicyState(
  key: string,
  actor: SimulationActor,
  expected: unknown,
): boolean {
  try {
    if (!supported(key)) return false;
    const raw = localStorage.getItem(key);
    if (raw === null) return true;
    const saved = z.object({ actor: simulationActor, value: z.unknown() }).parse(JSON.parse(raw));
    if (
      !sameSimulationActor(saved.actor, actor) ||
      JSON.stringify(saved.value) !== JSON.stringify(expected)
    )
      return false;
    localStorage.removeItem(key);
    return localStorage.getItem(key) === null;
  } catch {
    return false;
  }
}
