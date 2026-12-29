import { z } from 'zod';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
const uuid = z.uuidv7();
const workloadRef = z
  .string()
  .regex(
    /^urn:openpc:workload:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
  );
const binding = z.object({
  actionIntentId: z.literal(onboardingActions.readParticipant),
  actionIntentDigest: z.literal(onboardingActionDigests.readParticipant),
  resourceId: uuid,
  resourceDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
});
const catalogue = z.object({
  actor: simulationActor,
  requiresStepUp: binding.optional(),
  modules: z.object({
    simulationWorkloads: z.array(z.object({ workloadId: workloadRef, principalId: uuid })),
    simulationAuthorities: z.array(
      z.object({
        assignmentId: uuid,
        envelopeId: uuid,
        principalId: uuid,
        roleId: z.string().min(1).max(256),
        workloadId: workloadRef,
      }),
    ),
    completeness: z.literal('COMPLETE').optional(),
    authorizedEmpty: z.boolean(),
  }),
});
export async function loadSimulationWorkloadCatalogue(actor: SimulationActor, signal: AbortSignal) {
  const response = await fetch('/api/v1/ui/rpc-access-workbench?mode=simulation', {
    cache: 'no-store',
    signal,
  });
  if (!response.ok) throw Error('Catalogue unavailable');
  const value = catalogue.parse(await response.json());
  if (!sameSimulationActor(value.actor, actor)) throw Error('Workspace changed');
  if (value.requiresStepUp) {
    const bytes = new TextEncoder().encode(
      canonicalJson({
        purpose: 'rpc-participant-catalogue',
        sessionId: actor.sessionId,
        participantId: actor.participantId,
      }),
    );
    const hash = await crypto.subtle.digest('SHA-256', bytes);
    const digest = `sha256:${Array.from(new Uint8Array(hash), (x) => x.toString(16).padStart(2, '0')).join('')}`;
    if (
      value.requiresStepUp.resourceId !== actor.participantId ||
      value.requiresStepUp.resourceDigest !== digest
    )
      throw Error('Verification binding changed');
  } else if (value.modules.completeness !== 'COMPLETE') throw Error('Incomplete catalogue');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value;
}
