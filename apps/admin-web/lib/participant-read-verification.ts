import { z } from 'zod';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';

const verificationResponse = z.object({
  actor: simulationActor,
  target: z.uuid(),
  requiresStepUp: z.object({
    actionIntentId: z.literal('ACT-PARTICIPANTS_READ_RESOURCE-V1'),
    actionIntentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    resourceId: z.uuid(),
    resourceDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  }),
});

export class ParticipantReadVerification extends Error {
  constructor(readonly step: z.infer<typeof verificationResponse>['requiresStepUp']) {
    super('Identity verification required');
  }
}

export async function throwParticipantReadVerification(
  response: Response,
  actor: SimulationActor,
  id: string,
) {
  if (response.status !== 403) return;
  const result = verificationResponse.safeParse(await response.json().catch(() => undefined));
  if (
    result.success &&
    result.data.target === id &&
    result.data.requiresStepUp.resourceId === actor.participantId &&
    sameSimulationActor(result.data.actor, actor)
  )
    throw new ParticipantReadVerification(result.data.requiresStepUp);
}
