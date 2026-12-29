'use client';
import { z } from 'zod';
import { providerProfileResponseSchema } from '../../../services/control-api/src/configuration/resource-contracts';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
import { readerAdmissionDecisionKey, readerAdmissionDraftKey } from './reader-admission';
import { providerReviewAction } from './provider-review';
import {
  providerQualificationDraftKey,
  providerQualificationHistoryPrefix,
  providerQualificationOriginalKey,
  providerQualificationOriginal,
  providerQualificationPreview,
  readProviderQualificationDraft,
  readProviderQualificationOriginal,
  readProviderQualificationSnapshot,
  type ProviderQualificationOriginal,
} from './provider-qualification';
import { useGovernedAdmission, type AdmissionAdapter } from './use-governed-admission';
export async function readProviderSource(actor: SimulationActor, id: string, signal?: AbortSignal) {
  const response = await fetch(
    `/api/v1/ui/setup-workbench?${new URLSearchParams({ kind: 'providers', resourceId: id })}`,
    { cache: 'no-store', signal },
  );
  const value = z
    .object({ actor: simulationActor, result: providerProfileResponseSchema })
    .parse(response.ok ? await response.json() : undefined);
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.result.providerProfileId !== `urn:openpc:resource:${id}` ||
    value.result.participantId !== `urn:openpc:participant:${actor.participantId}`
  )
    throw Error('Provider changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal ?? new AbortController().signal);
  return value.result;
}
const adapter: AdmissionAdapter<ProviderQualificationOriginal> = {
  originalKey: providerQualificationOriginalKey,
  draftKey: providerQualificationDraftKey,
  historyPrefix: providerQualificationHistoryPrefix,
  kind: 'provider-qualification',
  actionId: 'ACT-PROVIDER_APPROVE_QUALIFICATION-V1',
  readOriginal: readProviderQualificationOriginal,
  parseOriginal: (value) => providerQualificationOriginal.parse(value),
  readDraft: readProviderQualificationDraft,
  conflictPresent: () => {
    try {
      return (
        localStorage.getItem(readerAdmissionDecisionKey) !== null ||
        localStorage.getItem(readerAdmissionDraftKey) !== null ||
        localStorage.getItem('openpc:module-lifecycle-draft:v1') !== null ||
        localStorage.getItem('openpc:module-registration-draft:v1') !== null ||
        localStorage.getItem('openpc:module-upgrade-draft:v1') !== null ||
        localStorage.getItem('openpc:provider-change-draft:v1') !== null
      );
    } catch {
      return true;
    }
  },
  actionDigest: async () => (await providerReviewAction('provider-qualification')).digest,
  readSource: async (actor, id) => {
    const v = await readProviderSource(actor, id);
    return {
      ref: v.providerProfileId,
      revision: v.revision,
      digest: v.behaviorFingerprint,
      state: v.state,
    };
  },
  acceptSource: (v) => v.state === 'SHADOW',
  parsePreview: (value) => providerQualificationPreview.parse(value),
  readSnapshot: readProviderQualificationSnapshot,
  readResult: (value, actor, candidate) => {
    const result = providerProfileResponseSchema.safeParse(value);
    if (
      !result.success ||
      result.data.providerProfileId !== candidate.targetRef ||
      result.data.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      result.data.behaviorFingerprint !== candidate.inputDigest ||
      BigInt(result.data.revision) < BigInt(candidate.expectedRevision)
    )
      return null;
    return { state: result.data.state, revision: result.data.revision };
  },
  terminalMessage:
    'The original operation has a terminal owner result. Read the provider separately for current qualification and routing.',
};
export function useProviderQualification(actor: SimulationActor, id: string) {
  return useGovernedAdmission(actor, id, adapter);
}
