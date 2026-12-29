'use client';
import { z } from 'zod';
import { indexerProfileResponseSchema } from '../../../services/control-api/src/configuration/resource-contracts';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
import { providerQualificationDraftPresent } from './provider-qualification';
import { useGovernedAdmission, type AdmissionAdapter } from './use-governed-admission';
import {
  readReaderAdmission,
  readReaderAdmissionDraft,
  readReaderAdmissionSnapshot,
  readerAdmissionActionDigest,
  readerAdmissionDecisionKey,
  readerAdmissionDraftKey,
  readerAdmissionHistoryPrefix,
  readerAdmissionKey,
  readerAdmissionOriginal,
  readerAdmissionPreview,
  type ReaderAdmissionOriginal,
} from './reader-admission';

export async function readReaderSource(actor: SimulationActor, id: string, signal?: AbortSignal) {
  const response = await fetch(
    `/api/v1/ui/setup-workbench?${new URLSearchParams({ kind: 'indexers', resourceId: id })}`,
    { cache: 'no-store', signal },
  );
  const value = z
    .object({ actor: simulationActor, result: indexerProfileResponseSchema })
    .parse(response.ok ? await response.json() : undefined);
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.result.indexerProfileId !== `urn:openpc:resource:${id}` ||
    value.result.participantId !== `urn:openpc:participant:${actor.participantId}`
  )
    throw Error('Reader changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal ?? new AbortController().signal);
  return value.result;
}
const readerAdapter: AdmissionAdapter<ReaderAdmissionOriginal> = {
  originalKey: readerAdmissionKey,
  draftKey: readerAdmissionDraftKey,
  historyPrefix: readerAdmissionHistoryPrefix,
  kind: 'indexer-admission',
  actionId: 'ACT-INDEXER_APPROVE_PROFILE-V1',
  readOriginal: readReaderAdmission,
  parseOriginal: (value) => readerAdmissionOriginal.parse(value),
  readDraft: readReaderAdmissionDraft,
  conflictPresent: () => {
    try {
      return (
        localStorage.getItem(readerAdmissionDecisionKey) !== null ||
        localStorage.getItem('openpc:module-lifecycle-draft:v1') !== null ||
        providerQualificationDraftPresent()
      );
    } catch {
      return true;
    }
  },
  actionDigest: readerAdmissionActionDigest,
  readSource: async (actor, id) => {
    const value = await readReaderSource(actor, id);
    return {
      ref: value.indexerProfileId,
      revision: value.revision,
      digest: value.methodProfileDigest,
      state: value.state,
    };
  },
  acceptSource: () => true,
  parsePreview: (value) => readerAdmissionPreview.parse(value),
  readSnapshot: readReaderAdmissionSnapshot,
  readResult: (value, actor, candidate) => {
    const result = indexerProfileResponseSchema.safeParse(value);
    if (
      !result.success ||
      result.data.indexerProfileId !== candidate.targetRef ||
      result.data.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      result.data.methodProfileDigest !== candidate.inputDigest ||
      BigInt(result.data.revision) < BigInt(candidate.expectedRevision)
    )
      return null;
    return { state: result.data.state, revision: result.data.revision };
  },
  terminalMessage:
    'The original operation has a terminal owner result. Read the reader separately for current qualification.',
};
export function useReaderAdmission(actor: SimulationActor, id: string) {
  return useGovernedAdmission(actor, id, readerAdapter);
}
