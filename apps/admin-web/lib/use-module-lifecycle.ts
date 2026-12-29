'use client';
import { z } from 'zod';
import { contractOriginalPresent, legacyContractPresent } from './contract-custody';
import { deploymentOriginalPresent, legacyDeploymentPresent } from './deployment-custody';
import { digestJson } from './deployment-transaction';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import {
  archiveLegacyModuleTransaction,
  legacyModuleTransactionPresent,
  moduleLifecycleDraftKey,
  moduleLifecycleHistoryPrefix,
  moduleLifecycleOriginalSchema,
  readModuleLifecycleDraft,
} from './module-lifecycle-custody';
import {
  moduleLifecycleAction,
  moduleLifecycleCandidate,
  moduleLifecycleRelease,
  readModuleLifecycleSnapshot,
  type ModuleLifecycleKind,
} from './module-lifecycle-review';
import {
  readerAdmissionDecisionKey,
  readerAdmissionDraftKey,
  readerAdmissionKey,
} from './reader-admission';
import { useGovernedAdmission, type AdmissionAdapter } from './use-governed-admission';
import { verifySessionActor } from './verify-session-actor';

export async function readModuleLifecycleSource(
  actor: SimulationActor,
  id: string,
  signal?: AbortSignal,
) {
  const response = await fetch(
    `/api/v1/ui/module-catalogue?${new URLSearchParams({ moduleId: `urn:openpc:resource:${id}` })}`,
    { cache: 'no-store', signal },
  );
  const value = z
    .object({ actor: simulationActor, item: moduleLifecycleRelease })
    .parse(response.ok ? await response.json() : undefined);
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.item.moduleId !== `urn:openpc:resource:${id}`
  )
    throw Error('Module source changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal ?? AbortSignal.timeout(15000));
  return value.item;
}
type ModuleOriginal = z.infer<ReturnType<typeof moduleLifecycleOriginalSchema>>;
export function useModuleLifecycle(actor: SimulationActor, id: string, kind: ModuleLifecycleKind) {
  const originalSchema = moduleLifecycleOriginalSchema(kind),
    actionId =
      kind === 'module-install'
        ? 'ACT-MODULE_CREATE_INSTALL-V1'
        : 'ACT-MODULE_ACTIVATE_RESOURCE-V1';
  function conflicts(allowedApproval?: string) {
    return (
      localStorage.getItem(readerAdmissionDecisionKey) !== null ||
      localStorage.getItem(readerAdmissionDraftKey) !== null ||
      localStorage.getItem('openpc:provider-qualification-draft:v1') !== null ||
      localStorage.getItem('openpc:provider-change-draft:v1') !== null ||
      localStorage.getItem('openpc:module-registration-draft:v1') !== null ||
      localStorage.getItem('openpc:module-upgrade-draft:v1') !== null ||
      contractOriginalPresent() ||
      legacyContractPresent() ||
      deploymentOriginalPresent() ||
      legacyDeploymentPresent() ||
      legacyModuleTransactionPresent(
        allowedApproval ? { actor, approvalId: allowedApproval } : undefined,
      )
    );
  }
  const adapter: AdmissionAdapter<ModuleOriginal> = {
    originalKey: readerAdmissionKey,
    draftKey: moduleLifecycleDraftKey,
    historyPrefix: moduleLifecycleHistoryPrefix,
    kind,
    actionId,
    readOriginal: () => {
      const raw = localStorage.getItem(readerAdmissionKey);
      return raw === null ? null : originalSchema.parse(JSON.parse(raw));
    },
    parseOriginal: (value) => originalSchema.parse(value),
    readDraft: () => {
      const draft = readModuleLifecycleDraft();
      if (draft && draft.kind !== kind) throw Error('Draft belongs to another action');
      return draft;
    },
    conflictPresent: () => {
      try {
        const raw = localStorage.getItem(readerAdmissionKey);
        const own = raw ? originalSchema.safeParse(JSON.parse(raw)) : undefined;
        return conflicts(
          own?.success &&
            own.data.custodyOrigin === 'OWNER_APPROVAL' &&
            sameSimulationActor(own.data.actor, actor)
            ? own.data.approvalId
            : undefined,
        );
      } catch {
        return true;
      }
    },
    conflictForAdoption: (approvalId) => {
      try {
        return conflicts(approvalId);
      } catch {
        return true;
      }
    },
    archiveExternal: (original) => {
      if (
        original.custodyOrigin === 'OWNER_APPROVAL' &&
        original.phase === 'COMPLETE' &&
        original.approvalId
      )
        archiveLegacyModuleTransaction(actor, original.approvalId);
    },
    actionDigest: async () => (await moduleLifecycleAction(kind)).digest,
    readSource: async (actor, id) => {
      const v = await readModuleLifecycleSource(actor, id);
      return {
        ref: v.moduleId,
        revision: v.revision,
        digest: await digestJson({
          targetRef: v.moduleId,
          expectedRevision: v.revision,
          manifestDigest: v.manifestDigest,
        }),
        state: v.state,
      };
    },
    acceptSource: (v) =>
      kind === 'module-install'
        ? v.state === 'REGISTERED'
        : ['INSTALLED', 'DISABLED'].includes(v.state),
    previewFields: (candidate) => ({
      targetRef: candidate.targetRef,
      expectedRevision: candidate.expectedRevision,
    }),
    parsePreview: (value) =>
      z
        .object({
          reviewToken: z.string().min(80).max(1000000),
          preview: z.object({
            kind: z.literal(kind),
            candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
            candidate: moduleLifecycleCandidate,
            redactedFields: z.array(z.unknown()).length(0),
            authority: z.literal('NONE'),
          }),
        })
        .parse(value),
    readSnapshot: (actor, id, signal) => readModuleLifecycleSnapshot(actor, id, kind, signal),
    readResult: (value, _actor, candidate) => {
      const result = moduleLifecycleRelease.safeParse(value);
      if (
        !result.success ||
        result.data.moduleId !== candidate.targetRef ||
        BigInt(result.data.revision) < BigInt(candidate.expectedRevision)
      )
        return null;
      return { state: result.data.state, revision: result.data.revision };
    },
    terminalMessage:
      'The original operation has a terminal owner result. Read the module separately for current installation and activation.',
  };
  return useGovernedAdmission(actor, id, adapter);
}
