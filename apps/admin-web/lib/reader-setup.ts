import { z } from 'zod';
import { configurationMutationOperation } from '../../../packages/security-kernel/src/configuration-operations';
import {
  createIndexerProfileSchema,
  semanticVersionSchema,
} from '../../../services/control-api/src/configuration/resource-contracts';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { digestJson } from './deployment-transaction';
import { projectionSetupPresent } from './projection-setup';
import { runtimeActivationPresent } from './runtime-activation-setup';
import { runtimeDiscoveryPresent } from './runtime-discovery';
import { legacyProviderTransactionPresent } from './provider-qualification';

export const readerSetupKey = 'openpc:reader-setup-original:v1';
export const readerSetupDraftKey = 'openpc:reader-setup-draft:v1';
export const readerSetupHistoryPrefix = 'openpc:reader-setup-history:v1:';
export const readerSetupFields = z.strictObject({
  engine: z.enum(['CLIENT_INDEXER', 'EXTERNAL_ENGINE_ADAPTER']),
  engineVersion: semanticVersionSchema,
  methodProfileDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  reason: z.string().min(1).max(1024),
});
export type ReaderSetupFields = z.infer<typeof readerSetupFields>;
export const readerSetupDraft = z.strictObject({
  actor: simulationActor,
  engine: z.string().max(64),
  engineVersion: z.string().max(192),
  methodProfileDigest: z.string().max(100),
  reason: z.string().max(1024),
});
export type ReaderSetupDraftFields = Omit<z.infer<typeof readerSetupDraft>, 'actor'>;
export const readerSetupOriginal = z
  .strictObject({
    actor: simulationActor,
    phase: z.enum(['PREPARED', 'SUBMITTING', 'COMPLETE']),
    requestKey: z.uuid(),
    preparedAt: z.number().int().nonnegative(),
    reviewToken: z.string().min(80).max(1000000),
    candidate: createIndexerProfileSchema,
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    operationId: z.uuidv7().optional(),
    completion: z
      .object({
        operationId: z.uuidv7(),
        state: z.string(),
        truthState: z.string(),
        resourceRef: z.string().nullable(),
        readerState: z.string().optional(),
        readerRevision: z.string().optional(),
      })
      .optional(),
  })
  .superRefine((value, context) => {
    if (
      (value.phase === 'PREPARED' && (value.operationId || value.completion)) ||
      (value.phase === 'SUBMITTING' && value.completion) ||
      (value.phase === 'COMPLETE' &&
        (!value.operationId ||
          !value.completion ||
          value.operationId !== value.completion.operationId ||
          !(
            (value.completion.state === 'SUCCEEDED' &&
              value.completion.truthState === 'SUCCESS' &&
              !!value.completion.resourceRef &&
              !!value.completion.readerState &&
              !!value.completion.readerRevision) ||
            (value.completion.state === 'FAILED' && value.completion.truthState === 'FAILED')
          )))
    )
      context.addIssue({ code: 'custom', message: 'Inconsistent original stage' });
  });
export type ReaderSetupOriginal = z.infer<typeof readerSetupOriginal>;
export function readerSetupReviewFresh(preparedAt: number) {
  const age = Date.now() - preparedAt;
  return age >= 0 && age < 29 * 60 * 1000;
}
export function readReaderSetupOriginal() {
  const raw = localStorage.getItem(readerSetupKey);
  return raw === null ? null : readerSetupOriginal.parse(JSON.parse(raw));
}
export function readReaderSetupDraft() {
  const raw = localStorage.getItem(readerSetupDraftKey);
  return raw === null ? null : readerSetupDraft.parse(JSON.parse(raw));
}
export function readerSetupPresent() {
  try {
    return (
      localStorage.getItem(readerSetupKey) !== null ||
      localStorage.getItem(readerSetupDraftKey) !== null ||
      projectionSetupPresent() ||
      runtimeActivationPresent() ||
      runtimeDiscoveryPresent()
    );
  } catch {
    return true;
  }
}
export function legacyReaderSetupPresent() {
  try {
    if (legacyProviderTransactionPresent()) return true;
    for (const storage of [localStorage, sessionStorage])
      for (let i = 0; i < storage.length; i++) {
        const key = storage.key(i);
        if (!key?.startsWith('openpc:setup:')) continue;
        const raw = storage.getItem(key);
        if (raw === null) continue;
        const value = z
          .object({
            value: z
              .object({
                reviewToken: z.string().optional(),
                operationId: z.string().optional(),
                uncertain: z.boolean().optional(),
              })
              .passthrough(),
          })
          .safeParse(JSON.parse(raw));
        if (
          !value.success ||
          value.data.value.reviewToken ||
          value.data.value.operationId ||
          value.data.value.uncertain
        )
          return true;
      }
    return false;
  } catch {
    return true;
  }
}
export async function readerSetupCandidate(actor: SimulationActor, fields: ReaderSetupFields) {
  const operation = configurationMutationOperation('CFG-OP-CREATE-INDEXER-PROFILE');
  const bytes = new TextEncoder().encode(
    [
      operation.actionIntentId,
      operation.resourceType,
      operation.operationClass,
      'STANDARD',
      'false',
      'false',
      'true',
      'AUTHORIZED_ONLY',
      'REDACTED',
      'CREATE_INDEXER_PROFILES',
    ].join('\0'),
  );
  const sum = await crypto.subtle.digest('SHA-256', bytes);
  const actionIntentDigest =
    'sha256:' + Array.from(new Uint8Array(sum), (b) => b.toString(16).padStart(2, '0')).join('');
  return createIndexerProfileSchema.parse({
    actionIntentId: operation.actionIntentId,
    actionIntentDigest,
    participantId: `urn:openpc:participant:${actor.participantId}`,
    ...fields,
  });
}
export async function matchesReaderSetupOriginal(
  original: ReaderSetupOriginal,
  actor: SimulationActor,
  fields: ReaderSetupFields,
) {
  return (
    sameSimulationActor(original.actor, actor) &&
    (await digestJson(original.candidate)) === original.candidateDigest &&
    (await digestJson(await readerSetupCandidate(actor, fields))) === original.candidateDigest
  );
}
