import { isAbsolute } from 'node:path';
import { z } from 'zod';
import { evidenceScope } from './segment.js';
import { protectedCustodyScope } from './protected-custody.js';
import { runtimeArtifactArchiveRequest } from './runtime-artifact-archive-source.js';
import { factEvidenceSource } from './fact-source.js';
import { rpcEvidenceSource } from './rpc-source.js';
import { rpcArchiveAcknowledgementConfiguration } from './rpc-archive-acknowledgement.js';
import { candidateArchiveSource } from './candidate-archive/source.js';
import { candidateArchiveRequest } from './candidate-archive/contract.js';
import { storeRetirementRuntimeConfiguration } from './store-retirement-runtime.js';
import { remoteArchiveRuntimeConfiguration } from './remote-archive-runtime.js';

export const evidenceWorkerAbsolutePath = z.string().refine(isAbsolute);
export const evidenceWorkerConfiguration = z.strictObject({
  database: z.strictObject({
    host: z.string().min(1),
    port: z.number().int().min(1).max(65535),
    database: z.string().min(1),
    user: z.string().min(1),
    passwordFile: evidenceWorkerAbsolutePath,
  }),
  vaultDirectory: evidenceWorkerAbsolutePath,
  sinkId: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9:._-]{0,159}$/u),
  pollIntervalMs: z.number().int().min(100).max(60000).default(1000),
  protectedScopes: z.array(protectedCustodyScope).max(1024).default([]),
  remoteArchives: z.array(remoteArchiveRuntimeConfiguration).max(64).default([]),
  storeRetirements: z.array(storeRetirementRuntimeConfiguration).max(16).default([]),
  scopes: z
    .array(
      evidenceScope
        .extend({
          source: z
            .enum([
              'BUSINESS_TRANSITION',
              'AUTHENTICATION',
              'EFFECT',
              'RPC',
              'FACT',
              'FACT_FAILURE',
              'NOTIFICATION_OUTCOME',
              'CANDIDATE',
              'RUNTIME_ARTIFACT',
            ])
            .default('BUSINESS_TRANSITION'),
          exportSinkId: z
            .string()
            .regex(/^[a-zA-Z0-9][a-zA-Z0-9:._-]{0,159}$/u)
            .optional(),
          activeKeyId: z.string().min(1).max(160),
          keys: z
            .array(
              z.strictObject({
                keyId: z.string().min(1).max(160),
                keyFile: evidenceWorkerAbsolutePath,
              }),
            )
            .min(1)
            .max(64),
          retentionSeconds: z.number().int().min(60).max(315360000),
          capacityBytes: z.number().int().min(1024).max(1073741824),
          rpc: rpcEvidenceSource.optional(),
          rpcAcknowledgement: rpcArchiveAcknowledgementConfiguration.optional(),
          fact: factEvidenceSource.optional(),
          runtimeArtifact: runtimeArtifactArchiveRequest.optional(),
          candidate: z
            .strictObject({ source: candidateArchiveSource, request: candidateArchiveRequest })
            .optional(),
        })
        .refine(
          (scope) =>
            (scope.source === 'RUNTIME_ARTIFACT') === (scope.runtimeArtifact !== undefined) &&
            (!scope.runtimeArtifact ||
              (scope.runtimeArtifact.participantId === scope.participantId &&
                scope.runtimeArtifact.privacyDomainId === scope.privacyDomainId)) &&
            (scope.source === 'RPC') === (scope.rpc !== undefined) &&
            (!scope.rpcAcknowledgement || scope.source === 'RPC') &&
            (scope.source === 'FACT') === (scope.fact !== undefined) &&
            (scope.source === 'CANDIDATE') === (scope.candidate !== undefined) &&
            (!scope.candidate ||
              (scope.candidate.source.participantId === scope.participantId &&
                scope.candidate.source.privacyDomainId === scope.privacyDomainId &&
                scope.candidate.request.participantId === scope.participantId &&
                scope.candidate.request.privacyDomainId === scope.privacyDomainId &&
                scope.candidate.request.sourceProfileId ===
                  scope.candidate.source.sourceProfileId)),
        ),
    )
    .min(1)
    .max(1024),
});
