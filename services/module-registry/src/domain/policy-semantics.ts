import type { WithdrawalSimulationSource } from './event-withdrawal-simulation.js';
import type { EventTopicEncoding } from '../../../../packages/security-kernel/src/event-visibility.js';
import { coreCommand } from './policy-core-command.js';
import type { PtvSubjectReference } from '../../../../packages/security-kernel/src/ptv-audience.js';
import type { HumanPolicyPredictionInput } from '../../../identity-service/src/domain/human-policy-prediction.js';
import { z } from 'zod';

import { ContractError, PolicyDocumentRejection, policyErrors } from './errors.js';
import type { EvaluationResult } from './policy-evaluator.js';
import type { AdmittedVisibilityResource, VisibilityPolicy } from './visibility-policy.js';
import {
  isPolicySemanticSchemaDigest,
  policySemanticSchemaDigest,
  type PolicySemanticSchemaVersion,
} from './policy-semantic-schema.js';
export { policySemanticSchemaDigest } from './policy-semantic-schema.js';

// Wire projections only. The Rust policy core owns validation and semantic identity.
export interface PolicySemanticDocument {
  readonly eventComposition?: {
    readonly ownerPolicyId: string;
    readonly kind?: 'UPSERT' | 'WITHDRAW';
    readonly identity?: {
      readonly runtimeBindingId: string;
      readonly bindingRevision: string;
      readonly abiDigest: string;
      readonly roleId: string;
    };
    readonly sourcePolicyVersionId?: string;
    readonly predecessor: {
      readonly generationId: string;
      readonly generationDigest: string;
      readonly policyVersionId: string;
    } | null;
  };
  readonly visibilityPolicies?: readonly VisibilityPolicy[];
  readonly factConditions?: readonly (
    | {
        readonly kind: 'RELATIONSHIP';
        readonly fact: {
          readonly candidateId: string;
          readonly generationId: string;
          readonly factDigest: string;
        };
        readonly factProfileId: string;
        readonly profileDigest: string;
        readonly namespace: string;
        readonly entityKeyDigest: string;
        readonly relationshipKind: string;
        readonly rolePredicate: string;
        readonly trustedSubjectSelector: 'WORKLOAD_UUID_V1';
      }
    | {
        readonly kind: 'EXTERNAL_OBSERVATION';
        readonly fact: {
          readonly candidateId: string;
          readonly generationId: string;
          readonly factDigest: string;
        };
        readonly providerId: string;
        readonly providerVersion: string;
        readonly providerConfigurationDigest: string;
        readonly requestDigest: string;
        readonly condition: string;
      }
  )[];
  readonly schemaVersion: PolicySemanticSchemaVersion;
  readonly participantId: string;
  readonly privacyDomainId: string;
  readonly moduleBindings: readonly {
    readonly moduleId: string;
    readonly semanticVersion: string;
    readonly manifestDigest: string;
    readonly configurationDigest: string;
  }[];
  readonly rpcPolicies: readonly {
    readonly schemaVersion: PolicySemanticSchemaVersion;
    readonly eventScope?: {
      readonly ownerPolicyId: string;
      readonly runtimeBindingId: string;
      readonly roleId: string;
    };
    readonly participantId: string;
    readonly privacyDomainId: string;
    readonly rules: readonly {
      readonly method: string;
      readonly effect: 'ALLOW' | 'DENY';
      readonly requiredRoles: readonly string[];
    }[];
  }[];
  readonly contractPolicies: readonly {
    readonly ptvSource?: { readonly contractMethodPolicyId: string; readonly revision: string };
    readonly contractMethodPolicyId: string;
    readonly revision: string;
  }[];
  readonly deploymentPolicies?: readonly {
    readonly deploymentPolicyId: string;
    readonly definitionDigest: string;
  }[];
  readonly indexerPolicies?: readonly {
    readonly schemaVersion: '1.0.0';
    readonly participantId: string;
    readonly privacyDomainId: string;
    readonly workloadId: string;
    readonly indexerProfileId: string;
    readonly profileArtifactDigest: string;
    readonly projectionPlanId: string;
    readonly planArtifactDigest: string;
    readonly acquisitionConfigurationDigest: string;
    readonly rpcPolicyDigest: string;
    readonly rangeStart: string;
    readonly rangeEnd: string;
    readonly maximumRangeBlocks: string;
    readonly maximumResponseBytes: number;
    readonly rules: readonly {
      readonly dataClass:
        | 'EVENT_LOG'
        | 'STATE_CALL'
        | 'RECEIPT'
        | 'BLOCK_HEADER'
        | 'FULL_BLOCK_TRANSACTIONS'
        | 'EXTERNAL_OBSERVATION';
      readonly effect: 'ALLOW' | 'DENY';
      readonly requiredRoles: readonly string[];
    }[];
  }[];
  readonly requiredFacts: readonly {
    readonly candidateId: string;
    readonly generationId: string;
    readonly factDigest: string;
  }[];
}

export function compilePolicySemantics(
  document: PolicySemanticDocument,
  admitted: readonly unknown[],
  workloadId: string,
  deployments: readonly unknown[] = [],
  indexerInputs: readonly IndexerCompilationInput[] = [],
  visibilityInputs: readonly AdmittedVisibilityResource[] = [],
): void {
  try {
    const output = coreCommand('COMPILE_SEMANTICS', {
      document,
      admitted,
      workloadId,
      deployments,
      indexerInputs,
      visibilityInputs,
    });
    if (output.identity !== 'PC-CONTRACT-COMPILER-1/PC-CBOR-1')
      throw new Error('policy compilation rejected');
  } catch {
    throw new ContractError(policyErrors.invalidSemantics, 'policy compilation rejected');
  }
}

/** Internal owner-resolved bytes, never part of the public policy document. */
export interface IndexerCompilationInput {
  readonly configurationCbor: readonly number[];
  readonly configurationDigest: string;
}

export function validatePolicySemantics(
  value: unknown,
  command: 'SEMANTICS' | 'DECODE_SEMANTICS' = 'SEMANTICS',
): {
  readonly document: PolicySemanticDocument;
  readonly bytes: Buffer;
  readonly digest: Buffer;
} {
  try {
    const output = coreCommand(command, value) as unknown as {
      identity: string;
      document: PolicySemanticDocument;
      bytes: string;
      digest: string;
      code?: unknown;
    };
    if (
      command === 'SEMANTICS' &&
      output.code === 'PC-POLICY-2003' &&
      Object.keys(output).length === 1
    )
      throw new PolicyDocumentRejection();
    if (
      output.identity !== 'PC-POLICY-SEMANTICS-1/PC-CBOR-1' ||
      !/^(?:[0-9a-f]{2})+$/.test(output.bytes) ||
      !/^[0-9a-f]{64}$/.test(output.digest)
    )
      throw new Error('policy semantic identity rejected');
    return {
      document: output.document,
      bytes: Buffer.from(output.bytes, 'hex'),
      digest: Buffer.from(output.digest, 'hex'),
    };
  } catch (error) {
    if (error instanceof PolicyDocumentRejection) throw error;
    throw new ContractError(policyErrors.invalidSemantics, 'policy semantic document rejected');
  }
}

/** A legacy compiled generation supplies no typed visibility readback. Keep
 * invalid canonical typed artifacts distinguishable from an absent family. */
export function readActiveVisibilityDocument(
  bytes: Buffer,
  schemaDigest: Buffer,
  policyId: string,
) {
  let document: PolicySemanticDocument;
  try {
    document = validatePolicySemantics(Array.from(bytes), 'DECODE_SEMANTICS').document;
  } catch (error) {
    if (isPolicySemanticSchemaDigest(schemaDigest)) throw error;
    throw new ContractError('PC-POLICY-2001', 'typed visibility policy unavailable');
  }
  if (!document.visibilityPolicies?.some((policy) => policy.policyId === policyId))
    throw new ContractError('PC-POLICY-2001', 'active visibility policy unavailable');
  if (!policySemanticSchemaDigest(document.schemaVersion).equals(schemaDigest))
    throw new ContractError(
      policyErrors.invalidSemantics,
      'visibility semantic schema identity mismatch',
    );
  return document;
}

export interface ContractSimulationRequest {
  readonly privateFor?: readonly PtvSubjectReference[];
  readonly humanIdentitySubjectId?: string;
  readonly walletBindingId?: string;
  readonly unsignedTransaction?: string;
  readonly contractMethodPolicyId: string;
  readonly method: 'eth_call' | 'eth_sendRawTransaction';
  readonly calldata: string;
  /** Required at the HTTP boundary. Optional here only for compatibility with
   * owner-internal semantic fixtures that do not exercise Identity resolution. */
  readonly workloadId?: string;
  readonly assignmentId?: string;
}

export interface DeploymentSimulationRequest {
  readonly deploymentPolicyId: string;
  readonly method: 'eth_sendRawTransaction';
  readonly signedTransaction: string;
  readonly workloadId?: string;
  readonly runtimeTargetId?: string;
}

/** Owner-resolved prospective context. It carries no connection lease, runtime
 * authorization, readiness assertion or permission to execute a transaction. */
export interface DeploymentSimulationContext {
  readonly mode: 'PROSPECTIVE_SIMULATION';
  readonly runtimeTargetId: string;
  readonly sourceDigest: string;
  readonly riskClass: 'HIGH';
  readonly providerArtifactCbor: readonly number[];
  readonly providerArtifactDigest: string;
}
export interface IndexerSimulationRequest {
  readonly indexerProfileId: string;
  readonly projectionPlanId: string;
  readonly dataClass: NonNullable<
    PolicySemanticDocument['indexerPolicies']
  >[number]['rules'][number]['dataClass'];
  readonly rangeStart: string;
  readonly rangeEnd: string;
  readonly maximumResponseBytes: number;
}
export type PolicySimulationRequest =
  | ContractSimulationRequest
  | DeploymentSimulationRequest
  | IndexerSimulationRequest
  | VisibilitySimulationRequest;

export interface VisibilitySimulationRequest {
  readonly humanIdentitySubjectId?: string;
  readonly assignmentId?: string;
  readonly eventSample?: { readonly blockNumber: string } & (
    | { readonly topics: readonly string[] }
    | {
        readonly values: readonly {
          readonly inputIndex: number;
          readonly encoding: EventTopicEncoding;
          readonly value: string;
        }[];
      }
  );
  readonly visibilityPolicyId: string;
  readonly purpose: string;
  readonly dimensions: VisibilityPolicy['dimensions'];
  readonly fields: readonly string[];
}

/** Internal Identity-owned prediction, never accepted from a public request. */
export interface WorkloadPolicyPrediction {
  readonly workloadId: string;
  readonly principal: unknown;
  readonly paths: readonly unknown[];
  readonly envelopes: readonly unknown[];
  readonly revocations: readonly unknown[];
  readonly sourceDigest: string;
  readonly evaluatedAtNs: string;
  readonly credentialValidUntilNs: string;
}

export function simulateContractSemantics(
  document: PolicySemanticDocument,
  admitted: readonly unknown[],
  actor: {
    readonly participantId: string;
    readonly privacyDomainId: string;
    readonly principalId: string;
    readonly humanIdentitySubjectId?: string;
    readonly workloadId?: string;
    readonly assignmentId: string;
    readonly roles: readonly string[];
    readonly authorityDigest: string;
  },
  request: PolicySimulationRequest,
  facts: readonly unknown[],
  deployments: readonly unknown[] = [],
  evaluatedAtMs = Date.now(),
  indexerInputs: readonly IndexerCompilationInput[] = [],
  workloadPrediction?: WorkloadPolicyPrediction,
  visibilityInputs: readonly AdmittedVisibilityResource[] = [],
  deploymentContext?: DeploymentSimulationContext,
  humanPrediction?: HumanPolicyPredictionInput,
  ptvRecipientPredictions: readonly HumanPolicyPredictionInput[] = [],
  withdrawalSource?: WithdrawalSimulationSource,
): EvaluationResult & { readonly factGenerationDigest: string } {
  try {
    const deployment = 'deploymentPolicyId' in request;
    const indexer = 'indexerProfileId' in request;
    const visibility = 'visibilityPolicyId' in request;
    const command = visibility
      ? 'VISIBILITY_SIMULATION'
      : indexer
        ? 'INDEXER_SIMULATION'
        : deployment
          ? 'DEPLOYMENT_SIMULATION'
          : 'CONTRACT_SIMULATION';
    const evaluatorRequest =
      command === 'CONTRACT_SIMULATION' && 'contractMethodPolicyId' in request
        ? {
            contractMethodPolicyId: request.contractMethodPolicyId,
            method: request.method,
            calldata: request.calldata,
            ...(request.privateFor === undefined ? {} : { privateFor: request.privateFor }),
            ...(request.unsignedTransaction === undefined
              ? {}
              : { unsignedTransaction: request.unsignedTransaction }),
            ...(request.walletBindingId === undefined
              ? {}
              : { walletBindingId: request.walletBindingId }),
          }
        : request;
    const result = coreCommand(command, {
      document,
      ...(visibility && withdrawalSource ? { withdrawalSource } : {}),
      admitted,
      actor,
      request: evaluatorRequest,
      facts,
      ...(humanPrediction === undefined ? {} : { humanPrediction }),
      ...(ptvRecipientPredictions.length === 0 ? {} : { ptvRecipientPredictions }),
      deployments,
      ...(indexer || indexerInputs.length > 0 ? { indexerInputs } : {}),
      ...(indexer || visibility || deployment ? { workloadPrediction } : {}),
      ...(deployment ? { deploymentContext } : {}),
      ...(!indexer && !deployment ? { visibilityInputs } : {}),
      ...(deployment ? { evaluatedAtMs } : {}),
    });
    if (
      result.identity !==
        (visibility
          ? 'PC-VISIBILITY-SIMULATION-1/PC-CBOR-1'
          : indexer
            ? 'PC-INDEXER-SIMULATION-1/PC-CBOR-1'
            : deployment
              ? 'PC-DEPLOYMENT-SIMULATION-1/PC-CBOR-1'
              : 'PC-CONTRACT-SIMULATION-1/PC-CBOR-1') ||
      result.authority !== 'SIMULATION_ONLY'
    )
      throw new Error('simulation rejected');
    const digest = z.string().regex(/^[0-9a-f]{64}$/u);
    const bytes = z.string().regex(/^(?:[0-9a-f]{2})+$/u);
    return z
      .strictObject({
        evaluatorIdentity: z.literal('PC-POLICY-EVALUATOR-1/PC-CBOR-1'),
        truthState: z.enum([
          'SUCCESS',
          'AUTHORIZED_EMPTY',
          'DENIED',
          'STALE',
          'PARTIAL',
          'CONFLICTING',
        ]),
        permissions: z.array(z.string()),
        obligations: z.array(z.string()),
        conflicts: z.array(z.string()),
        explanationCodes: z.array(z.string()),
        inputDigest: digest,
        resultDigest: digest,
        factGenerationDigest: digest,
        inputBytes: bytes,
        resultBytes: bytes,
      })
      .parse(result.evaluation);
  } catch {
    throw new ContractError(policyErrors.invalidSemantics, 'typed simulation rejected');
  }
}
