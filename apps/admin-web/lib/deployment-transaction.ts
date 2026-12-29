import { z } from 'zod';
import {
  activationCandidate,
  activationSourceCurrent,
  isActivationGovernance,
} from './activation-governance';
import { deploymentCustodyKey } from './deployment-custody';
export {
  deploymentCustodyKey,
  deploymentHistoryKey,
  deploymentOriginalPresent,
  legacyDeploymentPresent,
} from './deployment-custody';
import {
  createDeploymentIntentSchema,
  deploymentIntentResponseSchema,
} from '../../../services/control-api/src/configuration/deployment/intent-contract';
import {
  createDeploymentSubmissionSchema,
  deploymentSubmissionResponseSchema,
} from '../../../services/control-api/src/configuration/deployment/submission-contract';
import {
  createNativeValueAuthorizationSchema,
  nativeValueAuthorizationResponseSchema,
} from '../../../services/control-api/src/configuration/native-value/contract';
import { simulationActor, sameSimulationActor, type SimulationActor } from './event-simulation';

export const deploymentEndpoint = '/api/v1/ui/transaction-workbench';
export const deploymentKinds = z.enum([
  'explorer-profile',
  'deployment-policy',
  'deployment-intent',
  'deployment-submission',
  'native-value',
  'policy-activation-recovery',
  'policy-activation-renewal',
]);
export type DeploymentKind = z.infer<typeof deploymentKinds>;
const uuid = z.uuidv7(),
  digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  ref = z
    .string()
    .regex(
      /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
    );
const operationRef = z
  .string()
  .regex(
    /^urn:openpc:operation:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
  );
export const redacted = z.object({
  field: z.enum(['signedTransaction', 'signedReceipt']),
  digest,
  byteLength: z.number().int().nonnegative(),
});
export const deploymentPreview = z.object({
  kind: deploymentKinds,
  candidateDigest: digest,
  candidate: z.record(z.string(), z.unknown()),
  redactedFields: z.array(redacted),
  authority: z.literal('NONE'),
});
export const deploymentSnapshot = z.object({
  actor: simulationActor,
  kind: deploymentKinds,
  approval: z.object({
    approvalRequestId: ref,
    actionIntentId: z.string(),
    candidateDigest: digest,
    state: z.enum(['REQUESTED', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED']),
    makerSubjectRef: ref,
    checkerSubjectRef: ref.nullable(),
    revision: z.string().regex(/^(0|[1-9][0-9]*)$/u),
  }),
  candidate: z.object({
    approvalRequestId: ref,
    actionIntentId: z.string(),
    candidateDigest: digest,
    resourceRef: ref,
    expectedRevision: z.string(),
    state: z.enum([
      'PROPOSED',
      'APPROVAL_REQUESTED',
      'APPROVED',
      'CONSUMED',
      'CANCELLED',
      'EXPIRED',
    ]),
    expiresAt: z.iso.datetime(),
    operationRef: operationRef.nullable(),
    approvalUsable: z.boolean().optional(),
    reviewStatus: z
      .object({ state: z.enum(['CURRENT', 'REVIEW_REQUIRED', 'SUPERSEDED', 'UNAVAILABLE']) })
      .passthrough()
      .optional(),
    makerSessionMatches: z.boolean().optional(),
    providerExecutionOutcome: z.enum(['COMMITTED', 'NO_EFFECT', 'UNKNOWN']).optional(),
    attemptId: z.uuid().optional(),
    attempt: z
      .string()
      .regex(/^[1-9][0-9]*$/u)
      .optional(),
    predecessorApprovalRef: ref.nullable().optional(),
    successorApprovalRef: ref.nullable().optional(),
    canRequestResume: z.boolean().optional(),
    businessIdempotencyKey: z.string().min(16).max(128).nullable().optional(),
    candidate: z.record(z.string(), z.unknown()),
    redactedFields: z.array(redacted),
  }),
  stepUp: z
    .object({
      actionIntentId: z.string(),
      actionIntentDigest: digest,
      resourceId: z.uuid(),
      resourceDigest: digest,
    })
    .nullable()
    .optional(),
  operation: z
    .object({
      operationId: uuid,
      state: z.string(),
      truthState: z.string(),
      revision: z.string(),
      updatedAt: z.string(),
    })
    .nullable()
    .optional(),
  result: z.record(z.string(), z.unknown()).nullable().optional(),
  operationUnavailable: z.boolean().optional(),
  resultUnavailable: z.boolean().optional(),
  reviewToken: z
    .string()
    .min(80)
    .max(6 * 1024 * 1024)
    .optional(),
});
export type Snapshot = z.infer<typeof deploymentSnapshot>;
export const deploymentOriginal = z
  .strictObject({
    actor: simulationActor,
    kind: deploymentKinds,
    phase: z.enum(['PREPARED', 'REQUESTING', 'APPROVAL', 'EXECUTING', 'COMPLETE']),
    requestKey: z.uuid(),
    reservationId: uuid.optional(),
    reviewToken: z.string().min(80).max(1_000_000),
    executionReviewToken: z
      .string()
      .min(80)
      .max(6 * 1024 * 1024)
      .optional(),
    executionAttemptId: z.uuid().optional(),
    executionBusinessKey: z.string().min(16).max(128).optional(),
    candidateDigest: digest,
    reason: z.string().min(1).max(1024),
    summary: z.record(z.string(), z.string()),
    explorerProfile: z.record(z.string(), z.unknown()).optional(),
    policyDefinition: z.record(z.string(), z.unknown()).optional(),
    activationSource: z.record(z.string(), z.unknown()).optional(),
    redactedFields: z.array(redacted),
    checkerId: uuid.optional(),
    approvalId: uuid.optional(),
  })
  .superRefine((value, context) => {
    if ((value.kind === 'explorer-profile') !== Boolean(value.explorerProfile))
      context.addIssue({ code: 'custom', message: 'Missing or unexpected Explorer profile' });
    if ((value.kind === 'deployment-policy') !== Boolean(value.policyDefinition))
      context.addIssue({
        code: 'custom',
        message: 'Deployment policy review must retain its exact definition',
      });
    if (isActivationGovernance(value.kind) !== Boolean(value.activationSource))
      context.addIssue({
        code: 'custom',
        message: 'Activation review must retain its exact source',
      });
    const count = [
      value.executionReviewToken,
      value.executionAttemptId,
      value.executionBusinessKey,
    ].filter(Boolean).length;
    if (count !== 0 && !(count === 3 && ['EXECUTING', 'COMPLETE'].includes(value.phase)))
      context.addIssue({ code: 'custom', message: 'Inconsistent execution review' });
  });
export type DeploymentOriginal = z.infer<typeof deploymentOriginal>;
export const checkerOriginal = z.strictObject({
  actor: simulationActor,
  phase: z.literal('APPROVING'),
  approvalId: uuid,
  candidateDigest: digest,
  revision: z.string().regex(/^(0|[1-9][0-9]*)$/u),
  makerSubjectRef: ref,
});
export type CheckerOriginal = z.infer<typeof checkerOriginal>;
export const anyDeploymentOriginal = z.union([deploymentOriginal, checkerOriginal]);
export const deploymentActionIds = {
  'explorer-profile': 'ACT-PRIVACY_EXPLORER_PROFILES_CREATE_RESOURCE-V1',
  'deployment-policy': 'ACT-DEPLOYMENT_POLICIES_CREATE_RESOURCE-V1',
  'deployment-intent': 'ACT-DEPLOYMENT_INTENTS_CREATE_RESOURCE-V1',
  'deployment-submission': 'ACT-DEPLOYMENT_SUBMISSIONS_CREATE_RESOURCE-V1',
  'native-value': 'ACT-NATIVE_VALUE_AUTHORIZATIONS_CREATE_RESOURCE-V1',
  'policy-activation-recovery': 'ACT-FLEET_RECOVER_OCCURRENCE-V1',
  'policy-activation-renewal': 'ACT-POLICY_ACTIVATE_RELEASE-V1',
} as const;
const registry = {
  'explorer-profile': {
    resource: 'privacy-explorer-profile',
    evidence: 'EXPLORER_PROFILE_PUBLICATION',
  },
  'deployment-policy': { resource: 'deployment-policy', evidence: 'DEPLOYMENT_POLICY_PUBLICATION' },
  'deployment-intent': { resource: 'deployment-intent', evidence: 'DEPLOYMENT_INTENT_PREPARATION' },
  'deployment-submission': { resource: 'deployment-submission', evidence: 'DEPLOYMENT_SUBMISSION' },
  'native-value': {
    resource: 'native-value-authorization',
    evidence: 'NATIVE_VALUE_AUTHORIZATION',
  },
  'policy-activation-recovery': {
    resource: 'activation-occurrence',
    evidence: 'RECOVER_ACTIVATION_OCCURRENCE',
  },
  'policy-activation-renewal': { resource: 'release', evidence: 'POLICY_ACTIVATION' },
} as const;
function canonical(value: unknown): string {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj)
    .sort()
    .map((name) => `${JSON.stringify(name)}:${canonical(obj[name])}`)
    .join(',')}}`;
}
async function hashBytes(bytes: BufferSource) {
  const result = await crypto.subtle.digest('SHA-256', bytes);
  return (
    'sha256:' +
    Array.from(new Uint8Array(result), (byte) => byte.toString(16).padStart(2, '0')).join('')
  );
}
export async function digestJson(value: unknown) {
  return hashBytes(new TextEncoder().encode(canonical(value)));
}
export async function actionDigest(kind: DeploymentKind) {
  const value = registry[kind];
  if (kind === 'policy-activation-renewal')
    return 'sha256:6dd0e7edc1933d43beb79a0156559f9fc56f729fbc761cfb7770dd50bce8734c';
  return hashBytes(
    new TextEncoder().encode(
      [
        deploymentActionIds[kind],
        value.resource,
        kind === 'policy-activation-recovery' ? 'RECOVER' : 'CREATE',
        'HIGH',
        'true',
        'true',
        'true',
        'AUTHORIZED_ONLY',
        'REDACTED',
        value.evidence,
      ].join('\0'),
    ),
  );
}
// Control validates the full definition. Bind both reviewers to its exact
// contents. External source registration is outside this incoming reader flow.
async function validProfile(body: Record<string, unknown>, expected: string) {
  const parsed = z
    .strictObject({
      actionIntentId: z.literal(deploymentActionIds['explorer-profile']),
      actionIntentDigest: digest,
      reason: z.string().min(1).max(1024),
      profile: z
        .object({ digest, maximumDeadlineAt: z.iso.datetime({ offset: true }) })
        .passthrough(),
    })
    .safeParse(body);
  if (!parsed.success || 'sourceBinding' in parsed.data.profile) return false;
  const { digest: supplied, ...definition } = parsed.data.profile;
  return (
    Date.parse(definition.maximumDeadlineAt) > Date.now() &&
    supplied === (await digestJson(definition)) &&
    expected === (await digestJson(body))
  );
}
export async function validatePreview(
  kind: DeploymentKind,
  fields: Record<string, unknown>,
  reason: string,
  preview: z.infer<typeof deploymentPreview>,
) {
  if (
    preview.kind !== kind ||
    preview.candidate.actionIntentId !== deploymentActionIds[kind] ||
    preview.candidate.actionIntentDigest !== (await actionDigest(kind)) ||
    preview.candidate.reason !== reason
  )
    return false;
  if (kind === 'explorer-profile')
    return (
      preview.redactedFields.length === 0 &&
      (await digestJson(fields.profile)) === (await digestJson(preview.candidate.profile)) &&
      validProfile(preview.candidate, preview.candidateDigest)
    );
  if (isActivationGovernance(kind)) {
    const parsed = activationCandidate.safeParse(preview.candidate);
    return (
      parsed.success &&
      preview.redactedFields.length === 0 &&
      parsed.data.targetRef === fields.targetRef &&
      parsed.data.expectedRevision === fields.expectedRevision &&
      activationSourceCurrent(kind, parsed.data) &&
      (await digestJson(preview.candidate)) === preview.candidateDigest
    );
  }
  const full: Record<string, unknown> = {
    ...preview.candidate,
    ...(kind === 'deployment-submission' ? { signedTransaction: fields.signedTransaction } : {}),
  };
  const policyCandidate = z.strictObject({
    resourceId: z.uuidv7().optional(),
    actionIntentId: z.literal('ACT-DEPLOYMENT_POLICIES_CREATE_RESOURCE-V1'),
    actionIntentDigest: digest,
    reason: z.string().min(1).max(1024),
    definition: z.record(z.string(), z.unknown()),
  });
  const checked = (
    kind === 'deployment-policy'
      ? policyCandidate
      : kind === 'deployment-intent'
        ? createDeploymentIntentSchema
        : kind === 'native-value'
          ? createNativeValueAuthorizationSchema
          : createDeploymentSubmissionSchema
  ).safeParse(full);
  if (!checked.success || (await digestJson(checked.data)) !== preview.candidateDigest)
    return false;
  const expected = new Set([
    'actionIntentId',
    'actionIntentDigest',
    'reason',
    ...Object.keys(fields),
  ]);
  if (Object.keys(full).some((name) => !expected.has(name))) return false;
  for (const [name, value] of Object.entries(fields)) {
    if ((await digestJson(full[name])) !== (await digestJson(value))) return false;
  }
  if (kind !== 'deployment-submission') return preview.redactedFields.length === 0;
  const bytes = fields.signedTransaction;
  if (typeof bytes !== 'string' || !/^0x(?:[0-9a-f]{2})+$/u.test(bytes)) return false;
  const raw = Uint8Array.from(bytes.slice(2).match(/../gu) ?? [], (piece) =>
    Number.parseInt(piece, 16),
  );
  return (
    preview.redactedFields.length === 1 &&
    preview.redactedFields[0]?.field === 'signedTransaction' &&
    preview.redactedFields[0]?.byteLength === raw.length &&
    preview.redactedFields[0]?.digest === (await hashBytes(raw))
  );
}
export async function verifySavedPolicy(value: DeploymentOriginal) {
  if (value.kind === 'explorer-profile')
    return validProfile(
      {
        actionIntentId: deploymentActionIds[value.kind],
        actionIntentDigest: await actionDigest(value.kind),
        reason: value.reason,
        profile: value.explorerProfile,
      },
      value.candidateDigest,
    );
  if (value.kind === 'native-value') {
    const candidate = createNativeValueAuthorizationSchema.safeParse({
      ...value.summary,
      actionIntentId: deploymentActionIds[value.kind],
      actionIntentDigest: await actionDigest(value.kind),
      reason: value.reason,
    });
    return candidate.success && (await digestJson(candidate.data)) === value.candidateDigest;
  }
  if (isActivationGovernance(value.kind))
    return (
      !!value.activationSource &&
      activationSourceCurrent(value.kind, value.activationSource) &&
      value.activationSource.actionIntentId === deploymentActionIds[value.kind] &&
      value.activationSource.actionIntentDigest === (await actionDigest(value.kind)) &&
      value.activationSource.reason === value.reason &&
      value.activationSource.targetRef === value.summary.targetRef &&
      value.activationSource.expectedRevision === value.summary.expectedRevision &&
      (await digestJson(value.activationSource)) === value.candidateDigest
    );
  if (value.kind !== 'deployment-policy') return true;
  if (!value.policyDefinition) return false;
  const resourceId = value.summary.resourceId;
  const candidate = {
    actionIntentId: deploymentActionIds['deployment-policy'],
    actionIntentDigest: await actionDigest('deployment-policy'),
    reason: value.reason,
    definition: value.policyDefinition,
    ...(resourceId ? { resourceId } : {}),
  };
  return (await digestJson(candidate)) === value.candidateDigest;
}
export function readDeploymentOriginal() {
  const raw = localStorage.getItem(deploymentCustodyKey);
  return raw !== null ? anyDeploymentOriginal.parse(JSON.parse(raw)) : null;
}
export function originalMatches(value: DeploymentOriginal | CheckerOriginal) {
  const found = readDeploymentOriginal();
  return (
    found !== null && JSON.stringify(found) === JSON.stringify(anyDeploymentOriginal.parse(value))
  );
}
export function assertSnapshot(
  value: Snapshot,
  actor: SimulationActor,
  id: string,
  kind?: DeploymentKind,
  digestValue?: string,
) {
  const refValue = `urn:openpc:resource:${id}`;
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.approval.approvalRequestId !== refValue ||
    value.candidate.approvalRequestId !== refValue ||
    value.approval.actionIntentId !== deploymentActionIds[value.kind] ||
    value.candidate.actionIntentId !== value.approval.actionIntentId ||
    value.candidate.candidateDigest !== value.approval.candidateDigest ||
    (kind && value.kind !== kind) ||
    (digestValue && value.candidate.candidateDigest !== digestValue) ||
    value.candidate.candidate.actionIntentId !== deploymentActionIds[value.kind] ||
    typeof value.candidate.candidate.reason !== 'string' ||
    (value.kind !== 'deployment-submission' && value.candidate.redactedFields.length !== 0) ||
    (value.kind === 'deployment-submission' &&
      (value.candidate.redactedFields.length !== 1 ||
        value.candidate.redactedFields[0]?.field !== 'signedTransaction' ||
        'signedTransaction' in value.candidate.candidate)) ||
    (value.operation &&
      (value.candidate.state !== 'CONSUMED' ||
        value.candidate.operationRef !== `urn:openpc:operation:${value.operation.operationId}`)) ||
    (value.result && value.candidate.state !== 'CONSUMED')
  )
    throw Error('Deployment scope changed');
  if (value.result && value.kind === 'explorer-profile') {
    const profile = z.object({ digest }).parse(value.candidate.candidate.profile);
    z.object({
      registrationId: z.literal(value.candidate.resourceRef),
      profileDigest: z.literal(profile.digest),
      runtimePermission: z.literal('NONE_WITHOUT_ACTIVE_POLICY'),
    }).parse(value.result);
    return value;
  }
  if (value.result) {
    const result =
      value.kind === 'deployment-policy'
        ? z
            .object({
              deploymentPolicyId: ref,
              state: z.literal('STAGED'),
              runtimePermission: z.literal('REQUIRES_EFFECTIVE_POLICY_AND_LIVE_AUTHORITY'),
            })
            .passthrough()
            .safeParse(value.result)
        : value.kind === 'deployment-intent'
          ? deploymentIntentResponseSchema.safeParse(value.result)
          : isActivationGovernance(value.kind)
            ? z
                .object({ activationOccurrenceId: ref, state: z.string(), revision: z.string() })
                .passthrough()
                .safeParse(value.result)
            : value.kind === 'native-value'
              ? nativeValueAuthorizationResponseSchema.safeParse(value.result)
              : deploymentSubmissionResponseSchema.safeParse(value.result);
    if (
      !result.success ||
      ('deploymentPolicyId' in result.data
        ? result.data.deploymentPolicyId
        : 'deploymentIntentId' in result.data
          ? result.data.deploymentIntentId
          : 'activationOccurrenceId' in result.data
            ? result.data.activationOccurrenceId
            : 'nativeValueAuthorizationId' in result.data
              ? result.data.nativeValueAuthorizationId
              : result.data.deploymentSubmissionId) !== value.candidate.resourceRef
    )
      throw Error('Deployment result changed');
  }
  return value;
}

/** Validate the public owner projection without exposing signed transaction bytes. */
export async function validateSnapshotBody(value: Snapshot) {
  const candidate = value.candidate.candidate;
  if (candidate.actionIntentDigest !== (await actionDigest(value.kind))) return false;
  if (value.kind === 'explorer-profile')
    return validProfile(candidate, value.candidate.candidateDigest);
  if (value.kind === 'deployment-policy') {
    const parsed = z
      .strictObject({
        resourceId: z.uuidv7().optional(),
        actionIntentId: z.literal('ACT-DEPLOYMENT_POLICIES_CREATE_RESOURCE-V1'),
        actionIntentDigest: digest,
        reason: z.string().min(1).max(1024),
        definition: z.record(z.string(), z.unknown()),
      })
      .safeParse(candidate);
    return (
      parsed.success &&
      value.candidate.redactedFields.length === 0 &&
      (await digestJson(parsed.data)) === value.candidate.candidateDigest
    );
  }
  if (value.kind === 'deployment-intent') {
    const parsed = createDeploymentIntentSchema.safeParse(candidate);
    return parsed.success && (await digestJson(parsed.data)) === value.candidate.candidateDigest;
  }
  if (isActivationGovernance(value.kind)) {
    const parsed = activationCandidate.safeParse(candidate);
    return (
      parsed.success &&
      parsed.data.targetRef === value.candidate.resourceRef &&
      parsed.data.expectedRevision === value.candidate.expectedRevision &&
      (await digestJson(candidate)) === value.candidate.candidateDigest
    );
  }
  if (value.kind === 'native-value') {
    const parsed = createNativeValueAuthorizationSchema.safeParse(candidate);
    return parsed.success && (await digestJson(parsed.data)) === value.candidate.candidateDigest;
  }
  const parsed = createDeploymentSubmissionSchema
    .omit({ signedTransaction: true })
    .safeParse(candidate);
  const field = value.candidate.redactedFields[0];
  return (
    parsed.success &&
    value.candidate.redactedFields.length === 1 &&
    field?.field === 'signedTransaction' &&
    field.byteLength > 0 &&
    field.byteLength <= 131072
  );
}
