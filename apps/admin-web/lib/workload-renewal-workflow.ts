'use client';
import { z } from 'zod';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
const uuid = z.uuidv7();
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const counter = z
  .string()
  .regex(/^(0|[1-9][0-9]{0,19})$/)
  .refine(
    (value) => /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= 18446744073709551615n,
  );
const definition = z
  .strictObject({
    version: z.literal(1),
    participantId: uuid,
    privacyDomainId: uuid,
    policyId: uuid,
    principalId: uuid,
    workloadId: z
      .string()
      .regex(
        /^urn:openpc:workload:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
      ),
    issuerProfileDigest: digest,
    providerQualificationDigest: digest,
    attestationProfileDigest: digest,
    managedAttestorScopeDigest: digest,
    maximumInstances: z.number().int().min(1).max(1024),
    maximumEnrollmentsPerMinute: z.number().int().min(1).max(1024),
    certificateLifetimeSeconds: z.number().int().min(1).max(86400),
    recoveryReserveSeconds: z.number().int().min(1).max(86400),
    maximumOverlapSeconds: z.number().int().min(1).max(300),
    validFrom: z.iso.datetime({ precision: 3 }),
    validUntil: z.iso.datetime({ precision: 3 }),
  })
  .superRefine((value, context) => {
    const lead =
      value.certificateLifetimeSeconds - Math.min(value.certificateLifetimeSeconds / 2, 43200);
    if (!(
      value.maximumOverlapSeconds < value.recoveryReserveSeconds &&
      value.recoveryReserveSeconds < lead &&
      lead < value.certificateLifetimeSeconds
    ))
      context.addIssue({ code: 'custom', message: 'Invalid renewal and overlap bounds' });
    if (Date.parse(value.validUntil) <= Date.parse(value.validFrom))
      context.addIssue({ code: 'custom', message: 'Invalid validity interval' });
  });
export const renewalPolicyRecordSchema = z.strictObject({
  policyId: uuid,
  revision: counter.refine((value) => value !== '0'),
  state: z.enum(['ACTIVE', 'SUSPENDED', 'REVOKED']),
  definition,
  definitionDigest: digest,
  governanceOperationId: uuid,
  runtimePermission: z.literal('NONE'),
});
export async function loadRenewalPolicy(actor: SimulationActor, id: string, signal: AbortSignal) {
  const response = await fetch(
    `/api/v1/ui/workload-workbench?${new URLSearchParams({ renewalPolicyId: id })}`,
    { cache: 'no-store', signal },
  );
  if (!response.ok) throw Error('Policy unavailable');
  const value = z
    .object({ actor: simulationActor, renewalPolicy: renewalPolicyRecordSchema })
    .parse(await response.json());
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.renewalPolicy.policyId !== id ||
    value.renewalPolicy.definition.policyId !== id ||
    value.renewalPolicy.definition.participantId !== actor.participantId ||
    value.renewalPolicy.definition.privacyDomainId !== actor.privacyDomainId
  )
    throw Error('Policy scope changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value.renewalPolicy;
}
const mutation = z.enum(['CREATE', 'REVISE', 'SUSPEND', 'REVOKE']);
const body = z.strictObject({
  requestId: uuid,
  expectedRevision: counter,
  reason: z
    .string()
    .min(1)
    .max(1024)
    .refine((value) => value.normalize('NFC') === value),
  definition: definition.optional(),
});
const review = z.object({
  mutation,
  policyId: uuid,
  body,
  candidateDigest: digest,
  checkerPrincipalId: uuid,
  makerPrincipalId: uuid,
});
const approval = z.object({
  approvalRequestId: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/),
  actionIntentId: z.literal(onboardingActions.updateParticipant),
  candidateDigest: digest,
  makerSubjectRef: z.string(),
  checkerSubjectRef: z.string(),
  revision: counter,
  state: z.string(),
});
const step = z.object({
  actionIntentId: z.string(),
  actionIntentDigest: digest,
  resourceId: uuid,
  resourceDigest: digest,
});
const operation = z.object({
  operationId: uuid,
  resourceRef: z.string(),
  actionIntentId: z.literal(onboardingActions.updateParticipant),
  intentDigest: z.literal(onboardingActionDigests.updateParticipant),
  state: z.enum(['ACCEPTED', 'RUNNING', 'SUCCEEDED', 'FAILED', 'WRITE_AMBIGUITY']),
  truthState: z.string(),
});
const viewSchema = z.object({
  actor: simulationActor,
  review: review.optional(),
  reviewToken: z.string().min(80).max(65536).optional(),
  approval: approval.optional(),
  candidateState: z.string().optional(),
  operation: operation.optional(),
  stepUp: step.optional(),
  canApprove: z.boolean(),
  canCommit: z.boolean(),
  outcome: z.enum(['PREPARED', 'OBSERVED', 'UNRESOLVED']),
});
export type RenewalView = z.infer<typeof viewSchema>;
export type RenewalDefinition = z.infer<typeof definition>;
export const renewalDefinitionSchema = definition;
function ownerCanonicalJson(value: unknown): string {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(ownerCanonicalJson).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${ownerCanonicalJson(record[key])}`)
    .join(',')}}`;
}
async function sha(value: unknown) {
  const bytes = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(ownerCanonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(bytes), (x) => x.toString(16).padStart(2, '0')).join('')}`;
}
export async function parseRenewalView(
  input: unknown,
  actor: SimulationActor,
): Promise<RenewalView> {
  const value = viewSchema.parse(input);
  if (!sameSimulationActor(value.actor, actor) || (value.canApprove && value.canCommit))
    throw Error('Policy context changed');
  const r = value.review;
  if (r) {
    const defined = r.mutation === 'CREATE' || r.mutation === 'REVISE';
    if (
      r.makerPrincipalId === r.checkerPrincipalId ||
      defined !== !!r.body.definition ||
      (r.mutation === 'CREATE'
        ? r.body.expectedRevision !== '0'
        : r.body.expectedRevision === '0') ||
      (await sha(r.body)) !== r.candidateDigest
    )
      throw Error('Policy review changed');
    if (
      r.body.definition &&
      (r.body.definition.policyId !== r.policyId ||
        r.body.definition.participantId !== actor.participantId ||
        r.body.definition.privacyDomainId !== actor.privacyDomainId)
    )
      throw Error('Policy definition scope changed');
  }
  const a = value.approval;
  if (
    a &&
    (!r ||
      a.candidateDigest !== r.candidateDigest ||
      a.makerSubjectRef !== `urn:openpc:resource:${r.makerPrincipalId}` ||
      a.checkerSubjectRef !== `urn:openpc:resource:${r.checkerPrincipalId}` ||
      !uuid.safeParse(a.approvalRequestId.slice(-36)).success)
  )
    throw Error('Policy approval changed');
  if (value.canApprove) {
    if (
      !r ||
      !a ||
      !value.stepUp ||
      a.state !== 'REQUESTED' ||
      value.candidateState !== 'APPROVAL_REQUESTED' ||
      r.checkerPrincipalId !== actor.principalId ||
      value.stepUp.actionIntentId !== onboardingActions.approveRequest ||
      value.stepUp.actionIntentDigest !== onboardingActionDigests.approveRequest ||
      value.stepUp.resourceId !== a.approvalRequestId.slice(-36) ||
      value.stepUp.resourceDigest !==
        (await sha({
          actionIntentId: onboardingActions.approveRequest,
          approvalRequestId: a.approvalRequestId,
          candidateDigest: a.candidateDigest,
          expectedRevision: a.revision,
          decision: 'APPROVE',
        }))
    )
      throw Error('Approval binding changed');
  }
  if (value.canCommit) {
    if (
      !r ||
      !a ||
      !value.reviewToken ||
      !value.stepUp ||
      a.state !== 'APPROVED' ||
      value.candidateState !== 'APPROVED' ||
      r.makerPrincipalId !== actor.principalId ||
      value.stepUp.actionIntentId !== onboardingActions.updateParticipant ||
      value.stepUp.actionIntentDigest !== onboardingActionDigests.updateParticipant ||
      value.stepUp.resourceId !== r.policyId ||
      value.stepUp.resourceDigest !== r.candidateDigest
    )
      throw Error('Commit binding changed');
  }
  if (
    value.operation &&
    (!r || value.operation.resourceRef !== `urn:openpc:resource:${r.policyId}`)
  )
    throw Error('Policy operation changed');
  return value;
}
export const renewalOriginalKey = 'openpc:workload-renewal-policy:v2';
const legacyPrefix = 'openpc:workload-renewal-policy:original:v1:';
export const renewalOriginalSchema = z.object({
  actor: simulationActor,
  review: review,
  reviewToken: z.string().min(80).max(65536).optional(),
  originalReviewToken: z.string().min(80).max(65536).optional(),
  approvalId: uuid.optional(),
  pending: z.enum(['SUBMIT', 'APPROVE', 'COMMIT']).optional(),
});
export type RenewalOriginal = z.infer<typeof renewalOriginalSchema>;
function legacyPresent() {
  for (let i = 0; i < localStorage.length; i++) {
    const key = localStorage.key(i);
    if (!key?.startsWith(legacyPrefix)) continue;
    const raw = localStorage.getItem(key);
    if (raw === null) continue;
    try {
      const value = z.object({ actor: simulationActor, value: z.unknown() }).parse(JSON.parse(raw));
      if (value.value !== null) return true;
    } catch {
      return true;
    }
  }
  return false;
}
export function renewalWorkPresent() {
  try {
    return localStorage.getItem(renewalOriginalKey) !== null || legacyPresent();
  } catch {
    return true;
  }
}
export function readRenewalOriginal(actor: SimulationActor) {
  try {
    if (legacyPresent()) return { state: 'conflict' as const };
    const raw = localStorage.getItem(renewalOriginalKey);
    if (raw === null) return { state: 'empty' as const };
    const parsed = renewalOriginalSchema.safeParse(JSON.parse(raw));
    if (!parsed.success || !sameSimulationActor(parsed.data.actor, actor))
      return { state: 'conflict' as const };
    return { state: 'saved' as const, value: parsed.data, raw };
  } catch {
    return { state: 'conflict' as const };
  }
}
export function saveRenewalOriginal(
  actor: SimulationActor,
  value: RenewalOriginal,
  expected: string | null,
) {
  if (
    !renewalOriginalSchema.safeParse(value).success ||
    !sameSimulationActor(actor, value.actor) ||
    legacyPresent() ||
    localStorage.getItem(renewalOriginalKey) !== expected
  )
    throw Error('Policy original changed');
  const raw = JSON.stringify(value);
  localStorage.setItem(renewalOriginalKey, raw);
  if (localStorage.getItem(renewalOriginalKey) !== raw) throw Error('Policy original unavailable');
  return raw;
}
export function archiveRenewalOriginal(raw: string, id: string) {
  if (localStorage.getItem(renewalOriginalKey) !== raw) throw Error('Policy original changed');
  const key = `openpc:workload-renewal-policy:history:v2:${id}`;
  const existing = localStorage.getItem(key);
  if (existing !== null && existing !== raw) throw Error('Policy history differs');
  if (existing === null) localStorage.setItem(key, raw);
  if (localStorage.getItem(key) !== raw || localStorage.getItem(renewalOriginalKey) !== raw)
    throw Error('Policy history unavailable');
  localStorage.removeItem(renewalOriginalKey);
}
