import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import type { PoolClient } from 'pg';
import { beforeEach, expect, it, vi } from 'vitest';
import {
  evidenceKeyId,
  identityEnvelopeContext,
  identityEnvelopeSigningProfileDigest,
  identityEnvelopeSigningTrustDigest,
  identityEnvelopeSigningTrustPreimage,
  type IdentityEnvelopeSigningTrust,
} from '@openpc/security-kernel';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import {
  identityEnvelopeRecoveryEnrollment,
  identityEnvelopeRecoveryLease,
} from '../contracts/identity-envelope-recovery.js';
import {
  identityEnvelopeIssuerReplacementFixture,
  recoveryFixtureId as id,
} from '../domain/identity-envelope-recovery.test-fixture.js';
import { identityEnvelopeRecoveryCustodyPreimage } from '../domain/identity-envelope-recovery-custody.js';
import { identityEnvelopeRecoveryEvidencePayload } from '../domain/identity-envelope-recovery-evidence.js';
import { createLocalIdentityRuntimeCryptoAdapter } from '../domain/identity-runtime-crypto.js';
import {
  captureEnrolledIdentityEnvelopeIssuerReplacementSource,
  captureIdentityEnvelopeRotationSource,
} from './identity-envelope-rotation-candidate.js';
const owners = vi.hoisted(() => ({ issuer: vi.fn(), root: vi.fn(), continuation: vi.fn() }));
vi.mock('./identity-envelope-rotation-issuer.js', async (original) => ({
  ...(await original<typeof import('./identity-envelope-rotation-issuer.js')>()),
  captureIdentityEnvelopeRotationIssuer: owners.issuer,
}));
vi.mock('./platform-envelope-scope.js', () => ({ readCurrentPlatformScope: owners.root }));
vi.mock('./workload-credential-continuation.js', () => ({
  assertWorkloadCredentialContinuation: owners.continuation,
}));
beforeEach(() => vi.resetAllMocks());
function setup() {
  const f = identityEnvelopeIssuerReplacementFixture();
  const oldKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({
    format: 'der',
    type: 'spki',
  });
  const old: IdentityEnvelopeSigningTrust = {
    participantId: f.enrollment.participantId,
    privacyDomainId: f.enrollment.privacyDomainId,
    environmentId: 'local',
    signerId: evidenceKeyId(oldKey),
    publicKeySpkiDer: oldKey,
    workloadCredentialId: id(901),
    workloadCredentialEpoch: 1n,
    workloadParticipantEpoch: 1n,
    workloadPrincipalEpoch: 1n,
    keyEpoch: 1n,
    validFromNs: 1000n,
    validUntilNs: 900000n,
    admissionKind: 'BOOTSTRAP',
    admissionReference: 'retained-original',
    admissionDigest: Buffer.alloc(32, 1),
    secretClass: 'SECRET-SIGNING-KEY',
    secretReference: 'secret://local/original#1',
    secretVersion: '1',
    purpose: identityEnvelopeContext.purpose,
    profileId: 'pc.identity.authority-envelope.v1',
    profileVersion: 1,
    profileDigest: identityEnvelopeSigningProfileDigest,
  };
  const enrollment = identityEnvelopeRecoveryEnrollment.parse({
    ...f.enrollment,
    oldTrustDigest: identityEnvelopeSigningTrustDigest(old),
    request: {
      ...f.enrollment.request,
      oldFingerprint: old.signerId,
      oldReference: old.secretReference,
    },
  });
  if (enrollment.schemaVersion !== 2) throw Error('V2 vector rejected');
  const signature = sign('sha256', identityEnvelopeRecoveryCustodyPreimage(enrollment), {
    key: f.key.privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  const issuer = {
    participantId: enrollment.participantId,
    privacyDomainId: enrollment.privacyDomainId,
    workloadCredentialId: enrollment.request.workloadCredentialId,
    workloadPrincipalId: enrollment.issuerPrincipalId,
    workloadParticipantEpoch: enrollment.issuerParticipantEpoch,
    workloadPrincipalEpoch: enrollment.issuerPrincipalEpoch,
    workloadCredentialEpoch: enrollment.issuerCredentialEpoch,
    workloadPublicKeyDigest: enrollment.issuerCredentialPublicKeyDigest,
    credentialValidFromNs: (BigInt(Date.parse(f.trust.validFrom)) * 1000000n).toString(),
    credentialValidUntilNs: (BigInt(Date.parse(f.trust.validUntil)) * 1000000n).toString(),
  };
  const oldRow = {
    participant_id: old.participantId,
    privacy_domain_id: old.privacyDomainId,
    environment_id: old.environmentId,
    signer_id: old.signerId,
    public_key_spki_der: old.publicKeySpkiDer,
    workload_credential_id: old.workloadCredentialId,
    workload_credential_epoch: '1',
    envelope_workload_participant_epoch: '1',
    envelope_workload_principal_epoch: '1',
    key_epoch: '1',
    valid_from_ns: '1000',
    valid_until_ns: '900000',
    admission_kind: old.admissionKind,
    admission_reference: old.admissionReference,
    admission_digest: old.admissionDigest,
    secret_class: old.secretClass,
    secret_reference: old.secretReference,
    secret_version: '1',
    trust_preimage: identityEnvelopeSigningTrustPreimage(old),
    trust_digest: Buffer.from(enrollment.oldTrustDigest.slice(7), 'hex'),
    admission_version: '1',
    now_ns: (BigInt(f.now.getTime()) * 1000000n).toString(),
  };
  const root = {
    platformContextId: enrollment.platformContextId,
    ownerParticipantId: enrollment.participantId,
    installationPrivacyDomainId: enrollment.privacyDomainId,
    platformAuthorityEpoch: enrollment.rootEpoch,
    platformAuthorityDigest: enrollment.rootDigest,
    installationDigest: enrollment.installationDigest,
    environmentId: enrollment.installationEnvironmentId,
    grantable: {
      validFromNs: issuer.credentialValidFromNs,
      validUntilNs: issuer.credentialValidUntilNs,
    },
  };
  const facts = {
    current: true,
    qa: true,
    signature,
    enrollment,
    rowCount: 1,
    oldRow,
    activated: [] as Record<string, unknown>[],
  };
  const query = vi.fn(async (sql: string) => {
    if (sql.includes('from openpc.lock_identity_envelope_recovery_enrollment'))
      return {
        rowCount: facts.rowCount,
        rows: [
          {
            document: facts.enrollment,
            signature: facts.signature,
            trust: f.trust,
            now: f.now,
            current: facts.current,
          },
        ],
      };
    if (sql.includes("current_setting('openpc.local_qa_runtime'"))
      return { rowCount: 1, rows: [{ enabled: facts.qa }] };
    if (sql.includes('identity_envelope_signing_selection'))
      return { rowCount: 1, rows: [facts.oldRow] };
    if (sql.includes('from control.platform_recovery_case c'))
      return { rowCount: facts.activated.length, rows: facts.activated };
    throw Error('Unexpected source query');
  });
  owners.issuer.mockImplementation(async () => ({
    issuer,
    recordedAtNs: BigInt(f.now.getTime()) * 1000000n,
  }));
  owners.root.mockResolvedValue(root);
  const runtimeKey = generateKeyPairSync('ed25519');
  const pub = runtimeKey.publicKey.export({ format: 'der', type: 'spki' });
  const verifier = createLocalIdentityRuntimeCryptoAdapter({
    activePrivateKeyPkcs8Der: runtimeKey.privateKey.export({ format: 'der', type: 'pkcs8' }),
    activePublicKeySpkiDer: pub,
    trustedPublicKeysSpkiDer: [pub],
  });
  const client = { query } as unknown as PoolClient;
  const capture = () =>
    captureEnrolledIdentityEnvelopeIssuerReplacementSource(
      client,
      enrollment,
      enrollment.enrollmentId,
      verifier,
    );
  return { f, old, enrollment, issuer, root, facts, query, verifier, client, capture };
}
it('requires genuine independently signed replacement custody while preserving the legacy namespace', async () => {
  const f = setup(),
    result = await f.capture();
  expect(result.trust).toEqual(f.old);
  expect(result.issuer).toEqual(f.issuer);
  expect(result.trust.environmentId).toBe('local');
  expect(f.enrollment.installationEnvironmentId).toBe('qa-rpc-platform-a');
  expect(owners.continuation).not.toHaveBeenCalled();
  expect(f.query.mock.calls.every(([sql]) => sql.trimStart().startsWith('select'))).toBe(true);
});
it.each([
  'missing original',
  'noncurrent original',
  'bad signature',
  'foreign Root',
  'expired Root',
  'disabled QA',
  'changed issuer',
  'changed key',
  'wrong selection',
  'unjustified epoch',
])('denies independent replacement source: %s', async (failure) => {
  const f = setup();
  if (failure === 'missing original') f.facts.rowCount = 0;
  if (failure === 'noncurrent original') f.facts.current = false;
  if (failure === 'bad signature') f.facts.signature = Buffer.alloc(64, 1);
  if (failure === 'foreign Root') f.root.platformAuthorityDigest = 'sha256:' + 'bb'.repeat(32);
  if (failure === 'expired Root')
    f.root.grantable.validUntilNs = (BigInt(f.f.now.getTime()) * 1000000n).toString();
  if (failure === 'disabled QA') f.facts.qa = false;
  if (failure === 'changed issuer') f.issuer.workloadPrincipalId = id(999);
  if (failure === 'changed key') f.issuer.workloadPublicKeyDigest = 'sha256:' + 'bb'.repeat(32);
  if (failure === 'wrong selection') f.facts.oldRow.admission_version = '2';
  if (failure === 'unjustified epoch') f.issuer.workloadPrincipalEpoch = '2';
  await expect(f.capture()).rejects.toThrow();
});
it('does not accept replacement custody as a caller flag on ordinary rotation', async () => {
  const f = setup();
  owners.continuation.mockRejectedValue(new Error('No genuine normal continuation'));
  await expect(
    Reflect.apply(captureIdentityEnvelopeRotationSource, undefined, [
      f.client,
      f.enrollment,
      f.enrollment.request,
      f.verifier,
      f.enrollment,
    ]),
  ).rejects.toThrow();
  expect(owners.continuation).toHaveBeenCalledOnce();
});
it.each([false, true])(
  'accepts only the actual authenticated one-step activation epoch; damaged signature=%s',
  async (damaged) => {
    const f = setup();
    f.issuer.workloadPrincipalEpoch = '2';
    const lease = identityEnvelopeRecoveryLease.parse({
      schema: 'pc.identity.identity-envelope-recovery-lease',
      schemaVersion: 1,
      purpose: 'IDENTITY_ENVELOPE_SIGNER_REPAIR_ONLY',
      recoveryId: id(701),
      enrollmentId: f.enrollment.enrollmentId,
      enrollmentDigest: canonicalAuthorizationDigest(f.enrollment),
      intentDigest: 'sha256:' + 'cd'.repeat(32),
      rotationId: id(702),
      creationOperationId: id(703),
      activationOperationId: id(704),
      executorPrincipalId: f.enrollment.recoveryPrincipal.principalId,
      issuer: f.issuer,
      oldTrustDigest: f.enrollment.oldTrustDigest,
      selectionAdmissionVersion: '1',
      proofIds: [id(705), id(706), id(707), id(708)],
      proofEvidenceDigest: 'sha256:' + 'de'.repeat(32),
      validFrom: f.f.now.toISOString(),
      validUntil: new Date(f.f.now.getTime() + 600000).toISOString(),
      postReviewRequired: true,
    });
    const payload = identityEnvelopeRecoveryEvidencePayload({
      enrollment: f.enrollment,
      operationId: lease.activationOperationId,
      actorPrincipalId: lease.executorPrincipalId,
      purpose: 'activation',
      value: lease,
      authenticationDigest: lease.proofEvidenceDigest,
      issuedAt: lease.validFrom,
      expiresAt: lease.validUntil,
    });
    const signed = await f.verifier.signCanonicalAssertion(payload);
    f.facts.activated.push({
      bindings: lease,
      payload,
      digest: createHash('sha256').update(payload).digest(),
      cose: damaged ? Buffer.alloc(64, 1) : signed.coseSign1,
    });
    if (damaged) await expect(f.capture()).rejects.toThrow();
    else expect((await f.capture()).issuer.workloadPrincipalEpoch).toBe('2');
  },
);
