import { createHash, generateKeyPairSync } from 'node:crypto';
import type { PoolClient } from 'pg';
import { describe, expect, it, vi } from 'vitest';
import { canonicalJson, sha256 } from '../../../control-api/src/configuration/digest.js';
import {
  selectCommittedConfigurationStepUp,
  authenticateCommittedConfigurationStepUp,
  type CommittedConfigurationStepUpInput,
} from './configuration-step-up-replay.js';
import {
  encodeIdentityCredentialPayload,
  signIdentityCredentialCoseSign1Es256,
} from '@openpc/security-kernel';
import {
  createLocalIdentityRuntimeCryptoAdapter,
  createLocalIdentityRuntimeVerifier,
} from '../domain/identity-runtime-crypto.js';
import { createIdentityRuntimeAuthorizationAssertion } from '../domain/identity-runtime-authorization.js';
const id = (suffix: string) => `018f0000-0000-7000-8000-${suffix.padStart(12, '0')}`;
function fixture() {
  const input: CommittedConfigurationStepUpInput = {
    participantId: id('1'),
    privacyDomainId: id('2'),
    principalId: id('3'),
    sessionId: id('4'),
    actionIntentId: 'ACT-CIGL_ANALYSES_UPDATE_RESOURCE-V1',
    catalogOperationId: 'CFG-OP-UPDATE-CIGL-ANALYSIS',
    resourceId: id('5'),
    aggregateType: 'cigl-analysis',
    candidateDigest: Buffer.alloc(32, 1),
    assertionBindingDigest: Buffer.alloc(32, 2),
    expectedRevision: '1',
    operationId: id('6'),
    idempotencyKey: 'original-observation',
    approvalRequestId: id('7'),
    checkerPrincipalId: id('8'),
    checkerCredentialId: id('9'),
    evidenceCbor: Buffer.from('exact-original-checker-evidence'),
    evidenceDigest: Buffer.alloc(32),
    coseSign1: Buffer.from('exact-original-checker-signature'),
  };
  const bound = {
    ...input,
    evidenceDigest: createHash('sha256').update(input.evidenceCbor).digest(),
  };
  const result = {
    operationId: bound.operationId,
    resourceRef: `urn:openpc:resource:${bound.resourceId}`,
    actionIntentId: bound.actionIntentId,
    intentDigest: `sha256:${'03'.repeat(32)}`,
    idempotencyKey: bound.idempotencyKey,
    state: 'ACCEPTED',
    truthState: 'UNKNOWN',
    revision: '2',
    createdAt: '2026-10-14T00:00:00.000000Z',
    updatedAt: '2026-10-14T00:00:00.000000Z',
  };
  const original = {
    result,
    resultDigest: Buffer.from(sha256(result).slice(7), 'hex'),
    resultRevision: '2',
    idempotencyRecordId: id('10'),
    actionDigest: Buffer.alloc(32, 3),
    authorizationEvidenceId: id('11'),
    approvalEvidenceId: id('12'),
    verificationEvidenceId: id('13'),
    mfaChallengeId: id('14'),
    webauthnSessionId: bound.sessionId,
    webauthnSignerCredentialId: id('15'),
    webauthnAssertionBindingDigest: bound.assertionBindingDigest!,
    webauthnEvidenceCbor: Buffer.from('original-C1-verification'),
    webauthnEvidenceDigest: createHash('sha256').update('original-C1-verification').digest(),
    webauthnCoseSign1: Buffer.from('original-C1-signature'),
  };
  const payload = {
    aggregateId: bound.resourceId,
    aggregateType: bound.aggregateType,
    authorizationEvidenceDigest: `sha256:${bound.evidenceDigest.toString('hex')}`,
    candidateDigest: `sha256:${bound.candidateDigest.toString('hex')}`,
    eventId: id('16'),
    eventType: 'openpc.cigl.analysis.observed.v1',
    participantId: bound.participantId,
    privacyDomainId: bound.privacyDomainId,
    revision: '2',
  };
  const event = {
    eventId: payload.eventId,
    eventType: payload.eventType,
    payload: Buffer.from(canonicalJson(payload)),
    payloadDigest: Buffer.from(sha256(payload).slice(7), 'hex'),
    coseSign1: bound.coseSign1,
    assertionDigest: bound.assertionBindingDigest,
    receiptId: null,
    receipt: null,
    receiptDigest: null,
  };
  const query = vi
    .fn()
    .mockResolvedValueOnce({ rowCount: 1, rows: [original] })
    .mockResolvedValueOnce({ rowCount: 1, rows: [{ session_id: bound.sessionId }] })
    .mockResolvedValueOnce({ rowCount: 1, rows: [event] });
  return {
    input: bound,
    original,
    payload,
    event,
    query,
    client: { query } as unknown as PoolClient,
  };
}
describe('exact committed Configuration proof readback', () => {
  it('returns only original C1 and leaves the result and current C2 untouched', async () => {
    const f = fixture();
    const result = await selectCommittedConfigurationStepUp(f.client, f.input, true);
    expect(result).toMatchObject({
      mfaChallengeId: f.original.mfaChallengeId,
      webauthnSessionId: f.input.sessionId,
      webauthnAssertionBindingDigest: f.input.assertionBindingDigest,
    });
    expect(Object.keys(result).sort()).toEqual(
      [
        'mfaChallengeId',
        'webauthnAssertionBindingDigest',
        'webauthnCoseSign1',
        'webauthnEvidenceCbor',
        'webauthnEvidenceDigest',
        'webauthnSessionId',
        'webauthnSignerCredentialId',
      ].sort(),
    );
    expect(f.query).toHaveBeenCalledTimes(3);
    for (const call of f.query.mock.calls)
      expect(call[0]).not.toMatch(/\b(?:insert|update|delete)\s+(?:into|control\.)/iu);
    expect(f.query.mock.calls[1]![0]).toContain(
      'for share of session,participant,principal,current_challenge,current_credential',
    );
  });
  it('keeps Identity, ungoverned and wrong Configuration contracts outside this branch', async () => {
    for (const delta of [
      { catalogOperationId: 'ID-OP-PRINCIPAL-ACTIVATE' },
      { actionIntentId: 'ACT-CIGL_GRANTS_CREATE_RESOURCE-V1' },
      { aggregateType: 'cigl-grant' },
      { candidateDigest: Buffer.alloc(31) },
      { evidenceDigest: Buffer.alloc(32, 9) },
    ]) {
      const f = fixture();
      await expect(
        selectCommittedConfigurationStepUp(f.client, { ...f.input, ...delta }),
      ).rejects.toThrow('PC-IDENTITY-1005');
      expect(f.query).not.toHaveBeenCalled();
    }
  });
  it('denies altered terminal results even when their new digest is internally consistent', async () => {
    for (const delta of [
      { operationId: id('90') },
      { resourceRef: `urn:openpc:resource:${id('90')}` },
      { actionIntentId: 'ACT-CIGL_GRANTS_CREATE_RESOURCE-V1' },
      { idempotencyKey: 'foreign-key' },
      { revision: '3' },
      { intentDigest: `sha256:${'04'.repeat(32)}` },
    ]) {
      const f = fixture();
      f.original.result = { ...f.original.result, ...delta };
      f.original.resultDigest = Buffer.from(sha256(f.original.result).slice(7), 'hex');
      await expect(selectCommittedConfigurationStepUp(f.client, f.input)).rejects.toThrow(
        'PC-IDENTITY-1005',
      );
      expect(f.query).toHaveBeenCalledTimes(1);
    }
  });
  it('denies corrupt result bytes, foreign assertion and ambiguous stored records', async () => {
    for (const reason of ['digest', 'assertion', 'duplicate', 'absent']) {
      const f = fixture();
      if (reason === 'digest') f.original.resultDigest = Buffer.alloc(32, 8);
      const input =
        reason === 'assertion'
          ? { ...f.input, assertionBindingDigest: Buffer.alloc(32, 8) }
          : f.input;
      if (reason === 'duplicate' || reason === 'absent')
        f.query.mockReset().mockResolvedValue({
          rowCount: reason === 'duplicate' ? 2 : 0,
          rows: reason === 'duplicate' ? [f.original, f.original] : [],
        });
      await expect(selectCommittedConfigurationStepUp(f.client, input)).rejects.toThrow(
        'PC-IDENTITY-1005',
      );
    }
  });
  it('denies a correlated stored event type and payload rewrite', async () => {
    const f = fixture();
    f.event.eventType = 'forged-event';
    const payload = { ...f.payload, eventType: f.event.eventType };
    f.event.payload = Buffer.from(canonicalJson(payload));
    f.event.payloadDigest = Buffer.from(sha256(payload).slice(7), 'hex');
    await expect(selectCommittedConfigurationStepUp(f.client, f.input)).rejects.toThrow(
      'PC-IDENTITY-1005',
    );
  });
  it('requires independently current assurance before selecting an event', async () => {
    const f = fixture();
    f.query
      .mockReset()
      .mockResolvedValueOnce({ rowCount: 1, rows: [f.original] })
      .mockResolvedValueOnce({ rowCount: 0, rows: [] });
    await expect(selectCommittedConfigurationStepUp(f.client, f.input, true)).rejects.toThrow(
      'PC-AUTH-0005',
    );
    expect(f.query).toHaveBeenCalledTimes(2);
  });
  it('denies detached, tampered or duplicate legacy events with a recomputed checksum', async () => {
    for (const delta of [
      { aggregateId: id('90') },
      { participantId: id('90') },
      { privacyDomainId: id('90') },
      { candidateDigest: `sha256:${'04'.repeat(32)}` },
      { authorizationEvidenceDigest: `sha256:${'04'.repeat(32)}` },
      { revision: '3' },
      { eventId: id('90') },
      { eventType: 'forged-event' },
      { extra: 'forged' },
    ]) {
      const f = fixture();
      const payload = { ...f.payload, ...delta };
      f.event.payload = Buffer.from(canonicalJson(payload));
      f.event.payloadDigest = Buffer.from(sha256(payload).slice(7), 'hex');
      await expect(selectCommittedConfigurationStepUp(f.client, f.input)).rejects.toThrow(
        'PC-IDENTITY-1005',
      );
    }
    for (const reason of ['signature', 'assertion', 'digest', 'absent', 'duplicate']) {
      const f = fixture();
      if (reason === 'signature') f.event.coseSign1 = Buffer.from('forged');
      if (reason === 'assertion') f.event.assertionDigest = Buffer.alloc(32, 9);
      if (reason === 'digest') f.event.payloadDigest = Buffer.alloc(32, 9);
      if (reason === 'absent' || reason === 'duplicate')
        f.query
          .mockReset()
          .mockResolvedValueOnce({ rowCount: 1, rows: [f.original] })
          .mockResolvedValueOnce({ rowCount: 1, rows: [{}] })
          .mockResolvedValueOnce({
            rowCount: reason === 'absent' ? 0 : 2,
            rows: reason === 'absent' ? [] : [f.event, f.event],
          });
      await expect(selectCommittedConfigurationStepUp(f.client, f.input)).rejects.toThrow(
        'PC-IDENTITY-1005',
      );
    }
  });
});

async function signedFixture(kind = 'runtime') {
  const f = fixture();
  const at = new Date('2026-10-14T00:00:00Z');
  const keys = generateKeyPairSync('ed25519');
  const publicKey = keys.publicKey.export({ type: 'spki', format: 'der' });
  const runtime = createLocalIdentityRuntimeCryptoAdapter({
    activePrivateKeyPkcs8Der: keys.privateKey.export({ type: 'pkcs8', format: 'der' }),
    activePublicKeySpkiDer: publicKey,
    trustedPublicKeysSpkiDer: [publicKey],
  });
  const credential = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const credentialPublicKey = credential.publicKey.export({ type: 'spki', format: 'der' });
  const verificationCandidateDigest = Buffer.alloc(32, 42);
  const context = {
    participantId: f.input.participantId,
    principalId: f.input.principalId,
    sessionId: f.input.sessionId,
    sessionEpoch: '1',
    sessionIssuedAt: new Date(at.getTime() - 60000),
    sessionIdleExpiresAt: new Date(at.getTime() + 600000),
    sessionAbsoluteExpiresAt: new Date(at.getTime() + 3600000),
    participantEpoch: '1',
    principalEpoch: '1',
    assignmentId: id('20'),
    assignmentRowVersion: '1',
    authorityEnvelopeId: id('21'),
    authorityEpoch: '1',
    delegationEpoch: '1',
    actionIntentId: 'ACT-IDENTITY_UPDATE_STEP_UP-V1',
    catalogOperationId: 'ID-OP-WEBAUTHN-VERIFY',
    resourceId: f.input.sessionId,
    candidateDigest: `sha256:${verificationCandidateDigest.toString('hex')}`,
    sessionToken: 'unit-only-session',
  };
  const evidence =
    kind === 'runtime'
      ? createIdentityRuntimeAuthorizationAssertion('retained-C1', context, at)
      : encodeIdentityCredentialPayload({
          participantId: `urn:openpc:participant:${f.input.participantId}`,
          principalId: `urn:openpc:principal:${f.input.principalId}`,
          authorityEpoch: '1',
          issuedAt: '2026-10-14T00:00:00.000000Z',
          expiresAt: '2026-10-14T00:05:00.000000Z',
        });
  const signature =
    kind === 'runtime'
      ? (await runtime.signCanonicalAssertion(evidence)).coseSign1
      : signIdentityCredentialCoseSign1Es256(
          credential.privateKey.export({ type: 'pkcs8', format: 'der' }),
          credentialPublicKey,
          evidence,
        );
  const original = {
    ...f.original,
    credentialPublicKey,
    credentialPublicKeyDigest: createHash('sha256').update(credentialPublicKey).digest(),
    verificationCandidateDigest,
    verificationOccurredAt: new Date(at.getTime() + 500),
    webauthnEvidenceCbor: evidence,
    webauthnEvidenceDigest: createHash('sha256').update(evidence).digest(),
    webauthnCoseSign1: signature,
  };
  f.query
    .mockReset()
    .mockResolvedValueOnce({ rowCount: 1, rows: [original] })
    .mockResolvedValueOnce({ rowCount: 1, rows: [{ session_id: f.input.sessionId }] })
    .mockResolvedValueOnce({ rowCount: 1, rows: [f.event] });
  return { ...f, original, runtime, context, at };
}

describe('committed Configuration retained signature authentication', () => {
  it.each(['runtime', 'credential'])(
    'authenticates actual %s signature at its exact original verification',
    async (kind) => {
      const f = await signedFixture(kind);
      const before = { ...f.original };
      const proof = await authenticateCommittedConfigurationStepUp(
        f.client,
        f.input,
        kind === 'runtime' ? f.runtime : undefined,
      );
      expect(proof.webauthnEvidenceCbor).toEqual(f.original.webauthnEvidenceCbor);
      expect(proof.webauthnCoseSign1).toEqual(f.original.webauthnCoseSign1);
      expect(Object.keys(proof)).toHaveLength(7);
      expect(f.original).toEqual(before);
      expect(f.query.mock.calls[0]![0]).toContain('for share of challenge,credential');
      expect(f.query.mock.calls[0]![0]).toContain(
        'challenge.signer_credential_epoch=credential.credential_epoch',
      );
      expect(f.query.mock.calls[1]![0]).toContain(
        'for share of session,participant,principal,current_challenge,current_credential',
      );
      expect(
        f.query.mock.calls.every((call) => !/^\s*(?:insert|update|delete)\b/iu.test(call[0])),
      ).toBe(true);
    },
  );
  it.each([
    'signature',
    'key digest',
    'missing verifier',
    'untrusted signer',
    'wrong actor',
    'wrong audience',
    'wrong session',
    'expired at commit',
    'issued after commit',
  ])('rejects %s with no replacement proof or mutation', async (kind) => {
    const f = await signedFixture();
    let runtime:
      typeof f.runtime | ReturnType<typeof createLocalIdentityRuntimeVerifier> | undefined =
      f.runtime;
    if (kind === 'signature') {
      const altered = Buffer.from(f.original.webauthnCoseSign1);
      altered[altered.length - 1] = altered[altered.length - 1]! ^ 1;
      f.original.webauthnCoseSign1 = altered;
    }
    if (kind === 'key digest') f.original.credentialPublicKeyDigest = Buffer.alloc(32, 99);
    if (kind === 'missing verifier') runtime = undefined;
    if (kind === 'untrusted signer')
      runtime = createLocalIdentityRuntimeVerifier([
        generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }),
      ]);
    if (kind === 'wrong audience') f.original.verificationCandidateDigest = Buffer.alloc(32, 99);
    if (kind === 'wrong session') f.original.webauthnSessionId = id('99');
    if (kind === 'expired at commit')
      f.original.verificationOccurredAt = new Date(f.at.getTime() + 60000);
    if (kind === 'issued after commit')
      f.original.verificationOccurredAt = new Date(f.at.getTime() - 5001);
    if (kind === 'wrong actor') {
      const evidence = createIdentityRuntimeAuthorizationAssertion(
        'foreign-C1',
        { ...f.context, principalId: id('99') },
        f.at,
      );
      f.original.webauthnEvidenceCbor = evidence;
      f.original.webauthnEvidenceDigest = createHash('sha256').update(evidence).digest();
      f.original.webauthnCoseSign1 = (await f.runtime.signCanonicalAssertion(evidence)).coseSign1;
    }
    await expect(
      authenticateCommittedConfigurationStepUp(f.client, f.input, runtime),
    ).rejects.toMatchObject({ code: 'PC-AUTH-0005' });
    expect(
      f.query.mock.calls.every((call) => !/^\s*(?:insert|update|delete)\b/iu.test(call[0])),
    ).toBe(true);
  });
  it('still denies missing current C2 assurance even with a valid retained runtime signature', async () => {
    const f = await signedFixture();
    f.query
      .mockReset()
      .mockResolvedValueOnce({ rowCount: 1, rows: [f.original] })
      .mockResolvedValueOnce({ rowCount: 0, rows: [] });
    await expect(
      authenticateCommittedConfigurationStepUp(f.client, f.input, f.runtime),
    ).rejects.toMatchObject({ code: 'PC-AUTH-0005' });
  });
});
