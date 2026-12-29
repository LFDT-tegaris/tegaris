import { createHash, generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { decodeIdentityAuthContextAssertionPayload } from '@openpc/security-kernel';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import { createInvitationProofAssertion } from './invitation-acceptance-evidence.js';
import { createLocalIdentityRuntimeCryptoAdapter } from './identity-runtime-crypto.js';
import {
  verifyIdentityRuntimeAuthorizationAssertion,
  type IdentityRuntimeAuthorizationContext,
} from './identity-runtime-authorization.js';
import {
  authenticateInitialEnrollmentProvenance,
  createInitialSelfEnrollmentEvidence,
  readInitialEnrollmentProvenance,
  type InitialEnrollmentProvenance,
} from './initial-webauthn-provenance.js';
import type { PoolClient } from 'pg';
const id = (n: number) => `018f0000-0000-7000-8000-${String(n).padStart(12, '0')}`;
const digest = (v: Buffer) => createHash('sha256').update(v).digest();
const keys = generateKeyPairSync('ed25519'),
  publicKey = keys.publicKey.export({ type: 'spki', format: 'der' });
const signer = createLocalIdentityRuntimeCryptoAdapter({
  activePrivateKeyPkcs8Der: keys.privateKey.export({ type: 'pkcs8', format: 'der' }),
  activePublicKeySpkiDer: publicKey,
  trustedPublicKeysSpkiDer: [publicKey],
});
const time = new Date('2026-10-16T19:00:00Z');
async function provenance(): Promise<InitialEnrollmentProvenance> {
  const result = {
    participantId: id(101),
    privacyDomainId: id(201),
    membershipId: id(301),
    invitationId: id(401),
    tokenVersion: '1',
    operationId: id(501),
    state: 'ACCEPTED' as const,
    membershipStateAtAcceptance: 'PROVISIONED' as const,
    roleIntent: { roleId: id(601), authorityGranted: false as const },
    acceptedAt: time.toISOString(),
  };
  const tokenDigest = Buffer.alloc(32, 1),
    issuanceAuthority = { version: 1, operationId: id(701) },
    recipient = ['issuer', 'subject', 'audience'] as const;
  const signed = await signer.signCanonicalAssertion(
    createInvitationProofAssertion({
      operationId: result.operationId,
      participantId: result.participantId,
      privacyDomainId: result.privacyDomainId,
      membershipId: result.membershipId,
      participantEpoch: '1',
      invitationId: result.invitationId,
      tokenVersion: '1',
      tokenDigest: `sha256:${tokenDigest.toString('hex')}`,
      issuanceAuthorityDigest: canonicalAuthorizationDigest(issuanceAuthority),
      recipientDigest: canonicalAuthorizationDigest(recipient),
      oidcConfigurationDigest: canonicalAuthorizationDigest(['issuer', 'audience', 'callback']),
      transactionId: id(801),
      stateDigest: canonicalAuthorizationDigest('state'),
      nonceDigest: canonicalAuthorizationDigest('nonce'),
      codeVerifierDigest: canonicalAuthorizationDigest('verifier'),
      browserSessionDigest: canonicalAuthorizationDigest('browser'),
      codeChallenge: 'pkce',
      authorizationCodeDigest: canonicalAuthorizationDigest('code'),
      idTokenDigest: canonicalAuthorizationDigest('id'),
      signingKeyDigest: canonicalAuthorizationDigest('key'),
      claimsDigest: canonicalAuthorizationDigest('claims'),
      resultDigest: canonicalAuthorizationDigest(result),
      verifiedAt: time,
      validUntil: new Date(time.getTime() + 300_000),
    }),
  );
  return {
    participantId: result.participantId,
    principalId: result.membershipId,
    privacyDomainId: result.privacyDomainId,
    invitationId: result.invitationId,
    tokenVersion: '1',
    operationId: result.operationId,
    result,
    ...signed,
    tokenDigest,
    issuanceAuthority,
    recipient,
    acceptedAt: time,
  };
}
describe('initial invited self-enrollment provenance', () => {
  it('authenticates the original historical membership fact without treating expiry as fresh authority', async () => {
    const p = await provenance();
    expect(await authenticateInitialEnrollmentProvenance(p, signer)).toBe(
      `sha256:${p.evidenceDigest.toString('hex')}`,
    );
  });
  it.each([
    'participant',
    'principal',
    'privacy',
    'invitation',
    'version',
    'operation',
    'recipient',
    'token',
    'issuer',
    'result',
    'signature',
    'bytes',
    'digest',
    'bootstrap',
    'grant',
    'time',
  ] as const)('rejects altered %s', async (kind) => {
    const p = await provenance();
    switch (kind) {
      case 'participant':
        p.participantId = id(999);
        break;
      case 'principal':
        p.principalId = id(999);
        break;
      case 'privacy':
        p.privacyDomainId = id(999);
        break;
      case 'invitation':
        p.invitationId = id(999);
        break;
      case 'version':
        p.tokenVersion = '2';
        break;
      case 'operation':
        p.operationId = id(999);
        break;
      case 'recipient':
        p.recipient = ['issuer', 'foreign', 'audience'];
        break;
      case 'token':
        p.tokenDigest = Buffer.alloc(32, 2);
        break;
      case 'issuer':
        p.issuanceAuthority = { version: 2 };
        break;
      case 'result':
        p.result = { ...p.result, membershipId: id(999) };
        break;
      case 'signature':
        p.coseSign1 = Buffer.from(p.coseSign1);
        p.coseSign1[p.coseSign1.length - 1] = p.coseSign1[p.coseSign1.length - 1]! ^ 1;
        break;
      case 'bytes':
        p.evidenceCbor = Buffer.from(p.evidenceCbor);
        p.evidenceCbor[0] = p.evidenceCbor[0]! ^ 1;
        break;
      case 'digest':
        p.evidenceDigest = Buffer.alloc(32);
        break;
      case 'bootstrap':
        p.result = {
          ...p.result,
          bootstrap: { mandateId: id(901), sessionToken: 'not-authority', state: 'CLAIM_PENDING' },
        };
        break;
      case 'grant':
        p.result = {
          ...p.result,
          roleIntent: { ...p.result.roleIntent, authorityGranted: true as false },
        };
        break;
      case 'time':
        p.acceptedAt = new Date(time.getTime() + 60_000);
        break;
    }
    await expect(authenticateInitialEnrollmentProvenance(p, signer)).rejects.toThrow();
  });
  it.each([0, 2])('fails closed for %s eligible stored bindings', async (count) => {
    const client = {
      query: async () => ({ rows: Array(count).fill({}) }),
    } as unknown as PoolClient;
    await expect(
      readInitialEnrollmentProvenance(client, id(101), id(301), id(801), id(201), signer),
    ).rejects.toThrow('PC-AUTH-0006');
  });
  it('clips factual evidence and cannot authorize an ordinary mutation', async () => {
    const p = await provenance(),
      until = new Date(time.getTime() + 15_000);
    const bytes = createInitialSelfEnrollmentEvidence({
      operationId: id(901),
      participantId: p.participantId,
      principalId: p.principalId,
      participantEpoch: '1',
      principalEpoch: '1',
      sessionId: id(801),
      sessionEpoch: '1',
      sessionTokenDigest: canonicalAuthorizationDigest('session'),
      enrollmentId: id(902),
      credentialId: id(903),
      candidateDigest: canonicalAuthorizationDigest('candidate'),
      provenanceDigest: await authenticateInitialEnrollmentProvenance(p, signer),
      issuedAt: time,
      validUntil: until,
    });
    const payload = decodeIdentityAuthContextAssertionPayload(bytes);
    expect(payload.expiresAtNs).toBe(BigInt(until.getTime()) * 1_000_000n);
    const context: IdentityRuntimeAuthorizationContext = {
      participantId: p.participantId,
      principalId: p.principalId,
      sessionId: id(801),
      sessionEpoch: '1',
      sessionIssuedAt: time,
      sessionIdleExpiresAt: until,
      sessionAbsoluteExpiresAt: until,
      participantEpoch: '1',
      principalEpoch: '1',
      assignmentId: id(904),
      assignmentRowVersion: '1',
      authorityEnvelopeId: id(905),
      authorityEpoch: '1',
      delegationEpoch: '1',
      actionIntentId: 'ACT-IDENTITY_UPDATE_STEP_UP-V1',
      catalogOperationId: 'ID-OP-WEBAUTHN-REGISTER',
      resourceId: id(903),
      candidateDigest: canonicalAuthorizationDigest('candidate'),
      sessionToken: 'session',
    };
    expect(verifyIdentityRuntimeAuthorizationAssertion(bytes, context, time)).toBeUndefined();
    const signed = await signer.signCanonicalAssertion(bytes);
    expect(await signer.verifyCanonicalAssertion(bytes, signed.coseSign1)).toBeDefined();
    expect(digest(bytes)).toEqual(signed.evidenceDigest);
    await expect(
      authenticateInitialEnrollmentProvenance({ ...p, ...signed }, signer),
    ).rejects.toThrow();
    expect(() =>
      createInitialSelfEnrollmentEvidence({
        operationId: id(901),
        participantId: p.participantId,
        principalId: p.principalId,
        participantEpoch: '1',
        principalEpoch: '1',
        sessionId: id(801),
        sessionEpoch: '1',
        sessionTokenDigest: 'digest',
        enrollmentId: id(902),
        credentialId: id(903),
        candidateDigest: 'digest',
        provenanceDigest: 'digest',
        issuedAt: time,
        validUntil: time,
      }),
    ).toThrow();
  });
});
