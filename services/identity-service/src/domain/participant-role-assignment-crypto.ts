import { createHash, createPrivateKey, createPublicKey, timingSafeEqual } from 'node:crypto';

import {
  encodeParticipantRoleAssignmentAuthority,
  signParticipantRoleAssignmentAuthority,
  verifyParticipantRoleAssignmentAuthority,
  type ParticipantRoleAssignmentAuthority,
} from './participant-role-assignment-authority.js';
import {
  encodeParticipantRoleAssignmentAuthorityV2,
  signParticipantRoleAssignmentAuthorityV2,
  verifyParticipantRoleAssignmentAuthorityV2,
  type ParticipantRoleAssignmentAuthorityV2,
} from './participant-role-assignment-authority-v2.js';

function trustedKeys(publicKeys: readonly Buffer[]): Buffer[] {
  const trusted = publicKeys.map((bytes) => {
    const publicKey = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
    const canonical = publicKey.export({ type: 'spki', format: 'der' });
    if (
      publicKey.asymmetricKeyType !== 'ec' ||
      publicKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1' ||
      !canonical.equals(bytes)
    )
      throw new Error('Participant role-assignment verification key must be P-256 SPKI');
    return canonical;
  });
  const digests = trusted.map((key) => createHash('sha256').update(key).digest());
  if (
    trusted.length === 0 ||
    new Set(digests.map((digest) => digest.toString('hex'))).size !== digests.length
  )
    throw new Error('Invalid Participant role-assignment trust ring');
  return trusted;
}

/** Consumers receive only the configured public keys, never the signing key. */
export function createParticipantRoleAssignmentVerifier(publicKeysSpkiDer: readonly Buffer[]) {
  const trusted = trustedKeys(publicKeysSpkiDer);
  return (value: ParticipantRoleAssignmentAuthority, signature: Buffer, signerKeyDigest?: Buffer) =>
    trusted.some(
      (key) =>
        (signerKeyDigest === undefined ||
          (signerKeyDigest.length === 32 &&
            timingSafeEqual(createHash('sha256').update(key).digest(), signerKeyDigest))) &&
        verifyParticipantRoleAssignmentAuthority(value, key, signature),
    );
}

/** V2 has a distinct registered signing purpose and must never be treated as V1. */
export function createParticipantRoleAssignmentV2Verifier(publicKeysSpkiDer: readonly Buffer[]) {
  const trusted = trustedKeys(publicKeysSpkiDer);
  return (
    value: ParticipantRoleAssignmentAuthorityV2,
    signature: Buffer,
    signerKeyDigest?: Buffer,
  ) =>
    trusted.some(
      (key) =>
        (signerKeyDigest === undefined ||
          (signerKeyDigest.length === 32 &&
            timingSafeEqual(createHash('sha256').update(key).digest(), signerKeyDigest))) &&
        verifyParticipantRoleAssignmentAuthorityV2(value, key, signature),
    );
}

/** Installation supplies the active purpose key and the admitted public-key ring. */
export function createParticipantRoleAssignmentCrypto(input: {
  activePrivateKeyPkcs8Der: Buffer;
  trustedPublicKeysSpkiDer: readonly Buffer[];
}) {
  const privateKey = createPrivateKey({
    key: input.activePrivateKeyPkcs8Der,
    format: 'der',
    type: 'pkcs8',
  });
  if (
    privateKey.asymmetricKeyType !== 'ec' ||
    privateKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
  )
    throw new Error('Participant role-assignment signing key must be P-256');
  const activePublicKey = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  const trusted = trustedKeys(input.trustedPublicKeysSpkiDer);
  const activeDigest = createHash('sha256').update(activePublicKey).digest();
  if (
    !trusted.some((key) => timingSafeEqual(createHash('sha256').update(key).digest(), activeDigest))
  )
    throw new Error('Participant role-assignment signing key is not trusted');

  return Object.freeze({
    sign(value: ParticipantRoleAssignmentAuthority) {
      const semanticCbor = encodeParticipantRoleAssignmentAuthority(value);
      const privateDer = privateKey.export({ type: 'pkcs8', format: 'der' });
      try {
        return {
          semanticCbor,
          coseSign1: signParticipantRoleAssignmentAuthority(value, privateDer, activePublicKey),
          signerKeyDigest: Buffer.from(activeDigest),
        };
      } finally {
        privateDer.fill(0);
      }
    },
    signV2(value: ParticipantRoleAssignmentAuthorityV2) {
      const semanticCbor = encodeParticipantRoleAssignmentAuthorityV2(value);
      const privateDer = privateKey.export({ type: 'pkcs8', format: 'der' });
      try {
        return {
          semanticCbor,
          coseSign1: signParticipantRoleAssignmentAuthorityV2(value, privateDer, activePublicKey),
          signerKeyDigest: Buffer.from(activeDigest),
        };
      } finally {
        privateDer.fill(0);
      }
    },
    verify: createParticipantRoleAssignmentVerifier(trusted),
    verifyV2: createParticipantRoleAssignmentV2Verifier(trusted),
  });
}
