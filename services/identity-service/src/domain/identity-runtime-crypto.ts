import {
  createHash,
  createPrivateKey,
  createPublicKey,
  timingSafeEqual,
  type KeyObject,
} from 'node:crypto';

import {
  signIdentityAuthContextAssertionCoseSign1Es256,
  signIdentityRuntimeSnapshotManifestCoseSign1Es256,
  signIdentityRuntimeAuthorityProfileCoseSign1Es256,
  type IdentityRuntimeAuthorityProfile,
  verifyIdentityAuthContextAssertionCoseSign1Es256,
} from '@openpc/security-kernel';
import {
  signInitialParticipantAuthority,
  verifyInitialParticipantAuthority,
} from './initial-participant-authority.js';
import {
  encodeParticipantAdministrationRoot,
  signParticipantAdministrationRoot,
  verifyParticipantAdministrationRoot,
  type ParticipantAdministrationRoot,
} from './participant-administration-root.js';
import {
  encodeParticipantRoleGrant,
  signParticipantRoleGrant,
  verifyParticipantRoleGrant,
  type ParticipantRoleGrant,
} from './participant-role-grant.js';
import type { ParticipantRoleAssignmentAuthority } from './participant-role-assignment-authority.js';
import type { ParticipantRoleAssignmentAuthorityV2 } from './participant-role-assignment-authority-v2.js';
import {
  encodeParticipantInvitationRoleGrantV2,
  signParticipantInvitationRoleGrantV2,
  verifyParticipantInvitationRoleGrantV2,
  type ParticipantInvitationRoleGrantV2,
} from './participant-invitation-role-grant-v2.js';

export interface SignedIdentityRuntimeAssertion {
  readonly coseSign1: Buffer;
  readonly evidenceCbor: Buffer;
  readonly evidenceDigest: Buffer;
  readonly signerKeyDigest: Buffer;
}

export interface VerifiedIdentityRuntimeAssertion {
  readonly signerKeyDigest: Buffer;
}

/**
 * Purpose-specific signer and verification-key ring for identity-runtime v2
 * assertions. Production adapters can keep the same boundary while delegating
 * signing to a KMS or HSM and resolving trusted public keys by their SPKI digest.
 */
export interface IdentityRuntimeVerifier {
  verifyCanonicalAssertion(
    evidenceCbor: Buffer,
    coseSign1: Buffer,
  ): Promise<VerifiedIdentityRuntimeAssertion | undefined>;
  verifyInitialParticipantAuthority?(payload: Buffer, signature: Buffer): Promise<boolean>;
  verifyParticipantAdministrationRoot?(
    value: ParticipantAdministrationRoot,
    signature: Buffer,
  ): Promise<boolean>;
  verifyParticipantRoleGrant?(value: ParticipantRoleGrant, signature: Buffer): Promise<boolean>;
  verifyParticipantInvitationRoleGrantV2?(
    value: ParticipantInvitationRoleGrantV2,
    signature: Buffer,
  ): Promise<boolean>;
  verifyParticipantRoleAssignmentAuthority?(
    value: ParticipantRoleAssignmentAuthority,
    signature: Buffer,
  ): Promise<boolean>;
  verifyParticipantRoleAssignmentAuthorityV2?(
    value: ParticipantRoleAssignmentAuthorityV2,
    signature: Buffer,
  ): Promise<boolean>;
}

export interface IdentityRuntimeCryptoAdapter extends IdentityRuntimeVerifier {
  activeKeyDigest(): Buffer;
  signCanonicalAssertion(evidenceCbor: Buffer): Promise<SignedIdentityRuntimeAssertion>;
  signCanonicalSnapshotManifest(evidenceCbor: Buffer): Promise<SignedIdentityRuntimeAssertion>;
  signInitialParticipantAuthority?(payload: Buffer): Promise<SignedIdentityRuntimeAssertion>;
  signParticipantAdministrationRoot?(
    value: ParticipantAdministrationRoot,
  ): Promise<SignedIdentityRuntimeAssertion>;
  signParticipantRoleGrant?(value: ParticipantRoleGrant): Promise<SignedIdentityRuntimeAssertion>;
  signParticipantInvitationRoleGrantV2?(
    value: ParticipantInvitationRoleGrantV2,
  ): Promise<SignedIdentityRuntimeAssertion>;
  signAuthorityProfile(profile: IdentityRuntimeAuthorityProfile): Promise<{
    readonly payload: Buffer;
    readonly coseSign1: Buffer;
    readonly semanticDigest: Buffer;
  }>;
}

function p256PublicKey(value: Buffer): { readonly der: Buffer; readonly key: KeyObject } {
  const der = Buffer.from(value);
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  if (
    key.asymmetricKeyType !== 'ec' ||
    key.asymmetricKeyDetails?.namedCurve !== 'prime256v1' ||
    !key.export({ format: 'der', type: 'spki' }).equals(der)
  ) {
    throw new Error('identity runtime trust key must be P-256 SPKI');
  }
  return { der, key };
}

function keyDigest(publicKeySpkiDer: Buffer): Buffer {
  return createHash('sha256').update(publicKeySpkiDer).digest();
}

/** Local verification-only port: consumers receive public trust, never signing material. */
export function createLocalIdentityRuntimeVerifier(
  trustedPublicKeysSpkiDer: readonly Buffer[],
): IdentityRuntimeVerifier {
  const trusted = trustedPublicKeysSpkiDer.map(p256PublicKey);
  if (trusted.length === 0) throw new Error('empty identity runtime trust ring');
  const distinct = new Set(trusted.map((candidate) => keyDigest(candidate.der).toString('hex')));
  if (distinct.size !== trusted.length) throw new Error('duplicate identity runtime trust key');
  return Object.freeze({
    async verifyCanonicalAssertion(evidenceCbor: Buffer, coseSign1: Buffer) {
      const payload = Buffer.from(evidenceCbor);
      const envelope = Buffer.from(coseSign1);
      for (const candidate of trusted) {
        if (verifyIdentityAuthContextAssertionCoseSign1Es256(candidate.der, payload, envelope)) {
          return Object.freeze({ signerKeyDigest: keyDigest(candidate.der) });
        }
      }
      return undefined;
    },
    async verifyInitialParticipantAuthority(payload: Buffer, signature: Buffer) {
      return trusted.some((candidate) =>
        verifyInitialParticipantAuthority(candidate.der, payload, signature),
      );
    },
    async verifyParticipantAdministrationRoot(
      value: ParticipantAdministrationRoot,
      signature: Buffer,
    ) {
      return trusted.some((candidate) =>
        verifyParticipantAdministrationRoot(value, candidate.der, signature),
      );
    },
    async verifyParticipantRoleGrant(value: ParticipantRoleGrant, signature: Buffer) {
      return trusted.some((candidate) =>
        verifyParticipantRoleGrant(value, candidate.der, signature),
      );
    },
    async verifyParticipantInvitationRoleGrantV2(
      value: ParticipantInvitationRoleGrantV2,
      signature: Buffer,
    ) {
      return trusted.some((candidate) =>
        verifyParticipantInvitationRoleGrantV2(value, candidate.der, signature),
      );
    },
  });
}

export function createLocalIdentityRuntimeCryptoAdapter(input: {
  readonly activePrivateKeyPkcs8Der: Buffer;
  readonly activePublicKeySpkiDer: Buffer;
  readonly trustedPublicKeysSpkiDer: readonly Buffer[];
}): IdentityRuntimeCryptoAdapter {
  const privateKey = createPrivateKey({
    key: Buffer.from(input.activePrivateKeyPkcs8Der),
    format: 'der',
    type: 'pkcs8',
  });
  if (
    privateKey.asymmetricKeyType !== 'ec' ||
    privateKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
  ) {
    throw new Error('identity runtime signing key must be P-256 PKCS8');
  }
  const active = p256PublicKey(input.activePublicKeySpkiDer);
  const derivedActive = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  if (derivedActive.length !== active.der.length || !timingSafeEqual(derivedActive, active.der)) {
    throw new Error('identity runtime signing key pair does not match');
  }
  const trusted = input.trustedPublicKeysSpkiDer.map(p256PublicKey);
  const activeDigest = keyDigest(active.der);
  if (
    trusted.length === 0 ||
    !trusted.some((candidate) => timingSafeEqual(keyDigest(candidate.der), activeDigest))
  ) {
    throw new Error('active identity runtime key is not trusted');
  }
  const verifier = createLocalIdentityRuntimeVerifier(input.trustedPublicKeysSpkiDer);

  function signCanonical(
    evidenceCbor: Buffer,
    signPayload: (privateDer: Buffer, publicDer: Buffer, payload: Buffer) => Buffer,
  ): SignedIdentityRuntimeAssertion {
    const payload = Buffer.from(evidenceCbor);
    const privateDer = privateKey.export({ format: 'der', type: 'pkcs8' });
    try {
      const coseSign1 = signPayload(privateDer, active.der, payload);
      return Object.freeze({
        coseSign1,
        evidenceCbor: payload,
        evidenceDigest: createHash('sha256').update(payload).digest(),
        signerKeyDigest: Buffer.from(activeDigest),
      });
    } finally {
      privateDer.fill(0);
    }
  }
  return Object.freeze({
    activeKeyDigest: () => Buffer.from(activeDigest),
    async signCanonicalAssertion(evidenceCbor: Buffer) {
      return signCanonical(evidenceCbor, signIdentityAuthContextAssertionCoseSign1Es256);
    },
    async signCanonicalSnapshotManifest(evidenceCbor: Buffer) {
      return signCanonical(evidenceCbor, signIdentityRuntimeSnapshotManifestCoseSign1Es256);
    },
    async signInitialParticipantAuthority(payload: Buffer) {
      return signCanonical(payload, signInitialParticipantAuthority);
    },
    async signParticipantAdministrationRoot(value: ParticipantAdministrationRoot) {
      return signCanonical(encodeParticipantAdministrationRoot(value), (privateDer, publicDer) =>
        signParticipantAdministrationRoot(value, privateDer, publicDer),
      );
    },
    async signParticipantRoleGrant(value: ParticipantRoleGrant) {
      return signCanonical(encodeParticipantRoleGrant(value), (privateDer, publicDer) =>
        signParticipantRoleGrant(value, privateDer, publicDer),
      );
    },
    async signParticipantInvitationRoleGrantV2(value: ParticipantInvitationRoleGrantV2) {
      return signCanonical(encodeParticipantInvitationRoleGrantV2(value), (privateDer, publicDer) =>
        signParticipantInvitationRoleGrantV2(value, privateDer, publicDer),
      );
    },
    async signAuthorityProfile(profile: IdentityRuntimeAuthorityProfile) {
      const privateDer = privateKey.export({ format: 'der', type: 'pkcs8' });
      try {
        return signIdentityRuntimeAuthorityProfileCoseSign1Es256(privateDer, active.der, profile);
      } finally {
        privateDer.fill(0);
      }
    },
    verifyCanonicalAssertion: verifier.verifyCanonicalAssertion,
    verifyInitialParticipantAuthority: verifier.verifyInitialParticipantAuthority,
    verifyParticipantAdministrationRoot: verifier.verifyParticipantAdministrationRoot,
    verifyParticipantRoleGrant: verifier.verifyParticipantRoleGrant,
    verifyParticipantInvitationRoleGrantV2: verifier.verifyParticipantInvitationRoleGrantV2,
  });
}
