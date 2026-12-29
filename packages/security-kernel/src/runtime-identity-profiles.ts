import { createHash } from 'node:crypto';
import { encodeCbor } from './canonical-cbor.js';
import type { IdentityRuntimeAuthorityProfile } from './identity-snapshot.js';

/** Concrete R1 authentication forms. A human wallet profile has no workbench
 * session or workload credential domain; successful proof is checked at ingress. */
export const runtimeIdentityProfiles = Object.freeze({
  workload: {
    id: 'pc.identity.r1.workload-mtls',
    actorKind: 1,
    mask: [1, 1, 0, 1, 0, 1, 1, 0, 1, 0, 0, 1],
  },
  human: {
    id: 'pc.identity.r1.wallet-rpc-human',
    actorKind: 0,
    mask: [1, 1, 1, 1, 0, 1, 1, 0, 0, 0, 0, 1],
  },
} as const);
export function runtimeIdentityProfile(
  kind: keyof typeof runtimeIdentityProfiles,
  signerId: string,
): IdentityRuntimeAuthorityProfile {
  const profile = runtimeIdentityProfiles[kind];
  return {
    profileId: profile.id,
    profileVersion: 1n,
    profileClass: 1,
    applicability: profile.mask,
    signerId,
  };
}

/** Legacy single-profile manifests keep their original digest. The bounded
 * two-profile registry binds both exact signed definitions in canonical order. */
export function runtimeIdentityProfileRegistryDigest(digests: readonly Buffer[]): Buffer {
  if (
    digests.length < 1 ||
    digests.length > 2 ||
    digests.some((value) => !Buffer.isBuffer(value) || value.length !== 32)
  )
    throw new Error('Invalid runtime identity profile registry');
  const ordered = digests.map((value) => Buffer.from(value)).sort(Buffer.compare);
  if (ordered.length === 1) return ordered[0]!;
  if (ordered[0]!.equals(ordered[1]!)) throw new Error('Duplicate runtime identity profile');
  return createHash('sha256')
    .update(encodeCbor(['pc.identity.runtime-profile-registry.v1', ordered]))
    .digest();
}

export { runtimePublicationReadAction } from './runtime-publication-contract.js';

export const humanWalletAuthenticationProfile = Object.freeze({
  purpose: 'pc.identity.rpc-wallet-proof.v1',
  signature: 'EIP191_PERSONAL_SIGN',
  curve: 'secp256k1',
  hash: 'keccak256',
} as const);
