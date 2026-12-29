import { z } from 'zod';
import { encodeCbor } from './canonical-cbor.js';
import { humanWalletAuthenticationProfile } from './runtime-identity-profiles.js';

/** Dedicated authentication protocol. None of these values is a runtime grant
 * or a browser session credential. Audience identifies the stable proxy target,
 * independently of the network address used to reach it. */
export const walletRpcProtocol = Object.freeze({
  version: 1,
  issuer: 'urn:openpc:identity:wallet-rpc:v1',
  tokenType: 'openpc-wallet-rpc-lease+jwt',
  challengePurpose: humanWalletAuthenticationProfile.purpose,
  requestPurpose: 'pc.identity.rpc-wallet-request.v1',
  proofHeader: 'x-openpc-wallet-proof',
  authenticationAction: 'ACT-IDENTITY_CREATE_SESSION-V1',
  normalLeaseMs: 3_600_000,
  normalChallengeMs: 300_000,
  normalRequestProofMs: 60_000,
} as const);
export const walletRpcAudience = (targetRuntimeId: string) =>
  `urn:openpc:rpc-proxy:${z.uuidv7().parse(targetRuntimeId)}`;
const uint64 = z
  .string()
  .regex(/^[1-9][0-9]{0,19}$/u)
  .refine((value) => BigInt(value) <= 18_446_744_073_709_551_615n);
const address = z.string().regex(/^0x[0-9a-f]{40}$/u);
const nonce = z.string().regex(/^[0-9a-f]{64}$/u);
export const walletRpcScopeSchema = z.strictObject({
  participantId: z.uuidv7(),
  privacyDomainId: z.uuidv7(),
  targetRuntimeId: z.uuidv7(),
});
export const walletRpcChallengeRequest = walletRpcScopeSchema.extend({
  walletBindingId: z.uuidv7(),
});
export const walletRpcChallengeSchema = walletRpcChallengeRequest.extend({
  challengeId: z.uuidv7(),
  identitySubjectId: z.uuidv7(),
  principalId: z.uuidv7(),
  audience: z.string().min(1).max(256),
  walletAddress: address,
  chainId: uint64,
  walletEpoch: uint64,
  issuedAtMs: uint64,
  expiresAtMs: uint64,
  nonce,
});
export type WalletRpcChallenge = z.infer<typeof walletRpcChallengeSchema>;
export function walletRpcChallengeMessage(value: WalletRpcChallenge): string {
  const challenge = walletRpcChallengeSchema.parse(value);
  if (
    challenge.audience !== walletRpcAudience(challenge.targetRuntimeId) ||
    BigInt(challenge.expiresAtMs) <= BigInt(challenge.issuedAtMs)
  )
    throw new Error('Invalid wallet challenge scope');
  return (
    'OpenPC wallet RPC authentication v1\n' +
    encodeCbor([
      walletRpcProtocol.challengePurpose,
      challenge.challengeId,
      challenge.participantId,
      challenge.privacyDomainId,
      challenge.targetRuntimeId,
      challenge.audience,
      challenge.identitySubjectId,
      challenge.principalId,
      challenge.walletBindingId,
      challenge.walletEpoch,
      challenge.chainId,
      challenge.walletAddress,
      challenge.nonce,
      challenge.issuedAtMs,
      challenge.expiresAtMs,
    ]).toString('hex')
  );
}
export const walletRpcIssueRequest = walletRpcScopeSchema.extend({
  challengeId: z.uuidv7(),
  signature: z.string().regex(/^0x[0-9a-f]{130}$/u),
});
export const walletRpcLeaseClaimsSchema = z
  .strictObject({
    iss: z.literal(walletRpcProtocol.issuer),
    aud: z.string().min(1).max(256),
    sub: z.uuidv7(),
    jti: z.uuidv7(),
    iat: z.number().int().positive().safe(),
    exp: z.number().int().positive().safe(),
    version: z.literal(walletRpcProtocol.version),
    participantId: z.uuidv7(),
    privacyDomainId: z.uuidv7(),
    principalId: z.uuidv7(),
    principalEpoch: uint64,
    participantEpoch: uint64,
    targetRuntimeId: z.uuidv7(),
    walletBindingId: z.uuidv7(),
    walletEpoch: uint64,
    chainId: uint64,
    walletAddress: address,
  })
  .refine(
    (value) => value.aud === walletRpcAudience(value.targetRuntimeId) && value.exp > value.iat,
  );
export type WalletRpcLeaseClaims = z.infer<typeof walletRpcLeaseClaimsSchema>;
export const walletRpcRequestProofSchema = walletRpcScopeSchema.extend({
  leaseId: z.uuidv7(),
  audience: z.string().min(1).max(256),
  leaseDigest: nonce,
  requestDigest: nonce,
  nonce,
  issuedAtMs: uint64,
  expiresAtMs: uint64,
  signature: z.string().regex(/^0x[0-9a-f]{130}$/u),
});
export type WalletRpcRequestProof = z.infer<typeof walletRpcRequestProofSchema>;
export function walletRpcRequestMessage(value: Omit<WalletRpcRequestProof, 'signature'>): string {
  const proof = walletRpcRequestProofSchema.omit({ signature: true }).parse(value);
  if (
    proof.audience !== walletRpcAudience(proof.targetRuntimeId) ||
    BigInt(proof.expiresAtMs) <= BigInt(proof.issuedAtMs)
  )
    throw new Error('Invalid wallet request scope');
  return (
    'OpenPC wallet RPC request v1\n' +
    encodeCbor([
      walletRpcProtocol.requestPurpose,
      proof.leaseId,
      proof.leaseDigest,
      proof.audience,
      proof.participantId,
      proof.privacyDomainId,
      proof.targetRuntimeId,
      proof.requestDigest,
      proof.nonce,
      proof.issuedAtMs,
      proof.expiresAtMs,
    ]).toString('hex')
  );
}
