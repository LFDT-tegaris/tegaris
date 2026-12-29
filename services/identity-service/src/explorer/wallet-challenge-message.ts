import { humanWalletAuthenticationProfile } from '../../../../packages/security-kernel/src/runtime-identity-profiles.js';
import type { ScopedExplorerWalletOwner } from './wallet-access-store.js';

export const ExplorerWalletChallenge = {
  purpose: 'pc.identity.explorer-wallet-verification.v1',
  maximumMilliseconds: 120_000,
  signatureType: humanWalletAuthenticationProfile.signature,
} as const;

export function explorerWalletChallengeMessage(
  owner: ScopedExplorerWalletOwner,
  input: {
    browserOrigin: string;
    flowDigest: Buffer;
    challengeId: string;
    bindingId: string;
    bindingEpoch: string;
    address: string;
    nonce: string;
    issuedAt: Date;
    expiresAt: Date;
  },
) {
  return [
    'OpenPC Privacy Explorer wallet verification',
    `Purpose: ${ExplorerWalletChallenge.purpose}`,
    `Origin: ${input.browserOrigin}`,
    `Flow: ${input.flowDigest.toString('base64url')}`,
    `Challenge: ${input.challengeId}`,
    `Human: ${owner.identitySubjectId}`,
    `Principal: ${owner.principalId}`,
    `Participant: ${owner.participantId}`,
    `Privacy domain: ${owner.privacyDomainId}`,
    `Chain: ${owner.chainId}`,
    `Wallet binding: ${input.bindingId}`,
    `Wallet revision: ${input.bindingEpoch}`,
    `Address: ${input.address}`,
    `Nonce: ${input.nonce}`,
    `Issued at: ${input.issuedAt.toISOString()}`,
    `Expires at: ${input.expiresAt.toISOString()}`,
  ].join('\n');
}
