import { CompactEncrypt, compactDecrypt } from 'jose';
import { z } from 'zod';
import { explorerOpaqueToken } from './login-contract.js';

// A dedicated purpose under the Explorer state key separates these browser
// tickets from OpenOS authorization and from wallet signatures.
const ticketType = 'openpc-explorer-wallet-invitation+jwe';
const algorithm = 'dir';
const encryption = 'A256GCM';
const keyLength = 32;

export const WalletInviteStage = {
  Provider: 'provider',
  VerifyWallet: 'verify_wallet',
} as const;

const base = z.strictObject({
  flowId: explorerOpaqueToken,
  tokenDigest: explorerOpaqueToken,
  expiresAt: z.number().int().positive(),
});
const inviteTicket = z.discriminatedUnion('stage', [
  base.extend({
    stage: z.literal(WalletInviteStage.Provider),
    state: explorerOpaqueToken,
    nonce: explorerOpaqueToken,
    verifier: explorerOpaqueToken,
  }),
  base.extend({
    stage: z.literal(WalletInviteStage.VerifyWallet),
    invitationId: z.uuidv7(),
    participantId: z.uuid(),
    privacyDomainId: z.uuid(),
    targetId: z.uuid(),
    identitySubjectId: z.uuid(),
    principalId: z.uuid(),
    credentialId: z.uuid(),
    credentialRevision: z.string().regex(/^[1-9][0-9]*$/u),
    installationBinding: explorerOpaqueToken,
    csrfToken: explorerOpaqueToken,
  }),
]);

export type WalletInviteTicket = z.infer<typeof inviteTicket>;

export function explorerInviteCustody(key: Uint8Array) {
  if (key.byteLength !== keyLength) throw new Error('Invalid Explorer invitation custody key');
  const material = Uint8Array.from(key);
  return {
    async seal(registrationId: string, input: WalletInviteTicket): Promise<string> {
      return new CompactEncrypt(
        Buffer.from(JSON.stringify([registrationId, inviteTicket.parse(input)])),
      )
        .setProtectedHeader({ typ: ticketType, alg: algorithm, enc: encryption })
        .encrypt(material);
    },
    async read(registrationId: string, sealed: string): Promise<WalletInviteTicket | undefined> {
      try {
        const { plaintext, protectedHeader } = await compactDecrypt(sealed, material, {
          keyManagementAlgorithms: [algorithm],
          contentEncryptionAlgorithms: [encryption],
        });
        if (protectedHeader.typ !== ticketType) return undefined;
        const payload: unknown = JSON.parse(Buffer.from(plaintext).toString('utf8'));
        if (!Array.isArray(payload) || payload.length !== 2 || payload[0] !== registrationId) {
          return undefined;
        }
        const ticket = inviteTicket.parse(payload[1]);
        return ticket.expiresAt > Date.now() ? ticket : undefined;
      } catch {
        return undefined;
      }
    },
  };
}
