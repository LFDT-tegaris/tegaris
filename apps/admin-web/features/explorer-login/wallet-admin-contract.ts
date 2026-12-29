import { z } from 'zod';
import { walletAddress } from './wallet-contract';

export const explorerWalletAdminPath = {
  Invitations: '/api/v1/ui/explorer-wallet-invitations',
  Requests: '/api/v1/ui/explorer-wallet-requests',
} as const;

export const explorerWalletAdminAction = {
  Issue: 'issue',
  Cancel: 'cancel',
  Dismiss: 'dismiss',
} as const;

export const walletRequestPageSize = 20;
export const explorerWalletInvitationReply = z.strictObject({
  invitation_id: z.uuidv7(),
  invitation_url: z.url(),
  expires_at: z.number().int().positive(),
});
export const explorerWalletRequestItems = z
  .array(
    z.strictObject({
      request_id: z.uuidv7(),
      principal_id: z.uuid(),
      chain_id: z.string().regex(/^[1-9][0-9]*$/u),
      address: walletAddress,
      status: z.literal('pending'),
      expires_at: z.number().int().positive(),
    }),
  )
  .max(walletRequestPageSize);
export const explorerWalletRequestPage = z.strictObject({
  items: explorerWalletRequestItems,
  next_cursor: z.string().nullable(),
});
