import { z } from 'zod';

export const explorerWalletPath = '/v1/explorer-login/wallet';
export const explorerWalletOperation = {
  Status: 'status',
  Request: 'request',
  Challenge: 'challenge',
  Verify: 'verify',
} as const;
export const explorerWalletOperationSchema = z.enum(Object.values(explorerWalletOperation));

export const ExplorerWalletStep = {
  Request: 'request',
  Pending: 'pending',
  Verify: 'verify',
  Ready: 'ready',
} as const;
const state = z.enum(Object.values(ExplorerWalletStep));

export const walletAddress = z.string().regex(/^0x[0-9a-f]{40}$/u);
const wallet = z.strictObject({
  binding_id: z.uuidv7(),
  address: walletAddress,
  verified: z.boolean(),
});
export const walletStatusReply = z.strictObject({ status: state, wallets: z.array(wallet) });
export const walletRequestReply = z.strictObject({
  status: z.literal(ExplorerWalletStep.Pending),
  request_id: z.uuidv7(),
});
export const walletChallengeReply = z.strictObject({
  challenge_id: z.uuidv7(),
  message: z.string().min(1).max(16_384),
  signature_type: z.literal('EIP191_PERSONAL_SIGN'),
  expires_at: z.number().int().positive(),
});
export const walletVerifyReply = z.strictObject({
  status: z.enum([ExplorerWalletStep.Pending, ExplorerWalletStep.Ready]),
});
