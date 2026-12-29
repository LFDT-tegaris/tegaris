import { z } from 'zod';
import { flowCustody } from './contract';
import { ExplorerWalletStep, walletAddress } from './wallet-contract';

export const explorerInvitePagePath = '/explorer-wallet/accept';
export const explorerInvitePath = '/v1/explorer-login/wallet/invitation';
export const explorerInviteProviderCookie = '__Host-openpc_explorer_invite_provider';
export const explorerInviteWalletCookie = '__Host-openpc_explorer_invite_wallet';
import { ExplorerLoginStep } from './contract';

export const explorerInviteStep = { SignIn: ExplorerLoginStep.SignIn } as const;
export const explorerInviteOperation = {
  Start: 'start',
  Return: 'return',
  Status: 'status',
  Challenge: 'challenge',
  Verify: 'verify',
} as const;
export const inviteCookieValue = z.string().min(1).max(3_072);
export const inviteStartReply = z.strictObject({
  step: z.literal(explorerInviteStep.SignIn),
  ticket: inviteCookieValue,
  state: flowCustody,
  location: z.url(),
});
export const inviteReturnReply = z.strictObject({
  ticket: inviteCookieValue,
  expires_at: z.number().int().positive(),
});
export const inviteStatusReply = z.strictObject({
  status: z.literal(ExplorerWalletStep.Verify),
  address: walletAddress,
  csrf_token: flowCustody,
});
export const invitePublicAction = z.enum({
  Status: explorerInviteOperation.Status,
  Challenge: explorerInviteOperation.Challenge,
  Verify: explorerInviteOperation.Verify,
});
