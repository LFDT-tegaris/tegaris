import { z } from 'zod';
import { explorerOpaqueToken } from './login-contract.js';

const clientContext = {
  client_id: z.string().min(1).max(128),
  scope_id: z.string().min(1).max(128),
};

export const ExplorerSessionGrant = {
  Code: 'authorization_code',
  Refresh: 'refresh_token',
} as const;

export const explorerSessionExchange = z.strictObject({
  ...clientContext,
  grant_type: z.literal(ExplorerSessionGrant.Code),
  code: explorerOpaqueToken,
  code_verifier: explorerOpaqueToken,
  redirect_uri: z.string().min(1).max(2048),
});

export const explorerSessionRefresh = z.strictObject({
  ...clientContext,
  grant_type: z.literal(ExplorerSessionGrant.Refresh),
  refresh_handle: explorerOpaqueToken,
});

export const explorerSessionLogout = z.strictObject({
  ...clientContext,
  refresh_handle: explorerOpaqueToken,
});

export const ExplorerSessionError = {
  InvalidRequest: { status: 400, code: 'invalid_request' },
  InvalidGrant: { status: 400, code: 'invalid_grant' },
  ClientDenied: { status: 403, code: 'client_denied' },
  SignInRequired: { status: 401, code: 'sign_in_required' },
  WalletRequired: { status: 403, code: 'wallet_required' },
  Unavailable: { status: 503, code: 'temporarily_unavailable' },
} as const;
