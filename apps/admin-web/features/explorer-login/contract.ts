import { z } from 'zod';
import { ExplorerLoginStep } from '../../../../packages/security-kernel/src/explorer-login-steps';

export { ExplorerLoginStep };

export const millisecondsPerSecond = 1_000;
export const explorerAuthorizePath = '/v1/explorer-login/authorize';
export const explorerFlowCookie = '__Host-openpc_explorer_flow';
export const explorerPageHeader = 'x-openpc-explorer-page';
export const explorerCallbackError = {
  Denied: 'access_denied',
  Unavailable: 'temporarily_unavailable',
} as const;
export const explorerFormActions = { Confirm: 'confirm', Cancel: 'cancel' } as const;

const token = z.string().regex(/^[A-Za-z0-9_-]{43}$/u);
const participant = z.strictObject({ id: z.uuid(), display_name: z.string().min(1).max(160) });
export const startQuery = z.strictObject({
  response_type: z.literal('code'),
  client_id: z.string().min(1).max(128),
  redirect_uri: z.string().url().max(2048),
  scope_id: z.string().min(1).max(128),
  state: token,
  code_challenge: token,
  code_challenge_method: z.literal('S256'),
});
export const startReply = z.strictObject({
  flow_id: token,
  custody: token,
  csrf_token: token,
  expires_at: z.number().int().positive(),
});
export const resumeQuery = z.strictObject({ flow_id: token });
export const flowCustody = token;
export const resumeReply = z.discriminatedUnion('step', [
  z.strictObject({ step: z.literal(ExplorerLoginStep.SignIn), csrf_token: token }),
  z.strictObject({
    step: z.literal(ExplorerLoginStep.Wallet),
    csrf_token: token,
    participant,
    expires_at: z.number().int().positive(),
  }),
  z.strictObject({ step: z.literal(ExplorerLoginStep.Confirm), csrf_token: token, participant }),
]);
export const flowForm = z.strictObject({ flow_id: token, csrf_token: token });
export const actionReply = z.discriminatedUnion('step', [
  z.strictObject({ step: z.literal(ExplorerLoginStep.Wallet) }),
  z.strictObject({ step: z.literal(ExplorerLoginStep.Redirect), location: z.string().url() }),
  z.strictObject({
    step: z.literal(ExplorerLoginStep.SignIn),
    authorization: z.strictObject({ state: token, location: z.string().url() }),
  }),
]);
export const explorerFormNavigation = z.strictObject({ location: z.url() });
export const resumePage = z.strictObject({ flow_id: token, view: resumeReply });

export function uniqueFields(
  input: Iterable<[string, unknown]>,
): Record<string, unknown> | undefined {
  const result = Object.create(null) as Record<string, unknown>;
  for (const [key, value] of input) {
    if (Object.hasOwn(result, key)) return undefined;
    result[key] = value;
  }
  return result;
}
