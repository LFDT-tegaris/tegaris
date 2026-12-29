import { z } from 'zod';

const opaqueTokenBytes = 32;
const unpaddedTokenCharacters = 43;
export const explorerOpaqueToken = z
  .string()
  .length(unpaddedTokenCharacters)
  .regex(/^[A-Za-z0-9_-]+$/u)
  .refine((token) => {
    const bytes = Buffer.from(token, 'base64url');
    return bytes.length === opaqueTokenBytes && bytes.toString('base64url') === token;
  });

export const ExplorerFlowProtocol = {
  responseType: 'code',
  challengeMethod: 'S256',
  flowLifetimeSeconds: 300,
  codeLifetimeSeconds: 60,
  opaqueTokenBytes,
} as const;

export const explorerFlowStart = z.strictObject({
  client_id: z.string().min(1).max(128),
  response_type: z.literal(ExplorerFlowProtocol.responseType),
  scope_id: z.string().min(1).max(128),
  redirect_uri: z.string().max(2048),
  state: explorerOpaqueToken,
  code_challenge: explorerOpaqueToken,
  code_challenge_method: z.literal(ExplorerFlowProtocol.challengeMethod),
});

export const explorerFlowResume = z.strictObject({
  flow_id: explorerOpaqueToken,
  custody: explorerOpaqueToken,
});

export const explorerFlowAction = explorerFlowResume.extend({
  csrf_token: explorerOpaqueToken,
});

export const ExplorerCallbackError = {
  Denied: 'access_denied',
  Unavailable: 'temporarily_unavailable',
} as const;
