import type { explorerInviteOperation } from './invite-contract';
import type { explorerWalletOperation } from './wallet-contract';
import { readFile } from 'node:fs/promises';
import { request } from 'node:https';
import { z } from 'zod';
import { explorerUiSettingsPath } from '../../../../packages/security-kernel/src/explorer-login-steps';

const identityDeadlineMs = 5000;
const maximumIdentityReplyBytes = 16 * 1024;

type FlowOperation = 'start' | 'resume' | 'confirm' | 'cancel' | 'provider-return';
type WalletOperation = (typeof explorerWalletOperation)[keyof typeof explorerWalletOperation];
type InviteOperation = (typeof explorerInviteOperation)[keyof typeof explorerInviteOperation];
type JourneyOperation =
  FlowOperation | `wallet/${WalletOperation}` | `wallet/invitations:${InviteOperation}`;

const reportedSettings = z.strictObject({
  browser_origin: z.url(),
  callback_url: z.url(),
  provider_authorization_url: z.url(),
});
const publicSettingsMaxAgeMs = 5000;
type SettingsReply = z.infer<typeof reportedSettings>;
const publicSettings = new Map<
  string,
  { until: number; pending: Promise<SettingsReply | undefined> }
>();
type IdentityTransport = { ca: Buffer; cert: Buffer; key: Buffer };

function isApprovedHttpsUrl(input: string) {
  const value = new URL(input);
  return (
    value.protocol === 'https:' &&
    !value.username &&
    !value.password &&
    !input.includes('?') &&
    !input.includes('#') &&
    !/[\\\x00-\x20\x7f]/u.test(input)
  );
}

function explorerUiConfiguration() {
  const endpoint = process.env.OPENPC_EXPLORER_IDENTITY_ORIGIN;
  const caPath = process.env.OPENPC_EXPLORER_UI_CA_FILE;
  const certPath = process.env.OPENPC_EXPLORER_UI_CERT_FILE;
  const keyPath = process.env.OPENPC_EXPLORER_UI_KEY_FILE;
  if (!endpoint || !caPath || !certPath || !keyPath) return undefined;
  try {
    const identityOrigin = new URL(endpoint);
    if (!isApprovedHttpsUrl(endpoint) || identityOrigin.origin !== endpoint) return undefined;
    return { endpoint, identityOrigin, caPath, certPath, keyPath };
  } catch {
    return undefined;
  }
}

// Rendering wallet pages needs only the deployment setting. Identity checks
// current installation and authority when the user performs an Explorer action.
export function isExplorerUiConfigured() {
  return explorerUiConfiguration() !== undefined;
}

export async function readExplorerUiSettings() {
  const configuration = explorerUiConfiguration();
  if (!configuration) return undefined;
  const { endpoint, identityOrigin, caPath, certPath, keyPath } = configuration;
  try {
    const [ca, cert, key] = await Promise.all([
      readFile(caPath),
      readFile(certPath),
      readFile(keyPath),
    ]);
    const transport = { ca, cert, key };
    // Cache only non-secret settings for the fixed UI deployment. Each flow
    // operation independently checks the current registered peer in Identity.
    const cacheKey = JSON.stringify([endpoint, caPath, certPath, keyPath]);
    let cached = publicSettings.get(cacheKey);
    if (!cached || cached.until <= Date.now()) {
      const pending = callExplorerIdentity(
        transport,
        new URL(explorerUiSettingsPath, identityOrigin),
      ).then((response) => {
        const result = reportedSettings.safeParse(response.body);
        return response.status === 200 && result.success ? result.data : undefined;
      });
      cached = { until: Date.now() + publicSettingsMaxAgeMs, pending };
      publicSettings.clear();
      publicSettings.set(cacheKey, cached);
    }
    const settings = await cached.pending;
    if (!settings || !Object.values(settings).every(isApprovedHttpsUrl)) return undefined;
    const browserOrigin = new URL(settings.browser_origin);
    if (browserOrigin.origin !== settings.browser_origin) return undefined;
    return {
      ...transport,
      identityOrigin,
      browserOrigin,
      callbackUrl: settings.callback_url,
      providerAuthorizationUrl: settings.provider_authorization_url,
    };
  } catch {
    return undefined;
  }
}

type Settings = NonNullable<Awaited<ReturnType<typeof readExplorerUiSettings>>>;

export async function askExplorerIdentity(
  settings: Settings,
  operation: JourneyOperation,
  input: Record<string, unknown>,
) {
  const suffix = operation.startsWith('wallet/') ? operation : `flows:${operation}`;
  return callExplorerIdentity(
    settings,
    new URL(`/internal/v1/explorer-login/${suffix}`, settings.identityOrigin),
    input,
  );
}

function callExplorerIdentity(
  settings: IdentityTransport,
  url: URL,
  input?: Record<string, unknown>,
) {
  return new Promise<{ status: number; body: unknown }>((resolve, reject) => {
    const privateRequest = request(
      url,
      {
        method: input ? 'POST' : 'GET',
        headers: {
          Accept: 'application/json',
          ...(input && { 'Content-Type': 'application/json' }),
        },
        cert: settings.cert,
        key: settings.key,
        ca: settings.ca,
        minVersion: 'TLSv1.3',
        maxVersion: 'TLSv1.3',
        signal: AbortSignal.timeout(identityDeadlineMs),
      },
      (response) => {
        const status = response.statusCode ?? 503;
        if (status === 204) {
          response.resume();
          return resolve({ status, body: undefined });
        }
        const chunks: Buffer[] = [];
        let length = 0;
        response.on('data', (chunk: Buffer) => {
          length += chunk.byteLength;
          if (length > maximumIdentityReplyBytes) {
            response.destroy(new Error('Explorer Identity response too large'));
            return;
          }
          chunks.push(chunk);
        });
        response.on('error', reject);
        response.on('end', () => {
          try {
            if (!response.headers['content-type']?.startsWith('application/json')) {
              return resolve({ status: 503, body: undefined });
            }
            return resolve({ status, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
          } catch {
            return resolve({ status: 503, body: undefined });
          }
        });
      },
    );
    privateRequest.on('error', reject);
    privateRequest.end(input ? JSON.stringify(input) : undefined);
  }).catch(() => ({ status: 503, body: undefined }));
}
