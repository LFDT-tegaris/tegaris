import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import { chainIdSchema } from '../domain/chain-id.js';

export const ExplorerRegistrationStatus = {
  Disabled: 'disabled',
  Unavailable: 'unavailable',
  Configured: 'configured',
} as const;

export const ExplorerReadProtocol = {
  registrationVersion: 3,
  operation: 'explorer-read.v3',
} as const;

const ExplorerRegistrationSwitch = z.enum({ Disabled: '0', Enabled: '1' });
const identifier = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u);
const uuid = z.uuid().refine((value) => value === value.toLowerCase());
const peer = z
  .string()
  .min(1)
  .max(512)
  .regex(/^[\x21-\x7e]+$/u);
const httpsUrl = z.url().refine((value) => {
  if (!URL.canParse(value) || /[\\\x00-\x20\x7f]/u.test(value)) return false;
  const url = new URL(value);
  return (
    url.protocol === 'https:' &&
    !url.username &&
    !url.password &&
    !value.includes('?') &&
    !value.includes('#')
  );
});

export const explorerRegistrationSchema = z
  .strictObject({
    version: z.literal(ExplorerReadProtocol.registrationVersion),
    registration_id: identifier,
    client_id: identifier,
    scope_id: identifier,
    chain_id: chainIdSchema,
    genesis_hash: z.string().regex(/^0x[0-9a-f]{64}$/u),
    redirect_uri: httpsUrl,
    issuer: httpsUrl,
    oidc_issuer: z.url(),
    oidc_client_id: identifier,
    audience: identifier,
    operation: z.literal(ExplorerReadProtocol.operation),
    ui_peer: peer,
    session_peer: peer,
    core_peer: peer,
    core_leaf_sha256: z
      .string()
      .regex(/^[A-Za-z0-9_-]{43}$/u)
      .refine((value) => Buffer.from(value, 'base64url').toString('base64url') === value),
    signing_key_id: identifier,
    participants: z
      .array(
        z.strictObject({
          participant_id: uuid,
          privacy_domain_id: uuid,
          target_id: uuid,
        }),
      )
      .min(1),
  })
  .refine(
    ({ ui_peer, session_peer, core_peer }) =>
      new Set([ui_peer, session_peer, core_peer]).size === 3,
    { error: 'Explorer service peers must be distinct' },
  )
  .refine(
    ({ participants }) =>
      new Set(participants.map(({ participant_id }) => participant_id)).size ===
        participants.length &&
      new Set(participants.map(({ target_id }) => target_id)).size === participants.length,
    { error: 'Explorer participant and target mappings must be unique' },
  );

export type ExplorerRegistration = z.infer<typeof explorerRegistrationSchema>;

export type ExplorerRegistrationState =
  | { readonly status: typeof ExplorerRegistrationStatus.Disabled }
  | { readonly status: typeof ExplorerRegistrationStatus.Unavailable }
  | {
      readonly status: typeof ExplorerRegistrationStatus.Configured;
      readonly registration: ExplorerRegistration;
    };

export async function readExplorerRegistration(
  privacyExplorerIntegration: string | undefined,
  registrationFile: string | undefined,
  provider: { readonly issuer: string; readonly clientId: string },
): Promise<ExplorerRegistrationState> {
  const requested = ExplorerRegistrationSwitch.default(
    ExplorerRegistrationSwitch.enum.Disabled,
  ).safeParse(privacyExplorerIntegration);
  if (requested.success && requested.data === ExplorerRegistrationSwitch.enum.Disabled) {
    return { status: ExplorerRegistrationStatus.Disabled };
  }
  if (!requested.success || !registrationFile) {
    return { status: ExplorerRegistrationStatus.Unavailable };
  }
  try {
    const registration = explorerRegistrationSchema.parse(
      JSON.parse(await readFile(registrationFile, 'utf8')),
    );
    if (
      registration.oidc_issuer !== provider.issuer ||
      registration.oidc_client_id !== provider.clientId
    ) {
      return { status: ExplorerRegistrationStatus.Unavailable };
    }
    return { status: ExplorerRegistrationStatus.Configured, registration };
  } catch {
    return { status: ExplorerRegistrationStatus.Unavailable };
  }
}

/** Compare the submitted redirect to the admitted string without URL normalization. */
export function matchesExplorerClient(
  registration: ExplorerRegistration,
  request: { readonly client_id: string; readonly scope_id: string; readonly redirect_uri: string },
): boolean {
  return (
    request.client_id === registration.client_id &&
    request.scope_id === registration.scope_id &&
    request.redirect_uri === registration.redirect_uri
  );
}
