import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type { PoolClient } from 'pg';

import { IdentityKernelError } from './identity-errors.js';
import {
  encodeInitialPlatformTrust,
  initialPlatformTrustSchema,
  verifyInitialPlatformTrust,
  type InitialPlatformTrust,
} from './platform-initial-trust.js';

export interface InitialPlatformConfig {
  readonly participantId: string;
  readonly privacyDomainId: string;
  readonly issuer: string;
  readonly audience: string;
  readonly origin: string;
  readonly trustKeyFile: string;
}

export interface InitialPlatformOperatorRow {
  readonly principal_id: string;
  readonly state: 'PENDING' | 'PROVED' | 'ENROLLED';
  readonly session_id: string | null;
  readonly session_custody_digest: Buffer | null;
  readonly oidc_proof: unknown;
  readonly credential_id: string | null;
  readonly proved_at: Date | null;
  readonly enrolled_at: Date | null;
}

const denied = () => new IdentityKernelError('PC-AUTH-0002');

/** A missing pin means initial installation is not configured. */
export async function readInitialPlatformKey(path: string): Promise<Buffer | undefined> {
  try {
    return await readFile(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw denied();
  }
}

/** Lock and authenticate the installation before selecting either operator. */
export async function lockInitialPlatformOperator(
  client: PoolClient,
  config: InitialPlatformConfig,
  trustKey: Buffer,
  select: { readonly subject: string } | { readonly principalId: string },
): Promise<{ trust: InitialPlatformTrust; operator: InitialPlatformOperatorRow } | undefined> {
  await client.query('set local role openpc_platform_initial_runtime');
  const roots = await client.query<{
    document: unknown;
    semantic_cbor: Buffer;
    semantic_digest: Buffer;
    cose_sign1: Buffer;
    platform_context_id: string;
    privacy_domain_id: string;
    expires_at: Date;
  }>(
    `select document,semantic_cbor,semantic_digest,cose_sign1,platform_context_id,privacy_domain_id,expires_at
     from control.platform_initial_installation
     where participant_id=$1 and environment_id='local' and state='PREPARING'
       and expires_at>clock_timestamp() for update`,
    [config.participantId],
  );
  if (roots.rowCount === 0) {
    await client.query('reset role');
    return undefined;
  }
  if (roots.rowCount !== 1) throw denied();
  const row = roots.rows[0]!;
  const parsed = initialPlatformTrustSchema.safeParse(row.document);
  if (!parsed.success) throw denied();
  const trust = parsed.data;
  const payload = encodeInitialPlatformTrust(trust);
  if (
    trust.participantId !== config.participantId ||
    trust.privacyDomainId !== config.privacyDomainId ||
    trust.privacyDomainId !== row.privacy_domain_id ||
    trust.platformContextId !== row.platform_context_id ||
    trust.issuer !== config.issuer ||
    trust.audience !== config.audience ||
    trust.origin !== config.origin ||
    trust.issuedAtMs > Date.now() ||
    trust.expiresAtMs <= Date.now() ||
    trust.expiresAtMs !== row.expires_at.getTime() ||
    !row.semantic_cbor.equals(payload) ||
    !row.semantic_digest.equals(createHash('sha256').update(payload).digest()) ||
    !verifyInitialPlatformTrust(trust, trustKey, row.cose_sign1)
  )
    throw denied();
  const selected = trust.operators.find((actor) =>
    'subject' in select
      ? actor.subject === select.subject
      : actor.principalId === select.principalId,
  );
  if (!selected) {
    await client.query('reset role');
    return undefined;
  }
  const operators = await client.query<InitialPlatformOperatorRow>(
    `select principal_id,state,session_id,session_custody_digest,oidc_proof,credential_id,proved_at,enrolled_at
     from control.platform_initial_operator where installation_id=$1 and participant_id=$2 and principal_id=$3 for update`,
    [trust.installationId, trust.participantId, selected.principalId],
  );
  await client.query('reset role');
  if (operators.rowCount !== 1) throw denied();
  return { trust, operator: operators.rows[0]! };
}
