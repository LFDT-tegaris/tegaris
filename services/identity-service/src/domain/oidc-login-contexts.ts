import { createHash, timingSafeEqual } from 'node:crypto';
import type { PoolClient } from 'pg';

import { IdentityKernelError } from './identity-errors.js';
import {
  matchesOidcCustody,
  type OidcRow,
  type OidcTransactionCustody,
} from './oidc-authorization.js';
import type { VerifiedOidcIdentity } from './trust-adapter.js';

export interface OidcLoginBinding {
  readonly participantId: string;
  readonly principalId: string;
}

export function oidcLoginIdentityDigest(
  identity: Pick<VerifiedOidcIdentity, 'issuer' | 'subject' | 'audience'>,
): string {
  return `sha256:${createHash('sha256')
    .update('pc.identity.oidc-context-selection.v1\0')
    .update(JSON.stringify([identity.issuer, identity.subject, identity.audience]))
    .digest('hex')}`;
}

function matchesDigest(expected: Buffer, value: string): boolean {
  const actual = createHash('sha256').update(value).digest();
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

/** Bind verified provider proof to the exact unconsumed initiating browser. */
export async function assertVerifiedOidcLoginTransaction(
  client: PoolClient,
  transactionId: string,
  custody: OidcTransactionCustody,
  state: string,
  identity: VerifiedOidcIdentity,
  now: Date,
): Promise<void> {
  const transaction = await client.query<OidcRow>(
    `select * from control.oidc_transaction where transaction_id=$1 for update`,
    [transactionId],
  );
  const row = transaction.rows[0];
  const proof = identity.proofEvidence;
  if (
    !row ||
    row.purpose !== 'SESSION' ||
    row.selected_participant_id !== null ||
    row.consumed_at !== null ||
    row.expires_at <= now ||
    !matchesOidcCustody(row, custody) ||
    !matchesDigest(row.state_digest, state) ||
    !matchesDigest(row.nonce_digest, identity.nonce) ||
    row.issuer !== identity.issuer ||
    row.client_id !== identity.audience ||
    row.client_id !== identity.authorizedParty ||
    !Number.isFinite(identity.issuedAt.getTime()) ||
    !Number.isFinite(identity.expiresAt.getTime()) ||
    identity.issuedAt > now ||
    identity.expiresAt <= now ||
    !proof ||
    !Number.isFinite(proof.verifiedAt.getTime()) ||
    proof.verifiedAt > now ||
    now.getTime() - proof.verifiedAt.getTime() > 60_000 ||
    ![proof.idTokenDigest, proof.signingKeyDigest, proof.claimsDigest].every((value) =>
      /^sha256:[0-9a-f]{64}$/u.test(value),
    )
  )
    throw new IdentityKernelError('PC-AUTH-0002');
}

/** This lookup is read-only and cannot create identity or grant authority. */
export async function findOidcLoginBindings(
  client: PoolClient,
  transactionId: string,
  custody: OidcTransactionCustody,
  state: string,
  identity: VerifiedOidcIdentity,
  now: Date,
): Promise<OidcLoginBinding[]> {
  await assertVerifiedOidcLoginTransaction(client, transactionId, custody, state, identity, now);
  await client.query('set local role openpc_identity_binding_resolver');
  const bindings = await client.query<{ participant_id: string; principal_id: string }>(
    'select * from openpc.find_oidc_login_contexts($1,$2,$3)',
    [identity.issuer, identity.subject, identity.audience],
  );
  await client.query('reset role');
  if (bindings.rows.length > 64) throw new IdentityKernelError('PC-AUTH-0002');
  return bindings.rows.map((binding) => ({
    participantId: binding.participant_id,
    principalId: binding.principal_id,
  }));
}
