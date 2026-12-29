import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import type { PoolClient } from 'pg';
import { z } from 'zod';
import { evidenceKeyId } from '../../../../packages/security-kernel/src/business-transition/cose.js';

import { IdentityKernelError } from './identity-errors.js';
import { lockFoundationPolicyContext } from './foundation-policy-lock.js';
import {
  encodeFoundationPolicy,
  foundationPolicySchema,
  verifyFoundationPolicy,
  type FoundationPolicy,
} from './foundation-policy.js';
import {
  encodeInitialPlatformTrust,
  initialPlatformTrustSchema,
  verifyInitialPlatformTrust,
} from './platform-initial-trust.js';
import { readInitialProvisioningPolicy } from './platform-provisioning-policy.js';
import type { InitialPlatformConfig } from './platform-initial-store.js';

const hash = (value: Buffer) => createHash('sha256').update(value).digest();
const denied = () => new IdentityKernelError('PC-AUTH-0002');

export interface StoredFoundationPolicy {
  readonly policyId: string;
  readonly digest: Buffer;
  readonly policy: FoundationPolicy;
  readonly state: 'PENDING' | 'ACTIVE';
}

interface ActivePolicyRow {
  policy_id: string;
  installation_id: string;
  document: unknown;
  semantic_cbor: Buffer;
  semantic_digest: Buffer;
  cose_sign1: Buffer;
  activated_at: Date;
  superseded_at?: Date | null;
  platform_context_id: string;
}

async function verifyActivePolicy(row: ActivePolicyRow, trustKeyFile: string, atMs = Date.now()) {
  const policy = foundationPolicySchema.parse(row.document);
  const bytes = encodeFoundationPolicy(policy);
  const directory = dirname(trustKeyFile);
  const [installationKey, publicKey, bindingFile] = await Promise.all([
    readFile(trustKeyFile).catch(() => undefined),
    readFile(join(directory, 'platform_control_policy_public_key')).catch(() => undefined),
    readFile(join(directory, 'platform_initial_policy_binding'), 'utf8').catch(() => undefined),
  ]);
  let binding;
  try {
    binding = z
      .strictObject({
        trust: initialPlatformTrustSchema,
        signature: z.string().regex(/^[A-Za-z0-9_-]+$/u),
      })
      .parse(JSON.parse(bindingFile ?? ''));
  } catch {
    throw denied();
  }
  const signature = Buffer.from(binding.signature, 'base64url');
  if (
    !installationKey ||
    !publicKey ||
    signature.toString('base64url') !== binding.signature ||
    !verifyInitialPlatformTrust(binding.trust, installationKey, signature) ||
    binding.trust.controlPolicySignerKeyId !== evidenceKeyId(publicKey) ||
    binding.trust.installationId !== policy.installationId ||
    binding.trust.platformContextId !== policy.platformContextId ||
    policy.installationDigest !==
      `sha256:${hash(encodeInitialPlatformTrust(binding.trust)).toString('hex')}` ||
    policy.installationId !== row.installation_id ||
    policy.platformContextId !== row.platform_context_id ||
    policy.validFromMs > atMs ||
    policy.validUntilMs <= atMs ||
    !row.semantic_cbor.equals(bytes) ||
    !row.semantic_digest.equals(hash(bytes)) ||
    !verifyFoundationPolicy(policy, publicKey, row.cose_sign1)
  )
    throw denied();
  return {
    policyId: row.policy_id,
    digest: row.semantic_digest,
    policy,
    state: 'ACTIVE' as const,
    activatedAt: row.activated_at,
  };
}

/** Verify the immutable policy that was active when a Participant root was issued. */
export async function readFoundationPolicyAtIssuance(
  client: PoolClient,
  input: { platformContextId: string; digest: string; issuedAtMs: number; trustKeyFile: string },
): Promise<{
  readonly digest: Buffer;
  readonly policy: FoundationPolicy;
  readonly activatedAt: Date;
}> {
  if (!/^sha256:[0-9a-f]{64}$/u.test(input.digest) || !Number.isSafeInteger(input.issuedAtMs))
    throw denied();
  const selected = await client.query<ActivePolicyRow>(
    `select policy_id,installation_id,document,semantic_cbor,semantic_digest,cose_sign1,activated_at,superseded_at,
      document->>'platformContextId' as platform_context_id from control.foundation_policy
     where state in ('ACTIVE','SUPERSEDED') and activated_at is not null
       and document->>'platformContextId'=$1 and semantic_digest=$2`,
    [input.platformContextId, Buffer.from(input.digest.slice(7), 'hex')],
  );
  const row = selected.rows[0];
  if (
    selected.rowCount !== 1 ||
    !row ||
    row.activated_at.getTime() > input.issuedAtMs ||
    (row.superseded_at && row.superseded_at.getTime() <= input.issuedAtMs)
  )
    throw denied();
  const verified = await verifyActivePolicy(row, input.trustKeyFile, input.issuedAtMs);
  return { digest: verified.digest, policy: verified.policy, activatedAt: verified.activatedAt };
}

/** Read and verify the active policy for the exact selected authority envelope.
 * The policy row is immutable after activation; the owning mutation still fences
 * the envelope and its current epochs in its own transaction. */
export async function readActiveFoundationPolicy(
  client: PoolClient,
  input: { participantId: string; envelopeId: string; trustKeyFile: string },
): Promise<StoredFoundationPolicy & { readonly activatedAt: Date }> {
  const context = await client.query<{ platform_context_id: string | null }>(
    `select platform_context_id from control.authority_envelope
     where participant_id=$1 and authority_envelope_id=$2`,
    [input.participantId, input.envelopeId],
  );
  if (context.rowCount !== 1 || !context.rows[0]?.platform_context_id) throw denied();
  await lockFoundationPolicyContext(client, context.rows[0].platform_context_id, 'SHARED');
  const selected = await client.query<ActivePolicyRow>(
    `select policy.policy_id,policy.installation_id,policy.document,policy.semantic_cbor,
      policy.semantic_digest,policy.cose_sign1,policy.activated_at,envelope.platform_context_id
     from control.foundation_policy policy join control.authority_envelope envelope
      on envelope.participant_id=$1 and envelope.authority_envelope_id=$2
       and envelope.platform_context_id::text=policy.document->>'platformContextId'
     where policy.state='ACTIVE' and policy.activated_at is not null for share of policy`,
    [input.participantId, input.envelopeId],
  );
  if (selected.rowCount !== 1) throw denied();
  return verifyActivePolicy(selected.rows[0]!, input.trustKeyFile);
}

/** Only for an already-fenced, Platform-approved bootstrap provenance. */
export async function readFoundationPolicyForBootstrap(
  client: PoolClient,
  platformContextId: string,
  trustKeyFile: string,
): Promise<StoredFoundationPolicy & { readonly activatedAt: Date }> {
  await lockFoundationPolicyContext(client, platformContextId, 'SHARED');
  const selected = await client.query<ActivePolicyRow>(
    `select policy_id,installation_id,document,semantic_cbor,semantic_digest,cose_sign1,activated_at,
      document->>'platformContextId' as platform_context_id from control.foundation_policy
     where state='ACTIVE' and activated_at is not null and document->>'platformContextId'=$1 for share`,
    [platformContextId],
  );
  if (selected.rowCount !== 1) throw denied();
  return verifyActivePolicy(selected.rows[0]!, trustKeyFile);
}

/** Read the exact signed installation and policy in the scoped ceremony transaction. */
export async function lockFoundationPolicy(
  client: PoolClient,
  config: InitialPlatformConfig,
  lock = true,
): Promise<StoredFoundationPolicy> {
  await client.query('set local role openpc_platform_initial_runtime');
  let installation;
  let selected;
  try {
    installation = await client.query<{
      installation_id: string;
      document: unknown;
      semantic_cbor: Buffer;
      semantic_digest: Buffer;
      cose_sign1: Buffer;
    }>(
      `select installation_id,document,semantic_cbor,semantic_digest,cose_sign1
       from control.platform_initial_installation where participant_id=$1 and state in ('PREPARING','ACTIVE')`,
      [config.participantId],
    );
    selected = await client.query<{
      policy_id: string;
      document: unknown;
      semantic_cbor: Buffer;
      semantic_digest: Buffer;
      cose_sign1: Buffer;
      state: 'PENDING' | 'ACTIVE';
    }>(
      `select policy_id,document,semantic_cbor,semantic_digest,cose_sign1,state
       from control.foundation_policy where participant_id=$1 and state in ('PENDING','ACTIVE')${lock ? ' for update' : ''}`,
      [config.participantId],
    );
  } finally {
    await client.query('reset role');
  }
  if (installation.rowCount !== 1 || selected.rowCount !== 1) throw denied();
  const root = installation.rows[0]!;
  const row = selected.rows[0]!;
  const trust = initialPlatformTrustSchema.parse(root.document);
  const policy = foundationPolicySchema.parse(row.document);
  const trustBytes = encodeInitialPlatformTrust(trust);
  const policyBytes = encodeFoundationPolicy(policy);
  const key = await readFile(config.trustKeyFile).catch(() => undefined);
  const policyKey = await readFile(
    join(dirname(config.trustKeyFile), 'platform_control_policy_public_key'),
  ).catch(() => undefined);
  const provisioning = await readInitialProvisioningPolicy(config.trustKeyFile, trust);
  if (
    !key ||
    !policyKey ||
    trust.controlPolicySignerKeyId !== evidenceKeyId(policyKey) ||
    !provisioning ||
    policy.provisioningPolicyDigest !== provisioning.digest ||
    trust.installationId !== root.installation_id ||
    trust.participantId !== config.participantId ||
    trust.privacyDomainId !== config.privacyDomainId ||
    trust.issuer !== config.issuer ||
    trust.audience !== config.audience ||
    trust.origin !== config.origin ||
    !root.semantic_cbor.equals(trustBytes) ||
    !root.semantic_digest.equals(hash(trustBytes)) ||
    !verifyInitialPlatformTrust(trust, key, root.cose_sign1) ||
    policy.installationId !== trust.installationId ||
    policy.installationDigest !== `sha256:${root.semantic_digest.toString('hex')}` ||
    policy.platformContextId !== trust.platformContextId ||
    policy.validFromMs < trust.issuedAtMs ||
    policy.validFromMs > Date.now() ||
    policy.validUntilMs !== provisioning.policy.authorityValidUntilMs ||
    policy.validUntilMs <= Date.now() ||
    !row.semantic_cbor.equals(policyBytes) ||
    !row.semantic_digest.equals(hash(policyBytes)) ||
    !verifyFoundationPolicy(policy, policyKey, row.cose_sign1)
  )
    throw denied();
  return { policyId: row.policy_id, digest: row.semantic_digest, policy, state: row.state };
}
