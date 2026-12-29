import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { Pool } from 'pg';

import { evidenceKeyId } from '../../packages/security-kernel/src/business-transition/cose.js';
import { encodeInitialPlatformTrust } from '../../services/identity-service/src/domain/platform-initial-trust.js';
import { readInitialProvisioningPolicy } from '../../services/identity-service/src/domain/platform-provisioning-policy.js';
import {
  encodeFoundationPolicy,
  foundationReadActions,
  foundationMutations,
  foundationApprovalActions,
  foundationPolicySchema,
  signFoundationPolicy,
  verifyFoundationPolicy,
} from '../../services/identity-service/src/domain/foundation-policy.js';
import { localOperationId } from '../../services/identity-service/src/domain/local-operation-id.js';
import {
  prepareCeremony,
  prepareKeys,
  prepareControlPolicyKeys,
  prepareProvisioningPolicy,
  root,
} from './platform-initial-material.js';

/** Explicit local staging; it never activates a policy or creates business approvals. */
const installationKeys = prepareKeys();
const policyKeys = prepareControlPolicyKeys();
try {
  const ceremony = await prepareCeremony(installationKeys.privateKey, installationKeys.publicKey);
  prepareProvisioningPolicy(ceremony, false);
  const trust = ceremony.trust;
  const trustKeyFile = join(root, 'credentials/identity-service/platform_initial_trust_public_key');
  const provisioning = await readInitialProvisioningPolicy(trustKeyFile, trust);
  if (!provisioning || provisioning.policy.authorityValidUntilMs <= Date.now())
    throw new Error('The active Platform provisioning policy is unavailable');
  const pool = new Pool({
    password: readFileSync(join(root, 'secrets/control_pg_password'), 'utf8').trim(),
  });
  try {
    const client = await pool.connect();
    try {
      await client.query('begin');
      await client.query('select pg_advisory_xact_lock(hashtextextended($1,0))', [
        `foundation-policy:${trust.installationId}`,
      ]);
      const installations = await client.query<{ semantic_digest: Buffer; state: string }>(
        'select semantic_digest,state from control.platform_initial_installation where installation_id=$1 and participant_id=$2 for share',
        [trust.installationId, trust.participantId],
      );
      const installationDigest = createHash('sha256')
        .update(encodeInitialPlatformTrust(trust))
        .digest();
      if (
        installations.rowCount !== 1 ||
        installations.rows[0]!.state !== 'PREPARING' ||
        !installations.rows[0]!.semantic_digest.equals(installationDigest)
      )
        throw new Error('Expected the matching Platform installation in PREPARING state');
      const rows = await client.query<{
        document: unknown;
        semantic_cbor: Buffer;
        semantic_digest: Buffer;
        cose_sign1: Buffer;
        state: string;
      }>(
        `select document,semantic_cbor,semantic_digest,cose_sign1,state from control.foundation_policy
         where installation_id=$1 and state in ('PENDING','ACTIVE') for update`,
        [trust.installationId],
      );
      if (rows.rowCount && rows.rowCount !== 1) throw new Error('Ambiguous foundation policy');
      if (rows.rowCount === 1) {
        const row = rows.rows[0]!;
        const policy = foundationPolicySchema.parse(row.document);
        const expected = {
          ...policy,
          installationId: trust.installationId,
          installationDigest: `sha256:${installationDigest.toString('hex')}`,
          platformContextId: trust.platformContextId,
          validUntilMs: provisioning.policy.authorityValidUntilMs,
          signerKeyId: evidenceKeyId(policyKeys.publicKey),
          provisioningPolicyDigest: provisioning.digest,
          revision: 1,
          predecessorDigest: null,
        };
        const bytes = encodeFoundationPolicy(policy);
        if (
          !isDeepStrictEqual(policy, expected) ||
          !row.semantic_cbor.equals(bytes) ||
          !row.semantic_digest.equals(createHash('sha256').update(bytes).digest()) ||
          !verifyFoundationPolicy(policy, policyKeys.publicKey, row.cose_sign1)
        )
          throw new Error('Retained foundation policy does not match this installation');
        await client.query('commit');
        console.log(`Foundation policy is ${row.state.toLowerCase()}.`);
      } else {
        const policy = foundationPolicySchema.parse({
          installationId: trust.installationId,
          installationDigest: `sha256:${installationDigest.toString('hex')}`,
          platformContextId: trust.platformContextId,
          validFromMs: Date.now(),
          validUntilMs: provisioning.policy.authorityValidUntilMs,
          readActions: [...foundationReadActions],
          mutations: foundationMutations.map(([operation, action]) => [operation, action]),
          approvalActions: [...foundationApprovalActions],
          factRequirement: 'NOT_REQUIRED',
          signerKeyId: evidenceKeyId(policyKeys.publicKey),
          provisioningPolicyDigest: provisioning.digest,
          revision: 1,
          predecessorDigest: null,
        });
        const bytes = encodeFoundationPolicy(policy);
        const signature = signFoundationPolicy(policy, policyKeys.privateKey, policyKeys.publicKey);
        await client.query(
          `insert into control.foundation_policy(policy_id,installation_id,participant_id,document,semantic_cbor,semantic_digest,cose_sign1)
           values($1,$2,$3,$4,$5,$6,$7)`,
          [
            localOperationId(),
            trust.installationId,
            trust.participantId,
            policy,
            bytes,
            createHash('sha256').update(bytes).digest(),
            signature,
          ],
        );
        await client.query('commit');
        console.log('Foundation policy staged for both Platform operators to confirm.');
      }
    } catch (error) {
      await client.query('rollback').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  } finally {
    await pool.end();
  }
} finally {
  policyKeys.privateKey.fill(0);
  installationKeys.privateKey.fill(0);
}
