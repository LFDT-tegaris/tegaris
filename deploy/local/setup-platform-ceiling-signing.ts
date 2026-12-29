import { createHash } from 'node:crypto';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { Pool } from 'pg';
import {
  businessSigningTrustDigest,
  type BusinessSigningTrust,
} from '../../packages/security-kernel/src/business-transition/signing-trust.js';
import { readRetainedBusinessSigningTrust } from '../../services/identity-service/src/db/business-signing-store.js';
import {
  prepareCeilingKey,
  publishCeilingKey,
  readCeilingKey,
  readPlatformCaller,
} from './platform-ceiling-signing/material.js';
import {
  platformCeilingProfile,
  platformCeilingScope,
} from './platform-ceiling-signing/profile.js';
import { ensurePlatformCaller } from './platform-ceiling-signing/queries.js';
import {
  ensureReceiptProfile,
  insertReceiptTrust,
  readReceiptSelection,
} from './receipt-signing/queries.js';

/** Explicit deployment-owned receipt setup. No user or runtime authority. */
async function main() {
  if (process.argv.length !== 2)
    throw new Error('Platform ceiling signer setup takes no arguments');
  const root = '/data',
    directory = join(root, 'signing-provider/platform-ceiling');
  const caller = readPlatformCaller(root),
    profile = platformCeilingProfile();
  const pool = new Pool({
    host: 'control-pg',
    port: 5432,
    database: 'openpc_control',
    user: 'openpc_control',
    password: readFileSync(join(root, 'secrets/control_pg_password'), 'utf8').trim(),
    max: 1,
  });
  const client = await pool.connect();
  let owned = false,
    commitAttempted = false,
    stage = 'scope';
  try {
    await client.query('begin');
    await ensurePlatformCaller(client, caller);
    stage = 'profile';
    await ensureReceiptProfile(client, profile);
    const selection = await readReceiptSelection(
      client,
      platformCeilingScope.participantId,
      platformCeilingScope.privacyDomainId,
      profile,
    );
    stage = 'material';
    const retained = existsSync(directory);
    if (!retained && selection)
      throw new Error('Ceiling receipt profile already has another owner');
    const config = retained ? readCeilingKey(directory) : prepareCeilingKey(directory, caller);
    owned = !retained;
    const d = config.descriptor;
    if (
      d.validFromNs !==
        (BigInt(new Date(caller.certificate.validFrom).getTime()) * 1_000_000n).toString() ||
      d.validUntilNs !==
        (BigInt(new Date(caller.certificate.validTo).getTime()) * 1_000_000n).toString() ||
      caller.publicKey.toString('hex') === d.publicKeySpkiHex
    )
      throw new Error('Ceiling receipt key differs from its separate transport binding');
    const admissionReference =
      'OpenPC local exact Platform runtime ceiling receipt signing admission';
    const publicKey = Buffer.from(d.publicKeySpkiHex, 'hex');
    const admissionDigest = createHash('sha256')
      .update(admissionReference)
      .update(platformCeilingScope.participantId)
      .update(platformCeilingScope.privacyDomainId)
      .update(publicKey)
      .update(profile.profileDigest)
      .digest();
    const trust: BusinessSigningTrust = {
      participantId: platformCeilingScope.participantId,
      privacyDomainId: platformCeilingScope.privacyDomainId,
      environmentId: 'local',
      signerId: d.fingerprint,
      publicKeySpkiDer: publicKey,
      workloadCredentialId: platformCeilingScope.credentialId,
      workloadCredentialEpoch: 1n,
      keyEpoch: 1n,
      validFromNs: BigInt(d.validFromNs),
      validUntilNs: BigInt(d.validUntilNs),
      admissionKind: 'BOOTSTRAP',
      admissionReference,
      admissionDigest,
      secretClass: d.secretClass,
      secretReference: d.reference,
      secretVersion: d.version,
      grants: [
        {
          profileId: profile.profileId,
          profileVersion: profile.profileVersion,
          profileDigest: Buffer.from(profile.profileDigest.slice(7), 'hex'),
          actionIntentId: profile.actionIntentId,
          catalogOperationId: profile.catalogOperationId,
        },
      ],
    };
    stage = 'trust';
    if (owned) {
      await insertReceiptTrust(client, trust, profile);
      publishCeilingKey(directory, config);
    } else {
      if (selection?.signer !== d.fingerprint || selection.state !== 'ACTIVE')
        throw new Error('Existing Platform ceiling selection differs or is inactive');
      const previous = await readRetainedBusinessSigningTrust(
        client,
        platformCeilingScope,
        d.fingerprint,
      );
      if (!businessSigningTrustDigest(previous).equals(businessSigningTrustDigest(trust)))
        throw new Error('Existing Platform ceiling immutable trust differs');
    }
    stage = 'commit';
    commitAttempted = true;
    await client.query('commit');
    process.stdout.write(
      owned
        ? 'Exact Platform ceiling receipt signer provisioned; restart signing-provider to load it.\n'
        : 'Exact Platform ceiling receipt signer already provisioned and verified.\n',
    );
  } catch (error) {
    await client.query('rollback').catch(() => undefined);
    if (owned && !commitAttempted) rmSync(directory, { recursive: true, force: true });
    const code =
      typeof error === 'object' &&
      error !== null &&
      'code' in error &&
      typeof error.code === 'string' &&
      /^[A-Z0-9]{5}$/u.test(error.code)
        ? error.code
        : 'REJECTED';
    throw new Error(
      commitAttempted
        ? `Platform ceiling signer commit uncertain (${code}); retain material and inspect exact owner state.`
        : `Platform ceiling signer setup rejected at ${stage} (${code}); existing signing material preserved.`,
    );
  } finally {
    client.release();
    await pool.end();
  }
}
await main();
