import { createHash } from 'node:crypto';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { Pool } from 'pg';
import { z } from 'zod';
import {
  businessSigningTrustDigest,
  type BusinessSigningTrust,
} from '../../packages/security-kernel/src/business-transition/signing-trust.js';
import { readRetainedBusinessSigningTrust } from '../../services/identity-service/src/db/business-signing-store.js';
import {
  readModuleCaller,
  prepareUpgradeKey,
  readUpgradeKey,
  publishUpgradeKey,
} from './participant-module-upgrade/material.js';
import {
  moduleUpgradeProfile,
  type ModuleUpgradeSigning,
} from './participant-module-upgrade/profile.js';
import {
  ensureUpgradeProfile,
  insertUpgradeTrust,
  lockSigningScope,
  readSelection,
} from './participant-module-upgrade/queries.js';

/** Explicit local provisioning of one additional immutable key/grant. Existing
 * transport, keys, selections and historical receipt trust remain untouched. */
async function main() {
  if (process.argv.length !== 4) throw new Error('Provide Participant and privacy-domain UUIDs');
  const participant = z.uuidv7().parse(process.argv[2]),
    privacy = z.uuidv7().parse(process.argv[3]);
  const root = '/data',
    directory = join(root, 'signing-provider/participant-module-upgrade');
  const caller = readModuleCaller(root, participant, privacy);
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
    commitAttempted = false;
  let stage = 'scope';
  try {
    await client.query('begin');
    const credential = await lockSigningScope(client, participant, privacy, caller.credentialId);
    if (
      !credential.publicKey.equals(caller.publicKey) ||
      !credential.fingerprint.equals(caller.fingerprint)
    )
      throw new Error('Installed certificate differs from current module signing credential');
    stage = 'profile';
    await ensureUpgradeProfile(client);
    const selection = await readSelection(client, participant, privacy);
    stage = 'material';
    let config: ModuleUpgradeSigning;
    if (existsSync(directory)) config = readUpgradeKey(directory);
    else {
      if (selection) throw new Error('Upgrade receipt profile already has a different owner');
      // Only this invocation's newly created directory may be cleaned up.
      config = prepareUpgradeKey(directory, caller);
      owned = true;
    }
    if (
      config.participantId !== participant ||
      config.privacyDomainId !== privacy ||
      config.credentialId !== caller.credentialId ||
      config.workloadId !== caller.workloadId ||
      config.descriptor.validFromNs !==
        (BigInt(new Date(caller.certificate.validFrom).getTime()) * 1_000_000n).toString() ||
      config.descriptor.validUntilNs !==
        (BigInt(new Date(caller.certificate.validTo).getTime()) * 1_000_000n).toString()
    )
      throw new Error('Module upgrade key scope differs from installed transport');
    const d = config.descriptor,
      p = moduleUpgradeProfile();
    const publicKey = Buffer.from(d.publicKeySpkiHex, 'hex');
    const reference = 'OpenPC local exact module upgrade receipt signing admission';
    const admission = createHash('sha256')
      .update(reference)
      .update(participant)
      .update(privacy)
      .update(publicKey)
      .update(p.profileDigest)
      .digest();
    const trust: BusinessSigningTrust = {
      participantId: participant,
      privacyDomainId: privacy,
      environmentId: 'local',
      signerId: d.fingerprint,
      publicKeySpkiDer: publicKey,
      workloadCredentialId: caller.credentialId,
      workloadCredentialEpoch: BigInt(credential.epoch),
      keyEpoch: 1n,
      validFromNs: BigInt(d.validFromNs),
      validUntilNs: BigInt(d.validUntilNs),
      admissionKind: 'BOOTSTRAP',
      admissionReference: reference,
      admissionDigest: admission,
      secretClass: d.secretClass,
      secretReference: d.reference,
      secretVersion: d.version,
      grants: [
        {
          profileId: p.profileId,
          profileVersion: p.profileVersion,
          profileDigest: Buffer.from(p.profileDigest.slice(7), 'hex'),
          actionIntentId: p.actionIntentId,
          catalogOperationId: p.catalogOperationId,
        },
      ],
    };
    stage = 'trust';
    if (owned) {
      await insertUpgradeTrust(client, trust);
      publishUpgradeKey(directory, config);
    } else {
      if (selection?.signer !== d.fingerprint || selection.state !== 'ACTIVE')
        throw new Error('Existing module upgrade selection differs or is inactive');
      const retained = await readRetainedBusinessSigningTrust(
        client,
        { participantId: participant, privacyDomainId: privacy },
        d.fingerprint,
      );
      if (!businessSigningTrustDigest(retained).equals(businessSigningTrustDigest(trust)))
        throw new Error('Existing module upgrade immutable trust differs');
    }
    stage = 'commit';
    commitAttempted = true;
    await client.query('commit');
    process.stdout.write(
      owned
        ? 'Exact module upgrade signer provisioned; restart signing-provider to load it.\n'
        : 'Exact module upgrade signer already provisioned and verified.\n',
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
        ? `Module upgrade signer commit uncertain (${code}); retain material and inspect exact owner state.`
        : `Module upgrade signer setup rejected at ${stage} (${code}); existing signing material preserved.`,
    );
  } finally {
    client.release();
    await pool.end();
  }
}
await main();
