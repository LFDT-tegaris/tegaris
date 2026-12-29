import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { Pool } from 'pg';
import { z } from 'zod';
import {
  participantEnvelopeContext as context,
  participantEnvelopeSigningProfile as profile,
  participantEnvelopeSigningProfileDigest as profileDigest,
} from '../../packages/security-kernel/src/identity-envelope/participant-generated.js';
import {
  identityEnvelopeSigningTrustDigest,
  type IdentityEnvelopeSigningTrust,
} from '../../packages/security-kernel/src/identity-envelope/signing-trust.js';
import { evidenceKeyId } from '../../packages/security-kernel/src/business-transition/cose.js';
import { readModuleCaller } from './participant-module-upgrade/material.js';
import { participantEnvelopeInstallationSchema } from './participant-envelope-signing/profile.js';
import { publishParticipantEnvelopeTransport } from './participant-envelope-signing/transport.js';
import {
  envelopeSignerScope,
  envelopeSignerSelection,
  insertEnvelopeSigningTrust,
} from './participant-envelope-signing/queries.js';

/** Explicit local installation admission. Reuses current service transport,
 * never creates end-user permissions or rewrites another key's trust. */
async function main() {
  if (process.argv.length !== 4) throw new Error('Provide Participant and privacy-domain UUIDs');
  const participant = z.uuidv7().parse(process.argv[2]),
    privacy = z.uuidv7().parse(process.argv[3]);
  const root = '/data',
    directory = join(root, 'signing-provider/participant-envelope');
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
    commitAttempted = false,
    stage = 'scope';
  try {
    await client.query('begin');
    const scope = await envelopeSignerScope(client, participant, privacy, caller.credentialId);
    if (
      !scope.publicKey.equals(caller.publicKey) ||
      !scope.fingerprint.equals(caller.fingerprint) ||
      Date.parse(caller.certificate.validFrom) > Date.now() ||
      Date.parse(caller.certificate.validTo) <= Date.now()
    )
      throw new Error('Retained Participant envelope transport differs or has expired');
    const selected = await envelopeSignerSelection(client, participant, privacy);
    stage = 'material';
    const retained = existsSync(directory);
    if (!retained && selected) throw new Error('Participant envelope profile already has an owner');
    let publicKey: Buffer;
    if (retained) {
      const privateKey = readFileSync(join(directory, 'signing-key.der'));
      try {
        publicKey = createPublicKey(
          createPrivateKey({ key: privateKey, type: 'pkcs8', format: 'der' }),
        ).export({ type: 'spki', format: 'der' });
      } finally {
        privateKey.fill(0);
      }
    } else {
      mkdirSync(directory, { recursive: false, mode: 0o700 });
      owned = true;
      const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      publicKey = pair.publicKey.export({ type: 'spki', format: 'der' });
      const privateKey = pair.privateKey.export({ type: 'pkcs8', format: 'der' });
      try {
        writeFileSync(join(directory, 'signing-key.der'), privateKey, { mode: 0o400, flag: 'wx' });
      } finally {
        privateKey.fill(0);
      }
    }
    if (publicKey.equals(caller.publicKey))
      throw new Error('Envelope key must be separate from transport');
    const admissionReference = 'OpenPC local exact Participant envelope signing admission';
    const admissionDigest = createHash('sha256')
      .update(admissionReference)
      .update(participant)
      .update(privacy)
      .update(publicKey)
      .update(profileDigest)
      .digest();
    const trust: IdentityEnvelopeSigningTrust = {
      participantId: participant,
      privacyDomainId: privacy,
      environmentId: 'local',
      signerId: evidenceKeyId(publicKey),
      publicKeySpkiDer: publicKey,
      workloadCredentialId: caller.credentialId,
      workloadCredentialEpoch: BigInt(scope.credentialEpoch),
      workloadParticipantEpoch: BigInt(scope.participantEpoch),
      workloadPrincipalEpoch: BigInt(scope.principalEpoch),
      keyEpoch: 1n,
      validFromNs: BigInt(Date.parse(caller.certificate.validFrom)) * 1_000_000n,
      validUntilNs: BigInt(Date.parse(caller.certificate.validTo)) * 1_000_000n,
      admissionKind: 'BOOTSTRAP',
      admissionReference,
      admissionDigest,
      secretClass: 'SECRET-SIGNING-KEY',
      secretReference: `secret://local/participant-envelope-${participant}#1`,
      secretVersion: '1',
      purpose: context.purpose,
      profileId: profile.profileId,
      profileVersion: 1,
      profileDigest,
    };
    const config = participantEnvelopeInstallationSchema.parse({
      participantId: participant,
      privacyDomainId: privacy,
      credentialId: caller.credentialId,
      workloadId: caller.workloadId,
      descriptor: {
        participantId: participant,
        privacyDomainId: privacy,
        environmentId: 'local',
        workloadCredentialId: caller.credentialId,
        workloadCredentialEpoch: scope.credentialEpoch,
        secretClass: trust.secretClass,
        reference: trust.secretReference,
        version: trust.secretVersion,
        purpose: context.purpose,
        purposeCode: context.purposeCode,
        schemaId: context.schemaId,
        schemaVersion: context.schemaVersion,
        schemaDefinitionDigest: context.definitionDigest,
        profileId: profile.profileId,
        profileVersion: 1,
        profileDigest,
        trustContextDigest: identityEnvelopeSigningTrustDigest(trust),
        algorithm: 'ES256',
        publicKeySpkiHex: publicKey.toString('hex'),
        fingerprint: trust.signerId,
        validFromNs: trust.validFromNs.toString(),
        validUntilNs: trust.validUntilNs.toString(),
        state: 'ACTIVE',
      },
    });
    stage = 'trust';
    if (owned) {
      await insertEnvelopeSigningTrust(client, trust);
      writeFileSync(join(directory, 'config.json'), JSON.stringify(config), {
        mode: 0o400,
        flag: 'wx',
      });
      for (const name of ['config.json', 'signing-key.der']) {
        chownSync(join(directory, name), 65532, 65532);
        chmodSync(join(directory, name), 0o400);
      }
      chownSync(directory, 65532, 65532);
      chmodSync(directory, 0o700);
    } else {
      const previous = participantEnvelopeInstallationSchema.parse(
        JSON.parse(readFileSync(join(directory, 'config.json'), 'utf8')),
      );
      if (
        JSON.stringify(previous) !== JSON.stringify(config) ||
        selected?.signer !== trust.signerId ||
        selected.state !== 'ACTIVE' ||
        selected.digest.toString('hex') !== identityEnvelopeSigningTrustDigest(trust).slice(7)
      )
        throw new Error('Retained Participant envelope trust differs');
    }
    stage = 'transport-projection';
    publishParticipantEnvelopeTransport(root, caller);
    stage = 'commit';
    commitAttempted = true;
    await client.query('commit');
    process.stdout.write(
      owned
        ? 'Exact Participant envelope signer provisioned; restart signing-provider to load it.\n'
        : 'Exact Participant envelope signer already provisioned and verified.\n',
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
        ? `Participant envelope signer commit uncertain (${code}); preserve material and inspect owner state.`
        : `Participant envelope signer rejected at ${stage} (${code}); existing material preserved.`,
    );
  } finally {
    client.release();
    await pool.end();
  }
}
await main();
