import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  X509Certificate,
} from 'node:crypto';
import { chmodSync, chownSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import { evidenceKeyId } from '../../../packages/security-kernel/src/business-transition/cose.js';
import {
  businessSigningPurpose,
  businessProviderDescriptorSchema,
} from '../../../services/identity-service/src/domain/business-signing-provider.js';
import {
  moduleUpgradeProfile,
  moduleUpgradeSigningSchema,
  type ModuleUpgradeSigning,
} from './profile.js';

const existingScope = z.strictObject({
  participantId: z.uuidv7(),
  privacyDomainId: z.uuidv7(),
  credentialId: z.uuidv7(),
});
const providerScope = existingScope.extend({
  workloadId: z.uuidv7(),
  descriptor: businessProviderDescriptorSchema,
});
export function readModuleCaller(root: string, participant: string, privacy: string) {
  const api = existingScope.parse(
    JSON.parse(readFileSync(join(root, 'config/participant-module-signing.json'), 'utf8')),
  );
  const provider = providerScope.parse(
    JSON.parse(readFileSync(join(root, 'signing-provider/participant-module/config.json'), 'utf8')),
  );
  if (
    api.participantId !== participant ||
    api.privacyDomainId !== privacy ||
    provider.participantId !== participant ||
    provider.privacyDomainId !== privacy ||
    api.credentialId !== provider.credentialId ||
    provider.descriptor.participantId !== participant ||
    provider.descriptor.privacyDomainId !== privacy ||
    provider.descriptor.workloadCredentialId !== api.credentialId
  )
    throw new Error('Installed module signer transport scope differs');
  const certificate = new X509Certificate(
    readFileSync(join(root, 'signing-provider/participant-module/client-cert.pem')),
  );
  const projectedCertificate = new X509Certificate(
    readFileSync(join(root, 'credentials/control-api/participant_module_client_cert')),
  );
  if (
    !certificate.raw.equals(projectedCertificate.raw) ||
    certificate.subjectAltName !==
      `URI:urn:openpc:participant:${participant}:workload:${provider.workloadId}`
  )
    throw new Error('Installed module signer transport certificate differs');
  return {
    ...api,
    workloadId: provider.workloadId,
    certificate,
    publicKey: certificate.publicKey.export({ type: 'spki', format: 'der' }),
    fingerprint: createHash('sha256').update(certificate.raw).digest(),
  };
}
export function prepareUpgradeKey(directory: string, caller: ReturnType<typeof readModuleCaller>) {
  mkdirSync(directory, { recursive: false, mode: 0o700 });
  try {
    const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const publicKey = pair.publicKey.export({ type: 'spki', format: 'der' });
    const privateKey = pair.privateKey.export({ type: 'pkcs8', format: 'der' });
    const config = moduleUpgradeSigningSchema.parse({
      participantId: caller.participantId,
      privacyDomainId: caller.privacyDomainId,
      credentialId: caller.credentialId,
      workloadId: caller.workloadId,
      profileDigest: moduleUpgradeProfile().profileDigest,
      descriptor: {
        participantId: caller.participantId,
        privacyDomainId: caller.privacyDomainId,
        workloadCredentialId: caller.credentialId,
        environmentId: 'local',
        secretClass: 'SECRET-SIGNING-KEY',
        purpose: businessSigningPurpose,
        reference: `secret://local/participant-module-upgrade-${caller.participantId}#1`,
        version: '1',
        algorithm: 'ES256',
        publicKeySpkiHex: publicKey.toString('hex'),
        fingerprint: evidenceKeyId(publicKey),
        validFromNs: (
          BigInt(new Date(caller.certificate.validFrom).getTime()) * 1_000_000n
        ).toString(),
        validUntilNs: (
          BigInt(new Date(caller.certificate.validTo).getTime()) * 1_000_000n
        ).toString(),
        state: 'ACTIVE',
        revokedAtNs: null,
        retiredAtNs: null,
      },
    });
    try {
      writeFileSync(join(directory, 'signing-key.der'), privateKey, { mode: 0o400, flag: 'wx' });
    } finally {
      privateKey.fill(0);
    }
    return config;
  } catch (error) {
    rmSync(directory, { recursive: true, force: true });
    throw error;
  }
}
export function readUpgradeKey(directory: string): ModuleUpgradeSigning {
  const config = moduleUpgradeSigningSchema.parse(
    JSON.parse(readFileSync(join(directory, 'config.json'), 'utf8')),
  );
  const key = readFileSync(join(directory, 'signing-key.der'));
  try {
    const publicKey = createPublicKey(
      createPrivateKey({ key, type: 'pkcs8', format: 'der' }),
    ).export({ type: 'spki', format: 'der' });
    if (
      publicKey.toString('hex') !== config.descriptor.publicKeySpkiHex ||
      evidenceKeyId(publicKey) !== config.descriptor.fingerprint
    )
      throw new Error('Installed module upgrade key differs');
  } finally {
    key.fill(0);
  }
  return config;
}
export function publishUpgradeKey(directory: string, config: ModuleUpgradeSigning) {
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
}
