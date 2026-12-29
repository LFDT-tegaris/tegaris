import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  X509Certificate,
} from 'node:crypto';
import { chmodSync, chownSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { evidenceKeyId } from '../../../packages/security-kernel/src/business-transition/cose.js';
import { businessSigningPurpose } from '../../../services/identity-service/src/domain/business-signing-provider.js';
import {
  platformCeilingProfile,
  platformCeilingScope,
  platformCeilingSigningSchema,
  type PlatformCeilingSigning,
} from './profile.js';

export function readPlatformCaller(root: string) {
  const certificate = new X509Certificate(
    readFileSync(join(root, 'credentials/control-api/business_api_cert')),
  );
  const providerCertificate = new X509Certificate(
    readFileSync(join(root, 'credentials/signing-provider/business_api_cert')),
  );
  const privateKey = readFileSync(join(root, 'credentials/control-api/business_api_key'));
  try {
    if (
      !certificate.raw.equals(providerCertificate.raw) ||
      certificate.subjectAltName !==
        `URI:urn:openpc:participant:${platformCeilingScope.participantId}:workload:${platformCeilingScope.workloadId}` ||
      !certificate.checkPrivateKey(createPrivateKey(privateKey)) ||
      new Date(certificate.validFrom).getTime() > Date.now() ||
      new Date(certificate.validTo).getTime() <= Date.now()
    )
      throw new Error('Retained Platform signer transport differs or has expired');
  } finally {
    privateKey.fill(0);
  }
  return {
    certificate,
    publicKey: certificate.publicKey.export({ type: 'spki', format: 'der' }),
    fingerprint: createHash('sha256').update(certificate.raw).digest(),
  };
}

export function prepareCeilingKey(
  directory: string,
  caller: ReturnType<typeof readPlatformCaller>,
) {
  mkdirSync(directory, { recursive: false, mode: 0o700 });
  try {
    const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const publicKey = pair.publicKey.export({ type: 'spki', format: 'der' });
    const privateKey = pair.privateKey.export({ type: 'pkcs8', format: 'der' });
    try {
      writeFileSync(join(directory, 'signing-key.der'), privateKey, { mode: 0o400, flag: 'wx' });
    } finally {
      privateKey.fill(0);
    }
    return platformCeilingSigningSchema.parse({
      profileDigest: platformCeilingProfile().profileDigest,
      descriptor: {
        participantId: platformCeilingScope.participantId,
        privacyDomainId: platformCeilingScope.privacyDomainId,
        workloadCredentialId: platformCeilingScope.credentialId,
        environmentId: 'local',
        secretClass: 'SECRET-SIGNING-KEY',
        purpose: businessSigningPurpose,
        reference: 'secret://local/platform-runtime-ceiling#1',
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
  } catch (error) {
    rmSync(directory, { recursive: true, force: true });
    throw error;
  }
}

export function readCeilingKey(directory: string): PlatformCeilingSigning {
  const config = platformCeilingSigningSchema.parse(
    JSON.parse(readFileSync(join(directory, 'config.json'), 'utf8')),
  );
  const key = readFileSync(join(directory, 'signing-key.der'));
  try {
    const publicKey = createPublicKey(
      createPrivateKey({ key, type: 'pkcs8', format: 'der' }),
    ).export({
      type: 'spki',
      format: 'der',
    });
    if (
      publicKey.toString('hex') !== config.descriptor.publicKeySpkiHex ||
      evidenceKeyId(publicKey) !== config.descriptor.fingerprint
    )
      throw new Error('Retained Platform ceiling signing key differs');
  } finally {
    key.fill(0);
  }
  return config;
}

export function publishCeilingKey(directory: string, config: PlatformCeilingSigning) {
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
