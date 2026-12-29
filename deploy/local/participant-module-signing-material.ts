import { createHash, generateKeyPairSync, randomBytes, X509Certificate } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { evidenceKeyId } from '../../packages/security-kernel/src/business-transition/cose.js';
import { businessSigningPurpose } from '../../services/identity-service/src/domain/business-signing-provider.js';
import { localOperationId } from '../../services/identity-service/src/domain/local-operation-id.js';

/** Prepare provider-owned key and one mTLS client for the explicitly selected Participant. */
export function prepareParticipantModuleSigning(
  root: string,
  participantId: string,
  privacyDomainId: string,
) {
  const directory = join(root, 'signing-provider/participant-module');
  if (existsSync(directory) || existsSync(join(root, 'config/participant-module-signing.json')))
    throw new Error('Participant module signing is already configured; retain and inspect it');
  const days = Number(process.env.OPENPC_LOCAL_MODULE_SIGNING_CERT_DAYS ?? '365');
  if (!Number.isSafeInteger(days) || days < 1 || days > 3650)
    throw new Error('Invalid module signer certificate lifetime');
  mkdirSync(directory, { recursive: false, mode: 0o700 });
  const principalId = localOperationId();
  const credentialId = localOperationId();
  const workloadId = localOperationId();
  const clientKey = join(directory, 'client-key.pem');
  const clientCsr = join(directory, 'client.csr');
  const clientCert = join(directory, 'client-cert.pem');
  const extensions = join(directory, 'client.extensions');
  writeFileSync(
    extensions,
    `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyAgreement\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:urn:openpc:participant:${participantId}:workload:${workloadId}\n`,
    { mode: 0o600 },
  );
  execFileSync(
    'openssl',
    [
      'req',
      '-new',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-256',
      '-nodes',
      '-keyout',
      clientKey,
      '-out',
      clientCsr,
      '-subj',
      '/CN=OpenPC Participant module receipt client',
    ],
    { stdio: 'ignore' },
  );
  execFileSync(
    'openssl',
    [
      'x509',
      '-req',
      '-in',
      clientCsr,
      '-CA',
      join(root, 'secrets/ca.pem'),
      '-CAkey',
      join(root, 'secrets/ca.key'),
      '-set_serial',
      `0x${randomBytes(16).toString('hex')}`,
      '-days',
      String(days),
      '-extfile',
      extensions,
      '-out',
      clientCert,
    ],
    { stdio: 'ignore' },
  );
  const certificate = new X509Certificate(readFileSync(clientCert));
  const transportSpki = certificate.publicKey.export({ type: 'spki', format: 'der' });
  const signing = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const privateKey = signing.privateKey.export({ type: 'pkcs8', format: 'der' });
  const publicKey = signing.publicKey.export({ type: 'spki', format: 'der' });
  writeFileSync(join(directory, 'signing-key.der'), privateKey, { mode: 0o400, flag: 'wx' });
  privateKey.fill(0);
  const descriptor = {
    participantId,
    privacyDomainId,
    workloadCredentialId: credentialId,
    environmentId: 'local',
    secretClass: 'SECRET-SIGNING-KEY' as const,
    purpose: businessSigningPurpose,
    reference: `secret://local/participant-module-${participantId}#1`,
    version: '1',
    algorithm: 'ES256' as const,
    publicKeySpkiHex: publicKey.toString('hex'),
    fingerprint: evidenceKeyId(publicKey),
    validFromNs: (BigInt(new Date(certificate.validFrom).getTime()) * 1_000_000n).toString(),
    validUntilNs: (BigInt(new Date(certificate.validTo).getTime()) * 1_000_000n).toString(),
    state: 'ACTIVE' as const,
    revokedAtNs: null,
    retiredAtNs: null,
  };
  return {
    directory,
    principalId,
    credentialId,
    workloadId,
    clientKey,
    clientCert,
    certificate,
    publicKey,
    transportSpki,
    descriptor,
    credentialPublicDigest: createHash('sha256').update(transportSpki).digest(),
    credentialFingerprint: createHash('sha256').update(certificate.raw).digest(),
  };
}

export function publishParticipantModuleSigning(
  root: string,
  material: ReturnType<typeof prepareParticipantModuleSigning>,
) {
  const { directory, descriptor, credentialId, workloadId } = material;
  writeFileSync(
    join(directory, 'config.json'),
    JSON.stringify({
      participantId: descriptor.participantId,
      privacyDomainId: descriptor.privacyDomainId,
      credentialId,
      workloadId,
      descriptor,
    }),
    { mode: 0o400, flag: 'wx' },
  );
  for (const name of ['config.json', 'client-cert.pem', 'signing-key.der']) {
    chownSync(join(directory, name), 65532, 65532);
    chmodSync(join(directory, name), 0o400);
  }
  chownSync(directory, 65532, 65532);
  chmodSync(directory, 0o700);
  const destination = join(root, 'credentials/control-api');
  for (const [name, source] of [
    ['participant_module_client_cert', material.clientCert],
    ['participant_module_client_key', material.clientKey],
  ] as const) {
    const path = join(destination, name);
    writeFileSync(path, readFileSync(source), { mode: 0o400, flag: 'wx' });
    chownSync(path, 999, 65532);
  }
  for (const name of ['client-key.pem', 'client.csr', 'client.extensions'])
    unlinkSync(join(directory, name));
  writeFileSync(
    join(root, 'config/participant-module-signing.json'),
    JSON.stringify({
      participantId: descriptor.participantId,
      privacyDomainId: descriptor.privacyDomainId,
      credentialId,
    }),
    { mode: 0o444, flag: 'wx' },
  );
}
