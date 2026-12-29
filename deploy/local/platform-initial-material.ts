import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { chmodSync, chownSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';

import { providerSubjects, selectedOperators } from './platform-initial-provider.js';

import { evidenceKeyId } from '../../packages/security-kernel/src/business-transition/cose.js';
import { localOperationId } from '../../services/identity-service/src/domain/local-operation-id.js';
import { initialPlatformActionIds } from '../../services/identity-service/src/domain/platform-initial-actions.js';
import {
  platformAdministrationModel,
  platformSuperAdminAuthority,
} from '../../services/identity-service/src/domain/platform-provisioning-scope.js';
import {
  initialPlatformTrustSchema,
  signInitialPlatformTrust,
  verifyInitialPlatformTrust,
} from '../../services/identity-service/src/domain/platform-initial-trust.js';
import {
  initialProvisioningPolicy,
  participantProvisioningPolicyFile,
  platformProvisioningPolicySchema,
  signProvisioningPolicy,
  verifyProvisioningPolicy,
} from '../../services/identity-service/src/domain/platform-provisioning-policy.js';

export const root = '/data';
const directory = join(root, 'local-platform-initial');
const issuer = 'http://openpc-idp.localhost:53006/realms/openpc';
const audience = 'openpc-local-workbench';
const origin = 'http://localhost:8080';
const participantId = '018f0000-0000-7000-8000-000000000101';
const privacyDomainId = '018f0000-0000-7000-8000-000000000201';
export const digest = (value: string | Buffer) => createHash('sha256').update(value).digest();
const privatePath = join(directory, 'installation-private.der');
const publicPath = join(directory, 'installation-public.der');
const ceremonyPath = join(directory, 'ceremony.json');
const projectedPublicPath = join(
  root,
  'credentials/identity-service/platform_initial_trust_public_key',
);
const retainedSchema = z.strictObject({
  trust: initialPlatformTrustSchema,
  signature: z.string().regex(/^[A-Za-z0-9_-]+$/u),
});

function retain(path: string, value: Buffer | string, mode = 0o600) {
  if (!existsSync(path)) writeFileSync(path, value, { flag: 'wx', mode });
  return readFileSync(path);
}

export function prepareKeys() {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  chmodSync(directory, 0o700);
  chownSync(directory, 1000, 1000);
  if (!existsSync(privatePath)) {
    if (existsSync(publicPath)) throw new Error('Incomplete initial Platform key pair');
    const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    retain(privatePath, pair.privateKey.export({ type: 'pkcs8', format: 'der' }));
  }
  const privateKey = readFileSync(privatePath);
  const derivedPublic = createPublicKey(
    createPrivateKey({ key: privateKey, format: 'der', type: 'pkcs8' }),
  ).export({
    type: 'spki',
    format: 'der',
  });
  const publicKey = retain(publicPath, derivedPublic);
  if (!publicKey.equals(derivedPublic)) throw new Error('Initial Platform key pair mismatch');
  for (const path of [privatePath, publicPath]) {
    chmodSync(path, 0o600);
    chownSync(path, 1000, 1000);
  }
  const projected = retain(projectedPublicPath, publicKey, 0o400);
  if (!projected.equals(publicKey)) throw new Error('Initial Platform trust key does not match');
  chmodSync(projectedPublicPath, 0o400);
  chownSync(projectedPublicPath, 100, 101);
  return { privateKey, publicKey };
}

export function readPlatformCeremony(publicKey: Buffer = readFileSync(projectedPublicPath)) {
  const ceremony = retainedSchema.parse(JSON.parse(readFileSync(ceremonyPath, 'utf8')));
  const signature = Buffer.from(ceremony.signature, 'base64url');
  if (!verifyInitialPlatformTrust(ceremony.trust, publicKey, signature))
    throw new Error('Initial Platform ceremony is invalid or expired');
  return ceremony;
}

export async function prepareCeremony(privateKey: Buffer, publicKey: Buffer) {
  const selected = selectedOperators();
  const retained = existsSync(ceremonyPath);
  const subjects = retained && !selected ? undefined : await providerSubjects(root, selected);
  const policyKeys = prepareControlPolicyKeys();
  const policyKeyId = evidenceKeyId(policyKeys.publicKey);
  policyKeys.privateKey.fill(0);
  const grantKeys = preparePlatformGrantKeys(true);
  const grantKeyId = evidenceKeyId(grantKeys.publicKey);
  grantKeys.privateKey.fill(0);
  if (!retained && subjects) {
    const issuedAtMs = Date.now();
    const trust = initialPlatformTrustSchema.parse({
      installationId: localOperationId(),
      participantId,
      privacyDomainId,
      platformContextId: localOperationId(),
      issuer,
      audience,
      origin,
      operators: subjects.map((subject, index) => ({
        principalId: localOperationId(),
        displayName: `Platform operator ${index + 1}`,
        subject,
      })),
      actionIntentIds: [...initialPlatformActionIds],
      issuedAtMs,
      expiresAtMs: issuedAtMs + 7 * 24 * 60 * 60 * 1000,
      signerKeyId: evidenceKeyId(publicKey),
      controlPolicySignerKeyId: policyKeyId,
      authorityClass: platformSuperAdminAuthority,
      platformAuthorityModel: platformAdministrationModel,
      platformGrantSignerKeyId: grantKeyId,
      resourceScope: 'urn:openpc:platform:participant-provisioning',
    });
    const signed = signInitialPlatformTrust(trust, privateKey, publicKey);
    retain(ceremonyPath, JSON.stringify({ trust, signature: signed.cose.toString('base64url') }));
    chmodSync(ceremonyPath, 0o600);
    chownSync(ceremonyPath, 1000, 1000);
  }
  const ceremony = readPlatformCeremony(publicKey);
  if (subjects && ceremony.trust.operators.some((actor, index) => actor.subject !== subjects[index]))
    throw new Error('Selected accounts do not match the signed Platform operators');
  if (ceremony.trust.controlPolicySignerKeyId !== policyKeyId)
    throw new Error('Control policy key does not match the signed installation');
  if (ceremony.trust.platformGrantSignerKeyId !== grantKeyId)
    throw new Error('Platform grant key does not match the signed installation');
  for (const service of [
    'identity-service',
    'participant-service',
    'policy-service',
    'control-api',
  ]) {
    const path = join(root, 'credentials', service, 'platform_initial_policy_binding');
    const contents = Buffer.from(JSON.stringify(ceremony));
    if (!retain(path, contents, 0o400).equals(contents))
      throw new Error('Initial policy binding projection does not match');
    chmodSync(path, service === 'policy-service' || service === 'control-api' ? 0o444 : 0o400);
    chownSync(path, 100, 101);
  }
  return { ...ceremony, signature: Buffer.from(ceremony.signature, 'base64url') };
}

/** The foundation policy uses a different signing key from installation trust. */
export function prepareControlPolicyKeys() {
  const privateFile = join(directory, 'control-policy-private.der');
  const publicFile = join(directory, 'control-policy-public.der');
  if (!existsSync(privateFile)) {
    if (existsSync(publicFile)) throw new Error('Incomplete control policy key pair');
    const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    retain(privateFile, pair.privateKey.export({ type: 'pkcs8', format: 'der' }));
  }
  const privateKey = readFileSync(privateFile);
  const derived = createPublicKey(
    createPrivateKey({ key: privateKey, format: 'der', type: 'pkcs8' }),
  ).export({
    type: 'spki',
    format: 'der',
  });
  const publicKey = retain(publicFile, derived);
  if (!publicKey.equals(derived)) {
    privateKey.fill(0);
    throw new Error('Control policy key mismatch');
  }
  for (const path of [privateFile, publicFile]) {
    chmodSync(path, 0o600);
    chownSync(path, 1000, 1000);
  }
  for (const service of [
    'identity-service',
    'participant-service',
    'policy-service',
    'control-api',
  ]) {
    const path = join(root, 'credentials', service, 'platform_control_policy_public_key');
    if (!retain(path, publicKey, 0o400).equals(publicKey))
      throw new Error('Control policy trust projection does not match');
    chmodSync(path, service === 'policy-service' || service === 'control-api' ? 0o444 : 0o400);
    chownSync(path, 100, 101);
  }
  const signerKey = join(root, 'credentials/signing-provider/platform_control_policy_private_key');
  if (!retain(signerKey, privateKey, 0o400).equals(privateKey))
    throw new Error('Control policy signer projection does not match');
  chmodSync(signerKey, 0o400);
  chownSync(signerKey, 65532, 65532);
  return { privateKey, publicKey };
}

/** Separate purpose key and immutable policy, bound to the retained installation. */
export function prepareProvisioningPolicy(
  ceremony: Awaited<ReturnType<typeof prepareCeremony>>,
  allowCreate: boolean,
) {
  const privateFile = join(directory, 'provisioning-private.der');
  const publicFile = join(directory, 'provisioning-public.der');
  const policyFile = join(directory, 'provisioning-policy-v3.json');
  if (!existsSync(privateFile)) {
    if (!allowCreate || existsSync(publicFile) || existsSync(policyFile))
      throw new Error('Incomplete provisioning policy material');
    const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    retain(privateFile, pair.privateKey.export({ type: 'pkcs8', format: 'der' }));
  }
  const privateKey = readFileSync(privateFile);
  try {
    const derived = createPublicKey(
      createPrivateKey({ key: privateKey, format: 'der', type: 'pkcs8' }),
    ).export({
      type: 'spki',
      format: 'der',
    });
    const publicKey = retain(publicFile, derived);
    if (!publicKey.equals(derived)) throw new Error('Provisioning policy key mismatch');
    const expected = initialProvisioningPolicy(ceremony.trust, publicKey);
    if (!existsSync(policyFile)) {
      if (!allowCreate) throw new Error('Active provisioning policy is missing');
      const signature = signProvisioningPolicy(expected, privateKey, publicKey);
      retain(
        policyFile,
        JSON.stringify({
          policy: expected,
          signature: signature.toString('base64url'),
        }),
      );
    }
    const retained = z
      .strictObject({
        policy: platformProvisioningPolicySchema,
        signature: z.string().regex(/^[A-Za-z0-9_-]+$/u),
      })
      .parse(JSON.parse(readFileSync(policyFile, 'utf8')));
    if (
      !isDeepStrictEqual(retained.policy, expected) ||
      !verifyProvisioningPolicy(
        retained.policy,
        publicKey,
        Buffer.from(retained.signature, 'base64url'),
      )
    )
      throw new Error('Provisioning policy does not match the installation');
    for (const path of [privateFile, publicFile, policyFile]) {
      chmodSync(path, 0o600);
      chownSync(path, 1000, 1000);
    }
    for (const service of [
      'identity-service',
      'participant-service',
      'policy-service',
      'control-api',
    ]) {
      const projection = join(root, 'credentials', service);
      const projectedFiles = [
        ['platform_initial_trust_public_key', readFileSync(projectedPublicPath)],
        ['platform_provisioning_public_key', publicKey],
        [participantProvisioningPolicyFile, Buffer.from(JSON.stringify(retained))],
      ] as const;
      for (const [name, contents] of service === 'policy-service' || service === 'control-api'
        ? projectedFiles.slice(0, 1)
        : projectedFiles) {
        const path = join(projection, name);
        if (!retain(path, contents, 0o400).equals(contents))
          throw new Error('Provisioning policy projection does not match');
        // This public key must also be readable by the policy image's separate user.
        chmodSync(path, service === 'policy-service' || service === 'control-api' ? 0o444 : 0o400);
        chownSync(path, 100, 101);
      }
    }
  } finally {
    privateKey.fill(0);
  }
}

/** Initial operator grants use their own key, separate from both installation and provisioning. */
export function preparePlatformGrantKeys(allowCreate: boolean) {
  const privateFile = join(directory, 'operator-grant-private.der');
  const publicFile = join(directory, 'operator-grant-public.der');
  if (!existsSync(privateFile)) {
    if (!allowCreate || existsSync(publicFile))
      throw new Error('Incomplete Platform grant key pair');
    const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    retain(privateFile, pair.privateKey.export({ type: 'pkcs8', format: 'der' }));
  }
  const privateKey = readFileSync(privateFile);
  try {
    const derived = createPublicKey(
      createPrivateKey({ key: privateKey, format: 'der', type: 'pkcs8' }),
    ).export({
      type: 'spki',
      format: 'der',
    });
    const publicKey = retain(publicFile, derived);
    if (!publicKey.equals(derived)) throw new Error('Platform grant key mismatch');
    for (const path of [privateFile, publicFile]) {
      chmodSync(path, 0o600);
      chownSync(path, 1000, 1000);
    }
    for (const service of [
      'identity-service',
      'participant-service',
      'policy-service',
      'control-api',
    ]) {
      const path = join(root, 'credentials', service, 'platform_initial_grant_public_key');
      if (!retain(path, publicKey, 0o400).equals(publicKey))
        throw new Error('Platform grant key projection does not match');
      chmodSync(path, service === 'policy-service' || service === 'control-api' ? 0o444 : 0o400);
      chownSync(path, 100, 101);
    }
    return { privateKey, publicKey };
  } catch (error) {
    privateKey.fill(0);
    throw error;
  }
}
