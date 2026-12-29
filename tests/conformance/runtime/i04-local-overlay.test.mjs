import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import {
  assertionPurpose,
  verifyAssertionEnvelope,
  cleanupStatus,
  detectSensitiveMaterial,
  scanRepositorySensitiveMaterial,
} from './i04-local-overlay-support.mjs';

const repositoryRoot = resolve(fileURLToPath(new URL('../../..', import.meta.url)));
const profilePath = join(repositoryRoot, 'config/qualification/i04-local-overlay.json');
const schemaPath = join(repositoryRoot, 'config/qualification/i04-local-overlay.schema.json');
const overlayDirectory = join(repositoryRoot, 'deploy/kustomize/overlays/i04-local-qualification');
const publicDirectory = join(repositoryRoot, 'config/qualification/i04-local/public');

function run(command, args, allowFailure = false) {
  const result = spawnSync(command, args, {
    cwd: repositoryRoot,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  if (!allowFailure && result.status !== 0) {
    assert.fail(`${command} failed: ${(result.stderr || result.stdout).trim()}`);
  }
  return result;
}

test('typed overlay requires PKCS#11 emulation and preserves every claim ceiling', () => {
  const schema = JSON.parse(readFileSync(schemaPath, 'utf8'));
  const profile = JSON.parse(readFileSync(profilePath, 'utf8'));
  const validate = new Ajv2020({ strict: true }).compile(schema);
  assert.equal(validate(profile), true, JSON.stringify(validate.errors));
  assert.equal(profile.signingBoundary.backend, 'SOFTHSM2_PKCS11_LOCAL_EMULATION');
  assert.equal(profile.signingBoundary.algorithm, 'ECDSA_P256_SHA256');
  assert.equal(profile.signingBoundary.softwareEnforcedNonExtractability, true);
  assert.equal(profile.signingBoundary.harnessCredentialAccess, false);
  assert.equal(profile.signingBoundary.generalSigningInterface, false);
  assert.equal(
    profile.signingBoundary.custodyInterface,
    'DISTINCT_KUBERNETES_PODS_TLS_LENGTH_DELIMITED_RAW_BYTE_PURPOSE_API',
  );
  assert.equal(profile.signingBoundary.signerRuntimeUid, 10001);
  assert.equal(profile.signingBoundary.harnessRuntimeUid, 20001);
  assert.equal(profile.signingBoundary.pinInProcessMetadata, false);
  assert.equal(profile.signingBoundary.signerSideValidationBeforeUnlock, true);
  assert.equal(profile.signingBoundary.callerValidityOrDigestGrantInput, false);
  assert.equal(profile.signingBoundary.callerEnvelopeInput, false);
  assert.equal(profile.signingBoundary.purposeAuthorityOwnsClock, true);
  assert.equal(profile.signingBoundary.expiryIndexedReplayFailClosed, true);
  assert.equal(profile.signingBoundary.replayCapacity, 64);
  assert.equal(profile.signingBoundary.rootCustodyProvisioningOnly, true);
  assert.equal(profile.signingBoundary.hardwareNonExtractability, 'NOT_PROVEN_OPEN');
  assert.equal(profile.signingBoundary.c17QualificationProfileCompatible, false);
  assert.equal(profile.signingBoundary.localAdminOverrideResistance, 'NOT_PROVEN_OPEN');
  assert.equal(profile.trustBoundary.softwareEnforcedPrivateKeyNonExportable, true);
  assert.equal(profile.trustBoundary.organizationalIndependence, 'NOT_PROVEN_OPEN');
  assert.equal(profile.tokenBinding.exactSingletonAudience, true);
  assert.equal(profile.tokenBinding.signedEnvelopeBindsJwtSha256, true);
  assert.equal(profile.tokenBinding.callerTokenInsideCanonicalRequest, true);
  assert.equal(profile.tokenBinding.lengthDelimitedCredentialSpans, true);
  assert.equal(profile.tokenBinding.embeddedNulRejectedBeforeJsonOrJwtConversion, true);
  assert.equal(
    profile.tokenBinding.malformedUtf8AndControlsRejectedBeforeJsonOrJwtConversion,
    true,
  );
  assert.equal(profile.tokenBinding.implicitLengthCredentialRoutinesForbidden, true);
  assert.equal(profile.networkPolicy.enforcement, 'NOT_PROVEN_OPEN');
  assert.equal(profile.networkPolicy.passClaimPermitted, false);
  assert.equal(profile.claimBoundary.providerQualification, 'NOT_PROVEN_OPEN');
  assert.equal(profile.claimBoundary.productionBusinessQualification, 'NOT_PROVEN_OPEN');
  assert.equal(profile.principals.length, 6);
  assert.equal(new Set(profile.principals).size, 6);
});

test('Kustomize output is exact-digest, secret-free, non-root and labels network policy as intent', () => {
  const rendered = run('kubectl', ['kustomize', overlayDirectory]).stdout;
  assert.match(rendered, /kind: Namespace/);
  assert.equal((rendered.match(/^kind: ServiceAccount$/gm) ?? []).length, 6);
  assert.match(rendered, /resources:\n\s*- serviceaccounts\/token/);
  assert.match(rendered, /resourceNames:\n\s*- openpc-i04-qualification-signer/);
  assert.match(
    rendered,
    /envoy:v1\.39\.0@sha256:f6e2f57b1bef8235083a2553b523508cf97d8991c893fd2aae3a94a6b21096a2/,
  );
  assert.match(rendered, /runAsNonRoot: true/);
  assert.match(rendered, /readOnlyRootFilesystem: true/);
  assert.match(rendered, /automountServiceAccountToken: false/);
  assert.match(rendered, /kind: NetworkPolicy/);
  assert.match(rendered, /network-policy: MANIFEST_INTENT_ONLY_ENFORCEMENT_NOT_PROVEN_OPEN/);
  assert.doesNotMatch(rendered, /kind: Secret/);
  assert.doesNotMatch(rendered, /^stringData:/m);
  assert.doesNotMatch(rendered, /latest|:latest/);
});

test('the archived PKCS#11 signature covers the entire envelope and expires at the token boundary', () => {
  const rootCertificate = join(publicDirectory, 'local-root-ca.pem');
  const signerCertificate = join(publicDirectory, 'local-assertion-signer.pem');
  run('openssl', ['verify', '-CAfile', rootCertificate, '-purpose', 'any', signerCertificate]);
  const certificateText = run('openssl', [
    'x509',
    '-in',
    signerCertificate,
    '-text',
    '-noout',
  ]).stdout;
  assert.match(certificateText, /Code Signing/);
  assert.match(certificateText, /spiffe:\/\/openpc\.local\/i04\/qualification-signer/);
  const envelope = JSON.parse(
    readFileSync(join(publicDirectory, 'local-assertion-envelope.json'), 'utf8'),
  );
  const signature = Buffer.from(
    readFileSync(join(publicDirectory, 'local-assertion-envelope.sig.base64'), 'utf8').trim(),
    'base64',
  );
  assert.equal(
    verifyAssertionEnvelope(
      envelope,
      signature,
      readFileSync(signerCertificate),
      envelope.bindings,
      envelope.bindings.tokenRequest.notBefore,
    ),
    true,
  );
  assert.throws(
    () =>
      verifyAssertionEnvelope(
        envelope,
        signature,
        readFileSync(signerCertificate),
        envelope.bindings,
        envelope.bindings.tokenRequest.expiresAt,
      ),
    /replayed outside/,
  );
  const tampered = structuredClone(envelope);
  tampered.bindings.reviewer.subject = `${tampered.bindings.reviewer.subject}-tampered`;
  assert.throws(() =>
    verifyAssertionEnvelope(
      tampered,
      signature,
      readFileSync(signerCertificate),
      envelope.bindings,
      envelope.bindings.tokenRequest.notBefore,
    ),
  );
});

test('cleanup oracle rejects deletion failure and a namespace that remains', () => {
  assert.equal(cleanupStatus(0, 1), 'PASS_NAMESPACE_REMOVED_AND_ABSENCE_VERIFIED');
  assert.throws(() => cleanupStatus(1, 1), /cleanup failed closed/);
  assert.throws(() => cleanupStatus(0, 0), /cleanup failed closed/);
});

test('tracked and candidate files contain no private key or bearer assertion', () => {
  const result = scanRepositorySensitiveMaterial();
  assert.equal(result.privateKeyMatches, 0);
  assert.equal(result.bearerTokenMatches, 0);
  assert.ok(result.scannedRepositoryFiles > 0);
});

test('private-material detector covers common private key forms without false public matches', () => {
  const privateKinds = [
    'PRIVATE KEY',
    'RSA PRIVATE KEY',
    'EC PRIVATE KEY',
    'DSA PRIVATE KEY',
    'OPENSSH PRIVATE KEY',
    'ENCRYPTED PRIVATE KEY',
  ];
  for (const kind of privateKinds) {
    const synthetic = [
      '-----BEGIN ',
      kind,
      '-----',
      '\nSYNTHETIC-NOT-A-KEY',
      '\n-----END ',
      kind,
      '-----',
    ].join('');
    assert.deepEqual(detectSensitiveMaterial(synthetic).privateKeyKinds, [kind]);
  }
  for (const safeKind of ['PUBLIC KEY', 'CERTIFICATE', 'CERTIFICATE REQUEST']) {
    const synthetic = [
      '-----BEGIN ',
      safeKind,
      '-----',
      '\nPUBLIC-ONLY',
      '\n-----END ',
      safeKind,
      '-----',
    ].join('');
    assert.deepEqual(detectSensitiveMaterial(synthetic).privateKeyKinds, []);
  }
});

test('harness has no direct PIN, PKCS11 configuration or openssl signing route', () => {
  const boundarySource = readFileSync(
    join(repositoryRoot, 'tests/conformance/runtime/i04-pkcs11-boundary.mjs'),
    'utf8',
  );
  assert.doesNotMatch(
    boundarySource,
    /boundary\.(?:signerPins|rootPins)|OPENPC_I04_CUSTODY_(?:SO|USER)_PIN|pkcs11:token=|function pkcs11Uri|['"]dgst['"]/i,
  );
  assert.match(boundarySource, /\/v1\/sign-local-qualification/);
});

test('online signer is one purpose-only process with no helper or generic signing route', () => {
  const serviceSource = readFileSync(
    join(repositoryRoot, 'tests/conformance/runtime/i04-pkcs11-custody-service.mjs'),
    'utf8',
  );
  const nativeSource = readFileSync(
    join(repositoryRoot, 'tests/conformance/runtime/i04-pkcs11-purpose-signer.c'),
    'utf8',
  );
  assert.doesNotMatch(
    serviceSource,
    /node:child_process|\bspawn(?:Sync)?\s*\(|\bexec(?:File)?\s*\(/,
  );
  assert.doesNotMatch(nativeSource, /pkcs11:|pin-source|SOFTHSM2_CONF/i);
  assert.doesNotMatch(
    nativeSource,
    /\b(?:execl|execv|execve|system|popen|getenv|setenv|putenv)\s*\(/,
  );
  assert.match(nativeSource, /authorizeAndSignLocalQualification/);
  assert.ok(nativeSource.includes(`static const char PURPOSE[] = "${assertionPurpose}";`));
  assert.doesNotMatch(nativeSource, /generalSign|signArbitrary|OP_SIGN/);
  assert.doesNotMatch(
    nativeSource,
    /jwtSignatureValid|contains_binding|usedReplayKeys|remember_replay|strstr\s*\(/,
  );
  assert.match(
    nativeSource,
    /typedef struct \{\s*const unsigned char \*data;\s*size_t length;\s*\} byte_span;/s,
  );
  assert.match(nativeSource, /parse_qualification_request/);
  assert.match(nativeSource, /verify_jwt\(napi_env env, byte_span token/);
  assert.doesNotMatch(nativeSource, /\b(?:strlen|strchr|strstr)\s*\(/);
  assert.doesNotMatch(serviceSource, /function callerToken\(|request\.headers\.authorization/);
  assert.match(serviceSource, /callerNulPrefixAccepted/);
  assert.match(serviceSource, /signerNulSuffixAccepted/);
  assert.match(serviceSource, /invalidUtf8Accepted/);
  assert.match(serviceSource, /descendantCount:\s*children \? children\.split/);
  assert.match(serviceSource, /ABSENT_ZERO_DESCENDANTS/);
});
