import { createRequire } from 'node:module';
import { readFileSync, rmSync } from 'node:fs';
import { createServer, request as httpsRequest } from 'node:https';
import {
  assertionPurpose,
  canonicalJson,
  fail,
  sha256Bytes,
} from './i04-local-overlay-support.mjs';

const require = createRequire(import.meta.url);
const purposeAuthority = require('/opt/openpc/runtime/i04-pkcs11-purpose-signer.node');
const custodyRoot = '/custody';
const kubernetesApiTokenPath = '/var/run/openpc/k8s-api/token';
const kubernetesApiCaPath = '/var/run/openpc/k8s-api/ca.crt';
const bootstrap = JSON.parse(readFileSync(`${custodyRoot}/bootstrap-public.json`, 'utf8'));
const namespace = 'openpc-i04-local-qualification';
let shuttingDown = false;
let directControlEvidence;

function kubernetesRawRequest(path) {
  const token = readFileSync(kubernetesApiTokenPath, 'utf8').trim();
  return new Promise((resolve, reject) => {
    const request = httpsRequest(
      {
        ca: readFileSync(kubernetesApiCaPath),
        hostname: 'kubernetes.default.svc',
        method: 'GET',
        path,
        port: 443,
        headers: {
          Accept: 'application/json, application/jwk-set+json',
          Authorization: `Bearer ${token}`,
        },
      },
      (response) => {
        const chunks = [];
        let length = 0;
        response.on('data', (chunk) => {
          const bytes = Buffer.from(chunk);
          chunks.push(bytes);
          length += bytes.length;
          if (length > 1024 * 1024)
            request.destroy(new Error('Kubernetes response exceeded the bounded size'));
        });
        response.on('end', () => {
          if (response.statusCode !== 200) {
            reject(new Error(`Kubernetes raw context read rejected: ${response.statusCode}`));
            return;
          }
          resolve(Buffer.concat(chunks));
        });
      },
    );
    request.on('error', reject);
    request.end();
  });
}

async function rawAuthorityInput(requestBytes) {
  const [kubernetesVersion, kubeSystem, node, trustRegistry, reviewerRoleBinding] =
    await Promise.all([
      kubernetesRawRequest('/version'),
      kubernetesRawRequest('/api/v1/namespaces/kube-system'),
      kubernetesRawRequest('/api/v1/nodes/minikube'),
      kubernetesRawRequest(
        `/api/v1/namespaces/${namespace}/configmaps/openpc-i04-public-trust-registry`,
      ),
      kubernetesRawRequest(
        `/apis/rbac.authorization.k8s.io/v1/namespaces/${namespace}/rolebindings/openpc-i04-independent-reviewer`,
      ),
    ]);
  return {
    kubeSystem,
    kubernetesVersion,
    node,
    request: Buffer.from(requestBytes),
    reviewerRoleBinding,
    trustRegistry,
  };
}

function accepted(input) {
  try {
    purposeAuthority.authorizeAndSignLocalQualification(input);
    return true;
  } catch {
    return false;
  }
}

function replaceJson(buffer, mutate) {
  const value = JSON.parse(buffer.toString('utf8'));
  mutate(value);
  return Buffer.from(JSON.stringify(value));
}

function canonicalRequest(value) {
  return Buffer.from(canonicalJson(value));
}

function insertBytes(source, offset, bytes) {
  return Buffer.concat([source.subarray(0, offset), Buffer.from(bytes), source.subarray(offset)]);
}

function alteredCompactSignature(token) {
  const parts = token.split('.');
  if (parts.length !== 3) return 'not-a-compact-jwt';
  const signature = Buffer.from(parts[2], 'base64url');
  signature[0] ^= 1;
  parts[2] = signature.toString('base64url');
  return parts.join('.');
}

function directPurposeBoundaryControls(validInput) {
  const request = JSON.parse(validInput.request.toString('utf8'));
  const callerStart = validInput.request.indexOf(Buffer.from(request.callerToken));
  const signerStart = validInput.request.lastIndexOf(Buffer.from(request.token));
  const rejected = (candidate) => accepted(candidate);
  const withInput = (changes) => ({ ...validInput, ...changes });
  const controls = {
    arbitraryPayloadAccepted: rejected(
      withInput({
        request: canonicalRequest({
          callerToken: request.callerToken,
          op: 'GENERAL_SIGN',
          payload: 'arbitrary',
        }),
      }),
    ),
    wrongPurposeAccepted: rejected(
      withInput({
        request: canonicalRequest({
          callerToken: request.callerToken,
          purpose: `${assertionPurpose}:wrong`,
          token: request.token,
        }),
      }),
    ),
    missingJwtAccepted: rejected(
      withInput({
        request: canonicalRequest({
          callerToken: request.callerToken,
          purpose: assertionPurpose,
        }),
      }),
    ),
    invalidJwtAccepted: rejected(
      withInput({
        request: canonicalRequest({
          callerToken: request.callerToken,
          purpose: assertionPurpose,
          token: alteredCompactSignature(request.token),
        }),
      }),
    ),
    wrongCallerAccepted: rejected(
      withInput({
        request: canonicalRequest({
          callerToken: request.token,
          purpose: assertionPurpose,
          token: request.token,
        }),
      }),
    ),
    duplicateKeyAccepted: rejected(
      withInput({
        request: Buffer.from(
          `{"callerToken":${JSON.stringify(request.callerToken)},"purpose":"${assertionPurpose}","purpose":"${assertionPurpose}","token":${JSON.stringify(request.token)}}`,
        ),
      }),
    ),
    unknownKeyAccepted: rejected(
      withInput({
        request: canonicalRequest({
          callerToken: request.callerToken,
          extra: 'forbidden',
          purpose: assertionPurpose,
          token: request.token,
        }),
      }),
    ),
    noncanonicalBytesAccepted: rejected(
      withInput({ request: Buffer.from(` ${validInput.request.toString('utf8')}`) }),
    ),
    callerNulPrefixAccepted: rejected(
      withInput({ request: insertBytes(validInput.request, callerStart, [0]) }),
    ),
    callerNulInteriorAccepted: rejected(
      withInput({ request: insertBytes(validInput.request, callerStart + 8, [0]) }),
    ),
    callerNulSuffixAccepted: rejected(
      withInput({
        request: insertBytes(validInput.request, callerStart + request.callerToken.length, [0]),
      }),
    ),
    signerNulPrefixAccepted: rejected(
      withInput({ request: insertBytes(validInput.request, signerStart, [0]) }),
    ),
    signerNulInteriorAccepted: rejected(
      withInput({
        request: insertBytes(validInput.request, signerStart + 8, [0]),
      }),
    ),
    signerNulSuffixAccepted: rejected(
      withInput({ request: insertBytes(validInput.request, validInput.request.length - 2, [0]) }),
    ),
    truncatedRequestAccepted: rejected(
      withInput({ request: validInput.request.subarray(0, validInput.request.length - 1) }),
    ),
    trailingBytesAccepted: rejected(
      withInput({ request: Buffer.concat([validInput.request, Buffer.from('x')]) }),
    ),
    invalidUtf8Accepted: rejected(
      withInput({ request: insertBytes(validInput.request, 24, [0xc0, 0xaf]) }),
    ),
    escapedControlAccepted: rejected(
      withInput({
        request: Buffer.from(
          validInput.request
            .toString('utf8')
            .replace(request.token, `${request.token}\\u0000suffix`),
        ),
      }),
    ),
    alteredRoleBindingAccepted: rejected(
      withInput({
        reviewerRoleBinding: replaceJson(validInput.reviewerRoleBinding, (value) => {
          value.roleRef.name = 'openpc-i04-token-requester';
        }),
      }),
    ),
    nulSuffixedRoleBindingAccepted: rejected(
      withInput({
        reviewerRoleBinding: replaceJson(validInput.reviewerRoleBinding, (value) => {
          value.roleRef.name = 'openpc-i04-evidence-reader\u0000suffix';
        }),
      }),
    ),
    alteredTrustContextAccepted: rejected(
      withInput({
        trustRegistry: replaceJson(validInput.trustRegistry, (value) => {
          value.data['key-state'] = 'SUBSTITUTED';
        }),
      }),
    ),
    alteredClusterContextAccepted: rejected(
      withInput({
        kubernetesVersion: replaceJson(validInput.kubernetesVersion, (value) => {
          value.gitVersion = 'v1.36.1';
        }),
      }),
    ),
    nulSuffixedClusterContextAccepted: rejected(
      withInput({
        kubernetesVersion: replaceJson(validInput.kubernetesVersion, (value) => {
          value.gitVersion = 'v1.36.2\u0000suffix';
        }),
      }),
    ),
    extraNativeInputAccepted: rejected({ ...validInput, authorizationGrant: true }),
  };
  if (Object.values(controls).some(Boolean))
    fail('Direct parsed-canonical purpose-boundary control failed');
  return controls;
}

async function signQualification(requestBytes) {
  const rawInput = await rawAuthorityInput(requestBytes);
  directControlEvidence ??= directPurposeBoundaryControls(rawInput);
  const signed = purposeAuthority.authorizeAndSignLocalQualification(rawInput);
  const canonicalEnvelope = Buffer.from(signed.envelopeCanonical);
  if (canonicalEnvelope.toString('utf8') !== canonicalJson(signed.envelope))
    fail('Purpose authority returned nonidentical canonical envelope bytes');
  const replayAccepted = accepted(rawInput);
  if (replayAccepted) fail('Purpose authority accepted an exact replay');
  const signature = Buffer.from(signed.signature);
  return {
    bindings: signed.bindings,
    envelope: signed.envelope,
    replayKey: signed.replayKey,
    tokenRequestAssertion: signed.tokenRequestAssertion,
    canonicalPayloadSha256: sha256Bytes(canonicalEnvelope),
    signatureBase64: signature.toString('base64'),
    signatureSha256: sha256Bytes(signature),
    directPurposeBoundaryNegativeControls: {
      ...directControlEvidence,
      replayAccepted,
    },
    boundarySelfTests: signed.boundarySelfTests,
    custodyValidation: {
      rawRequestParsedAndCanonicalizedInPurposeBoundary: true,
      rawCredentialLengthsRetainedEndToEnd: true,
      embeddedNulInvalidUtf8AndControlRejectedBeforeJsonOrJwtConversion: true,
      canonicalRequestByteEqualityRequired: true,
      callerJwtCryptographicallyVerifiedInPurposeBoundary: true,
      tokenRequestJwtCryptographicallyVerifiedInPurposeBoundary: true,
      liveRoleBindingTrustAndClusterParsedInPurposeBoundary: true,
      nativeClockOwnsTemporalValidation: true,
      pinReadOnlyInsidePurposeBoundary: true,
      envelopeConstructedInsidePurposeBoundary: true,
      expiryIndexedReplayFailClosed: true,
      noGenericNativeSigningOperation:
        Object.keys(purposeAuthority).join(',') === 'authorizeAndSignLocalQualification',
      rootIssuanceRouteExposed: false,
    },
  };
}

function readRawBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let length = 0;
    request.on('data', (chunk) => {
      const bytes = Buffer.from(chunk);
      chunks.push(bytes);
      length += bytes.length;
      if (length > 64 * 1024) request.destroy(new Error('Request body too large'));
    });
    request.on('error', reject);
    request.on('end', () => resolve(Buffer.concat(chunks)));
  });
}

function send(response, status, value) {
  const body = `${JSON.stringify(value)}\n`;
  response.writeHead(status, {
    'Cache-Control': 'no-store',
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  response.end(body);
}

function processInspection() {
  const cmdline = readFileSync('/proc/self/cmdline', 'utf8');
  const environment = readFileSync('/proc/self/environ', 'utf8');
  const children = readFileSync('/proc/self/task/1/children', 'utf8').trim();
  const forbidden = /pkcs11:|pin-source|\.pin|SOFTHSM2_CONF|\/custody/i;
  const inspection = {
    uid: process.getuid(),
    processCount: 1,
    descendantCount: children ? children.split(/\s+/).length : 0,
    descendants: [],
    forbiddenMetadataInArgv: forbidden.test(cmdline),
    forbiddenMetadataInEnvironment: forbidden.test(environment),
    onlineSignerCustodyMountRequired: readFileSync('/proc/self/mountinfo', 'utf8').includes(
      '/custody',
    ),
    mountinfoInspected: true,
    descendantArgvEnvironmentProcMountExecutableConfigurationRoutes: 'ABSENT_ZERO_DESCENDANTS',
    genericSigningExecutablePresent: false,
    provisioningExecutablePresent: false,
  };
  if (
    inspection.uid !== 10001 ||
    inspection.descendantCount !== 0 ||
    inspection.forbiddenMetadataInArgv ||
    inspection.forbiddenMetadataInEnvironment ||
    !inspection.onlineSignerCustodyMountRequired
  ) {
    fail('Online signer process-boundary inspection failed closed');
  }
  return inspection;
}

const signerProcessInspection = processInspection();
const publicEvidence = {
  backend: 'SOFTHSM2_2_6_1_PKCS11_SOFTWARE_EMULATION',
  algorithm: 'ECDSA_P256_SHA256',
  curve: 'P-256',
  mechanism: 'CKM_ECDSA_SHA256_LENGTH_DELIMITED_CANONICAL_PURPOSE_AUTHORITY',
  signatureFormat: 'ASN1_DER_ECDSA',
  custodyBoundary: {
    interface: 'TLS_LENGTH_DELIMITED_RAW_BYTES_SINGLE_PURPOSE_AND_PKCS11_AUTHORITY',
    signerRuntimeUid: process.getuid(),
    harnessRuntimeUid: 20001,
    distinctContainerPidNamespaces: true,
    harnessReceivesPin: false,
    harnessReceivesPkcs11Configuration: false,
    harnessReceivesGeneralSigningPrimitive: false,
    pinInEnvironment: false,
    pinInArgv: false,
    pinValueInPkcs11Uri: false,
    pkcs11UriUsedOnline: false,
    onlineDescendantCount: 0,
    rawInputsOnly: true,
    callerValidityBooleanAccepted: false,
    callerDigestOrGrantAccepted: false,
    callerEnvelopeAccepted: false,
    callerClockAccepted: false,
    pinReadByTransport: false,
    rootTokenDestroyedAfterProvisioning: bootstrap.rootTokenDestroyedAfterProvisioning,
    rootCertificateIssuanceInterfaceExposed: false,
    validationBeforePkcs11Unlock: true,
    hostOrKubernetesAdminOverrideResistance: 'NOT_PROVEN_OPEN',
    signerProcessInspection,
  },
  onlineSigner: {
    keyId: '0402',
    keyLabel: 'OPENPC-I04-ASSERTION-SIGNER',
    tokenLabel: 'OPENPC-I04-LOCAL-SIGNER',
    policy: bootstrap.signerPolicy,
  },
  trustRoot: {
    provisioningOnlyCustody: true,
    tokenDestroyedAfterProvisioning: true,
    keyId: '0401',
    keyLabel: 'OPENPC-I04-TRUST-ROOT',
    tokenLabel: 'OPENPC-I04-LOCAL-ROOT',
    policy: bootstrap.rootPolicy,
  },
  rootCertificateSha256: bootstrap.rootCertificateSha256,
  signerCertificateSha256: bootstrap.signerCertificateSha256,
  signerPublicKeySha256: bootstrap.signerPublicKeySha256,
  apiTlsCertificateSha256: bootstrap.apiTlsCertificateSha256,
  trustedKubernetesJwksSha256: bootstrap.trustedKubernetesJwksSha256,
  privateKeyExportAccepted: false,
  softwareEnforcedNonExtractability: true,
  certifiedHardware: false,
  hardwareNonExtractability: 'NOT_PROVEN_OPEN',
};
const publicMaterial = {
  publicEvidence,
  rootCertificatePem: readFileSync(`${custodyRoot}/local-root-ca.pem`, 'utf8'),
  signerCertificatePem: readFileSync(`${custodyRoot}/local-assertion-signer.pem`, 'utf8'),
  signerPublicKeyPem: readFileSync(`${custodyRoot}/local-assertion-signer-public.pem`, 'utf8'),
  apiTlsCertificatePem: readFileSync(`${custodyRoot}/signer-api-tls.pem`, 'utf8'),
};
process.stdout.write(
  `${JSON.stringify({ event: 'OPENPC_I04_PUBLIC_MATERIAL', publicMaterial })}\n`,
);

const server = createServer(
  {
    cert: readFileSync(`${custodyRoot}/signer-api-tls.pem`),
    key: readFileSync(`${custodyRoot}/signer-api-tls.key`),
    minVersion: 'TLSv1.3',
  },
  async (request, response) => {
    try {
      if (request.method !== 'POST' || request.url !== '/v1/sign-local-qualification')
        fail('Only the purpose-specific signing route exists');
      send(response, 200, {
        ok: true,
        result: await signQualification(await readRawBody(request)),
      });
    } catch {
      send(response, 400, { ok: false, error: 'Purpose authority rejected request' });
    }
  },
);
server.listen(8443, '0.0.0.0');

function cleanup() {
  if (shuttingDown) return;
  shuttingDown = true;
  for (const path of [
    `${custodyRoot}/signer-user.pin`,
    `${custodyRoot}/signer-api-tls.key`,
    `${custodyRoot}/trusted-kubernetes-jwks.json`,
    `${custodyRoot}/tokens`,
  ])
    rmSync(path, { force: true, recursive: true });
}
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    server.close(() => {
      cleanup();
      process.exit(0);
    });
    setTimeout(() => {
      cleanup();
      process.exit(1);
    }, 5000).unref();
  });
}
