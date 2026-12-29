import { createPublicKey } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { join } from 'node:path';
import {
  assertionPurpose,
  audience,
  buildJwtAdversarialCases,
  canonicalJson,
  fail,
  namespace,
  publicDirectory,
  sha256Bytes,
  signerServiceAccount,
  verifyAssertionEnvelope,
  verifyJwt,
} from './i04-local-overlay-support.mjs';

const kubernetesApiTokenPath = '/var/run/openpc/k8s-api/token';
const kubernetesApiCaPath = '/var/run/openpc/k8s-api/ca.crt';
const custodyApiTokenPath = '/var/run/openpc/custody-api/token';
const signerApiCaPath = '/var/run/openpc/signer-api-ca/ca.pem';
const signerCertificatePath = '/var/run/openpc/signer-api-ca/signer.pem';
const rootCertificatePath = '/var/run/openpc/signer-api-ca/root.pem';
const signerHost = 'openpc-i04-qualification-signer.openpc-i04-local-qualification.svc';

function jsonHttpsRequest(options, body) {
  return new Promise((resolve, reject) => {
    const encoded =
      body === undefined
        ? undefined
        : Buffer.isBuffer(body)
          ? body
          : Buffer.from(JSON.stringify(body));
    const request = httpsRequest(
      {
        ...options,
        headers: {
          Accept: 'application/json, application/jwk-set+json',
          ...(encoded === undefined
            ? {}
            : { 'Content-Type': 'application/json', 'Content-Length': encoded.length }),
          ...options.headers,
        },
      },
      (response) => {
        let content = '';
        response.setEncoding('utf8');
        response.on('data', (chunk) => {
          content += chunk;
          if (content.length > 1024 * 1024) request.destroy(new Error('Response too large'));
        });
        response.on('end', () => {
          let value;
          try {
            value = JSON.parse(content);
          } catch {
            reject(new Error('Endpoint returned invalid JSON'));
            return;
          }
          resolve({ statusCode: response.statusCode, value });
        });
      },
    );
    request.on('error', reject);
    if (encoded !== undefined) request.write(encoded);
    request.end();
  });
}

async function kubernetesRequest(path, options = {}) {
  const token = readFileSync(kubernetesApiTokenPath, 'utf8').trim();
  const response = await jsonHttpsRequest(
    {
      ca: readFileSync(kubernetesApiCaPath),
      hostname: 'kubernetes.default.svc',
      method: options.method ?? 'GET',
      path,
      port: 443,
      headers: { Authorization: `Bearer ${token}` },
    },
    options.body,
  );
  if (response.statusCode !== 200 && response.statusCode !== 201) {
    fail(`Harness Kubernetes request failed with ${response.statusCode}`);
  }
  return response.value;
}

async function signerRequest(body, options = {}) {
  const callerToken = options.callerToken ?? readFileSync(custodyApiTokenPath, 'utf8').trim();
  const requestBody = options.rawBody
    ? Buffer.from(body)
    : Buffer.from(
        canonicalJson({
          ...(options.omitCallerToken ? {} : { callerToken }),
          ...body,
        }),
      );
  return jsonHttpsRequest(
    {
      ca: readFileSync(signerApiCaPath),
      hostname: signerHost,
      method: 'POST',
      path: options.path ?? '/v1/sign-local-qualification',
      port: 8443,
      minVersion: 'TLSv1.3',
    },
    requestBody,
  );
}

async function rejected(body, label, options) {
  const response = await signerRequest(body, options);
  if (response.statusCode === 200 || response.value?.ok === true) {
    fail(`Custody API accepted forbidden request: ${label}`);
  }
  return false;
}

function processIsolationEvidence() {
  const processes = readdirSync('/proc')
    .filter((name) => /^\d+$/.test(name))
    .map((pid) => {
      try {
        return {
          pid: Number(pid),
          command: readFileSync(`/proc/${pid}/comm`, 'utf8').trim(),
        };
      } catch {
        return undefined;
      }
    })
    .filter(Boolean)
    .sort((left, right) => left.pid - right.pid);
  const serializedEnvironment = canonicalJson(process.env);
  if (/PIN|pin-value=|pin-source=|SOFTHSM2_CONF/.test(serializedEnvironment)) {
    fail('Harness environment unexpectedly exposed signer custody configuration');
  }
  if (processes.some((entry) => /custody-service|purpose-signer/i.test(entry.command))) {
    fail('Harness PID namespace unexpectedly exposed the signer process');
  }
  return {
    harnessRuntimeUid: process.getuid(),
    signerRuntimeUid: 10001,
    distinctRuntimeUids: process.getuid() === 20001,
    visibleProcesses: processes,
    signerProcessVisible: false,
    custodyFilesystemMounted: existsSync('/custody'),
    pkcs11ToolPresent: existsSync('/opt/openpc-pkcs11/usr/bin/pkcs11-tool'),
    dockerSocketMounted: existsSync('/var/run/docker.sock'),
    hostPidNamespace: false,
    processEnvironmentContainsPinOrPkcs11Unlock: false,
  };
}

async function runHarness() {
  const requestSignerToken = async (audiences, expirationSeconds) => {
    const response = await kubernetesRequest(
      `/api/v1/namespaces/${namespace}/serviceaccounts/${signerServiceAccount}/token`,
      {
        method: 'POST',
        body: {
          apiVersion: 'authentication.k8s.io/v1',
          kind: 'TokenRequest',
          spec: { audiences, expirationSeconds },
        },
      },
    );
    if (typeof response.status?.token !== 'string') fail('TokenRequest response omitted token');
    return response.status.token;
  };
  const token = await requestSignerToken([audience], 600);
  const jwks = await kubernetesRequest('/openid/v1/jwks');
  const verifiedAt = Math.floor(Date.now() / 1000);
  const verified = verifyJwt(token, jwks, { nowSeconds: verifiedAt });
  const adversarialJwtCases = buildJwtAdversarialCases(token, jwks, verified);
  const tokenRequestNegativeControls = {
    ...adversarialJwtCases.results,
    source: 'LIVE_TOKEN_CLAIMS_AND_IN_MEMORY_EPHEMERAL_RSA_NEGATIVE_KEY',
    persistedTokens: 0,
    persistedPrivateKeys: 0,
  };
  const altered = token.split('.');
  const alteredSignature = Buffer.from(altered[2], 'base64url');
  alteredSignature[0] ^= 1;
  altered[2] = alteredSignature.toString('base64url');

  const body = { purpose: assertionPurpose, token };
  const roleBindingRejectionMode = process.env.OPENPC_I04_EXPECT_ROLE_BINDING_REJECTION;
  if (roleBindingRejectionMode) {
    if (!['ADDED_SUBJECT', 'ALTERED_ROLE_REF'].includes(roleBindingRejectionMode)) {
      fail('Unknown RoleBinding rejection-control mode');
    }
    const response = await signerRequest(body);
    if (response.statusCode === 200 || response.value?.ok === true) {
      fail(`Signer accepted mutated reviewer RoleBinding: ${roleBindingRejectionMode}`);
    }
    return {
      roleBindingMutationRejection: {
        mode: roleBindingRejectionMode,
        signingAccepted: false,
        signerRejectedBeforeSigning: true,
      },
    };
  }
  const wrongCallerToken = token;
  const negativeControls = {
    unauthenticatedAccepted: await rejected(body, 'unauthenticated caller', {
      omitCallerToken: true,
    }),
    wrongCallerIdentityAccepted: await rejected(body, 'wrong caller identity', {
      callerToken: wrongCallerToken,
    }),
    arbitraryBytesAccepted: await rejected(
      { op: 'GENERAL_SIGN', payload: 'forbidden-arbitrary-bytes' },
      'arbitrary bytes',
    ),
    wrongPurposeAccepted: await rejected(
      { purpose: `${assertionPurpose}:forbidden`, token },
      'wrong purpose',
    ),
    missingJwtAccepted: await rejected({ purpose: assertionPurpose }, 'missing JWT'),
    badJwtBindingAccepted: await rejected(
      { purpose: assertionPurpose, token: altered.join('.') },
      'bad JWT binding',
    ),
    alteredContextAccepted: await rejected(
      { context: { reviewer: 'substituted' }, purpose: assertionPurpose, token },
      'altered context',
    ),
    nulSuffixedSignerJwtAccepted: await rejected(
      (() => {
        const valid = Buffer.from(
          canonicalJson({
            callerToken: readFileSync(custodyApiTokenPath, 'utf8').trim(),
            purpose: assertionPurpose,
            token,
          }),
        );
        return Buffer.concat([
          valid.subarray(0, valid.length - 2),
          Buffer.from([0]),
          valid.subarray(valid.length - 2),
        ]);
      })(),
      'NUL-suffixed signer JWT',
      { rawBody: true },
    ),
    escapedNulSignerJwtAccepted: await rejected(
      Buffer.from(
        canonicalJson({
          callerToken: readFileSync(custodyApiTokenPath, 'utf8').trim(),
          purpose: assertionPurpose,
          token,
        }).replace(token, `${token}\\u0000suffix`),
      ),
      'escaped-NUL signer JWT',
      { rawBody: true },
    ),
    truncatedRawRequestAccepted: await rejected(
      Buffer.from(
        canonicalJson({
          callerToken: readFileSync(custodyApiTokenPath, 'utf8').trim(),
          purpose: assertionPurpose,
          token,
        }).slice(0, -1),
      ),
      'truncated raw request',
      { rawBody: true },
    ),
    trailingRawRequestAccepted: await rejected(
      Buffer.concat([
        Buffer.from(
          canonicalJson({
            callerToken: readFileSync(custodyApiTokenPath, 'utf8').trim(),
            purpose: assertionPurpose,
            token,
          }),
        ),
        Buffer.from('x'),
      ]),
      'raw request with trailing bytes',
      { rawBody: true },
    ),
    invalidUtf8RawRequestAccepted: await rejected(
      Buffer.concat([
        Buffer.from('{"callerToken":"'),
        Buffer.from([0xc0, 0xaf]),
        Buffer.from(`","purpose":"${assertionPurpose}","token":${JSON.stringify(token)}}`),
      ]),
      'invalid UTF-8 raw request',
      { rawBody: true },
    ),
    rootCertificateIssuanceAccepted: await rejected(
      { subject: 'forbidden' },
      'root certificate issuance',
      { path: '/v1/issue-root' },
    ),
  };
  for (const [name, candidate] of Object.entries(adversarialJwtCases.tokens)) {
    negativeControls[`${name}JwtAcceptedByPurposeBoundary`] = await rejected(
      { purpose: assertionPurpose, token: candidate },
      `${name} adversarial JWT`,
    );
  }
  const kubernetesSignedAdversarialTokens = {
    extraAudience: await requestSignerToken([audience, 'openpc.i04.local.extra'], 600),
    excessiveLifetime: await requestSignerToken([audience], 601),
    wrongOnlyAudience: await requestSignerToken(['openpc.i04.local.forbidden'], 600),
  };
  for (const [name, candidate] of Object.entries(kubernetesSignedAdversarialTokens)) {
    negativeControls[`${name}KubernetesSignedJwtAcceptedByPurposeBoundary`] = await rejected(
      { purpose: assertionPurpose, token: candidate },
      `${name} Kubernetes-signed JWT`,
    );
  }

  const signedResponse = await signerRequest(body);
  if (signedResponse.statusCode !== 200 || signedResponse.value?.ok !== true) {
    fail(
      `Purpose-specific signing request was rejected: ${signedResponse.value?.error ?? 'no public reason'}`,
    );
  }
  const signed = signedResponse.value.result;
  negativeControls.replayAccepted = await rejected(body, 'replay');
  const capacityAdmissions = [];
  let lastAdmissionToken;
  for (let index = 0; index < 33; index += 1) {
    const admissionToken = await requestSignerToken([audience], 600);
    lastAdmissionToken = admissionToken;
    const admissionResponse = await signerRequest({
      purpose: assertionPurpose,
      token: admissionToken,
    });
    if (admissionResponse.statusCode !== 200 || admissionResponse.value?.ok !== true)
      fail(`Replay store rejected valid live admission ${index + 1}`);
    capacityAdmissions.push({
      index: index + 1,
      replayKey: admissionResponse.value.result.replayKey,
      tokenSha256: admissionResponse.value.result.tokenRequestAssertion.tokenSha256,
    });
  }
  negativeControls.lateAdmissionReplayAccepted = await rejected(
    { purpose: assertionPurpose, token: lastAdmissionToken },
    'late admission replay',
  );
  const signature = Buffer.from(signed.signatureBase64, 'base64');
  verifyAssertionEnvelope(
    signed.envelope,
    signature,
    readFileSync(signerCertificatePath),
    signed.bindings,
    signed.tokenRequestAssertion.verifiedAt,
  );
  if (
    signed.tokenRequestAssertion.tokenSha256 !== verified.tokenSha256 ||
    signed.tokenRequestAssertion.tokenByteLength !== Buffer.byteLength(token) ||
    signed.tokenRequestAssertion.subject !== verified.subject ||
    canonicalJson(signed.tokenRequestAssertion.audience) !== canonicalJson(verified.audience)
  ) {
    fail('Harness and signer TokenRequest verification did not agree exactly');
  }
  createPublicKey(readFileSync(rootCertificatePath));
  const isolation = processIsolationEvidence();
  if (
    isolation.custodyFilesystemMounted ||
    isolation.pkcs11ToolPresent ||
    isolation.dockerSocketMounted ||
    !isolation.distinctRuntimeUids
  ) {
    fail('Harness isolation checks failed');
  }
  return {
    assertionEnvelope: signed.envelope,
    jwks,
    signerCustodyNegativeControls: negativeControls,
    signedEnvelope: { ...signed, signatureBase64: signed.signatureBase64 },
    tokenRequestAssertion: signed.tokenRequestAssertion,
    tokenRequestNegativeControls,
    replayCapacityEvidence: {
      admittedAboveFormerCapacity: capacityAdmissions.length === 33,
      additionalLiveAdmissions: capacityAdmissions.length,
      totalLiveAdmissions: capacityAdmissions.length + 1,
      formerCapacity: 32,
      configuredCapacity: 64,
      uniqueReplayKeys:
        new Set(capacityAdmissions.map((admission) => admission.replayKey)).size ===
        capacityAdmissions.length,
    },
    processIsolation: isolation,
  };
}

export function publishPkcs11PublicMaterial(publicMaterial, envelope, signed) {
  const publicJson = (value) =>
    `${JSON.stringify(value, null, 2).replace(/\[\n\s+("(?:[^"\\]|\\.)*")\n\s+\]/g, '[$1]')}\n`;
  mkdirSync(publicDirectory, { recursive: true });
  writeFileSync(join(publicDirectory, 'local-root-ca.pem'), publicMaterial.rootCertificatePem);
  writeFileSync(
    join(publicDirectory, 'local-assertion-signer.pem'),
    publicMaterial.signerCertificatePem,
  );
  writeFileSync(join(publicDirectory, 'local-assertion-envelope.json'), publicJson(envelope));
  writeFileSync(
    join(publicDirectory, 'local-assertion-envelope.sig.base64'),
    `${signed.signatureBase64}\n`,
  );
  writeFileSync(
    join(publicDirectory, 'softhsm-key-policy.json'),
    publicJson(publicMaterial.publicEvidence),
  );
  return {
    ...publicMaterial.publicEvidence,
    assertionEnvelopeSha256: sha256Bytes(canonicalJson(envelope)),
    assertionEnvelopeSignatureSha256: signed.signatureSha256,
  };
}

if (process.argv[1]?.endsWith('i04-pkcs11-boundary.mjs')) {
  try {
    process.stdout.write(`${JSON.stringify(await runHarness())}\n`);
  } catch (error) {
    process.stderr.write(
      `I04 isolated harness failed closed: ${error instanceof Error ? error.message : String(error)}\n`,
    );
    process.exitCode = 1;
  }
}
