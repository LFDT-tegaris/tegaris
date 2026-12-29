import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as signBytes,
  verify as verifySignature,
} from 'node:crypto';
import { chmodSync, existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
export const privateParent = resolve(repositoryRoot, '../Agents/tmp');
export const namespace = 'openpc-i04-local-qualification';
export const signerServiceAccount = 'openpc-i04-qualification-signer';
export const harnessServiceAccount = 'openpc-i04-harness-executor';
export const requesterServiceAccount = 'openpc-i04-requester';
export const reviewerServiceAccount = 'openpc-i04-independent-reviewer';
export const trustRegistryServiceAccount = 'openpc-i04-trust-registry-authority';
export const audience = 'openpc.i04.local.runtime-qualification';
export const issuer = 'https://kubernetes.default.svc.cluster.local';
export const assertionPurpose = 'openpc:i04:local-runtime-qualification-evidence:v1';
export const envoyDigest =
  'sha256:f6e2f57b1bef8235083a2553b523508cf97d8991c893fd2aae3a94a6b21096a2';
export const envoyImage = `docker.io/envoyproxy/envoy:v1.39.0@${envoyDigest}`;
export const overlayDirectory = join(
  repositoryRoot,
  'deploy/kustomize/overlays/i04-local-qualification',
);
export const assertionPath = join(
  repositoryRoot,
  'config/qualification/i04-local/local-assertion.json',
);
export const publicDirectory = join(repositoryRoot, 'config/qualification/i04-local/public');
export function fail(message) {
  throw new Error(message);
}

export function sha256Bytes(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function sha256File(path) {
  return sha256Bytes(readFileSync(path));
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
    .join(',')}}`;
}

export function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: repositoryRoot,
    encoding: options.encoding === undefined ? 'utf8' : options.encoding,
    env: options.replaceEnv ? options.env : { ...process.env, ...options.env },
    input: options.input,
    maxBuffer: options.maxBuffer ?? 16 * 1024 * 1024,
    timeout: options.timeout ?? 120_000,
  });
  if (result.error) fail(`${command} failed to start: ${result.error.message}`);
  if (!options.allowFailure && result.status !== 0) {
    const detail = options.sensitive
      ? 'sensitive command output withheld'
      : String(result.stderr || result.stdout).trim();
    fail(`${command} failed with ${result.status}: ${detail}`);
  }
  return {
    status: result.status,
    stdout: options.encoding === null ? result.stdout : String(result.stdout ?? '').trim(),
    stderr: options.encoding === null ? result.stderr : String(result.stderr ?? '').trim(),
  };
}

export function assertPrivateRoot(input, label = 'OPENPC_I04_PRIVATE_ROOT') {
  if (!input) fail(`${label} is required`);
  const absolute = resolve(input);
  const actualParent = realpathSync(privateParent);
  const actual = realpathSync(absolute);
  if (!actual.startsWith(`${actualParent}${sep}`)) {
    fail(`${label} must be a child of the authorized Agents/tmp root`);
  }
  if (!statSync(actual).isDirectory()) fail(`${label} must be a directory`);
  chmodSync(actual, 0o700);
  return actual;
}

function decodeJwt(token) {
  const parts = token.split('.');
  if (parts.length !== 3) fail('TokenRequest did not return a compact JWT');
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    fail('TokenRequest header or claims were not valid JSON');
  }
  return { header, parts, payload };
}

function publicJwkDigest(jwk) {
  const publicFields = Object.fromEntries(
    Object.entries(jwk).filter(([key]) => !['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'].includes(key)),
  );
  return sha256Bytes(canonicalJson(publicFields));
}

export function verifyJwt(token, jwks, options = {}) {
  const { header, parts, payload } = decodeJwt(token);
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const expectedSubject =
    options.expectedSubject ?? `system:serviceaccount:${namespace}:${signerServiceAccount}`;
  const expectedAudience = options.expectedAudience ?? audience;
  const expectedIssuer = options.expectedIssuer ?? issuer;
  const maxLifetimeSeconds = options.maxLifetimeSeconds ?? 600;
  const maxIssuedAgeSeconds = options.maxIssuedAgeSeconds ?? 120;
  if (header.alg !== 'RS256' || typeof header.kid !== 'string' || header.kid.length === 0) {
    fail('TokenRequest algorithm or key identifier was not exactly trusted');
  }
  const matches = jwks.keys.filter((candidate) => candidate.kid === header.kid);
  if (matches.length !== 1) fail('TokenRequest key identifier did not resolve uniquely');
  const jwk = matches[0];
  if (jwk.kty !== 'RSA' || (jwk.use !== undefined && jwk.use !== 'sig')) {
    fail('TokenRequest JWK was not an RSA signature verification key');
  }
  if (jwk.alg !== undefined && jwk.alg !== 'RS256') {
    fail('TokenRequest JWK algorithm did not match RS256');
  }
  const privateJwkFields = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'];
  if (privateJwkFields.some((field) => Object.hasOwn(jwk, field))) {
    fail('The Kubernetes public JWKS unexpectedly exposed private key material');
  }
  const trustedJwkSha256 = publicJwkDigest(jwk);
  if (
    options.expectedTrustedJwkSha256 !== undefined &&
    trustedJwkSha256 !== options.expectedTrustedJwkSha256
  ) {
    fail('TokenRequest JWK did not match the exact trusted public key digest');
  }
  const key = createPublicKey({ key: jwk, format: 'jwk' });
  const signatureValid = verifySignature(
    'RSA-SHA256',
    Buffer.from(`${parts[0]}.${parts[1]}`),
    key,
    Buffer.from(parts[2], 'base64url'),
  );
  if (!signatureValid) fail('TokenRequest signature was not valid');
  if (payload.iss !== expectedIssuer || payload.sub !== expectedSubject) {
    fail('TokenRequest issuer or subject did not match exactly');
  }
  if (
    !Array.isArray(payload.aud) ||
    payload.aud.length !== 1 ||
    payload.aud[0] !== expectedAudience
  ) {
    fail('TokenRequest audience must be the exact singleton expected audience');
  }
  if (![payload.iat, payload.nbf, payload.exp].every(Number.isInteger)) {
    fail('TokenRequest temporal claims must be integer NumericDate values');
  }
  const lifetimeSeconds = payload.exp - payload.iat;
  if (
    payload.exp <= nowSeconds ||
    payload.nbf > nowSeconds ||
    payload.iat > nowSeconds ||
    payload.nbf > payload.iat ||
    nowSeconds - payload.iat > maxIssuedAgeSeconds ||
    lifetimeSeconds <= 0 ||
    lifetimeSeconds > maxLifetimeSeconds
  ) {
    fail('TokenRequest expiration, not-before, issued-at, freshness, or TTL was invalid');
  }
  return {
    algorithm: header.alg,
    keyId: header.kid,
    issuer: payload.iss,
    subject: payload.sub,
    audience: payload.aud,
    issuedAt: payload.iat,
    notBefore: payload.nbf,
    expiresAt: payload.exp,
    verifiedAt: nowSeconds,
    signatureValid,
    lifetimeSeconds,
    trustedJwkSha256,
    tokenSha256: sha256Bytes(token),
  };
}

function compactJwt(header, payload, privateKey) {
  const encodedHeader = Buffer.from(JSON.stringify(header)).toString('base64url');
  const encodedPayload = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = signBytes('RSA-SHA256', Buffer.from(signingInput), privateKey);
  return `${signingInput}.${signature.toString('base64url')}`;
}

function isAccepted(action) {
  try {
    action();
    return true;
  } catch {
    return false;
  }
}

export function buildJwtAdversarialCases(token, kubernetesJwks, verified) {
  const { payload } = decodeJwt(token);
  const nowSeconds = verified.verifiedAt;
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  const kid = `i04-negative-${sha256Bytes(canonicalJson(jwk)).slice(0, 16)}`;
  const trustedJwks = { keys: [{ ...jwk, alg: 'RS256', kid, use: 'sig' }] };
  const baseHeader = { alg: 'RS256', kid, typ: 'JWT' };
  const expected = {
    expectedAudience: audience,
    expectedIssuer: issuer,
    expectedSubject: verified.subject,
    maxIssuedAgeSeconds: 120,
    maxLifetimeSeconds: 600,
    nowSeconds,
  };
  const signedCase = (claims, header = baseHeader) => compactJwt(header, claims, privateKey);
  const actualParts = token.split('.');
  const alteredSignatureBytes = Buffer.from(actualParts[2], 'base64url');
  alteredSignatureBytes[0] ^= 1;
  const alteredSignatureToken = `${actualParts[0]}.${actualParts[1]}.${alteredSignatureBytes.toString(
    'base64url',
  )}`;
  const tokens = {
    expired: signedCase({
      ...payload,
      exp: nowSeconds - 1,
      iat: nowSeconds - 60,
      nbf: nowSeconds - 60,
    }),
    futureIssued: signedCase({
      ...payload,
      exp: nowSeconds + 330,
      iat: nowSeconds + 30,
      nbf: nowSeconds,
    }),
    futureNotBefore: signedCase({
      ...payload,
      exp: nowSeconds + 330,
      iat: nowSeconds,
      nbf: nowSeconds + 30,
    }),
    staleIssued: signedCase({
      ...payload,
      exp: nowSeconds + 100,
      iat: nowSeconds - 121,
      nbf: nowSeconds - 121,
    }),
    excessiveLifetime: signedCase({
      ...payload,
      exp: nowSeconds + 601,
      iat: nowSeconds,
      nbf: nowSeconds,
    }),
    extraAudience: signedCase({ ...payload, aud: [audience, 'openpc.i04.local.extra'] }),
    wrongOnlyAudience: signedCase({ ...payload, aud: ['openpc.i04.local.forbidden'] }),
    alteredSignature: alteredSignatureToken,
    unknownKid: signedCase(payload, { ...baseHeader, kid: `${kid}-unknown` }),
  };
  const results = Object.fromEntries(
    Object.entries(tokens).map(([name, candidate]) => [
      `${name}Accepted`,
      isAccepted(() =>
        verifyJwt(candidate, name === 'alteredSignature' ? kubernetesJwks : trustedJwks, expected),
      ),
    ]),
  );
  if (Object.values(results).some(Boolean)) fail('One or more JWT negative controls were accepted');
  return {
    results,
    tokens,
  };
}

export function executeJwtNegativeControls(token, kubernetesJwks, verified) {
  const { results } = buildJwtAdversarialCases(token, kubernetesJwks, verified);
  return {
    ...results,
    source: 'LIVE_TOKEN_CLAIMS_AND_IN_MEMORY_EPHEMERAL_RSA_NEGATIVE_KEY',
    persistedTokens: 0,
    persistedPrivateKeys: 0,
  };
}

export function verifyAssertionEnvelope(
  envelope,
  signature,
  signerCertificate,
  expected,
  nowSeconds,
) {
  const publicKey = createPublicKey(signerCertificate);
  const signatureValid = verifySignature(
    'sha256',
    Buffer.from(canonicalJson(envelope)),
    publicKey,
    signature,
  );
  if (!signatureValid) fail('PKCS#11 assertion-envelope signature was not valid');
  if (
    envelope.purpose !== assertionPurpose ||
    envelope.scope !== 'LOCAL_DEVELOPMENT_TECHNICAL_TEST_ONLY'
  ) {
    fail('Assertion-envelope purpose or scope was not exact');
  }
  if (canonicalJson(envelope.bindings) !== canonicalJson(expected)) {
    fail('Assertion-envelope context binding did not match exactly');
  }
  if (
    nowSeconds < expected.tokenRequest.notBefore ||
    nowSeconds >= expected.tokenRequest.expiresAt
  ) {
    fail('Assertion envelope was replayed outside the bound TokenRequest validity interval');
  }
  return true;
}

export function cleanupStatus(deleteStatus, lookupStatus) {
  if (deleteStatus !== 0 || lookupStatus === 0) {
    fail('Namespace cleanup failed closed; success evidence is rejected');
  }
  return 'PASS_NAMESPACE_REMOVED_AND_ABSENCE_VERIFIED';
}

export function detectSensitiveMaterial(text) {
  const keyKinds = [
    'PRIVATE KEY',
    'RSA PRIVATE KEY',
    'EC PRIVATE KEY',
    'DSA PRIVATE KEY',
    'OPENSSH PRIVATE KEY',
    'ENCRYPTED PRIVATE KEY',
  ];
  const privateKeyKinds = keyKinds.filter((kind) =>
    text.includes(['-----BEGIN ', kind, '-----'].join('')),
  );
  const compactJwt = new RegExp(
    [
      'eyJ',
      '[A-Za-z0-9_-]{20,}',
      '\\.',
      'eyJ',
      '[A-Za-z0-9_-]{20,}',
      '\\.',
      '[A-Za-z0-9_-]{20,}',
    ].join(''),
    'g',
  );
  return { bearerToken: compactJwt.test(text), privateKeyKinds };
}

function repositoryCandidates() {
  return run('git', ['ls-files', '-co', '--exclude-standard', '-z'])
    .stdout.split('\0')
    .filter(Boolean)
    .sort();
}

function measureSensitivePaths(paths) {
  let privateKeyMatches = 0;
  let bearerTokenMatches = 0;
  const privateKeyKinds = new Set();
  for (const path of paths) {
    const absolute = join(repositoryRoot, path);
    if (!existsSync(absolute)) continue;
    const text = readFileSync(absolute).toString('utf8');
    const detected = detectSensitiveMaterial(text);
    if (detected.privateKeyKinds.length > 0) privateKeyMatches += 1;
    if (detected.bearerToken) bearerTokenMatches += 1;
    for (const kind of detected.privateKeyKinds) privateKeyKinds.add(kind);
  }
  return {
    bearerTokenMatches,
    privateKeyKinds: [...privateKeyKinds].sort(),
    privateKeyMatches,
  };
}

export function scanRepositorySensitiveMaterial() {
  const candidates = repositoryCandidates();
  return { scannedRepositoryFiles: candidates.length, ...measureSensitivePaths(candidates) };
}
