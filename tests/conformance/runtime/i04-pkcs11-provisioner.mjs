import { randomBytes, X509Certificate } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { join } from 'node:path';
import { canonicalJson, fail, run, sha256File } from './i04-local-overlay-support.mjs';

const custodyRoot = '/custody';
const toolRoot = '/opt/openpc-pkcs11';
const modulePath = `${toolRoot}/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so`;
const pkcs11Tool = `${toolRoot}/usr/bin/pkcs11-tool`;
const softhsmUtility = `${toolRoot}/usr/bin/softhsm2-util`;
const expectDriver = '/opt/openpc/runtime/i04-pkcs11-expect.tcl';
const provisioner = '/opt/openpc/runtime/i04-pkcs11-provisioner';
const kubernetesApiTokenPath = '/var/run/openpc/k8s-api/token';
const kubernetesApiCaPath = '/var/run/openpc/k8s-api/ca.crt';
const rootTokenLabel = 'OPENPC-I04-LOCAL-ROOT';
const signerTokenLabel = 'OPENPC-I04-LOCAL-SIGNER';
const operations = {
  rootCertificate: 1,
  signerRequest: 2,
  issueSignerCertificate: 3,
  tlsIdentity: 5,
};
const extractedFiles = {
  'usr/bin/softhsm2-util': '82b5b88f8e4c74b708dbbf05fd5f37cc1cfec8e042e8221be735be34a90ffeab',
  'usr/bin/pkcs11-tool': '8beede49f1dddaa417dd106a8df8463b6457f762ed902c235b07bc1a3214c446',
  'usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so':
    'b4e608e4ff3158212e9446a2ee5b82c22d5faf15d4dcb8609635888837944ba6',
  'usr/lib/x86_64-linux-gnu/engines-3/pkcs11.so':
    '03561935f4ed89c53686aa81d328514677d991d0eb7ed534e264d99253e7f91a',
  'usr/lib/x86_64-linux-gnu/libopensc.so.11.0.0':
    '41d8a53d344818ae9777167dc652b69370246bd7f4c89d62ce71014cd93da459',
};

function privateWrite(path, value) {
  writeFileSync(path, value, { mode: 0o600 });
  chmodSync(path, 0o600);
}

function fetchTrustedKubernetesJwks() {
  const token = readFileSync(kubernetesApiTokenPath, 'utf8').trim();
  return new Promise((resolve, reject) => {
    const request = httpsRequest(
      {
        ca: readFileSync(kubernetesApiCaPath),
        hostname: 'kubernetes.default.svc',
        method: 'GET',
        path: '/openid/v1/jwks',
        port: 443,
        headers: {
          Accept: 'application/jwk-set+json',
          Authorization: `Bearer ${token}`,
        },
      },
      (response) => {
        let content = '';
        response.setEncoding('utf8');
        response.on('data', (chunk) => {
          content += chunk;
          if (content.length > 1024 * 1024)
            request.destroy(new Error('Kubernetes JWKS exceeded the bounded response size'));
        });
        response.on('end', () => {
          if (response.statusCode !== 200) {
            reject(new Error('Kubernetes JWKS acquisition failed closed'));
            return;
          }
          try {
            const jwks = JSON.parse(content);
            if (
              !jwks ||
              typeof jwks !== 'object' ||
              Array.isArray(jwks) ||
              Object.keys(jwks).length !== 1 ||
              !Array.isArray(jwks.keys) ||
              jwks.keys.length === 0 ||
              jwks.keys.some(
                (key) =>
                  !key ||
                  key.kty !== 'RSA' ||
                  typeof key.kid !== 'string' ||
                  key.kid.length === 0 ||
                  ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'].some((field) =>
                    Object.hasOwn(key, field),
                  ),
              )
            ) {
              reject(new Error('Kubernetes JWKS was not an exact public RSA verification set'));
              return;
            }
            resolve(jwks);
          } catch {
            reject(new Error('Kubernetes JWKS was not valid JSON'));
          }
        });
      },
    );
    request.on('error', reject);
    request.end();
  });
}

function sensitive(command, args, options = {}) {
  try {
    return run(command, args, { ...options, sensitive: true });
  } catch {
    fail('Offline PKCS11 provisioning failed closed');
  }
}

function terminal(command, args, responses = [], options = {}) {
  const result = sensitive('/usr/bin/expect', [expectDriver, command, ...args], {
    ...options,
    allowFailure: true,
    env: { LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH, PATH: '/usr/bin:/bin' },
    replaceEnv: true,
    input: `${responses.length}\n${responses.join('\n')}${responses.length ? '\n' : ''}`,
  });
  if (responses.some((response) => `${result.stdout}${result.stderr}`.includes(response))) {
    fail('Offline provisioner emitted a PIN');
  }
  if (result.status !== 0 && !options.allowFailure) {
    const sanitized = `${result.stderr}\n${result.stdout}`
      .replaceAll(/OPENPC_I04_DESCENDANT_INSPECTION[^\n]*\n?/g, '')
      .replaceAll(/\s+/g, ' ')
      .trim()
      .slice(0, 512);
    fail(`Offline provisioner command failed with status ${result.status}: ${sanitized}`);
  }
  return result;
}

function p11(args, responses = [], options = {}) {
  return terminal(pkcs11Tool, ['--module', modulePath, ...args], responses, options);
}

function initializeToken(slot, token, key, id, pins) {
  p11(['--slot-index', `${slot}`, '--init-token', '--label', token], [pins.so, pins.so]);
  p11(
    ['--token-label', token, '--login', '--login-type', 'so', '--init-pin'],
    [pins.so, pins.user, pins.user],
  );
  p11(
    [
      '--token-label',
      token,
      '--login',
      '--keypairgen',
      '--key-type',
      'EC:prime256v1',
      '--id',
      id,
      '--label',
      key,
      '--usage-sign',
      '--private',
      '--sensitive',
      '--allowed-mechanisms',
      'ECDSA',
    ],
    [pins.user],
  );
  const listing = p11(
    [
      '--token-label',
      token,
      '--login',
      '--list-objects',
      '--type',
      'privkey',
      '--id',
      id,
      '--verbose',
    ],
    [pins.user],
  ).stdout;
  const policy = {
    private: /Private Key Object/.test(listing),
    sensitive: /Access:\s+.*\bsensitive\b/.test(listing),
    alwaysSensitive: /Access:\s+.*\balways sensitive\b/.test(listing),
    extractable: !/Access:\s+.*\bnever extractable\b/.test(listing),
    neverExtractable: /Access:\s+.*\bnever extractable\b/.test(listing),
    localGeneration: /Access:\s+.*\blocal\b/.test(listing),
    allowedMechanisms: /Allowed mechanisms:\s+ECDSA/.test(listing) ? ['CKM_ECDSA'] : [],
  };
  if (
    !policy.private ||
    !policy.sensitive ||
    !policy.alwaysSensitive ||
    policy.extractable ||
    !policy.neverExtractable ||
    !policy.localGeneration ||
    policy.allowedMechanisms.length !== 1
  ) {
    fail('SoftHSM private-key policy was not enforced');
  }
  const exportPath = `/tmp/i04-${id}-forbidden-private-export`;
  p11(
    [
      '--token-label',
      token,
      '--login',
      '--read-object',
      '--type',
      'privkey',
      '--id',
      id,
      '--output-file',
      exportPath,
    ],
    [pins.user],
    { allowFailure: true },
  );
  const bytes = existsSync(exportPath) ? statSync(exportPath).size : 0;
  rmSync(exportPath, { force: true });
  if (bytes !== 0) fail('SoftHSM returned private-key bytes');
  return { ...policy, privateExportAccepted: false, privateExportBytes: bytes };
}

function field(value) {
  const data = Buffer.isBuffer(value) ? value : Buffer.from(value);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  return Buffer.concat([length, data]);
}

function operation(code, pin, payloads = []) {
  const operationCode = Buffer.alloc(4);
  operationCode.writeUInt32BE(code);
  const result = sensitive(provisioner, [], {
    encoding: null,
    env: { LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH, PATH: '/usr/bin:/bin' },
    replaceEnv: true,
    input: Buffer.concat([
      field(operationCode),
      ...(code === operations.tlsIdentity ? [] : [field(pin)]),
      ...payloads.map(field),
    ]),
  });
  if (!result.stderr.toString('utf8').includes('OPENPC_I04_PROVISIONER_INSPECTION')) {
    fail('Offline provisioner omitted metadata inspection');
  }
  return Buffer.from(result.stdout);
}

function framed(value, count) {
  const fields = [];
  for (let offset = 0; offset < value.length;) {
    const length = value.readUInt32BE(offset);
    offset += 4;
    fields.push(value.subarray(offset, offset + length));
    offset += length;
  }
  if (fields.length !== count) fail('Offline provisioner framing drifted');
  return fields;
}

chmodSync(custodyRoot, 0o700);
const trustedKubernetesJwks = await fetchTrustedKubernetesJwks();
privateWrite(
  join(custodyRoot, 'trusted-kubernetes-jwks.json'),
  canonicalJson(trustedKubernetesJwks),
);
for (const [path, digest] of Object.entries(extractedFiles)) {
  if (sha256File(join(toolRoot, path)) !== digest) fail(`Tool fixture digest mismatch: ${path}`);
}
if (
  terminal(softhsmUtility, ['--version']).stdout.replace(
    /OPENPC_I04_DESCENDANT_INSPECTION[^\n]*\n?/g,
    '',
  ) !== '2.6.1'
) {
  fail('SoftHSM version was not exactly 2.6.1');
}
const tokens = join(custodyRoot, 'tokens');
mkdirSync(tokens, { mode: 0o700 });
let rootPins = { so: randomBytes(6).toString('hex'), user: randomBytes(6).toString('hex') };
const signerPins = { so: randomBytes(6).toString('hex'), user: randomBytes(6).toString('hex') };
const rootPolicy = initializeToken(0, rootTokenLabel, 'OPENPC-I04-TRUST-ROOT', '0401', rootPins);
const signerPolicy = initializeToken(
  1,
  signerTokenLabel,
  'OPENPC-I04-ASSERTION-SIGNER',
  '0402',
  signerPins,
);
const rootPem = operation(operations.rootCertificate, Buffer.from(rootPins.user));
const requestPem = operation(operations.signerRequest, Buffer.from(signerPins.user));
const signerPem = operation(operations.issueSignerCertificate, Buffer.from(rootPins.user), [
  rootPem,
  requestPem,
]);
const [tlsKey, tlsCertificate] = framed(operation(operations.tlsIdentity, Buffer.alloc(0)), 2);
const rootCertificate = new X509Certificate(rootPem);
const signerCertificate = new X509Certificate(signerPem);
if (!signerCertificate.verify(rootCertificate.publicKey))
  fail('Local certificate chain verification failed');
privateWrite(join(custodyRoot, 'signer-user.pin'), signerPins.user);
privateWrite(join(custodyRoot, 'local-root-ca.pem'), rootPem);
privateWrite(join(custodyRoot, 'local-assertion-signer.pem'), signerPem);
privateWrite(
  join(custodyRoot, 'local-assertion-signer-public.pem'),
  signerCertificate.publicKey.export({ type: 'spki', format: 'pem' }),
);
privateWrite(join(custodyRoot, 'signer-api-tls.key'), tlsKey);
privateWrite(join(custodyRoot, 'signer-api-tls.pem'), tlsCertificate);
rootPins = undefined;
signerPins.so = undefined;
terminal(softhsmUtility, ['--delete-token', '--token', rootTokenLabel]);
if (p11(['--list-slots']).stdout.includes(rootTokenLabel)) fail('Provisioning root token remained');
const bootstrap = {
  apiTlsCertificateSha256: sha256File(join(custodyRoot, 'signer-api-tls.pem')),
  rootCertificateSha256: sha256File(join(custodyRoot, 'local-root-ca.pem')),
  signerCertificateSha256: sha256File(join(custodyRoot, 'local-assertion-signer.pem')),
  signerPublicKeySha256: sha256File(join(custodyRoot, 'local-assertion-signer-public.pem')),
  trustedKubernetesJwksSha256: sha256File(join(custodyRoot, 'trusted-kubernetes-jwks.json')),
  rootPolicy,
  signerPolicy,
  rootTokenDestroyedAfterProvisioning: true,
  provisioningProcessTerminatedBeforeOnlineReadiness: true,
};
writeFileSync(join(custodyRoot, 'bootstrap-public.json'), `${JSON.stringify(bootstrap)}\n`, {
  mode: 0o644,
});
process.stdout.write(
  `${JSON.stringify({ event: 'OPENPC_I04_OFFLINE_PROVISIONING_COMPLETE', bootstrap })}\n`,
);
