// Fixed local installation inputs only. No application/business data is seeded.
import { execFileSync } from 'node:child_process';
import {
  createECDH,
  createHash,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  X509Certificate,
} from 'node:crypto';
import { chmodSync, chownSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const root = '/data';
const master = join(root, 'secrets');
mkdirSync(master, { recursive: true, mode: 0o700 });
const participant = '018f0000-0000-7000-8000-000000000101';
const target = '019a0000-0000-7000-8000-000000000301';
const file = (name) => join(master, name);
function retain(path, value, mode = 0o600) {
  if (!existsSync(path)) writeFileSync(path, value, { mode, flag: 'wx' });
  return readFileSync(path);
}
function secret(name) {
  return retain(file(name), randomBytes(32).toString('hex')).toString().trim();
}
function pair(name, type, options, format) {
  if (!existsSync(file(`${name}_private_key`))) {
    if (existsSync(file(`${name}_public_key`))) throw Error(`Incomplete key pair: ${name}`);
    const keys = generateKeyPairSync(type, options);
    retain(file(`${name}_private_key`), keys.privateKey.export({ type: 'pkcs8', format }));
    retain(file(`${name}_public_key`), keys.publicKey.export({ type: 'spki', format }));
  }
  if (!existsSync(file(`${name}_public_key`))) throw Error(`Incomplete key pair: ${name}`);
}
function openssl(args) {
  execFileSync('openssl', args, { cwd: master, stdio: 'ignore' });
}
if (!existsSync(file('ca.pem'))) {
  if (existsSync(file('ca.key'))) throw Error('Incomplete local CA; preserve and inspect it');
  openssl([
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:P-256',
    '-nodes',
    '-keyout',
    'ca.key',
    '-out',
    'ca.pem',
    '-days',
    '3650',
    '-subj',
    '/CN=OpenPC local development CA',
  ]);
}
function certificate(name, san, usage) {
  const cert = file(`${name}_cert`),
    key = file(`${name}_key`);
  if (existsSync(cert) && existsSync(key)) return;
  if (existsSync(cert) || existsSync(key)) throw Error(`Incomplete certificate: ${name}`);
  retain(
    file(`${name}.extensions`),
    `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyAgreement\nextendedKeyUsage=${usage}\nsubjectAltName=${san}\n`,
  );
  openssl([
    'req',
    '-new',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:P-256',
    '-nodes',
    '-keyout',
    `${name}_key`,
    '-out',
    `${name}.csr`,
    '-subj',
    `/CN=${name}`,
  ]);
  openssl([
    'x509',
    '-req',
    '-in',
    `${name}.csr`,
    '-CA',
    'ca.pem',
    '-CAkey',
    'ca.key',
    '-set_serial',
    `0x${randomBytes(16).toString('hex')}`,
    '-days',
    '365',
    '-extfile',
    `${name}.extensions`,
    '-out',
    `${name}_cert`,
  ]);
}
for (const name of [
  'control_pg_password',
  'fact_pg_password',
  'candidate_index_pg_password',
  'identity_runtime_db_password',
  'participant_runtime_db_password',
  'policy_runtime_db_password',
  'control_api_runtime_db_password',
  'control_worker_runtime_db_password',
  'source_control_db_password',
  'fact_runtime_db_password',
  'policy_fact_db_password',
  'indexer_manager_db_password',
  'indexer_writer_db_password',
  'fact_bridge_reader_db_password',
  'candidate_index_reader_db_password',
  'identity_internal_token',
  'policy_internal_token',
  'fact_internal_token',
  'workload_issuer_token',
  'local_operator_credential',
  'local_viewer_credential',
  'bff_cookie_key',
  'keycloak_admin_password',
  'keycloak_client_secret',
  'fleet_controller_signing_secret',
  'runtime_agent_signing_secret',
  'fact_capability_secret',
  'fact_signing_secret',
  'fleet_fact_admission_key',
  'fleet_fact_failure_signing_key',
  'runtime_target_disposition_key',
  'candidate_retirement_capability_secret',
  'runtime_target_evidence_encryption_key',
  'runtime_target_pds_signing_secret',
  'runtime_target_anchor_signing_secret',
  'runtime_target_witness_signing_secret',
  'runtime_target_witness_set_signing_secret',
])
  secret(name);
pair('identity_runtime_es256_signing', 'ec', { namedCurve: 'prime256v1' }, 'der');
pair('identity_role_assignment_signing', 'ec', { namedCurve: 'prime256v1' }, 'der');
pair('identity_continuation', 'ec', { namedCurve: 'prime256v1' }, 'der');
pair('foundation_policy_authorization', 'ec', { namedCurve: 'prime256v1' }, 'der');
pair('local_module_release', 'ec', { namedCurve: 'prime256v1' }, 'pem');
pair('policy_artifact_signer', 'ec', { namedCurve: 'prime256v1' }, 'pem');
for (const ca of ['identity_mtls_ca', 'business_provider_ca', 'runtime_ads_ca']) {
  retain(file(ca), readFileSync(file('ca.pem')));
}
certificate('identity_mtls_server', 'DNS:identity-service,DNS:localhost', 'serverAuth');
certificate('participant_role_assignment_client', 'DNS:participant-service', 'clientAuth');
certificate('business_provider_server', 'DNS:signing-provider,DNS:localhost', 'serverAuth');
const workloadBytes = randomBytes(16);
workloadBytes.writeUIntBE(Date.now(), 0, 6);
workloadBytes[6] = (workloadBytes[6] & 0x0f) | 0x70;
workloadBytes[8] = (workloadBytes[8] & 0x3f) | 0x80;
const workloadHex = workloadBytes.toString('hex');
const foundationPolicyWorkload = retain(file('foundation_policy_workload_id'),
  `${workloadHex.slice(0, 8)}-${workloadHex.slice(8, 12)}-${workloadHex.slice(12, 16)}-${workloadHex.slice(16, 20)}-${workloadHex.slice(20)}`).toString();
certificate('foundation_policy_client',
  `URI:urn:openpc:participant:${participant}:workload:${foundationPolicyWorkload}`, 'clientAuth');
certificate(
  'business_api',
  `URI:urn:openpc:participant:${participant}:workload:018f0000-0000-7000-8000-000000000196`,
  'clientAuth',
);
certificate(
  'business_worker',
  `URI:urn:openpc:participant:${participant}:workload:018f0000-0000-7000-8000-000000000199`,
  'clientAuth',
);
certificate(
  'identity_mtls_client',
  `URI:urn:openpc:participant:${participant}:workload:018f0000-0000-7000-8000-000000000191`,
  'clientAuth',
);
certificate('runtime_ads_server', 'DNS:control-worker', 'serverAuth');
certificate(
  'runtime_ads_client',
  `URI:spiffe://openpc.local/runtime-target/${target}`,
  'clientAuth',
);
certificate(
  'runtime_protected_server',
  'DNS:runtime-envoy,DNS:localhost,IP:127.0.0.1',
  'serverAuth',
);
function publicPoint(name) {
  const ec = createECDH('prime256v1');
  ec.setPrivateKey(Buffer.from(secret(name), 'hex'));
  return ec.getPublicKey();
}
retain(file('policy_fact_verify_key'), publicPoint('fact_signing_secret'));

const credentials = {
  'control-pg': ['control_pg_password'],
  'fact-pg': ['fact_pg_password'],
  'candidate-index-pg': ['candidate_index_pg_password'],
  'identity-service': [
    'identity_runtime_db_password',
    'identity_internal_token',
    'local_operator_credential',
    'local_viewer_credential',
    'keycloak_client_secret',
    'identity_runtime_es256_signing_private_key',
    'identity_runtime_es256_signing_public_key',
    'identity_role_assignment_signing_private_key',
    'identity_role_assignment_signing_public_key',
    'participant_role_assignment_client_cert',
    'identity_continuation_private_key',
    'identity_continuation_public_key',
    'foundation_policy_authorization_private_key',
    'foundation_policy_authorization_public_key',
    'foundation_policy_client_cert',
    'foundation_policy_client_key',
    'identity_mtls_ca',
    'identity_mtls_server_cert',
    'identity_mtls_server_key',
    'business_provider_ca',
    'workload_issuer_token',
  ],
  'participant-service': [
    'participant_runtime_db_password',
    'identity_internal_token',
    'identity_runtime_es256_signing_public_key',
    'identity_role_assignment_signing_public_key',
    'identity_mtls_ca',
    'participant_role_assignment_client_cert',
    'participant_role_assignment_client_key',
  ],
  'policy-service': [
    'policy_runtime_db_password',
    'policy_fact_db_password',
    'policy_fact_verify_key',
    'policy_internal_token',
    'identity_internal_token',
    'identity_runtime_es256_signing_public_key',
    'policy_artifact_signer_private_key',
    'policy_artifact_signer_public_key',
  ],
  'control-api': [
    'control_api_runtime_db_password',
    'policy_fact_db_password',
    'policy_fact_verify_key',
    'fact_internal_token',
    'identity_internal_token',
    'identity_runtime_es256_signing_public_key',
    'identity_continuation_public_key',
    'identity_mtls_ca',
    'business_provider_ca',
    'business_api_cert',
    'business_api_key',
  ],
  'control-worker': [
    'control_worker_runtime_db_password',
    'policy_fact_db_password',
    'policy_fact_verify_key',
    'fleet_controller_signing_secret',
    'runtime_agent_signing_secret',
    'fleet_fact_admission_key',
    'runtime_target_disposition_key',
    'fleet_fact_failure_signing_key',
    'identity_runtime_es256_signing_public_key',
    'runtime_ads_ca',
    'runtime_ads_server_cert',
    'runtime_ads_server_key',
    'business_provider_ca',
    'business_worker_cert',
    'business_worker_key',
  ],
  'fact-service': [
    'fact_runtime_db_password',
    'fact_capability_secret',
    'fact_signing_secret',
    'fact_internal_token',
  ],
  'identity-provider': ['keycloak_admin_password', 'keycloak_client_secret'],
  'admin-web': [
    'identity_internal_token',
    'policy_internal_token',
    'fact_internal_token',
    'bff_cookie_key',
  ],
  'signing-provider': [
    'business_provider_ca',
    'business_provider_server_cert',
    'business_provider_server_key',
    'business_api_cert',
    'business_worker_cert',
    'foundation_policy_client_cert',
    'foundation_policy_authorization_public_key',
  ],
  'workload-issuer': ['workload_issuer_token'],
  'runtime-target': [
    'fact_internal_token',
    'runtime_agent_signing_secret',
    'runtime_target_evidence_encryption_key',
    'runtime_target_pds_signing_secret',
    'runtime_target_anchor_signing_secret',
    'runtime_target_witness_signing_secret',
    'runtime_target_witness_set_signing_secret',
    'policy_fact_db_password',
    'source_control_db_password',
  ],
};
for (const [service, names] of Object.entries(credentials)) {
  const dir = join(root, 'credentials', service);
  mkdirSync(dir, { recursive: true, mode: 0o755 });
  for (const name of names) {
    const destination = join(dir, name);
    retain(destination, readFileSync(file(name)), 0o444);
    if (
      (service === 'identity-provider' &&
        ['keycloak_admin_password', 'keycloak_client_secret'].includes(name)) ||
      (service === 'identity-service' &&
        ['keycloak_client_secret', 'identity_runtime_es256_signing_private_key',
          'identity_role_assignment_signing_private_key', 'foundation_policy_authorization_private_key',
          'foundation_policy_client_key'].includes(name)) ||
      (service === 'participant-service' && name === 'participant_role_assignment_client_key')
    ) {
      chownSync(
        destination,
        service === 'identity-provider' ? 1000 : 100,
        service === 'identity-provider' ? 0 : 101,
      );
      chmodSync(destination, 0o400);
    }
  }
}
const keycloakData = join(root, 'keycloak');
if (!existsSync(keycloakData)) {
  mkdirSync(keycloakData, { recursive: true, mode: 0o700 });
  chownSync(keycloakData, 1000, 1000);
}
const config = join(root, 'config');
mkdirSync(config, { recursive: true, mode: 0o755 });
const client = new X509Certificate(readFileSync(file('identity_mtls_client_cert')));
retain(
  join(config, 'workload-issuer.json'),
  JSON.stringify([
    {
      credentialId: '018f0000-0000-7000-8000-000000000192',
      participantId: participant,
      principalId: '018f0000-0000-7000-8000-000000000190',
      workloadId: 'urn:openpc:workload:018f0000-0000-7000-8000-000000000191',
      publicKeySpkiDer: client.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      certificateDer: client.raw.toString('base64'),
    },
  ]),
  0o444,
);
retain(
  join(config, 'module-catalog.json'),
  JSON.stringify({ schemaVersion: '1.0.0', releases: [] }),
  0o444,
);
const schema = readFileSync('/app/module-manifest.schema.json');
const digest = (bytes) => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
retain(
  join(config, 'module-trust.json'),
  JSON.stringify({
    manifestSchema: JSON.parse(schema),
    manifestSchemaDigest: digest(schema),
    stackLockDigest: digest(readFileSync('/app/artifact-lock.json')),
    targetProfile: 'local',
    executionHostIds: ['local'],
    signers: [
      {
        publicKeySpkiDer: createPublicKey(readFileSync(file('policy_artifact_signer_public_key')))
          .export({ type: 'spki', format: 'der' })
          .toString('base64'),
        state: 'REVOKED',
        validFromMs: 0,
        validUntilMs: 1,
      },
    ],
  }),
  0o444,
);
// An empty catalog admits no modules. Its signer is deliberately inactive.
writeFileSync(
  join(config, 'rpc.json'),
  JSON.stringify({
    url: process.env.OPENPC_TESTNET_RPC_URL,
    status: 'UNQUALIFIED',
  }),
  { mode: 0o444 },
);
for (const dir of [
  'runtime',
  'runtime/tls',
  'runtime/trust',
  'runtime/ipc',
  'runtime/target-bootstrap',
  `runtime/target-bootstrap/${target}`,
  'provider-sources',
  'signing-provider',
]) {
  const path = join(root, dir);
  mkdirSync(path, { recursive: true, mode: 0o770 });
  chownSync(path, 65532, 65532);
}
for (const [name, source] of Object.entries({
  'ads-ca.pem': 'runtime_ads_ca',
  'ads-client.pem': 'runtime_ads_client_cert',
  'ads-client.key': 'runtime_ads_client_key',
  'protected-server.pem': 'runtime_protected_server_cert',
  'protected-server.key': 'runtime_protected_server_key',
  'workload-ca.pem': 'identity_mtls_ca',
})) {
  const path = join(root, 'runtime/tls', name);
  retain(path, readFileSync(file(source)), 0o440);
  chownSync(path, 65532, 65532);
}
const bootstrapPublic = publicPoint('fleet_controller_signing_secret').toString('hex');
retain(join(root, 'runtime/trust/fleet-bootstrap.pub'), bootstrapPublic, 0o444);
console.log('Local service configuration ready; no application accounts or business data created.');
