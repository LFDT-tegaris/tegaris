openpc_prepare_fact_database_files() {
  mkdir -p "$data_root/fact-bridge/config" "$data_root/fact-bridge/connections" "$data_root/fact-bridge/artifacts"
  chmod 0755 "$data_root/fact-bridge" "$data_root/fact-bridge/config"
  chmod 0777 "$data_root/fact-bridge/connections" "$data_root/fact-bridge/artifacts"
  node --import tsx --input-type=module - "$secret_root" "$data_root/fact-bridge" "${OPENPC_LOCAL_RUNTIME_VISIBILITY_ONLY:-0}" "${OPENPC_LOCAL_RUNTIME_FACT_SECRET_RECIPIENT_CONFIG:-}" <<'NODE'
import { existsSync, readFileSync, writeFileSync, renameSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { parseConfigurationJson, readConfigurationBytes } from './scripts/operations/installation-config-inputs.mjs';
const [secrets, root, enabled, recipientPath] = process.argv.slice(2);
const put = (path, value) => {
  writeFileSync(`${path}.next`, value, { mode: 0o444 });
  renameSync(`${path}.next`, path);
  chmodSync(path, 0o444);
};
const recipientFile = join(root, 'config', 'secret-recipient.json');
if (recipientPath) {
  // A fresh TEST installation supplies this immutable, non-secret endpoint/pin
  // configuration. The real packaged prepare-secret phase publishes the tmpfs
  // inode before the installer binds it at /fact-bridge/candidate-url. Never
  // substitute the static fixture credential or overwrite a retained mount.
  if (existsSync(join(root, 'config', 'candidate-url'))) throw Error('Existing candidate credential cannot change owner');
  const configuration = parseConfigurationJson(await readConfigurationBytes(recipientPath, 16384));
  const encoded = JSON.stringify(configuration);
  if (existsSync(recipientFile)) {
    if (readFileSync(recipientFile, 'utf8') !== encoded) throw Error('Installed secret recipient configuration changed');
  } else writeFileSync(recipientFile, encoded, { mode: 0o444, flag: 'wx' });
} else if (existsSync(recipientFile)) throw Error('Installed secret recipient cannot fall back to static credentials');
for (const [name, role, host, database, password] of [
  ['manager-url', 'openpc_indexer_manager', 'candidate-index-pg', 'openpc_candidate_index', 'indexer_manager'],
  ['candidate-url', 'openpc_fact_bridge_reader', 'candidate-index-pg', 'openpc_candidate_index', 'fact_bridge_reader'],
  ['control-url', 'openpc_source_control_reader', 'control-pg', 'openpc_control', 'source_control'],
]) {
  if (name === 'candidate-url' && recipientPath) continue;
  const value = readFileSync(join(secrets, `${password}_db_password.txt`), 'utf8').trim();
  if (!/^[0-9a-f]{64}$/.test(value)) throw Error('Invalid local database credential');
  put(name === 'manager-url' ? join(root, name) : join(root, 'config', name), `postgresql://${role}:${value}@${host}:5432/${database}`);
}
if (enabled === '1') put(join(root, 'worker.env'), 'OPENPC_INDEXER_MANAGER_DATABASE_URL_FILE=/fact-manager-url\n');
NODE
}

openpc_prepare_fact_bridge() {
  local identity_address
  identity_address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$("${compose[@]}" ps -q identity-service)")
  node --import tsx --input-type=module - "$secret_root" "$data_root/fact-bridge" "$target_id" "$identity_address" \
    "${1:-018f0000-0000-7000-8000-000000000101}" "${2:-018f0000-0000-7000-8000-000000000201}" \
    "${3:-$secret_root/identity_mtls_rotated_cert.pem}" "${4:-$secret_root/identity_mtls_rotated_key.pem}" <<'NODE'
import { createHash, createPrivateKey, X509Certificate } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync, renameSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { encodeIdentityRuntimeAuthorityProfile, identitySemanticDigest } from './packages/security-kernel/src/identity-snapshot.ts';
const [secrets, root, target, address, participant, privacy, clientCert, clientKey] = process.argv.slice(2);
if (!/^[0-9a-f-]{36}$/.test(target) || !/^\d+(\.\d+){3}$/.test(address)) throw Error('Fact deployment identity missing');
for (const scope of [participant, privacy]) if (!/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(scope)) throw Error('Fact deployment scope invalid');
if (![clientCert,clientKey].every(path=>path.startsWith('/'))) throw Error('Fact client credential path must be absolute');
const read = (name) => readFileSync(join(secrets, name));
const put = (name, bytes) => {
  const path = join(root, 'config', name);
  writeFileSync(`${path}.next`, bytes, { mode: 0o444 });
  renameSync(`${path}.next`, path);
  chmodSync(path, 0o444);
};
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
put('root.der', new X509Certificate(read('identity_mtls_ca.pem')).raw);
put('client.der', new X509Certificate(readFileSync(clientCert)).raw);
put('client.pk8', createPrivateKey(readFileSync(clientKey)).export({ format: 'der', type: 'pkcs8' }));
const identityKey = read('identity_runtime_signing_public_key.der');
put('identity.der', identityKey);
const signer = `sha256:${hash(identityKey)}`;
const profile = encodeIdentityRuntimeAuthorityProfile({ profileId: 'pc.identity.r1.workload-mtls', profileVersion: 1n, applicability: [1,1,0,1,0,1,1,0,1,0,0,1], profileClass: 1, signerId: signer });
const config = {
  version: 1, participant_id: participant, privacy_domain_id: privacy, runtime_target_id: target,
  candidate_database_url_file: '/fact-bridge/candidate-url', control_database_url_file: '/fact-bridge/control-url',
  provider_directory: '/provider-sources', connection_directory: '/fact-connections/journal', artifact_directory: '/fact-artifacts',
  identity_endpoint: { endpoint_id: 'identity-fact-admission', normalized_uri: 'https://identity.openpc.test:3443/internal/v1/workload/authenticate', reference_identity: 'identity.openpc.test', port: 3443, path: '/internal/v1/workload/authenticate', dns_policy_ref: 'local-exact-address-v1', tls_policy_ref: 'local-mtls-v1', credential_ref: `urn:openpc:workload:${target}`, egress_policy_ref: 'local-exact-private-address-v1', endpoint_generation: 1 },
  identity_addresses: [address], allowed_ranges: [`${address}/32`], private_network_ranges: [`${address}/32`], allow_ip_endpoint: false,
  root_der_files: ['/fact-bridge/root.der'], client_chain_der_files: ['/fact-bridge/client.der'], client_key_der_file: '/fact-bridge/client.pk8',
  server_certificate_digest: hash(new X509Certificate(read('identity_mtls_server_cert.pem')).raw),
  identity_public_key_der_files: ['/fact-bridge/identity.der'], identity_profile_digest: identitySemanticDigest(3010, profile).toString('hex'), identity_signer_id: signer,
};
const recipientFile = join(root, 'config', 'secret-recipient.json');
if (existsSync(recipientFile)) config.candidate_secret_recipient = JSON.parse(readFileSync(recipientFile, 'utf8'));
put('deployment.json', JSON.stringify(config));
writeFileSync(join(root, 'fact.env.next'), 'OPENPC_FACT_BRIDGE_CONFIGURATION_FILE=/fact-bridge/deployment.json\n', { mode: 0o444 });
renameSync(join(root, 'fact.env.next'), join(root, 'fact.env'));
NODE
}
