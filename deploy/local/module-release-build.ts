import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, open, readFile, realpath, rename, writeFile } from 'node:fs/promises';
import { dirname, join, resolve, sep } from 'node:path';
import { encodeCbor, type CborValue } from '../../packages/security-kernel/src/canonical-cbor.js';
import { canonicalJson, sha256 } from '../../services/module-registry/src/domain/digest.js';
import {
  createModuleReleaseVerifiers,
  moduleCapabilityId,
  moduleReleaseCoseContext,
  retainedModuleReleasePayload,
} from '../../services/module-registry/src/domain/module-release.js';
import { localOperationId } from '../../services/identity-service/src/domain/local-operation-id.js';
import { moduleReleaseCatalogSchema } from '../../services/module-registry/src/module-release-catalog.js';
import { readPlatformCeremony } from './platform-initial-material.js';
import { localModulePackageFiles, localModulePackageIds } from './module-package-profile.js';
import { moduleSuccessorManifestSchema } from '../../services/module-registry/src/domain/module-successor-manifest-schema.js';

const input = '/inputs';
const root = '/data';
const config = join(root, 'config');
const packageProfile = process.env.OPENPC_LOCAL_MODULE_PACKAGE_PROFILE;
const ids = localModulePackageIds(packageProfile);
const reuseFlag = process.env.OPENPC_LOCAL_MODULE_REUSE_INITIALIZATION ?? '0';
if (reuseFlag !== '0' && reuseFlag !== '1') throw new Error('Invalid initialization reuse flag');
const reuseInitialization = reuseFlag === '1';
const successorVersion = process.env.OPENPC_LOCAL_MODULE_SUCCESSOR_VERSION || undefined;
const initialRunId = process.env.OPENPC_LOCAL_MODULE_INITIAL_RUN_ID || undefined;
const installationId = process.env.OPENPC_LOCAL_MODULE_INSTALLATION_ID || undefined;
if (installationId) {
  if (
    (packageProfile !== 'normal-events' && packageProfile !== 'privacy-explorer') ||
    initialRunId ||
    reuseInitialization ||
    successorVersion ||
    existsSync(join(root, '.ptv-e2e-run.json'))
  )
    throw new Error('Standalone packaging requires a fresh, independent installation');
  if (readPlatformCeremony().trust.installationId !== installationId)
    throw new Error('Module installation ID differs from the signed Platform installation');
}
if (initialRunId) {
  if (!/^\d{8}T\d{9}Z-[a-f0-9]{8}$/u.test(initialRunId) || reuseInitialization || successorVersion)
    throw new Error('Initial module packaging requires a fresh run and no successor');
  const marker = JSON.parse(await readFile(join(root, '.ptv-e2e-run.json'), 'utf8'));
  if (marker.runId !== initialRunId) throw new Error('Initial module installation owner differs');
}
const semanticVersion = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/u;
if (
  (successorVersion && !semanticVersion.test(successorVersion)) ||
  (reuseInitialization && !successorVersion)
)
  throw new Error('Reusing existing state requires an explicit canonical successor version');
if (
  (packageProfile === 'normal-events' || packageProfile === 'privacy-explorer') &&
  !initialRunId &&
  !installationId &&
  (!reuseInitialization || !successorVersion)
)
  throw new Error(
    'Combined module packaging requires retained state and an explicit successor version',
  );
const newer = (next: string, previous: string) => {
  if (!semanticVersion.test(previous)) throw new Error('Invalid retained module version');
  const right = previous.split('.').map(BigInt);
  for (const [index, part] of next.split('.').map(BigInt).entries()) {
    if (part !== right[index]) return part > right[index]!;
  }
  return false;
};
let previousCatalog: ReturnType<typeof moduleReleaseCatalogSchema.parse> = {
  schemaVersion: '1.0.0',
  releases: [],
};
try {
  previousCatalog = moduleReleaseCatalogSchema.parse(
    JSON.parse(await readFile(join(config, 'module-catalog.json'), 'utf8')),
  );
} catch (error) {
  if (installationId || reuseInitialization || (error as NodeJS.ErrnoException).code !== 'ENOENT')
    throw error;
}
if ((initialRunId || installationId) && previousCatalog.releases.length)
  throw new Error('Initial module packaging requires an empty catalog');
if (successorVersion) {
  const catalogRoot = await realpath(config);
  for (const entry of previousCatalog.releases) {
    const manifestPath = await realpath(resolve(config, entry.manifestBytes));
    if (!manifestPath.startsWith(`${catalogRoot}${sep}`))
      throw new Error('Invalid retained release path');
    const previous = JSON.parse(await readFile(manifestPath, 'utf8'));
    if (ids.includes(previous.metadata.id) && !newer(successorVersion, previous.metadata.version))
      throw new Error('Successor version must increase every retained selected module version');
  }
}
const tagged = (bytes: Buffer) => `sha256:${sha256(bytes)}`;
const json = (value: unknown) => Buffer.from(canonicalJson(value));
const privateKey = createPrivateKey(
  await readFile(join(root, 'secrets/local_module_release_private_key')),
);
const publicKey = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
const artifact = await readFile(join(input, 'openpc-local-package.tar'));
const artifactDigest = tagged(artifact);
// The catalog is the durable artifact custodian. Reuse exact bytes across
// module identities and release versions; never overwrite historical archives.
let retainedArtifactPath: string | undefined;
const checkedArtifacts = new Set<string>();
const catalogRoot = await realpath(config);
for (const entry of previousCatalog.releases) {
  if (checkedArtifacts.has(entry.artifactBytes)) continue;
  checkedArtifacts.add(entry.artifactBytes);
  const manifestPath = await realpath(resolve(config, entry.manifestBytes));
  if (!manifestPath.startsWith(`${catalogRoot}${sep}`))
    throw new Error('Invalid retained manifest path');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  if (manifest.supplyChain.artifactDigest !== artifactDigest) continue;
  const archive = await realpath(resolve(config, entry.artifactBytes));
  if (
    !archive.startsWith(`${catalogRoot}${sep}`) ||
    tagged(await readFile(archive)) !== artifactDigest
  )
    throw new Error('Retained archive does not match its content identity');
  const file = await open(archive, 'r');
  try {
    await file.sync();
  } finally {
    await file.close();
  }
  // The old archive may predate durable publication. Flush its namespace as
  // well as its bytes before another release relies on this sole copy.
  for (let directory = dirname(archive); directory !== catalogRoot; directory = dirname(directory))
    await syncDirectory(directory);
  await syncDirectory(catalogRoot);
  retainedArtifactPath = entry.artifactBytes;
  break;
}
async function durableWrite(path: string, bytes: Buffer) {
  // A leftover staging file must be reconciled, never truncated on retry.
  const file = await open(path, 'wx', 0o444);
  try {
    await file.writeFile(bytes);
    await file.sync();
  } finally {
    await file.close();
  }
}
async function syncDirectory(path: string) {
  const directory = await open(path, 'r');
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}
const inventory = JSON.parse(await readFile(join(input, 'inventory.json'), 'utf8')) as {
  artifactDigest: string;
  files: { name: string; sha256: string }[];
  images: Record<string, string>;
};
for (const expected of localModulePackageFiles(packageProfile)) {
  if (
    !/^sha256:[0-9a-f]{64}$/u.test(inventory.images[expected.service] ?? '') ||
    inventory.files.filter((file) => file.name === expected.name).length !== 1
  )
    throw new Error('Module package requires its actual owner images and files');
}
if (
  (packageProfile === 'normal-events' || packageProfile === 'privacy-explorer') &&
  !/^sha256:[0-9a-f]{64}$/u.test(inventory.images['admin-web'] ?? '')
)
  throw new Error('Normal-events package requires its actual UI delivery image');

if (
  artifact.length === 0 ||
  inventory.artifactDigest !== artifactDigest ||
  inventory.files.length === 0
)
  throw new Error('Local module package does not match the build inventory');
for (const file of inventory.files) {
  if (
    !/^[a-z0-9.-]+$/u.test(file.name) ||
    sha256(await readFile(join(input, 'files', file.name))) !== file.sha256
  )
    throw new Error('Local module package file does not match its inventory');
}
const schemaBytes = await readFile('/app/module-manifest.compat.schema.json');
const schema = JSON.parse(schemaBytes.toString('utf8')) as object;
const lockBytes = await readFile('/app/artifact-lock.json');
const manifestSchemaDigest = tagged(schemaBytes);
const successorManifestSchema = successorVersion
  ? moduleSuccessorManifestSchema(schema)
  : undefined;
const releaseManifestSchemaDigest = successorManifestSchema?.digest ?? manifestSchemaDigest;
const stackLockDigest = tagged(lockBytes);
const releaseDirectory = `module-releases/${artifactDigest.slice(7)}/${localOperationId()}`;
const output = join(config, releaseDirectory);
await mkdir(output, { recursive: true });
if (successorManifestSchema)
  await durableWrite(
    join(output, 'module-manifest-successor.schema.json'),
    successorManifestSchema.bytes,
  );
const canonical = (value: unknown) => json(value);
const components = inventory.files.map((file) => ({ name: file.name, sha256: file.sha256 }));
const sbomBytes = canonical({
  spdxVersion: 'SPDX-2.3',
  dataLicense: 'CC0-1.0',
  SPDXID: 'SPDXRef-DOCUMENT',
  name: 'OpenPC local service package',
  documentNamespace: `https://openpc.local/spdx/${localOperationId()}`,
  creationInfo: {
    created: new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z'),
    creators: ['Tool: OpenPC-local-module-release'],
  },
  packages: [
    {
      SPDXID: 'SPDXRef-Package',
      name: 'openpc-local-service-package',
      downloadLocation: 'NOASSERTION',
      filesAnalyzed: false,
      licenseConcluded: 'NOASSERTION',
      licenseDeclared: 'NOASSERTION',
      copyrightText: 'NOASSERTION',
      checksums: [{ algorithm: 'SHA256', checksumValue: artifactDigest.slice(7) }],
    },
  ],
  files: components.map((file, index) => ({
    SPDXID: `SPDXRef-File-${index + 1}`,
    fileName: `./${file.name}`,
    checksums: [{ algorithm: 'SHA256', checksumValue: file.sha256 }],
    licenseConcluded: 'NOASSERTION',
    licenseInfoInFiles: ['NOASSERTION'],
    copyrightText: 'NOASSERTION',
  })),
  relationships: [
    {
      spdxElementId: 'SPDXRef-DOCUMENT',
      relationshipType: 'DESCRIBES',
      relatedSpdxElement: 'SPDXRef-Package',
    },
    ...components.map((_file, index) => ({
      spdxElementId: 'SPDXRef-Package',
      relationshipType: 'CONTAINS',
      relatedSpdxElement: `SPDXRef-File-${index + 1}`,
    })),
  ],
});
const provenanceBytes = canonical({
  kind: 'local-compose-build',
  artifactDigest,
  images: inventory.images,
  files: components,
  stackLockDigest,
  ...(successorManifestSchema
    ? {
        manifestSchema: {
          digest: successorManifestSchema.digest,
          baseDigest: manifestSchemaDigest,
          derivation: 'LOCAL_VERSIONED_SUCCESSORS_V1',
        },
      }
    : {}),
});
const configurationBytes = canonical({});
const now = Date.now();
const lifetime = Number(process.env.OPENPC_LOCAL_MODULE_SIGNER_TTL_MS ?? '31536000000');
if (!Number.isSafeInteger(lifetime) || lifetime <= 0 || !Number.isSafeInteger(now + lifetime))
  throw new Error('Invalid local module signer lifetime');
const windowPath = join(root, 'secrets/local_module_release_window.json');
let window: { validFromMs: number; validUntilMs: number; keyDigest: string };
try {
  window = JSON.parse(await readFile(windowPath, 'utf8'));
} catch (error) {
  if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  if (reuseInitialization) throw new Error('Retained module signing window is required');
  window = { validFromMs: now, validUntilMs: now + lifetime, keyDigest: tagged(publicKey) };
  await writeFile(windowPath, JSON.stringify(window), { mode: 0o600, flag: 'wx' });
}
if (
  window.keyDigest !== tagged(publicKey) ||
  window.validFromMs > now ||
  window.validUntilMs <= now
)
  throw new Error('Local module signing trust is expired or does not match its key');
const { verifyRetained: verifier } = createModuleReleaseVerifiers({
  manifestSchema: schema,
  manifestSchemaDigest,
  allowVersionedSuccessors: Boolean(successorVersion),
  stackLockDigest,
  targetProfile: 'local',
  moduleIds: ids,
  capabilityIds: ids.map(moduleCapabilityId),
  executionHostIds: ['local'],
  signers: [
    {
      publicKeySpkiDer: publicKey,
      state: 'ACTIVE',
      validFromMs: window.validFromMs,
      validUntilMs: window.validUntilMs,
    },
  ],
});
const digests = new Map<string, string>();
const versions = new Map<string, string>();
const releases: Record<string, string>[] = [];
for (const id of ids) {
  const manifest = JSON.parse(await readFile(`/app/manifests/${id}.json`, 'utf8'));
  if (successorVersion) {
    if (!newer(successorVersion, manifest.metadata.version))
      throw new Error('Successor version must increase the base module version');
    manifest.metadata.version = successorVersion;
    for (const capability of manifest.capabilities.provided) capability.version = successorVersion;
  }
  for (const dependency of manifest.dependencies) {
    const dependencyDigest = digests.get(dependency.moduleId);
    if (!dependencyDigest) throw new Error(`Missing built dependency for ${id}`);
    dependency.manifestDigest = dependencyDigest;
    dependency.version = versions.get(dependency.moduleId)!;
  }
  for (const required of manifest.capabilities.required) {
    const dependency = manifest.dependencies.find(
      (item: { providerModuleId: string; capabilityId: string }) =>
        item.providerModuleId === required.providerModuleId &&
        item.capabilityId === required.capabilityId,
    );
    if (!dependency) throw new Error('Required module capability lacks its exact dependency');
    required.version = dependency.version;
  }
  manifest.compatibility.manifestSchemaDigest = releaseManifestSchemaDigest;
  manifest.compatibility.stackLockDigest = stackLockDigest;
  manifest.deployment.declaredExecutionHostIds = ['local'];
  manifest.deployment.r1AdmittedExecutionHostIds = ['local'];
  manifest.deployment.futureOnlyExecutionHostIds = [];
  const receiptId = `urn:openpc:build-receipt:${localOperationId()}`;
  manifest.supplyChain = {
    ...manifest.supplyChain,
    releaseEvidenceState: 'RELEASE_CANDIDATE',
    artifactDigest,
    sbomDigest: tagged(sbomBytes),
    provenanceDigest: tagged(provenanceBytes),
    buildReceiptId: receiptId,
    signature: tagged(publicKey),
  };
  const buildReceiptBytes = canonical({
    receiptId,
    moduleId: id,
    moduleVersion: manifest.metadata.version,
    artifactDigest,
    sbomDigest: tagged(sbomBytes),
    provenanceDigest: tagged(provenanceBytes),
    stackLockDigest,
    result: 'SUCCEEDED',
  });
  const bundle = {
    manifestBytes: canonical(manifest),
    artifactBytes: artifact,
    sbomBytes,
    provenanceBytes,
    buildReceiptBytes,
    configurationBytes,
  };
  const retained = {
    ...bundle,
    artifactDigest: Buffer.from(artifactDigest.slice(7), 'hex'),
    artifactLength: artifact.length,
  };
  const payloadCbor = retainedModuleReleasePayload(retained);
  const header = encodeCbor(
    new Map<number, CborValue>([
      [1, -7],
      [3, 'application/openpc+cbor'],
      [4, createHash('sha256').update(publicKey).digest()],
      [1001, moduleReleaseCoseContext.schemaId],
      [1002, moduleReleaseCoseContext.purpose],
    ]),
  );
  const signatureInput = encodeCbor(['Signature1', header, Buffer.alloc(0), payloadCbor]);
  const signature = sign('sha256', signatureInput, { key: privateKey, dsaEncoding: 'ieee-p1363' });
  const coseSign1 = Buffer.concat([
    Buffer.from([0xd2]),
    encodeCbor([header, new Map(), payloadCbor, signature]),
  ]);
  const verified = verifier({ ...retained, payloadCbor, coseSign1 }, now);
  const entry: Record<string, string> = {
    manifestDigest: `sha256:${verified.manifestDigest.toString('hex')}`,
  };
  for (const [field, bytes] of Object.entries({ ...bundle, payloadCbor, coseSign1 })) {
    const name = field === 'artifactBytes' ? 'package.tar' : `${id}-${field}`;
    if (field === 'artifactBytes' && retainedArtifactPath) {
      entry[field] = retainedArtifactPath;
    } else {
      if (field !== 'artifactBytes' || releases.length === 0)
        await durableWrite(join(output, name), bytes);
      entry[field] = `${releaseDirectory}/${name}`;
    }
  }
  releases.push(entry);
  digests.set(id, entry.manifestDigest!);
  versions.set(id, manifest.metadata.version);
}
// Flush the artifact/metadata directory chain before publishing any reference.
await syncDirectory(output);
await syncDirectory(dirname(output));
await syncDirectory(dirname(dirname(output)));
const trust = {
  manifestSchema: schema,
  manifestSchemaDigest,
  stackLockDigest,
  targetProfile: 'local',
  executionHostIds: ['local'],
  signers: [
    {
      publicKeySpkiDer: publicKey.toString('base64'),
      state: 'ACTIVE',
      validFromMs: window.validFromMs,
      validUntilMs: window.validUntilMs,
    },
  ],
};
// Keep old catalog references and their immutable files addressable. Admission
// still rejects changed signed bytes for an existing module/version.
const mergedReleases = [...previousCatalog.releases];
for (const release of releases) {
  if (!mergedReleases.some((previous) => previous.manifestDigest === release.manifestDigest))
    mergedReleases.push(moduleReleaseCatalogSchema.shape.releases.element.parse(release));
}
const nextCatalog = moduleReleaseCatalogSchema.parse({
  ...previousCatalog,
  schemaVersion: '1.0.0',
  releases: mergedReleases,
});
if (reuseInitialization) {
  const retainedTrust = JSON.parse(await readFile(join(config, 'module-trust.json'), 'utf8'));
  if (canonicalJson(retainedTrust) !== canonicalJson(trust))
    throw new Error('Existing module signing trust must be preserved for successor packaging');
}
for (const [name, contents] of [
  ['module-catalog.json', nextCatalog],
  ['module-trust.json', trust],
] as const) {
  const temporary = join(config, `${name}.new`);
  await durableWrite(temporary, canonical(contents));
  await rename(temporary, join(config, name));
  await syncDirectory(config);
}
if (installationId) {
  for (const id of ids) process.stdout.write(`${id} ${versions.get(id)} ${digests.get(id)}\n`);
}
process.stdout.write(`Prepared ${releases.length} local module releases for ${artifactDigest}\n`);
