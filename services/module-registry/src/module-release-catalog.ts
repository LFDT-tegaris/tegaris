import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { moduleReleaseHistoryLimit } from './domain/module-release-limits.js';
import { readFile, realpath } from 'node:fs/promises';
import { dirname, resolve, sep } from 'node:path';
import { z } from 'zod';

import {
  createModuleReleaseVerifiers,
  moduleCapabilityId,
  type ModuleReleaseBundle,
  type RetainedModuleRelease,
} from './domain/module-release.js';
import type { ModuleReleaseCatalog } from './public-module-http.js';
import { moduleIds } from './generated/contracts.js';
import { ContractError } from './domain/errors.js';
import { sha256 } from './domain/digest.js';

/** Deployment publisher binding for the exact verified release. This is an
 * input to UI signature verification, never UI admission or user authority.
 * A UI manifest must bind moduleDigest to manifestDigest and publisherKeyId to
 * publisherKeyId below, then verify its FINAL semantic payload with this key.
 * Call for each admission; never resolve by module name/version or accept a
 * browser-supplied key. Active installation/configuration remains a separate
 * current database fence, and compile-time UI bundles need their own binding.
 */
export interface ModuleReleasePublisherBinding {
  readonly manifestDigest: string;
  readonly artifactDigest: string;
  readonly moduleName: string;
  readonly moduleVersion: string;
  readonly publisherKeyId: string;
  readonly publisherPublicKeySpkiDer: Buffer;
  readonly validUntilMs: number;
}
export interface DeploymentModuleReleaseCatalog extends ModuleReleaseCatalog {
  lookupPublisherBinding(
    manifestDigest: string,
  ): Promise<ModuleReleasePublisherBinding | undefined>;
}

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const path = z.string().min(1).max(1024);
const release = z.strictObject({
  manifestDigest: digest,
  manifestBytes: path,
  artifactBytes: path,
  sbomBytes: path,
  provenanceBytes: path,
  buildReceiptBytes: path,
  configurationBytes: path,
  payloadCbor: path,
  coseSign1: path,
});
const catalogSchema = z.strictObject({
  schemaVersion: z.literal('1.0.0'),
  // Historical releases are distinct from the serving graph.
  releases: z.array(release).max(moduleReleaseHistoryLimit),
  successorComparisons: z
    .array(z.strictObject({ comparisonDigest: digest, comparisonBytes: path }))
    .max(moduleReleaseHistoryLimit)
    .optional(),
});
export const moduleReleaseCatalogSchema = catalogSchema;
const trustSchema = z.strictObject({
  manifestSchema: z.record(z.string(), z.unknown()),
  manifestSchemaDigest: digest,
  stackLockDigest: digest,
  targetProfile: z.enum(['local', 'development', 'test', 'staging', 'production']),
  executionHostIds: z.array(z.string().min(1)).min(1).max(33),
  signers: z
    .array(
      z.strictObject({
        publicKeySpkiDer: z.string().min(1).max(2048),
        state: z.enum(['ACTIVE', 'REVOKED']),
        validFromMs: z.number().int().nonnegative(),
        validUntilMs: z.number().int().positive(),
      }),
    )
    .min(1)
    .max(32),
});

/** Deployment-owned, immutable artifact catalog; no request may supply paths or signing trust. */
export async function loadModuleReleaseCatalog(
  catalogPath: string,
  trustPath: string,
  expectedTrustDigest?: string,
): Promise<DeploymentModuleReleaseCatalog> {
  const catalog = catalogSchema.parse(JSON.parse(await readFile(catalogPath, 'utf8')));
  const trustBytes = await readFile(trustPath);
  if (expectedTrustDigest !== undefined && `sha256:${sha256(trustBytes)}` !== expectedTrustDigest)
    throw new ContractError('PC-MODULE-7009');
  const trust = trustSchema.parse(JSON.parse(trustBytes.toString('utf8')));
  if (
    new Set(catalog.releases.map((item) => item.manifestDigest)).size !== catalog.releases.length ||
    new Set(catalog.successorComparisons?.map((item) => item.comparisonDigest)).size !==
      (catalog.successorComparisons?.length ?? 0)
  ) {
    throw new ContractError('PC-MODULE-7009');
  }
  const root = await realpath(dirname(catalogPath));
  const { verify, verifyRetained } = createModuleReleaseVerifiers({
    ...trust,
    allowVersionedSuccessors: true,
    moduleIds,
    capabilityIds: moduleIds.map(moduleCapabilityId),
    signers: trust.signers.map((signer) => ({
      ...signer,
      publicKeySpkiDer: Buffer.from(signer.publicKeySpkiDer, 'base64'),
    })),
  });
  async function catalogFilePath(pathValue: string) {
    const actualPath = await realpath(resolve(root, pathValue));
    if (!actualPath.startsWith(`${root}${sep}`)) throw new ContractError('PC-MODULE-7008');
    return actualPath;
  }
  async function catalogFile(pathValue: string) {
    return readFile(await catalogFilePath(pathValue));
  }
  const catalogOwner: DeploymentModuleReleaseCatalog = {
    verify,
    verifyRetained,
    async lookup(manifestDigest) {
      const entry = catalog.releases.find((item) => item.manifestDigest === manifestDigest);
      if (entry === undefined) return undefined;
      const loaded = await Promise.all(
        Object.entries(entry)
          .filter(([field]) => field !== 'manifestDigest')
          .map(async ([field, pathValue]) => {
            return [field, await catalogFile(pathValue)] as const;
          }),
      );
      const bundle = Object.fromEntries(loaded) as unknown as ModuleReleaseBundle;
      const admitted = verify(bundle, Date.now());
      if (`sha256:${admitted.manifestDigest.toString('hex')}` !== manifestDigest)
        throw new ContractError('PC-MODULE-7008');
      return bundle;
    },
    async prepare(manifestDigests) {
      const started = performance.now();
      // Scope this cache to one preparation. Never cache signatures, current
      // signing trust or caller authority across requests or modules.
      const artifacts = new Map<string, { artifactDigest: Buffer; artifactLength: number }>();
      const prepared = new Map<string, RetainedModuleRelease>();
      for (const manifestDigest of manifestDigests) {
        if (prepared.has(manifestDigest)) continue;
        const entry = catalog.releases.find((item) => item.manifestDigest === manifestDigest);
        if (!entry) throw new ContractError('PC-MODULE-7008');
        const artifactPath = await catalogFilePath(entry.artifactBytes);
        let artifact = artifacts.get(artifactPath);
        if (!artifact) {
          const hash = createHash('sha256');
          let length = 0;
          for await (const chunk of createReadStream(artifactPath)) {
            length += chunk.length;
            hash.update(chunk);
          }
          artifact = { artifactDigest: hash.digest(), artifactLength: length };
          artifacts.set(artifactPath, artifact);
        }
        const loaded = await Promise.all(
          Object.entries(entry)
            .filter(([field]) => field !== 'manifestDigest' && field !== 'artifactBytes')
            .map(async ([field, pathValue]) => [field, await catalogFile(pathValue)] as const),
        );
        const bundle = { ...Object.fromEntries(loaded), ...artifact } as RetainedModuleRelease;
        const verified = verifyRetained(bundle, Date.now());
        if (`sha256:${verified.manifestDigest.toString('hex')}` !== manifestDigest)
          throw new ContractError('PC-MODULE-7008');
        prepared.set(manifestDigest, bundle);
      }
      try {
        console.info(
          JSON.stringify({
            event: 'module_artifacts_prepared',
            modules: prepared.size,
            distinctArchives: artifacts.size,
            artifactBytes: [...artifacts.values()].reduce(
              (sum, item) => sum + item.artifactLength,
              0,
            ),
            elapsedMs: Math.round(performance.now() - started),
          }),
        );
      } catch {
        /* Diagnostic output does not change verified preparation. */
      }
      return prepared;
    },
    async lookupSuccessorComparison(comparisonDigest) {
      if (trust.targetProfile !== 'local' || process.env.OPENPC_LOCAL_RUNTIME !== '1')
        throw new ContractError('PC-MODULE-7008');
      const entry = catalog.successorComparisons?.find(
        (item) => item.comparisonDigest === comparisonDigest,
      );
      if (!entry) return undefined;
      const bytes = await catalogFile(entry.comparisonBytes);
      if (
        bytes.length === 0 ||
        bytes.length > 65536 ||
        `sha256:${sha256(bytes)}` !== entry.comparisonDigest
      )
        throw new ContractError('PC-MODULE-7008');
      return bytes;
    },
    async lookupPublisherBinding(manifestDigest) {
      const bundle = await catalogOwner.lookup(manifestDigest);
      if (!bundle) return undefined;
      const now = Date.now();
      const admitted = verify(bundle, now);
      const publisherKeyId = `sha256:${admitted.signerKeyDigest.toString('hex')}`;
      const signer = trust.signers.find(
        (candidate) =>
          candidate.state === 'ACTIVE' &&
          candidate.validFromMs <= now &&
          now < candidate.validUntilMs &&
          `sha256:${sha256(Buffer.from(candidate.publicKeySpkiDer, 'base64'))}` === publisherKeyId,
      );
      if (!signer) throw new ContractError('PC-MODULE-7008');
      return Object.freeze({
        manifestDigest,
        artifactDigest: `sha256:${admitted.artifactDigest.toString('hex')}`,
        moduleName: admitted.manifest.metadata.id,
        moduleVersion: admitted.manifest.metadata.version,
        publisherKeyId,
        publisherPublicKeySpkiDer: Buffer.from(signer.publicKeySpkiDer, 'base64'),
        validUntilMs: signer.validUntilMs,
      });
    },
  };
  return catalogOwner;
}
