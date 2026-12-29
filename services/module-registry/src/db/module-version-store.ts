import type { PoolClient } from 'pg';
import { ContractError, moduleErrors } from '../domain/errors.js';
import { sha256 } from '../../../control-api/src/configuration/digest.js';
import { uuidV7 } from '../domain/operation-id.js';
import type { RetainedModuleRelease, VerifiedModuleRelease } from '../domain/module-release.js';

/** Caller retains its scoped admission fence and transaction. A release version
 * is immutable globally, including when another Participant already admitted it. */
export async function retainModuleReleaseVersion(
  client: PoolClient,
  release: VerifiedModuleRelease,
  bundle: RetainedModuleRelease,
): Promise<string> {
  const manifest = release.manifest;
  await client.query('select pg_advisory_xact_lock(hashtextextended($1,0))', [
    `module-release:${manifest.metadata.id}`,
  ]);
  const prior = await client.query<{
    moduleVersionId: string;
    manifestDigest: Buffer;
    payloadCbor: Buffer | null;
    artifactDigest: Buffer | null;
    artifactLength: string | null;
  }>(
    `select module_version_id::text as "moduleVersionId",manifest_digest as "manifestDigest",release_payload_cbor as "payloadCbor",release_artifact_digest as "artifactDigest",release_artifact_length::text as "artifactLength"
     from control.module_version where module_id=$1 and semantic_version=$2`,
    [manifest.metadata.id, manifest.metadata.version],
  );
  if (prior.rowCount !== 0) {
    if (
      prior.rowCount !== 1 ||
      !prior.rows[0]!.manifestDigest.equals(release.manifestDigest) ||
      !prior.rows[0]!.payloadCbor?.equals(release.payloadCbor) ||
      !prior.rows[0]!.artifactDigest?.equals(release.artifactDigest) ||
      prior.rows[0]!.artifactLength !== String(bundle.artifactLength)
    )
      throw new ContractError(moduleErrors.staleState);
    return prior.rows[0]!.moduleVersionId;
  }
  await client.query(
    `insert into control.module_registration(module_id,display_name,owner,state)
     values($1,$2,'LS-MODULE-REGISTRY','ADMITTED') on conflict(module_id) do nothing`,
    [manifest.metadata.id, manifest.metadata.displayName],
  );
  const versionId = uuidV7();
  await client.query(
    `insert into control.module_version
      (module_version_id,module_id,semantic_version,manifest_cbor,manifest_digest,cose_sign1,
       sbom_digest,provenance_digest,build_receipt_digest,release_manifest_json,release_artifact_digest,release_artifact_length,
       release_sbom,release_provenance,release_build_receipt,release_configuration_json,
       release_payload_cbor,release_signer_key_digest)
     values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
    [
      versionId,
      manifest.metadata.id,
      manifest.metadata.version,
      release.manifestCbor,
      release.manifestDigest,
      release.coseSign1,
      release.sbomDigest,
      release.provenanceDigest,
      release.buildReceiptDigest,
      bundle.manifestBytes,
      release.artifactDigest,
      bundle.artifactLength,
      bundle.sbomBytes,
      bundle.provenanceBytes,
      bundle.buildReceiptBytes,
      bundle.configurationBytes,
      release.payloadCbor,
      release.signerKeyDigest,
    ],
  );
  for (const capability of manifest.capabilities.provided) {
    await client.query(
      `insert into control.module_capability(module_version_id,capability_id,contract_digest) values($1,$2,$3)`,
      [versionId, capability.capabilityId, Buffer.from(sha256(capability).slice(7), 'hex')],
    );
  }
  for (const dependency of manifest.dependencies) {
    await client.query(
      `insert into control.module_dependency(consumer_module_version_id,edge_id,
       provider_module_id,capability_id,semantic_version,provider_manifest_digest) values($1,$2,$3,$4,$5,$6)`,
      [
        versionId,
        dependency.edgeId,
        dependency.providerModuleId,
        dependency.capabilityId,
        dependency.version,
        Buffer.from(dependency.manifestDigest.slice(7), 'hex'),
      ],
    );
  }
  return versionId;
}
