import { canonicalJson, sha256 } from './digest.js';

const version = {
  type: 'string',
  pattern: '^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$',
};

/** Local versioned-release admission derived from the deployment's frozen R1
 * schema. Preserve that original schema/digest for historical releases. Only
 * release/capability/dependency versions and this new schema identity change;
 * all other constraints remain exact. This supplies no publisher or actor trust.
 */
export function moduleSuccessorManifestSchema(base: object) {
  const schema = structuredClone(base) as {
    $id: string;
    properties: { metadata: { properties: { version: { const?: string } } } };
    $defs: {
      capability: { properties: { version: { const?: string } } };
      dependency: { properties: { version: { const?: string } } };
    };
  };
  if (
    schema.$id !== 'urn:openpc:schema:module-manifest:v1' ||
    schema.properties.metadata.properties.version.const !== '1.0.0' ||
    schema.$defs.capability.properties.version.const !== '1.0.0' ||
    schema.$defs.dependency.properties.version.const !== '1.0.0'
  )
    throw new Error('Unsupported frozen module manifest schema');
  const derived = schema as unknown as Record<string, unknown>;
  schema.$id = 'urn:openpc:schema:local-module-successor-manifest:v1';
  Object.assign(schema.properties.metadata.properties, { version: { ...version } });
  Object.assign(schema.$defs.capability.properties, { version: { ...version } });
  Object.assign(schema.$defs.dependency.properties, { version: { ...version } });
  const bytes = Buffer.from(canonicalJson(derived));
  return { schema: derived, bytes, digest: `sha256:${sha256(bytes)}` };
}
