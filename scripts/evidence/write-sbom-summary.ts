import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { relative, resolve } from 'node:path';

import { writeValidatedJsonAtomically } from './atomic-json.mjs';

const root = process.cwd();
const inputs = [
  'Cargo.lock',
  'pnpm-lock.yaml',
  'package.json',
  'scripts/contracts/contract-manifest.json',
];
const artifacts = resolve(root, 'artifacts/i01');

const files = await Promise.all(
  inputs.map(async (path) => {
    const contents = await readFile(resolve(root, path));
    return {
      path,
      sha256: createHash('sha256').update(contents).digest('hex'),
    };
  }),
);

await writeValidatedJsonAtomically(resolve(artifacts, 'sbom-input-index.json'), {
  schemaVersion: '1.0',
  scope: 'I01 local deterministic dependency and contract inventory',
  files,
  deferred:
    'Release-grade SPDX/CycloneDX provenance remains an I09 and I11 supply-chain obligation.',
  repositoryRelativePath: relative(root, artifacts),
});
