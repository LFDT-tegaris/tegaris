import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parseModuleUiManifest } from '../../../services/module-registry/src/domain/module-ui-manifest.js';

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const moduleRoot = path.join(repositoryRoot, 'policies/modules/generated');

function sha256(value: Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}

describe('authenticated C17 module source qualification', () => {
  it('preserves all 33 original UI documents without treating conformance signatures as runtime trust', async () => {
    const packageRoot = process.env.OPENPC_C17_PACKAGE_ROOT;
    expect(path.isAbsolute(packageRoot ?? '')).toBe(true);
    const registry = JSON.parse(
      await readFile(path.join(packageRoot!, 'SPECIFICATIONS/UI/ui-registry.json'), 'utf8'),
    ) as { moduleUiRegistrations: unknown[] };
    expect(registry.moduleUiRegistrations).toHaveLength(33);
    for (const value of registry.moduleUiRegistrations)
      expect(parseModuleUiManifest(value)).toEqual(value);
  });
  it('matches every generated input to the authenticated package', async () => {
    const packageRoot = process.env.OPENPC_C17_PACKAGE_ROOT;
    expect(path.isAbsolute(packageRoot ?? '')).toBe(true);
    const index = JSON.parse(
      await readFile(path.join(moduleRoot, 'generated-source-index.json'), 'utf8'),
    ) as { readonly files: ReadonlyArray<{ readonly path: string; readonly sha256: string }> };
    for (const file of index.files) {
      const sourcePath = file.path.startsWith('SPECIFICATIONS/MODULES/')
        ? path.join(moduleRoot, file.path.replace('SPECIFICATIONS/MODULES/', ''))
        : path.join(packageRoot!, file.path);
      expect(sha256(await readFile(sourcePath))).toBe(file.sha256);
    }
  }, 30_000);
});
