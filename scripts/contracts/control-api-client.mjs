/** Regenerate the public client with the repository's ESM import convention.
 * @hey-api/openapi-ts and TypeScript versions are pinned in package.json.
 */
import { createClient } from '@hey-api/openapi-ts';

await createClient({
  input: 'schemas/openapi/openpc-control-api.openapi.yaml',
  output: {
    path: process.argv[2] ?? 'generated/typescript/openapi',
    module: { extension: '.js' },
  },
  plugins: ['@hey-api/typescript', '@hey-api/sdk', '@hey-api/client-fetch'],
  logs: { file: false, level: 'silent' },
});
