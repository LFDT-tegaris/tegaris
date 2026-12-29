import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { platformCeilingSigningSchema } from './profile.js';

/** Optional separate receipt key loaded by the existing signing-provider. */
export async function platformCeilingProvider(root: string) {
  const directory = join(root, 'platform-ceiling');
  let source: string;
  try {
    source = await readFile(join(directory, 'config.json'), 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw error;
  }
  const config = platformCeilingSigningSchema.parse(JSON.parse(source));
  return {
    descriptor: config.descriptor,
    privateKeyPkcs8Der: await readFile(join(directory, 'signing-key.der')),
  };
}
