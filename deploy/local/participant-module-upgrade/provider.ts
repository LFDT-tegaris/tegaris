import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { moduleUpgradeSigningSchema } from './profile.js';

/** Optional additional key for the existing authenticated module client. */
export async function moduleUpgradeProvider(
  root: string,
  caller: {
    participantId: string;
    privacyDomainId: string;
    credentialId: string;
    workloadId: string;
  },
) {
  const directory = join(root, 'participant-module-upgrade');
  let source: string;
  try {
    source = await readFile(join(directory, 'config.json'), 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw error;
  }
  const config = moduleUpgradeSigningSchema.parse(JSON.parse(source));
  for (const key of ['participantId', 'privacyDomainId', 'credentialId', 'workloadId'] as const)
    if (config[key] !== caller[key])
      throw new Error('Module upgrade caller differs from installed transport');
  return {
    descriptor: config.descriptor,
    privateKeyPkcs8Der: await readFile(join(directory, 'signing-key.der')),
  };
}
