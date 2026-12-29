import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { participantEnvelopeInstallationSchema } from './profile.js';

/** Separate envelope key in the existing provider, with exact Participant mTLS
 * scope. Receipt keys and their grants remain unchanged. */
export async function participantEnvelopeProvider(root: string) {
  const directory = join(root, 'participant-envelope');
  let source: string;
  try {
    source = await readFile(join(directory, 'config.json'), 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw error;
  }
  const c = participantEnvelopeInstallationSchema.parse(JSON.parse(source));
  return {
    clients: [
      {
        participantId: c.participantId,
        privacyDomainId: c.privacyDomainId,
        credentialId: c.credentialId,
        workloadId: c.workloadId,
        environmentId: 'local',
        keyOwnerCredentialId: c.credentialId,
        certificate: await readFile(join(root, 'participant-module/client-cert.pem')),
        methods: ['SIGN_AUTHORITY_ENVELOPE', 'ORIGINAL_LOOKUP'] as const,
      },
    ],
    initialKeys: [
      {
        descriptor: c.descriptor,
        privateKeyPkcs8Der: await readFile(join(directory, 'signing-key.der')),
      },
    ],
  };
}
