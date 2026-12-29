import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { z } from 'zod';
import { businessTransitionProfiles } from '../../packages/security-kernel/src/business-transition/profiles.generated.js';
import {
  moduleLifecycleOperations,
  moduleRegistrationOperation,
} from '../../packages/security-kernel/src/module-mutation-operations.js';
import { businessProviderDescriptorSchema } from '../../services/identity-service/src/domain/business-signing-provider.js';
import { moduleUpgradeProvider } from './participant-module-upgrade/provider.js';
import { moduleUpgradeProfile } from './participant-module-upgrade/profile.js';

const configured = z.strictObject({
  participantId: z.uuidv7(),
  privacyDomainId: z.uuidv7(),
  workloadId: z.uuidv7(),
  credentialId: z.uuidv7(),
  descriptor: businessProviderDescriptorSchema,
});

/** One explicitly provisioned Participant may use the local provider for module receipts. */
export async function participantModuleProvider(root: string) {
  const directory = join(root, 'participant-module');
  let source: string;
  try {
    source = await readFile(join(directory, 'config.json'), 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw error;
  }
  const config = configured.parse(JSON.parse(source));
  if (
    config.descriptor.participantId !== config.participantId ||
    config.descriptor.privacyDomainId !== config.privacyDomainId ||
    config.descriptor.workloadCredentialId !== config.credentialId
  )
    throw new Error('Invalid Participant signing scope');
  const operations = [
    moduleRegistrationOperation,
    ...moduleLifecycleOperations.filter((item) => item.operationClass !== 'UPDATE'),
  ];
  const profiles = businessTransitionProfiles.filter((profile) =>
    operations.some(
      (operation) =>
        operation.catalogOperationId === profile.catalogOperationId &&
        operation.actionIntentId === profile.actionIntentId,
    ),
  );
  if (profiles.length !== operations.length)
    throw new Error('Missing Participant module signing profiles');
  const upgrade = await moduleUpgradeProvider(root, config);
  const originalProfiles = profiles.map(({ profileId, profileVersion, profileDigest }) => ({
    profileId,
    profileVersion,
    profileDigest,
  }));
  const allowedKeys = [
    { signerId: config.descriptor.fingerprint, profiles: originalProfiles },
    ...(upgrade
      ? [{ signerId: upgrade.descriptor.fingerprint, profiles: [moduleUpgradeProfile()] }]
      : []),
  ];
  return {
    client: {
      participantId: config.participantId,
      privacyDomainId: config.privacyDomainId,
      credentialId: config.credentialId,
      workloadId: config.workloadId,
      environmentId: 'local',
      certificate: await readFile(join(directory, 'client-cert.pem')),
      methods: ['SIGN_RECEIPT'] as const,
      managedKeyOwners: [config.credentialId],
      signingProfiles: allowedKeys.flatMap((key) => key.profiles),
      receiptKeys: allowedKeys,
    },
    keys: [
      {
        descriptor: config.descriptor,
        privateKeyPkcs8Der: await readFile(join(directory, 'signing-key.der')),
      },
      ...(upgrade ? [upgrade] : []),
    ],
  };
}
