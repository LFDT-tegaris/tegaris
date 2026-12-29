// Standalone local dependency. This does not create application credentials,
// grants, policies, approvals or signing keys in the Control database.
import { readFile } from 'node:fs/promises';
import { createFixtureSigningProvider } from './providers/signing-provider-fixture.js';
import { businessTransitionProfiles } from '../../packages/security-kernel/src/business-transition/profiles.generated.js';
import { installFoundationPolicySigner } from './foundation-policy-signing.js';
import { participantModuleProvider } from './participant-module-provider.js';
import { platformCeilingProvider } from './platform-ceiling-signing/provider.js';
import { platformCeilingProfile } from './platform-ceiling-signing/profile.js';
import { participantEnvelopeProvider } from './participant-envelope-signing/provider.js';

const read = (name: string) => readFile(`/run/secrets/${name}`);
const apiCredential = '018f0000-0000-7000-8000-000000000195';
const scope = {
  participantId: '018f0000-0000-7000-8000-000000000101',
  privacyDomainId: '018f0000-0000-7000-8000-000000000201',
  environmentId: 'local',
  managedKeyOwners: [apiCredential],
};
const participantModule = await participantModuleProvider('/provider');
const platformCeiling = await platformCeilingProvider('/provider');
const participantEnvelope = await participantEnvelopeProvider('/provider');
const provider = await createFixtureSigningProvider({
  root: '/provider',
  certificate: await read('business_provider_server_cert'),
  privateKey: await read('business_provider_server_key'),
  ca: await read('business_provider_ca'),
  ...(participantEnvelope ? { envelope: participantEnvelope } : {}),
  initialKeys: [...(participantModule?.keys ?? []), ...(platformCeiling ? [platformCeiling] : [])],
  clients: [
    {
      ...scope,
      credentialId: apiCredential,
      workloadId: '018f0000-0000-7000-8000-000000000196',
      certificate: await read('business_api_cert'),
      methods: ['INSPECT', 'PROVE', 'SIGN_RECEIPT'],
      ...(platformCeiling
        ? {
            receiptKeys: [
              {
                signerId: platformCeiling.descriptor.fingerprint,
                profiles: [platformCeilingProfile()],
              },
            ],
          }
        : {}),
      signingProfiles: businessTransitionProfiles.map(
        ({ profileId, profileVersion, profileDigest }) => ({
          profileId,
          profileVersion,
          profileDigest,
        }),
      ),
    },
    {
      ...scope,
      credentialId: '018f0000-0000-7000-8000-000000000198',
      workloadId: '018f0000-0000-7000-8000-000000000199',
      certificate: await read('business_worker_cert'),
      methods: ['INSPECT', 'PREPARE', 'DISTRIBUTE', 'REVOKE', 'RETIRE'],
      signingProfiles: [],
    },
    ...(participantModule ? [participantModule.client] : []),
  ],
});
installFoundationPolicySigner(provider.server, read);
provider.server.listen(3007, '0.0.0.0');
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => void provider.close().then(() => process.exit(0)));
}
