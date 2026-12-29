import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import { createHttpBusinessSigningProvider } from '../../identity-service/src/domain/http-business-signing-provider.js';
import { createProviderBusinessReceiptSigner } from '../../identity-service/src/domain/provider-business-receipt-signer.js';
import type { BusinessReceiptSigningCapability } from '../../identity-service/src/domain/business-receipt-signer.js';

const scopeSchema = z.strictObject({
  participantId: z.uuidv7(),
  privacyDomainId: z.uuidv7(),
  credentialId: z.uuidv7(),
});

/** Optional explicit local setup; it does not grant Participant or runtime authority. */
export async function participantModuleSigning(config: {
  readonly origin: string;
  readonly trustCa: Buffer;
  readonly fallback: BusinessReceiptSigningCapability;
}) {
  let source: string;
  try {
    source = await readFile('/config/participant-module-signing.json', 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT')
      return { signer: config.fallback, close: () => {} };
    throw error;
  }
  const scope = scopeSchema.parse(JSON.parse(source));
  const transport = createHttpBusinessSigningProvider({
    origin: config.origin,
    trustCa: config.trustCa,
    certificate: await readFile('/run/secrets/participant_module_client_cert'),
    privateKey: await readFile('/run/secrets/participant_module_client_key'),
  });
  const participantSigner = createProviderBusinessReceiptSigner(transport, scope.credentialId);
  const signer: BusinessReceiptSigningCapability = {
    sign(request) {
      const trust = request.trust;
      return trust.participantId === scope.participantId &&
        trust.privacyDomainId === scope.privacyDomainId &&
        trust.workloadCredentialId === scope.credentialId
        ? participantSigner.sign(request)
        : config.fallback.sign(request);
    },
  };
  return { signer, close: () => transport.close() };
}
