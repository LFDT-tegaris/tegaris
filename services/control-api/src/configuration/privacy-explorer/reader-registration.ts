import { chainIdSchema } from '../../../../identity-service/src/domain/chain-id.js';
import { z } from 'zod';
import { sha256CanonicalJson } from '../../privacy-explorer/canonical.js';
import { digestSchema } from '../resource-contracts.js';

export const incomingReaderKind = 'OPENOS_READER_V1' as const;

// Only public registration details are reviewed. The digest covers the exact
// deployment bytes, including service peers, certificate pins and field limits.
export const incomingReader = z
  .strictObject({
    kind: z.literal(incomingReaderKind),
    environment: z.string().regex(/^[a-z][a-z0-9-]{2,31}$/),
    participantId: z.uuid(),
    privacyDomainId: z.uuid(),
    targetId: z.uuid(),
    chainId: chainIdSchema,
    clientId: z.string().min(1).max(128),
    callback: z.url().refine((value) => value.startsWith('https://') && !/[?#]/.test(value)),
    deploymentDigest: digestSchema,
    maximumDeadlineAt: z.iso.datetime({ offset: true }),
    digest: digestSchema,
  })
  .refine(({ digest, ...body }) => sha256CanonicalJson(body) === digest);
