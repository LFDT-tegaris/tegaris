import { z } from 'zod';

const blockNumber = z
  .string()
  .regex(/^(?:0|[1-9][0-9]{0,19})$/u)
  .refine(
    (value) => /^(?:0|[1-9][0-9]{0,19})$/u.test(value) && BigInt(value) <= 18446744073709551615n,
    'Block number exceeds the supported exact range',
  );
const rawDigest = z.string().regex(/^[0-9a-f]{64}$/u);

/** Public, reviewed bounds only. Provider endpoints and TLS material stay private. */
export const readBlockAuthoritySchema = z.discriminatedUnion('mode', [
  z.strictObject({
    mode: z.literal('PINNED'),
    block_number: blockNumber,
    block_hash: rawDigest,
    state_root: rawDigest,
  }),
  z
    .strictObject({
      mode: z.literal('CANONICAL_RANGE'),
      minimum_block: blockNumber,
      maximum_block: blockNumber,
    })
    .refine(
      (value) =>
        /^(?:0|[1-9][0-9]{0,19})$/u.test(value.minimum_block) &&
        /^(?:0|[1-9][0-9]{0,19})$/u.test(value.maximum_block) &&
        BigInt(value.minimum_block) <= BigInt(value.maximum_block),
      'Canonical read bounds must be finite and ordered',
    ),
]);
