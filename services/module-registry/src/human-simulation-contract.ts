import { privateForSchema } from '../../../packages/security-kernel/src/ptv-audience.js';
import { z } from 'zod';

const calldata = z
  .string()
  .regex(/^0x[0-9a-f]{8}(?:[0-9a-f]{2})*$/u)
  .max(262_146);
const base = {
  contractMethodPolicyId: z.uuidv7(),
  humanIdentitySubjectId: z.uuidv7(),
  assignmentId: z.uuidv7(),
  calldata,
};
/** Human reads and unsigned prospective writes are distinct closed requests. */
export const humanContractSimulationRequest = z.discriminatedUnion('method', [
  z.strictObject({ ...base, method: z.literal('eth_call') }),
  z.strictObject({
    ...base,
    method: z.literal('eth_sendRawTransaction'),
    privateFor: privateForSchema.optional(),
    walletBindingId: z.uuidv7(),
    unsignedTransaction: z
      .string()
      .regex(/^0x(?:[0-9a-f]{2})+$/u)
      .max(262_146),
  }),
]);
export const humanSimulationQuery = z.strictObject({
  method: z.enum(['eth_call', 'eth_sendRawTransaction', 'eth_getLogs']),
  search: z.string().trim().max(160).default(''),
  cursor: z.string().min(1).max(2048).optional(),
  limit: z.coerce.number().int().min(1).max(50).default(25),
});
export const humanSimulationChoice = z.strictObject({
  identitySubjectId: z.uuidv7(),
  principalId: z.uuidv7(),
  displayLabel: z.string().min(1).max(160),
  assignmentId: z.uuidv7(),
  roleId: z.string().min(1),
  roleName: z.string().min(1).max(160),
  walletBindingId: z.uuidv7().nullable(),
  chainId: z
    .string()
    .regex(/^[1-9][0-9]{0,19}$/u)
    .nullable(),
  walletAddress: z
    .string()
    .regex(/^0x[0-9a-f]{40}$/u)
    .nullable(),
});
export const humanSimulationPage = z.strictObject({
  items: z.array(humanSimulationChoice).max(50),
  nextCursor: z.string().nullable(),
  authorizedEmpty: z.boolean(),
});
