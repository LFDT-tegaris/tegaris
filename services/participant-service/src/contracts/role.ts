import { z } from 'zod';
import { runtimeInvocationCapabilities } from '../../../../packages/security-kernel/src/runtime-invocation-capabilities.js';
import { authorityRoleClasses } from '../../../../packages/security-kernel/src/authority-role-classes.js';

const base = { roleId: z.uuidv7(), displayName: z.string().trim().min(1).max(160) };
const unique = (values: readonly string[]) => new Set(values).size === values.length;
export const administrativeRoleCreate = z.strictObject({
  ...base,
  actionIntentIds: z
    .array(z.string().regex(/^ACT-[A-Z0-9_]+-V[1-9][0-9]*$/u))
    .max(256)
    .refine(unique),
  permissionOperationIds: z.array(z.string().min(1).max(256)).min(1).max(256).refine(unique),
});
/** Empty invocation capabilities are valid for a visibility-only role. The
 * RPC policy still authorizes reads; a role cannot invent a disclosure grant. */
export const runtimeRoleCreate = z.strictObject({
  ...base,
  roleClass: z.literal(authorityRoleClasses.runtime),
  actionIntentIds: z.array(z.never()).length(0),
  permissionOperationIds: z.array(z.never()).length(0),
  runtimeCapabilityIds: z.array(z.enum(runtimeInvocationCapabilities)).max(7).refine(unique),
});
export const roleCreate = z.union([administrativeRoleCreate, runtimeRoleCreate]);
