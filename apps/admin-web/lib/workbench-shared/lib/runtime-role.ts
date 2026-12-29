import { z } from 'zod';
import { authorityRoleClasses } from '../../../../../packages/security-kernel/src/authority-role-classes';
import { runtimeInvocationCapabilities } from '../../../../../packages/security-kernel/src/runtime-invocation-capabilities';

export const runtimeRoleProjectionFields = {
  roleClass: z.literal(authorityRoleClasses.runtime).optional(),
  runtimeCapabilityIds: z.array(z.enum(runtimeInvocationCapabilities)).max(7).optional(),
};
export interface RuntimeRoleMetadata {
  roleClass?: typeof authorityRoleClasses.runtime;
  runtimeCapabilityIds?: readonly string[];
}
export function runtimeRoleMetadata(value: RuntimeRoleMetadata) {
  return value.roleClass === authorityRoleClasses.runtime
    ? { roleClass: value.roleClass, runtimeCapabilityIds: value.runtimeCapabilityIds }
    : {};
}
export function sameRuntimeRoleMetadata(left: RuntimeRoleMetadata, right: RuntimeRoleMetadata) {
  return (
    left.roleClass === right.roleClass &&
    JSON.stringify(left.runtimeCapabilityIds) === JSON.stringify(right.runtimeCapabilityIds)
  );
}
