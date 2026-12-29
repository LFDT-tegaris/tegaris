/** A role limits a governed assignment. Neither class supplies permission by
 * name, membership, invitation acceptance or role creation alone. */
export const authorityRoleClasses = Object.freeze({
  administrative: 'ADMINISTRATIVE',
  runtime: 'RUNTIME',
} as const);
