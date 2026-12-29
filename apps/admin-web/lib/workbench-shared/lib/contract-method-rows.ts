import { abiMethods } from './abi-functions';
import type { ContractCatalogueItem } from './contract-catalogue';
type Permission = Extract<ContractCatalogueItem, { category: 'methods' }>['record'];
export type AbiFunction = ReturnType<typeof abiMethods>[number];
export type MethodRow = {
  key: string;
  signature: string;
  abiId: string;
  method?: AbiFunction;
  permission?: Permission;
  otherAbi: boolean;
};
export function contractMethodRows(
  source: readonly unknown[],
  abiId: string,
  permissions: readonly Permission[],
): MethodRow[] {
  const functions = abiMethods(source);
  const declared = source.filter(
    (value) =>
      typeof value === 'object' && value !== null && 'type' in value && value.type === 'function',
  ).length;
  if (
    declared !== functions.length ||
    functions.some(
      (method) => !['pure', 'view', 'nonpayable', 'payable'].includes(method.mutability),
    )
  )
    throw Error('Unreadable ABI functions.');
  const signatures = new Set(functions.map((method) => method.signature));
  if (signatures.size !== functions.length)
    throw Error('Ambiguous duplicate ABI function signatures.');
  const rows: MethodRow[] = [];
  for (const method of functions) {
    const matches = permissions.filter(
      (permission) =>
        permission.abiArtifactId === abiId && permission.canonicalSignature === method.signature,
    );
    if (matches.length)
      for (const permission of matches)
        rows.push({
          key: permission.contractMethodPolicyId,
          signature: method.signature,
          abiId,
          method,
          permission,
          otherAbi: false,
        });
    else
      rows.push({
        key: abiId + ':' + method.signature,
        signature: method.signature,
        abiId,
        method,
        otherAbi: false,
      });
  }
  for (const permission of permissions) {
    if (permission.abiArtifactId === abiId && signatures.has(permission.canonicalSignature))
      continue;
    rows.push({
      key: permission.contractMethodPolicyId,
      signature: permission.canonicalSignature,
      abiId: permission.abiArtifactId,
      permission,
      otherAbi: permission.abiArtifactId !== abiId,
    });
  }
  return rows;
}
