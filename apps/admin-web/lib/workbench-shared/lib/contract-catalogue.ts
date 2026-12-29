import { z } from 'zod';
import { eventActorSchema } from './event-contracts';

export const contractCategories = [
  { id: 'assets', label: 'Logical contracts', kind: 'contract-asset', action: 'Register contract' },
  { id: 'abis', label: 'ABI library', kind: 'contract-abi', action: 'Import ABI' },
  {
    id: 'bindings',
    label: 'Deployed contracts',
    kind: 'contract-binding',
    action: 'Register deployment',
  },
  {
    id: 'methods',
    label: 'Method permissions',
    kind: 'contract-method',
    action: 'Configure method',
  },
] as const;
export type ContractCategory = (typeof contractCategories)[number]['id'];
export const contractCategorySchema = z.enum(['assets', 'abis', 'bindings', 'methods']);
const base = {
  revision: z.string(),
  createdAt: z.string(),
  policyGenerationDigest: z.string().nullable(),
};
export const logicalContractView = z.object({
  ...base,
  logicalContractId: z.string(),
  logicalName: z.string(),
  displayName: z.string(),
});
export const abiView = z.object({
  ...base,
  abiArtifactId: z.string(),
  abiDigest: z.string(),
  canonicalAbi: z.array(z.unknown()),
  provenance: z.object({
    source: z.string(),
    locator: z.string(),
    retrievedAt: z.string(),
    sourceDigest: z.string(),
  }),
});
export const bindingView = z.object({
  ...base,
  runtimeBindingId: z.string(),
  logicalContractId: z.string(),
  abiArtifactId: z.string(),
  logicalName: z.string().optional(),
  displayName: z.string().optional(),
  chainId: z.string(),
  networkId: z.string(),
  genesisDigest: z.string(),
  contractAddress: z.string(),
  codeDigest: z.string(),
  abiDigest: z.string(),
  abiVersion: z.string(),
  state: z.enum(['BOUND', 'QUARANTINED', 'RETIRED']),
  proxyAddress: z.string().nullable(),
  implementationAddress: z.string().nullable(),
  implementationCodeDigest: z.string().nullable(),
});
export const methodView = z.object({
  ...base,
  contractMethodPolicyId: z.string(),
  runtimeBindingId: z.string(),
  abiArtifactId: z.string(),
  canonicalSignature: z.string(),
  selector: z.string(),
  effect: z.string(),
  requiredRoles: z.array(z.string()),
  approvalRequirement: z.string(),
  mfaRequirement: z.string(),
  environments: z.array(z.string()),
  state: z.string(),
  ptvRecipientPolicy: z.unknown().nullable(),
  ptvFactAdmissionProfile: z.unknown().nullable(),
  rpcMethodPolicyDigest: z.string(),
  nestedCallSetDigest: z.string(),
  argumentRuleVersionId: z.string().nullable(),
});
export const methodSummaryView = methodView.pick({
  contractMethodPolicyId: true,
  runtimeBindingId: true,
  abiArtifactId: true,
  canonicalSignature: true,
  selector: true,
  revision: true,
  requiredRoles: true,
  approvalRequirement: true,
  state: true,
});
export const contractCatalogueItem = z.discriminatedUnion('category', [
  z.object({ category: z.literal('assets'), record: logicalContractView }),
  z.object({ category: z.literal('abis'), record: abiView }),
  z.object({ category: z.literal('bindings'), record: bindingView }),
  z.object({ category: z.literal('methods'), record: methodView }),
]);
export type ContractCatalogueItem = z.infer<typeof contractCatalogueItem>;
export const contractCatalogueListItem = z.discriminatedUnion('category', [
  z.object({ category: z.literal('assets'), record: logicalContractView }),
  z.object({ category: z.literal('abis'), record: abiView.omit({ canonicalAbi: true }) }),
  z.object({ category: z.literal('bindings'), record: bindingView }),
  z.object({ category: z.literal('methods'), record: methodView }),
]);
export type ContractCatalogueListItem = z.infer<typeof contractCatalogueListItem>;
export const contractCataloguePage = z.object({
  actor: eventActorSchema,
  items: z.array(contractCatalogueListItem),
  nextCursor: z.string().nullable(),
  total: z.string().nullable(),
  completeness: z.enum(['COMPLETE', 'UNKNOWN']),
  authorizedEmpty: z.boolean(),
});
export const contractCatalogueDetail = z.object({
  actor: eventActorSchema,
  item: contractCatalogueItem,
});
export const contractRequestPage = z.object({
  actor: eventActorSchema,
  items: z.array(
    z.object({
      approvalRequestId: z.string(),
      actionIntentId: z.string(),
      state: z.enum(['REQUESTED', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED']),
      createdAt: z.string(),
      updatedAt: z.string(),
      makerSubjectRef: z.string(),
      checkerSubjectRef: z.string().nullable(),
      revision: z.string(),
    }),
  ),
  nextCursor: z.string().nullable(),
});
export function contractRecordId(item: ContractCatalogueListItem) {
  switch (item.category) {
    case 'assets':
      return item.record.logicalContractId;
    case 'abis':
      return item.record.abiArtifactId;
    case 'bindings':
      return item.record.runtimeBindingId;
    case 'methods':
      return item.record.contractMethodPolicyId;
  }
}
