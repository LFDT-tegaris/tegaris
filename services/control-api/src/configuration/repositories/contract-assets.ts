import {
  assertContractCatalogueContext,
  readLogicalContractCatalogue,
  readContractMethodCatalogue,
  readContractMethodCatalogueSummary,
  readContractMethodSimulationSummary,
  contractMethodRecord,
} from '../contract-abi/asset-catalogue.js';
import {
  ptvFactAdmissionProfileSchema,
  type PtvFactAdmissionProfile,
} from '../ptv/fact-profile.js';
import { ptvRecipientPolicySchema, type PtvRecipientPolicy } from '../ptv/recipient-policy.js';
import type { ContractMethodPolicyRecord } from '../ptv/contract-method-types.js';
import {
  readContractMethodPolicy,
  readMethodArgumentVersion,
  readMethodSelectorCollision,
  lockContractMethodAbi,
} from '../ptv/contract-method-reads.js';
import { insertContractMethodPolicy } from '../ptv/contract-method-writes.js';
import { transactionPolicySchema, type TransactionPolicy } from '../transaction-policy.js';
import { readBindingEvents } from '../contract-abi/read-events.js';
import { readBindingMethods } from '../contract-abi/read-methods.js';
import { assertAllocatedSignature } from '../platform-contract-catalogue/allocation-ceiling.js';
import { availableRecipientAllocation } from '../platform-contract-catalogue/recipient-reads.js';
import { MAX_ABI_SOURCE_BYTES } from '../contract-abi/provenance.js';
import { readBindingCatalogue } from '../contract-abi/catalogue-query.js';
import { bindingRecord, type RuntimeBindingRecord } from '../contract-abi/binding-record.js';
import type { ListRequest } from '../pagination.js';
import { contractReadActions } from '../../../../../packages/security-kernel/src/contract-read-actions.js';
export type { RuntimeBindingRecord } from '../contract-abi/binding-record.js';
import type { Pool, PoolClient } from 'pg';
import type { IdentityRuntimeVerifier } from '../../../../identity-service/src/domain/identity-runtime-crypto.js';

import {
  assertAbiContainsFunction,
  assertArgumentRulesMatchAbi,
  canonicalAbiBytes,
  ruleDigest,
  selectorFor,
} from '../contract-assets.js';
import { sha256 } from '../digest.js';
import { AtomicConfigurationMutation } from '../persistence/atomic-mutation.js';
import { ScopedConfigurationRead, type ReadContext } from '../persistence/scoped-read.js';
import {
  ConfigurationRepositoryError,
  configurationErrorCodes,
  type MutationContext,
  type OperationRecord,
} from '../persistence/types.js';

export type { AbiArtifactRecord } from '../contract-abi/abi-read.js';
import {
  abiRecord,
  abiProjection,
  readAbiCatalogue,
  type AbiArtifactRecord,
} from '../contract-abi/abi-read.js';

export interface LogicalContractRecord {
  readonly logicalContractId: string;
  readonly logicalName: string;
  readonly displayName: string;
  readonly policyGenerationDigest: string | null;
  readonly revision: string;
  readonly createdAt: string;
}

export interface ArgumentRuleVersionRecord {
  readonly argumentRuleVersionId: string;
  readonly runtimeBindingId: string;
  readonly abiArtifactId: string;
  readonly canonicalSignature: string;
  readonly version: string;
  readonly ruleDigest: string;
  readonly state: string;
  readonly namedSetVersions: readonly {
    readonly ownerId: string;
    readonly setId: string;
    readonly version: string;
    readonly digest: string;
  }[];
  readonly rules: readonly {
    readonly parameterPath: string;
    readonly operandType: string;
    readonly operator: string;
    readonly values: readonly (string | boolean)[];
  }[];
  readonly policyGenerationDigest: string | null;
  readonly revision: string;
  readonly createdAt: string;
}

export type { ContractMethodPolicyRecord } from '../ptv/contract-method-types.js';

const urn = (value: string) => `urn:openpc:resource:${value}`;
const timestamp = (value: string) =>
  new Date(value).toISOString().replace(/\.([0-9]{3})Z$/u, '.$1000Z');

async function configurationPolicyProvenance(
  client: PoolClient,
  context: MutationContext,
): Promise<string | null> {
  const result = await client.query<{ digest: string | null }>(
    'select openpc.configuration_policy_provenance($1::uuid,$2::uuid) as digest',
    [context.authorization.participantId, context.authorization.privacyDomainId],
  );
  if (result.rowCount !== 1) throw new ConfigurationRepositoryError('PC-DATA-6001');
  return result.rows[0]!.digest;
}

export class ContractAssetRepository {
  private readonly mutations: AtomicConfigurationMutation;
  private readonly reads: ScopedConfigurationRead;

  constructor(
    private readonly pool: Pool,
    identityRuntimeVerifier?: IdentityRuntimeVerifier,
  ) {
    this.mutations = new AtomicConfigurationMutation(pool, identityRuntimeVerifier);
    this.reads = new ScopedConfigurationRead(pool);
  }

  async createAbiArtifact(
    context: MutationContext,
    input: {
      readonly abi: readonly unknown[];
      readonly sourceDocument: string;
      readonly provenance: {
        readonly source: string;
        readonly locator: string;
        readonly retrievedAt: string;
        readonly sourceDigest: string;
      };
      readonly abiDigest: string;
    },
  ): Promise<OperationRecord> {
    return this.mutations.execute(context, async (client, abiArtifactId) => {
      // Reusable catalogue metadata has administrative provenance in this
      // atomic mutation, independent of any serving policy generation.
      const policyDigest = null;
      const canonicalBytes = canonicalAbiBytes(input.abi);
      const sourceBytes = Buffer.from(input.sourceDocument, 'base64');
      let sourceAbi: unknown;
      try {
        if (
          sourceBytes.length > MAX_ABI_SOURCE_BYTES ||
          sourceBytes.toString('base64') !== input.sourceDocument
        )
          throw new Error('Invalid ABI source encoding or size');
        const text = new TextDecoder('utf-8', {
          fatal: true,
          ignoreBOM: true,
        }).decode(sourceBytes);
        sourceAbi = JSON.parse(text);
      } catch {
        throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
      }
      if (
        sha256(canonicalBytes) !== input.abiDigest ||
        sha256(sourceBytes) !== input.provenance.sourceDigest ||
        !Array.isArray(sourceAbi) ||
        !canonicalAbiBytes(sourceAbi).equals(canonicalBytes)
      ) {
        throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
      }
      await client.query(
        `insert into control.abi_artifact
          (abi_artifact_id,participant_id,privacy_domain_id,provenance_source,provenance_locator,
           provenance_retrieved_at,provenance_source_digest,canonical_abi_bytes,canonical_abi,
           abi_digest,policy_generation_digest)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11)`,
        [
          abiArtifactId,
          context.authorization.participantId,
          context.authorization.privacyDomainId,
          input.provenance.source,
          input.provenance.locator,
          input.provenance.retrievedAt,
          input.provenance.sourceDigest,
          canonicalBytes,
          JSON.stringify(input.abi),
          input.abiDigest,
          policyDigest,
        ],
      );
      return {
        result: undefined,
        revision: '1',
        outboxEventType: 'abi-artifact.imported.v1',
      };
    });
  }

  async getAbiArtifact(context: ReadContext): Promise<AbiArtifactRecord> {
    return this.reads.execute(context, async (client) => {
      const selected = await client.query(
        `select ${abiProjection} from control.abi_artifact where abi_artifact_id=$1`,
        [context.resourceId],
      );
      if (selected.rowCount !== 1) throw new ConfigurationRepositoryError('PC-FACT-4001');
      return abiRecord(selected.rows[0] as Parameters<typeof abiRecord>[0]);
    });
  }

  async getLogicalContract(context: ReadContext): Promise<LogicalContractRecord> {
    return this.reads.execute(context, async (client) => {
      const selected = await client.query<LogicalContractRecord>(
        `select logical_contract_id as "logicalContractId",logical_name as "logicalName",
                display_name as "displayName",policy_generation_digest as "policyGenerationDigest",
                revision::text,created_at::text as "createdAt"
           from control.logical_contract_asset asset
          where asset.logical_contract_id=$1 and ${availableRecipientAllocation('asset', 'logical_contract_id')}`,
        [context.resourceId],
      );
      if (selected.rowCount !== 1) throw new ConfigurationRepositoryError('PC-FACT-4001');
      const row = selected.rows[0]!;
      return {
        ...row,
        logicalContractId: urn(row.logicalContractId),
        createdAt: timestamp(row.createdAt),
      };
    });
  }

  async getRuntimeBinding(context: ReadContext): Promise<RuntimeBindingRecord> {
    return this.reads.execute(context, async (client) => {
      const selected = await client.query<RuntimeBindingRecord>(
        `select binding.runtime_binding_id as "runtimeBindingId",
                binding.logical_contract_id as "logicalContractId",
                binding.abi_artifact_id as "abiArtifactId",binding.chain_id as "chainId",
                binding.network_id as "networkId",binding.genesis_digest as "genesisDigest",
                binding.contract_address as "contractAddress",binding.code_digest as "codeDigest",
                binding.proxy_address as "proxyAddress",
                binding.implementation_address as "implementationAddress",
                binding.implementation_code_digest as "implementationCodeDigest",
                artifact.abi_digest as "abiDigest",binding.abi_version as "abiVersion",binding.state,
                binding.transaction_policy as "transactionPolicy",
                binding.policy_generation_digest as "policyGenerationDigest",binding.revision::text,
                binding.created_at::text as "createdAt"
           from control.contract_runtime_binding binding
           join control.abi_artifact artifact on artifact.participant_id=binding.participant_id
            and artifact.privacy_domain_id=binding.privacy_domain_id
            and artifact.abi_artifact_id=binding.abi_artifact_id
          where binding.runtime_binding_id=$1 and binding.state='BOUND'
            and ${availableRecipientAllocation('binding', 'runtime_binding_id')}`,
        [context.resourceId],
      );
      if (selected.rowCount !== 1) throw new ConfigurationRepositoryError('PC-FACT-4001');
      const row = selected.rows[0]!;
      return bindingRecord(row);
    });
  }

  async getRuntimeBindingMethods(context: ReadContext, includeAbi = false) {
    return this.reads.execute(context, (client) =>
      readBindingMethods(
        client,
        {
          participantId: context.authorization.participantId,
          privacyDomainId: context.authorization.privacyDomainId,
          runtimeBindingId: context.resourceId,
        },
        includeAbi,
      ),
    );
  }

  async getRuntimeBindingEvents(context: ReadContext, includeAbi = false) {
    return this.reads.execute(context, (client) =>
      readBindingEvents(
        client,
        {
          participantId: context.authorization.participantId,
          privacyDomainId: context.authorization.privacyDomainId,
          runtimeBindingId: context.resourceId,
        },
        includeAbi,
      ),
    );
  }

  async listLogicalContracts(context: ReadContext, request: ListRequest) {
    assertContractCatalogueContext(
      context,
      request,
      contractReadActions.logicalContracts,
      contractReadActions.logicalContract,
    );
    return this.reads.execute(context, (client) => readLogicalContractCatalogue(client, request));
  }
  async listContractMethodPolicies(context: ReadContext, request: ListRequest) {
    assertContractCatalogueContext(
      context,
      request,
      contractReadActions.methods,
      contractReadActions.method,
    );
    return this.reads.execute(context, (client) => readContractMethodCatalogue(client, request));
  }
  async listContractMethodPolicySummaries(context: ReadContext, request: ListRequest) {
    assertContractCatalogueContext(
      context,
      request,
      contractReadActions.methods,
      contractReadActions.method,
    );
    return this.reads.execute(context, (client) =>
      readContractMethodCatalogueSummary(client, request),
    );
  }
  async listContractMethodPolicySimulationSummaries(context: ReadContext, request: ListRequest) {
    assertContractCatalogueContext(
      context,
      request,
      contractReadActions.methods,
      contractReadActions.method,
    );
    return this.reads.execute(context, (client) =>
      readContractMethodSimulationSummary(client, request),
    );
  }
  async listAbiArtifacts(context: ReadContext, request: ListRequest, summary = false) {
    assertContractCatalogueContext(
      context,
      request,
      contractReadActions.abis,
      contractReadActions.abi,
    );
    return this.reads.execute(context, (client) => readAbiCatalogue(client, request, summary));
  }
  async listRuntimeBindings(context: ReadContext, request: ListRequest, summary = false) {
    assertContractCatalogueContext(
      context,
      request,
      contractReadActions.bindings,
      contractReadActions.binding,
    );
    return this.reads.execute(context, (client) => readBindingCatalogue(client, request, summary));
  }

  async getArgumentRuleVersion(context: ReadContext): Promise<ArgumentRuleVersionRecord> {
    return this.reads.execute(context, async (client) => {
      const selected = await client.query<
        Omit<ArgumentRuleVersionRecord, 'namedSetVersions' | 'rules'>
      >(
        `select argument_rule_version_id as "argumentRuleVersionId",
                runtime_binding_id as "runtimeBindingId",abi_artifact_id as "abiArtifactId",
                canonical_signature as "canonicalSignature",version,rule_digest as "ruleDigest",state,
                policy_generation_digest as "policyGenerationDigest",revision::text,
                created_at::text as "createdAt"
           from control.typed_argument_rule_version where argument_rule_version_id=$1`,
        [context.resourceId],
      );
      if (selected.rowCount !== 1) throw new ConfigurationRepositoryError('PC-FACT-4001');
      const namedSets = await client.query<{
        readonly ownerId: string;
        readonly setId: string;
        readonly version: string;
        readonly digest: string;
      }>(
        `select owner_id as "ownerId",set_id as "setId",version,version_digest as digest
           from control.argument_rule_named_set_binding
          where argument_rule_version_id=$1 order by owner_id,set_id,version`,
        [context.resourceId],
      );
      const rules = await client.query<{
        readonly parameterPath: string;
        readonly operandType: string;
        readonly operator: string;
        readonly values: readonly string[];
      }>(
        `select parameter_path as "parameterPath",operand_type as "operandType",operator,
                scalar_values as values
           from control.typed_argument_rule where argument_rule_version_id=$1
          order by ordinal::integer`,
        [context.resourceId],
      );
      const row = selected.rows[0]!;
      return {
        ...row,
        argumentRuleVersionId: urn(row.argumentRuleVersionId),
        runtimeBindingId: urn(row.runtimeBindingId),
        abiArtifactId: urn(row.abiArtifactId),
        namedSetVersions: namedSets.rows.map((value) => ({
          ...value,
          ownerId: urn(value.ownerId),
        })),
        rules: rules.rows.map((rule) => ({
          ...rule,
          values:
            rule.operandType === 'BOOLEAN'
              ? rule.values.map((value) => value === 'true')
              : rule.values,
        })),
        createdAt: timestamp(row.createdAt),
      };
    });
  }

  async getContractMethodPolicy(context: ReadContext): Promise<ContractMethodPolicyRecord> {
    return this.reads.execute(context, async (client) => {
      const selected = await readContractMethodPolicy(client, [context.resourceId]);
      if (selected.rowCount !== 1)
        throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
      return contractMethodRecord(selected.rows[0]!);
    });
  }

  async createLogicalContract(
    context: MutationContext,
    input: { readonly logicalName: string; readonly displayName: string },
  ): Promise<OperationRecord> {
    return this.mutations.execute(context, async (client, logicalContractId) => {
      // Reusable catalogue metadata has administrative provenance in this
      // atomic mutation, independent of any serving policy generation.
      const policyDigest = null;
      await client.query(
        `insert into control.logical_contract_asset
          (logical_contract_id,participant_id,privacy_domain_id,logical_name,display_name,policy_generation_digest)
         values ($1,$2,$3,$4,$5,$6)`,
        [
          logicalContractId,
          context.authorization.participantId,
          context.authorization.privacyDomainId,
          input.logicalName,
          input.displayName,
          policyDigest,
        ],
      );
      return {
        result: undefined,
        revision: '1',
        outboxEventType: 'logical-contract.created.v1',
      };
    });
  }

  async createRuntimeBinding(
    context: MutationContext,
    input: {
      readonly logicalContractId: string;
      readonly chainId: string;
      readonly networkId: string;
      readonly genesisDigest: string;
      readonly contractAddress: string;
      readonly codeDigest: string;
      readonly proxyAddress?: string;
      readonly implementationAddress?: string;
      readonly implementationCodeDigest?: string;
      readonly abiArtifactId: string;
      readonly abiDigest: string;
      readonly abiVersion: string;
      readonly transactionPolicy?: TransactionPolicy;
    },
  ): Promise<OperationRecord> {
    const transactionPolicy =
      input.transactionPolicy === undefined
        ? null
        : transactionPolicySchema.parse(input.transactionPolicy);
    return this.mutations.execute(context, async (client, runtimeBindingId) => {
      // Reusable catalogue metadata has administrative provenance in this
      // atomic mutation, independent of any serving policy generation.
      const policyDigest = null;
      const inserted = await client.query(
        `insert into control.contract_runtime_binding
          (runtime_binding_id,participant_id,privacy_domain_id,logical_contract_id,chain_id,network_id,
           genesis_digest,contract_address,code_digest,proxy_address,implementation_address,
           implementation_code_digest,abi_artifact_id,abi_version,policy_generation_digest,transaction_policy)
         select $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,artifact.abi_artifact_id,$14,$15,$17::jsonb
           from control.abi_artifact artifact
          where artifact.abi_artifact_id=$13 and artifact.abi_digest=$16`,
        [
          runtimeBindingId,
          context.authorization.participantId,
          context.authorization.privacyDomainId,
          input.logicalContractId,
          input.chainId,
          input.networkId,
          input.genesisDigest,
          input.contractAddress,
          input.codeDigest,
          input.proxyAddress ?? null,
          input.implementationAddress ?? null,
          input.implementationCodeDigest ?? null,
          input.abiArtifactId,
          input.abiVersion,
          policyDigest,
          input.abiDigest,
          transactionPolicy === null ? null : JSON.stringify(transactionPolicy),
        ],
      );
      if (inserted.rowCount !== 1) throw new ConfigurationRepositoryError('PC-FACT-4001');
      return {
        result: undefined,
        revision: '1',
        outboxEventType: 'contract-runtime-binding.created.v1',
      };
    });
  }

  async createArgumentRuleVersion(
    context: MutationContext,
    input: {
      readonly runtimeBindingId: string;
      readonly abiArtifactId: string;
      readonly abiDigest: string;
      readonly canonicalSignature: string;
      readonly version: string;
      readonly namedSetVersions: readonly {
        readonly ownerId: string;
        readonly setId: string;
        readonly version: string;
        readonly digest: string;
      }[];
      readonly rules: readonly {
        readonly parameterPath: string;
        readonly operandType: string;
        readonly operator: string;
        readonly values: readonly (string | boolean)[];
      }[];
    },
  ): Promise<OperationRecord> {
    const digest = ruleDigest({
      canonicalSignature: input.canonicalSignature,
      namedSetVersions: input.namedSetVersions,
      rules: input.rules,
      version: input.version,
    });
    return this.mutations.execute(context, async (client, argumentRuleVersionId) => {
      await assertAllocatedSignature(
        client,
        { ...context.authorization, runtimeBindingId: input.runtimeBindingId },
        'METHOD',
        input.canonicalSignature,
      );
      const policyDigest = await configurationPolicyProvenance(client, context);
      const owner = await client.query<{
        readonly canonicalAbi: readonly unknown[];
      }>(
        `select artifact.canonical_abi as "canonicalAbi"
           from control.contract_runtime_binding binding
           join control.abi_artifact artifact on artifact.participant_id=binding.participant_id
            and artifact.privacy_domain_id=binding.privacy_domain_id
            and artifact.abi_artifact_id=binding.abi_artifact_id
          where binding.runtime_binding_id=$1 and binding.abi_artifact_id=$2
            and artifact.abi_digest=$3 and binding.state='BOUND' for share of binding,artifact`,
        [input.runtimeBindingId, input.abiArtifactId, input.abiDigest],
      );
      if (owner.rowCount !== 1) throw new ConfigurationRepositoryError('PC-FACT-4001');
      try {
        assertArgumentRulesMatchAbi(
          owner.rows[0]!.canonicalAbi,
          input.canonicalSignature,
          input.rules,
        );
      } catch {
        throw new ConfigurationRepositoryError('PC-FACT-4001');
      }
      await client.query(
        `insert into control.typed_argument_rule_version
          (argument_rule_version_id,participant_id,privacy_domain_id,runtime_binding_id,
           abi_artifact_id,canonical_signature,version,rule_digest,policy_generation_digest,state)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,'ACTIVE')`,
        [
          argumentRuleVersionId,
          context.authorization.participantId,
          context.authorization.privacyDomainId,
          input.runtimeBindingId,
          input.abiArtifactId,
          input.canonicalSignature,
          input.version,
          digest,
          policyDigest,
        ],
      );
      for (const namedSet of input.namedSetVersions) {
        await client.query(
          `insert into control.argument_rule_named_set_binding
            (participant_id,privacy_domain_id,argument_rule_version_id,owner_id,set_id,version,version_digest)
           values ($1,$2,$3,$4,$5,$6,$7)`,
          [
            context.authorization.participantId,
            context.authorization.privacyDomainId,
            argumentRuleVersionId,
            namedSet.ownerId,
            namedSet.setId,
            namedSet.version,
            namedSet.digest,
          ],
        );
      }
      for (const [ordinal, rule] of input.rules.entries()) {
        await client.query(
          `insert into control.typed_argument_rule
            (participant_id,privacy_domain_id,argument_rule_version_id,ordinal,parameter_path,
             operand_type,operator,scalar_values)
           values ($1,$2,$3,$4,$5,$6,$7,$8)`,
          [
            context.authorization.participantId,
            context.authorization.privacyDomainId,
            argumentRuleVersionId,
            String(ordinal),
            rule.parameterPath,
            rule.operandType,
            rule.operator,
            rule.values.map(String),
          ],
        );
      }
      return {
        result: undefined,
        revision: '1',
        outboxEventType: 'typed-argument-rule-version.activated.v1',
      };
    });
  }

  async createContractMethodPolicy(
    context: MutationContext,
    input: {
      readonly runtimeBindingId: string;
      readonly abiArtifactId: string;
      readonly abiDigest: string;
      readonly canonicalSignature: string;
      readonly selector: string;
      readonly effect: string;
      readonly requiredRoles: readonly string[];
      readonly approvalRequirement: string;
      readonly mfaRequirement: string;
      readonly environments: readonly string[];
      readonly argumentRuleVersionId?: string;
      readonly rpcMethodPolicyDigest: string;
      readonly nestedCallSetDigest: string;
      readonly ptvRecipientPolicy?: PtvRecipientPolicy;
      readonly ptvFactAdmissionProfile?: PtvFactAdmissionProfile;
    },
  ): Promise<OperationRecord> {
    return this.mutations.execute(context, async (client, contractMethodPolicyId) => {
      await assertAllocatedSignature(
        client,
        { ...context.authorization, runtimeBindingId: input.runtimeBindingId },
        'METHOD',
        input.canonicalSignature,
      );
      const policyDigest = await configurationPolicyProvenance(client, context);
      const owner = await lockContractMethodAbi(client, [
        input.runtimeBindingId,
        input.abiArtifactId,
        input.abiDigest,
      ]);
      if (owner.rowCount !== 1 || selectorFor(input.canonicalSignature) !== input.selector) {
        throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
      }
      try {
        if (
          (input.ptvRecipientPolicy === undefined) !==
          (input.ptvFactAdmissionProfile === undefined)
        )
          throw new Error('Incomplete PTV source profile');
        if (input.ptvRecipientPolicy !== undefined && input.effect !== 'WRITE')
          throw new Error('Private transaction admission requires a write method');

        assertAbiContainsFunction(owner.rows[0]!.canonicalAbi, input.canonicalSignature);
        if (input.ptvRecipientPolicy !== undefined) {
          const policy = ptvRecipientPolicySchema.parse(input.ptvRecipientPolicy);
          const profile = ptvFactAdmissionProfileSchema.parse(input.ptvFactAdmissionProfile);
          const binding = owner.rows[0]!;
          if (
            profile.participantId !== context.authorization.participantId ||
            profile.privacyDomainId !== context.authorization.privacyDomainId ||
            profile.chainId !== binding.chainId ||
            profile.networkId !== binding.networkId ||
            `sha256:${profile.genesisDigest}` !== binding.genesisDigest
          )
            throw new Error('PTV source profile does not match binding');
          if (
            policy.namedSet &&
            policy.namedSet.ownerParticipantId !== context.authorization.participantId
          )
            throw new Error('Foreign PTV set');
        }
      } catch {
        throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
      }
      const collision = await readMethodSelectorCollision(client, [
        input.runtimeBindingId,
        input.selector,
        input.canonicalSignature,
      ]);
      if (collision.rowCount !== 0) throw new ConfigurationRepositoryError('PC-DATA-6001');
      if (input.argumentRuleVersionId !== undefined) {
        const rules = await readMethodArgumentVersion(client, [
          input.argumentRuleVersionId,
          input.runtimeBindingId,
          input.abiArtifactId,
          input.canonicalSignature,
        ]);
        if (rules.rowCount !== 1)
          throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
      }
      await insertContractMethodPolicy(client, [
        contractMethodPolicyId,
        context.authorization.participantId,
        context.authorization.privacyDomainId,
        input.runtimeBindingId,
        input.abiArtifactId,
        input.canonicalSignature,
        input.selector,
        input.effect,
        input.requiredRoles,
        input.approvalRequirement,
        input.mfaRequirement,
        input.environments,
        input.argumentRuleVersionId ?? null,
        input.rpcMethodPolicyDigest,
        input.nestedCallSetDigest,
        policyDigest,
        null, // Retired receiver column remains empty; audience is explicit.
        input.ptvRecipientPolicy === undefined ? null : JSON.stringify(input.ptvRecipientPolicy),
        input.ptvFactAdmissionProfile === undefined
          ? null
          : JSON.stringify(input.ptvFactAdmissionProfile),
      ]);
      return {
        result: undefined,
        revision: '1',
        outboxEventType: 'contract-method-policy.activated.v1',
      };
    });
  }
}
