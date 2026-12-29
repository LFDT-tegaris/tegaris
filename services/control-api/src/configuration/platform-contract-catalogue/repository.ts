import { assertConfiguredVersionIdentity } from './version-basis.js';
import type { Pool } from 'pg';
import type { z } from 'zod';
import type { IdentityRuntimeVerifier } from '../../../../identity-service/src/domain/identity-runtime-crypto.js';
import { AtomicConfigurationMutation } from '../persistence/atomic-mutation.js';
import { ConfigurationRepositoryError, type MutationContext } from '../persistence/types.js';
import { canonicalAbiBytes } from '../contract-assets.js';
import { sha256 } from '../digest.js';
import { MAX_ABI_SOURCE_BYTES } from '../contract-abi/provenance.js';
import { withPlatformCatalogueMutation, withPlatformCatalogueRead } from './authority.js';
import { ScopedConfigurationRead, type ReadContext } from '../persistence/scoped-read.js';
import { platformContractCatalogueRead } from '../../../../../packages/security-kernel/src/platform-contract-catalogue-operations.js';
import { resolveAllocationSelection } from './selection.js';
import { lockAllocationScope } from './allocation-ceiling.js';
import {
  readPlatformCatalogueCollection,
  type PlatformCatalogueCollectionQuery,
} from './collection.js';
import { materializeCatalogueProjection, type CatalogueProjectionSource } from './projection.js';
import { readAdoptionCandidates, type adoptionCandidateQuery } from './adoption-candidates.js';
import { readAllocationRecipientNames } from './recipient-names.js';
import type {
  importPlatformAbiSchema,
  createPlatformContractSchema,
  createPlatformVersionSchema,
  createPlatformAllocationSchema,
  changePlatformAllocationSchema,
  changePlatformVersionAvailabilitySchema,
} from './contracts.js';

export class PlatformContractCatalogueRepository {
  private readonly mutations: AtomicConfigurationMutation;
  private readonly reads: ScopedConfigurationRead;
  constructor(pool: Pool, verifier?: IdentityRuntimeVerifier) {
    this.mutations = new AtomicConfigurationMutation(pool, verifier);
    this.reads = new ScopedConfigurationRead(pool);
  }

  read(context: ReadContext, platformContextId: string) {
    const operation = platformContractCatalogueRead(context.catalogOperationId);
    if (
      !operation ||
      !('table' in operation) ||
      operation.actionIntentId !== context.actionIntentId ||
      operation.resourceType !== context.resourceType
    )
      throw new ConfigurationRepositoryError('PC-AUTH-0005');
    return this.reads.execute(context, (client) =>
      withPlatformCatalogueRead(client, context, platformContextId, async () => {
        // Identifiers come exclusively from the closed operation catalogue.
        const revision =
          operation.table === 'platform_abi_artifact' ? "'1'::text" : 'record.revision::text';
        const recipientJoin =
          operation.table === 'platform_contract_allocation'
            ? `left join control.participant recipient on recipient.participant_id=record.recipient_participant_id
             left join control.privacy_domain privacy on privacy.participant_id=record.recipient_participant_id
               and privacy.privacy_domain_id=record.recipient_privacy_domain_id`
            : '';
        const recipientView =
          operation.table === 'platform_contract_allocation'
            ? `||jsonb_build_object('recipient',jsonb_build_object('participantId',record.recipient_participant_id,
               'privacyDomainId',record.recipient_privacy_domain_id,'participantName',recipient.display_name,
               'privacyDomainName',privacy.domain_name,'available',
               recipient.state='ACTIVE' and recipient.archived_at is null and privacy.state='ACTIVE'))`
            : '';
        const selected = await client.query<{ record: unknown }>(
          `select (to_jsonb(record)-'canonical_abi_bytes'-'source_document'-'revision')
             ||jsonb_build_object('revision',${revision}) ${recipientView} as record
        from control.${operation.table} record ${recipientJoin}
        where record.${operation.key}=$1 and record.platform_context_id=$2`,
          [context.resourceId, platformContextId],
        );
        if (selected.rowCount !== 1) throw new ConfigurationRepositoryError('PC-FACT-4001');
        if (operation.table === 'platform_contract_allocation') {
          const record = selected.rows[0]!.record as Record<string, unknown>;
          const recipient = record.recipient as Record<string, unknown>;
          if (!recipient.participantName || !recipient.privacyDomainName) {
            const names = await readAllocationRecipientNames(client, context, platformContextId, [
              context.resourceId,
            ]);
            Object.assign(recipient, names.get(context.resourceId));
          }
          const projection = await client.query(
            `select logical_contract_id::text as "logicalContractId",abi_artifact_id::text as "abiArtifactId",
               runtime_binding_id::text as "runtimeBindingId" from control.platform_contract_projection
             where allocation_id=$1 and platform_context_id=$2`,
            [context.resourceId, platformContextId],
          );
          return {
            ...(selected.rows[0]!.record as Record<string, unknown>),
            projection: projection.rows[0] ?? null,
          };
        }
        if (operation.table === 'platform_contract_version') {
          const impact = await client.query(
            `select allocation.allocation_id::text id,allocation.state,allocation.revision::text,
               recipient.display_name as "participantName",privacy.domain_name as "privacyDomainName"
             from control.platform_contract_allocation allocation
             left join control.participant recipient on recipient.participant_id=allocation.recipient_participant_id
             left join control.privacy_domain privacy on privacy.participant_id=allocation.recipient_participant_id
               and privacy.privacy_domain_id=allocation.recipient_privacy_domain_id
             where allocation.platform_context_id=$1 and allocation.platform_contract_version_id=$2
             order by allocation.allocation_id limit 51`,
            [platformContextId, context.resourceId],
          );
          const names = await readAllocationRecipientNames(
            client,
            context,
            platformContextId,
            impact.rows
              .slice(0, 50)
              .filter((row) => !row.participantName || !row.privacyDomainName)
              .map((row) => row.id),
          );
          for (const allocation of impact.rows.slice(0, 50)) {
            const recipient = names.get(allocation.id);
            if (recipient)
              Object.assign(allocation, {
                participantName: recipient.participantName,
                privacyDomainName: recipient.privacyDomainName,
              });
          }
          return {
            ...(selected.rows[0]!.record as Record<string, unknown>),
            impact: { allocations: impact.rows.slice(0, 50), hasMore: impact.rows.length > 50 },
          };
        }
        return selected.rows[0]!.record;
      }),
    );
  }

  list(context: ReadContext, query: PlatformCatalogueCollectionQuery) {
    const operation = platformContractCatalogueRead(context.catalogOperationId);
    if (
      !operation ||
      !('table' in operation) ||
      operation.actionIntentId !== context.actionIntentId ||
      operation.resourceType !== context.resourceType
    )
      throw new ConfigurationRepositoryError('PC-AUTH-0005');
    return this.reads.execute(context, (client) =>
      withPlatformCatalogueRead(client, context, query.platformContextId, () =>
        readPlatformCatalogueCollection(client, context.catalogOperationId, query, context),
      ),
    );
  }

  adoptionCandidates(context: ReadContext, query: z.infer<typeof adoptionCandidateQuery>) {
    if (
      context.catalogOperationId !== 'CFG-OP-PLATFORM-READ-VERSION' ||
      context.actionIntentId !== 'ACT-CONTRACT_RUNTIME_BINDINGS_READ_RESOURCE-V1' ||
      context.resourceType !== 'contract-runtime-binding'
    )
      throw new ConfigurationRepositoryError('PC-AUTH-0005');
    return this.reads.execute(context, (client) =>
      withPlatformCatalogueRead(client, context, query.platformContextId, () =>
        readAdoptionCandidates(client, context, query),
      ),
    );
  }

  importAbi(context: MutationContext, input: z.infer<typeof importPlatformAbiSchema>) {
    return this.mutations.execute(context, (client, id) =>
      withPlatformCatalogueMutation(client, context, input.platformContextId, async () => {
        const bytes = canonicalAbiBytes(input.abi);
        const original = Buffer.from(input.sourceDocument, 'base64');
        try {
          if (
            original.length > MAX_ABI_SOURCE_BYTES ||
            original.toString('base64') !== input.sourceDocument ||
            sha256(bytes) !== input.abiDigest ||
            sha256(original) !== input.provenance.sourceDigest ||
            !canonicalAbiBytes(
              JSON.parse(
                new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(original),
              ),
            ).equals(bytes)
          )
            throw Error('Invalid ABI');
        } catch {
          throw new ConfigurationRepositoryError('PC-FACT-4001');
        }
        await client.query(
          `insert into control.platform_abi_artifact
        (platform_abi_artifact_id,platform_context_id,canonical_abi,canonical_abi_bytes,abi_digest,source_document,source_digest,provenance)
        values($1,$2,$3::jsonb,$4,$5,$6,$7,$8::jsonb)`,
          [
            id,
            input.platformContextId,
            JSON.stringify(input.abi),
            bytes,
            input.abiDigest,
            original,
            input.provenance.sourceDigest,
            JSON.stringify(input.provenance),
          ],
        );
        return { result: undefined, revision: '1', outboxEventType: 'platform-abi.imported.v1' };
      }),
    );
  }

  createContract(context: MutationContext, input: z.infer<typeof createPlatformContractSchema>) {
    return this.mutations.execute(context, (client, id) =>
      withPlatformCatalogueMutation(client, context, input.platformContextId, async () => {
        await client.query(
          `insert into control.platform_contract
        (platform_contract_id,platform_context_id,logical_name,display_name) values($1,$2,$3,$4)`,
          [id, input.platformContextId, input.logicalName, input.displayName],
        );
        return {
          result: undefined,
          revision: '1',
          outboxEventType: 'platform-contract.created.v1',
        };
      }),
    );
  }

  createVersion(context: MutationContext, input: z.infer<typeof createPlatformVersionSchema>) {
    return this.mutations.execute(context, (client, id) =>
      withPlatformCatalogueMutation(client, context, input.platformContextId, async () => {
        if (input.sourceVersionId) {
          const basis = await client.query<{ binding: Record<string, unknown>; revision: string }>(
            `select version.binding,version.revision::text revision from control.platform_contract_version version
             join control.platform_contract contract on contract.platform_context_id=version.platform_context_id
               and contract.platform_contract_id=version.platform_contract_id
             where version.platform_context_id=$1 and version.platform_contract_version_id=$2
               and version.state='ACTIVE' and contract.state='ACTIVE' for share of version,contract`,
            [input.platformContextId, input.sourceVersionId],
          );
          if (
            basis.rowCount !== 1 ||
            !basis.rows[0] ||
            basis.rows[0].revision !== input.expectedSourceVersionRevision
          )
            throw new ConfigurationRepositoryError('PC-FACT-4001');
          assertConfiguredVersionIdentity(basis.rows[0].binding, input);
        }
        const abiId = input.abiArtifactId.slice(-36),
          contractId = input.logicalContractId.slice(-36);
        const source = await client.query(
          `select 1 from control.platform_abi_artifact abi
        join control.platform_contract contract on contract.platform_context_id=abi.platform_context_id
        where abi.platform_context_id=$1 and abi.platform_abi_artifact_id=$2 and abi.abi_digest=$3
          and contract.platform_contract_id=$4 and contract.state='ACTIVE' for share of contract`,
          [input.platformContextId, abiId, input.abiDigest, contractId],
        );
        if (source.rowCount !== 1) throw new ConfigurationRepositoryError('PC-FACT-4001');
        const commandFields = new Set([
          'actionIntentId',
          'actionIntentDigest',
          'reason',
          'resourceId',
          'platformContextId',
          'sourceVersionId',
          'expectedSourceVersionRevision',
        ]);
        const binding = Object.fromEntries(
          Object.entries(input).filter(([field]) => !commandFields.has(field)),
        );
        await client.query(
          `insert into control.platform_contract_version
        (platform_contract_version_id,platform_context_id,platform_contract_id,platform_abi_artifact_id,version_label,binding,binding_digest)
        values($1,$2,$3,$4,$5,$6::jsonb,$7)`,
          [
            id,
            input.platformContextId,
            contractId,
            abiId,
            input.abiVersion,
            JSON.stringify(binding),
            sha256(binding),
          ],
        );
        return {
          result: undefined,
          revision: '1',
          outboxEventType: 'platform-contract-version.created.v1',
        };
      }),
    );
  }

  changeVersionAvailability(
    context: MutationContext,
    input: z.infer<typeof changePlatformVersionAvailabilitySchema>,
  ) {
    return this.mutations.execute(context, (client) =>
      withPlatformCatalogueMutation(client, context, input.platformContextId, async () => {
        const selected = await client.query<{
          revision: string;
          state: string;
          contractState: string;
        }>(
          `select version.revision::text,version.state,contract.state as "contractState"
           from control.platform_contract_version version
           join control.platform_contract contract on contract.platform_context_id=version.platform_context_id
             and contract.platform_contract_id=version.platform_contract_id
           where version.platform_context_id=$1 and version.platform_contract_version_id=$2
           for update of version for share of contract`,
          [input.platformContextId, input.versionId],
        );
        const current = selected.rows[0];
        if (selected.rowCount !== 1 || !current)
          throw new ConfigurationRepositoryError('PC-FACT-4001');
        if (
          current.revision !== input.expectedVersionRevision ||
          current.state === 'RETIRED' ||
          current.state === input.state
        )
          throw new ConfigurationRepositoryError('PC-DATA-6007');
        if (input.state === 'ACTIVE' && current.contractState !== 'ACTIVE')
          throw new ConfigurationRepositoryError('PC-FACT-4001');
        // Policy admission already takes the matching shared scope fence.
        // Bound and order recipient locks before changing the source state.
        const recipients = await client.query<{ participant: string; privacy: string }>(
          `select distinct recipient_participant_id::text participant,recipient_privacy_domain_id::text privacy
           from control.platform_contract_allocation where platform_context_id=$1 and platform_contract_version_id=$2
           order by participant,privacy limit 4097`,
          [input.platformContextId, input.versionId],
        );
        if (recipients.rows.length > 4096) throw new ConfigurationRepositoryError('PC-DATA-6007');
        for (const recipient of recipients.rows)
          await lockAllocationScope(client, recipient.participant, recipient.privacy);
        const updated = await client.query(
          `update control.platform_contract_version set state=$3,revision=revision+1
           where platform_context_id=$1 and platform_contract_version_id=$2 and revision=$4::bigint`,
          [input.platformContextId, input.versionId, input.state, input.expectedVersionRevision],
        );
        if (updated.rowCount !== 1) throw new ConfigurationRepositoryError('PC-DATA-6007');
        return {
          result: undefined,
          revision: (BigInt(current.revision) + 1n).toString(),
          outboxEventType: 'platform-contract-version.availability-changed.v1',
        };
      }),
    );
  }

  createAllocation(
    context: MutationContext,
    input: z.infer<typeof createPlatformAllocationSchema>,
  ) {
    return this.mutations.execute(context, (client, id) =>
      withPlatformCatalogueMutation(client, context, input.platformContextId, async () => {
        const source = await client.query<
          CatalogueProjectionSource & {
            versionId: string;
            platformContractId: string;
            revision: string;
            state: 'ACTIVE' | 'QUARANTINED' | 'RETIRED';
            abiDigest: string;
            canonicalAbi: readonly unknown[];
          }
        >(
          `select version.platform_contract_version_id::text as "versionId",version.platform_contract_id::text as "platformContractId",version.revision::text revision,version.state,
          abi.abi_digest as "abiDigest",abi.canonical_abi as "canonicalAbi",
          abi.canonical_abi_bytes as "canonicalAbiBytes",abi.provenance,
          version.binding,contract.logical_name as "logicalName",contract.display_name as "displayName"
        from control.platform_contract_version version
        join control.platform_abi_artifact abi on abi.platform_context_id=version.platform_context_id
          and abi.platform_abi_artifact_id=version.platform_abi_artifact_id
        join control.platform_contract contract on contract.platform_context_id=version.platform_context_id
          and contract.platform_contract_id=version.platform_contract_id and contract.state='ACTIVE'
        where version.platform_context_id=$1 and version.platform_contract_version_id=$2 for share of version,contract`,
          [input.platformContextId, input.selection.versionId],
        );
        if (source.rowCount !== 1 || !source.rows[0])
          throw new ConfigurationRepositoryError('PC-FACT-4001');
        if (
          input.expectedVersionRevision !== undefined &&
          source.rows[0].revision !== input.expectedVersionRevision
        )
          throw new ConfigurationRepositoryError('PC-FACT-4001');
        const value = resolveAllocationSelection(source.rows[0], input.selection);
        await lockAllocationScope(
          client,
          value.recipientParticipantId,
          value.recipientPrivacyDomainId,
        );
        const projection = await materializeCatalogueProjection(
          client,
          context,
          source.rows[0],
          {
            participantId: value.recipientParticipantId,
            privacyDomainId: value.recipientPrivacyDomainId,
          },
          input.adoptExistingBindingId,
        );
        await client.query(
          `insert into control.platform_contract_allocation
        (allocation_id,platform_context_id,platform_contract_version_id,recipient_participant_id,recipient_privacy_domain_id,method_signatures,event_signatures)
        values($1,$2,$3,$4,$5,$6::text[],$7::text[])`,
          [
            id,
            input.platformContextId,
            value.versionId,
            value.recipientParticipantId,
            value.recipientPrivacyDomainId,
            value.methodSignatures,
            value.eventSignatures,
          ],
        );
        await client.query(
          `insert into control.platform_contract_projection
           (allocation_id,platform_context_id,recipient_participant_id,recipient_privacy_domain_id,
            logical_contract_id,abi_artifact_id,runtime_binding_id) values($1,$2,$3,$4,$5,$6,$7)`,
          [
            id,
            input.platformContextId,
            value.recipientParticipantId,
            value.recipientPrivacyDomainId,
            projection.logicalContractId,
            projection.abiArtifactId,
            projection.runtimeBindingId,
          ],
        );
        return {
          result: undefined,
          revision: '1',
          outboxEventType: 'platform-contract-allocation.created.v1',
        };
      }),
    );
  }

  changeAllocation(
    context: MutationContext,
    input: z.infer<typeof changePlatformAllocationSchema>,
  ) {
    return this.mutations.execute(context, (client) =>
      withPlatformCatalogueMutation(client, context, input.platformContextId, async () => {
        const selected = await client.query<{
          revision: string;
          versionId: string;
          state: 'ACTIVE' | 'QUARANTINED' | 'RETIRED';
          contractState: string;
          abiDigest: string;
          canonicalAbi: readonly unknown[];
          recipientParticipantId: string;
          recipientPrivacyDomainId: string;
          methodSignatures: string[];
          eventSignatures: string[];
        }>(
          `select allocation.revision::text,version.platform_contract_version_id::text as "versionId",
             version.state,contract.state as "contractState",abi.abi_digest as "abiDigest",abi.canonical_abi as "canonicalAbi",
             allocation.recipient_participant_id::text as "recipientParticipantId",
             allocation.recipient_privacy_domain_id::text as "recipientPrivacyDomainId",
             allocation.method_signatures as "methodSignatures",allocation.event_signatures as "eventSignatures"
           from control.platform_contract_allocation allocation
           join control.platform_contract_version version on version.platform_context_id=allocation.platform_context_id
             and version.platform_contract_version_id=allocation.platform_contract_version_id
           join control.platform_contract contract on contract.platform_context_id=version.platform_context_id
             and contract.platform_contract_id=version.platform_contract_id
           join control.platform_abi_artifact abi on abi.platform_context_id=version.platform_context_id
             and abi.platform_abi_artifact_id=version.platform_abi_artifact_id
           where allocation.platform_context_id=$1 and allocation.allocation_id=$2
           for update of allocation for share of version,contract`,
          [input.platformContextId, input.allocationId],
        );
        const current = selected.rows[0];
        if (selected.rowCount !== 1 || !current)
          throw new ConfigurationRepositoryError('PC-FACT-4001');
        if (current.revision !== input.expectedAllocationRevision)
          throw new ConfigurationRepositoryError('PC-DATA-6007');
        await lockAllocationScope(
          client,
          current.recipientParticipantId,
          current.recipientPrivacyDomainId,
        );
        let methods = current.methodSignatures,
          events = current.eventSignatures;
        if (input.state === 'ACTIVE') {
          if (current.contractState !== 'ACTIVE')
            throw new ConfigurationRepositoryError('PC-FACT-4001');
          const resolved = resolveAllocationSelection(current, {
            versionId: current.versionId,
            recipientParticipantId: current.recipientParticipantId,
            recipientPrivacyDomainId: current.recipientPrivacyDomainId,
            methods: input.methods,
            events: input.events,
          });
          methods = [...resolved.methodSignatures];
          events = [...resolved.eventSignatures];
        }
        const updated = await client.query(
          `update control.platform_contract_allocation set method_signatures=$3::text[],event_signatures=$4::text[],
             state=$5,revision=revision+1 where platform_context_id=$1 and allocation_id=$2 and revision=$6::bigint`,
          [
            input.platformContextId,
            input.allocationId,
            methods,
            events,
            input.state,
            input.expectedAllocationRevision,
          ],
        );
        if (updated.rowCount !== 1) throw new ConfigurationRepositoryError('PC-DATA-6007');
        return {
          result: undefined,
          revision: '1',
          outboxEventType: 'platform-contract-allocation.changed.v1',
        };
      }),
    );
  }
}
