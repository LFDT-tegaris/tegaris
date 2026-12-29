import type { Pool } from 'pg';
import { z } from 'zod';
import type { BoundAuthority } from '../../../identity-service/src/db/authority-fence.js';
import { participantAdministrativeReadActions } from '../../../../packages/security-kernel/src/administrative-operations.js';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { policyLifecycleModuleId } from '@openpc/security-kernel';
import { canonicalAbiBytes } from '../../../control-api/src/configuration/contract-assets.js';
import { describeAbiEvents } from '../../../control-api/src/configuration/contract-abi/event-catalogue.js';
import { sha256 } from '../../../control-api/src/configuration/digest.js';
import { ConfigurationRepositoryError } from '../../../control-api/src/configuration/persistence/types.js';
import {
  validatePolicySemantics,
  type PolicySemanticDocument,
} from '../domain/policy-semantics.js';
import { eventPolicyIdentity } from '../domain/event-policy-identity.js';
import { ContractError, policyErrors } from '../domain/errors.js';
import { resourceReadAuthoritySql } from './resource-read-authority.js';
import { assertActionIntent, inScope, type PublicApprovalScope } from './public-approval-store.js';
import { requireParticipantModule } from './module-lifecycle-store.js';
import type { RetainedModuleReleaseVerifier } from './module-release-store.js';

export interface EventSummarySource {
  readonly versionId: string;
  readonly policyId: string;
  readonly semanticVersion: string;
  readonly digest: string;
  readonly document: PolicySemanticDocument;
  readonly identity: ReturnType<typeof eventPolicyIdentity>;
  readonly scope: PublicApprovalScope;
}

function isInvalidEvent(error: unknown) {
  return error instanceof ContractError && error.code === policyErrors.invalidSemantics;
}

function uniqueAuthorities(values: readonly BoundAuthority[]) {
  return [...new Map(values.map((value) => [JSON.stringify(value), value])).values()];
}

/** Read canonical sources only after every selected version has a current fenced authority. */
export async function readEventSummarySources(
  pool: Pool,
  selected: readonly { versionId: string; scope: PublicApprovalScope }[],
): Promise<EventSummarySource[]> {
  if (!selected.length) return [];
  const base = selected[0]!.scope;
  return inScope(
    pool,
    base,
    async (client) => {
      await assertActionIntent(client, base, 'READ', ['policy-version']);
      const rows = await client.query<{
        version_id: string;
        policy_id: string;
        version: string;
        bytes: Buffer;
        digest: Buffer;
      }>(
        `select version.policy_version_id::text version_id,version.policy_id::text policy_id,
        version.version,version.semantic_cbor bytes,version.semantic_digest digest
       from control.policy_version version where version.participant_id=$1 and version.privacy_domain_id=$2
        and version.policy_version_id=any($3::uuid[])
        and ${resourceReadAuthoritySql(participantAdministrativeReadActions.policyVersion, 'version.policy_version_id')}`,
        [
          base.participantId,
          base.privacyDomainId,
          selected.map((item) => item.versionId),
          base.principalId,
          base.authority.sessionId,
        ],
      );
      const authority = new Map(selected.map((item) => [item.versionId, item.scope]));
      const items: EventSummarySource[] = [];
      for (const row of rows.rows) {
        try {
          const source = validatePolicySemantics(Array.from(row.bytes), 'DECODE_SEMANTICS');
          if (
            !source.digest.equals(row.digest) ||
            source.document.participantId !== base.participantId ||
            source.document.privacyDomainId !== base.privacyDomainId
          )
            throw new ContractError(policyErrors.invalidSemantics);
          items.push({
            versionId: row.version_id,
            policyId: row.policy_id,
            semanticVersion: row.version,
            digest: row.digest.toString('hex'),
            document: source.document,
            identity: eventPolicyIdentity(source.document, row.policy_id),
            scope: authority.get(row.version_id)!,
          });
        } catch (error) {
          if (isInvalidEvent(error)) continue;
          throw error;
        }
      }
      return items;
    },
    async () => ({ authorities: selected.slice(1).map((item) => item.scope.authority) }),
  );
}

export interface EventSummaryAdmission {
  readonly source: EventSummarySource;
  readonly bindingAuthority: BoundAuthority;
}

/** Batch pinned metadata and separately authorized names; full event details stay on the exact read. */
export async function readEventSummaryMetadata(
  pool: Pool,
  selected: readonly EventSummaryAdmission[],
) {
  if (!selected.length) return [];
  const base = selected[0]!.source.scope;
  const authorities = uniqueAuthorities(
    selected.flatMap((item) => [item.source.scope.authority, item.bindingAuthority]),
  );
  return inScope(
    pool,
    base,
    async (client) => {
      await assertActionIntent(client, base, 'READ', ['policy-version']);
      const versions = await client.query<{ id: string; digest: Buffer }>(
        `select policy_version_id::text id,semantic_digest digest from control.policy_version
       where participant_id=$1 and privacy_domain_id=$2 and policy_version_id=any($3::uuid[])`,
        [base.participantId, base.privacyDomainId, selected.map((item) => item.source.versionId)],
      );
      const versionDigests = new Map(
        versions.rows.map((row) => [row.id, row.digest.toString('hex')]),
      );
      if (selected.some((item) => versionDigests.get(item.source.versionId) !== item.source.digest))
        throw new ContractError(policyErrors.unavailableAuthority);
      const abis = await client.query<{ digest: string; canonical_abi: readonly unknown[] }>(
        `select abi_digest digest,canonical_abi from control.abi_artifact
       where participant_id=$1 and privacy_domain_id=$2 and abi_digest=any($3::text[])`,
        [
          base.participantId,
          base.privacyDomainId,
          [...new Set(selected.map((item) => item.source.identity.abiDigest))],
        ],
      );
      const abiRows = new Map<string, readonly unknown[] | null>();
      for (const row of abis.rows) {
        try {
          if (
            abiRows.has(row.digest) ||
            sha256(canonicalAbiBytes(row.canonical_abi)) !== row.digest
          )
            abiRows.set(row.digest, null);
          else abiRows.set(row.digest, row.canonical_abi);
        } catch {
          abiRows.set(row.digest, null);
        }
      }
      const bindings = await client.query<{
        id: string;
        revision: string;
        state: string;
        abi_digest: string;
        name: string;
        address: string;
      }>(
        `select binding.runtime_binding_id::text id,binding.revision::text,binding.state,
        artifact.abi_digest,logical.display_name name,binding.contract_address address
       from control.contract_runtime_binding binding join control.abi_artifact artifact
         on (artifact.participant_id,artifact.privacy_domain_id,artifact.abi_artifact_id)=(binding.participant_id,binding.privacy_domain_id,binding.abi_artifact_id)
       join control.logical_contract_asset logical
         on (logical.participant_id,logical.privacy_domain_id,logical.logical_contract_id)=(binding.participant_id,binding.privacy_domain_id,binding.logical_contract_id)
       where binding.participant_id=$1 and binding.privacy_domain_id=$2 and binding.runtime_binding_id=any($3::uuid[])`,
        [
          base.participantId,
          base.privacyDomainId,
          [...new Set(selected.map((item) => item.source.identity.bindingId))],
        ],
      );
      const bindingMap = new Map(bindings.rows.map((row) => [row.id, row]));
      const roles = await client.query<{ role_id: string; name: string }>(
        `select role.role_id,role.display_name name from control.authority_role role
       where role.participant_id=$1 and role.role_id=any($3::text[])
       and ${resourceReadAuthoritySql(onboardingActions.readParticipant, 'role.authority_role_id')}`,
        [
          base.participantId,
          base.privacyDomainId,
          [...new Set(selected.map((item) => item.source.identity.roleId))],
          base.principalId,
          base.authority.sessionId,
        ],
      );
      const roleNames = new Map(roles.rows.map((row) => [row.role_id, row.name]));
      const items = [];
      for (const { source } of selected) {
        try {
          const abi = abiRows.get(source.identity.abiDigest);
          if (abi === null) continue;
          const descriptors = abi === undefined ? null : describeAbiEvents(abi);
          for (const policy of source.document.visibilityPolicies ?? []) {
            if (policy.ownerPolicyId !== source.policyId) continue;
            if (policy.selector.kind !== 'EVENT')
              throw new ContractError(policyErrors.invalidSemantics);
            const signature = policy.selector.eventSignature;
            if (descriptors && !descriptors.some((event) => event.signature === signature))
              throw new ContractError(policyErrors.invalidSemantics);
          }
          const binding = bindingMap.get(source.identity.bindingId);
          const current =
            binding?.state === 'BOUND' &&
            binding.revision === source.identity.bindingRevision &&
            binding.abi_digest === source.identity.abiDigest;
          items.push({
            policyVersionId: `urn:openpc:policy-version:${source.versionId}`,
            policySetId: `urn:openpc:policy-set:${source.policyId}`,
            semanticVersion: source.semanticVersion,
            roleName: roleNames.get(source.identity.roleId) ?? null,
            contractName: current ? binding.name : null,
            contractAddress: current ? binding.address : null,
          });
        } catch (error) {
          if (
            isInvalidEvent(error) ||
            error instanceof ConfigurationRepositoryError ||
            error instanceof z.ZodError
          )
            continue;
          throw error;
        }
      }
      return items;
    },
    async () => ({ authorities: authorities.slice(1) }),
  );
}

/** Policy-set labels retain their independent resource authority and module admission. */
export async function readEventSummaryNames(
  pool: Pool,
  selected: readonly { source: EventSummarySource; policyAuthority: BoundAuthority }[],
  verifier: RetainedModuleReleaseVerifier | undefined,
) {
  if (!selected.length) return new Map<string, string>();
  const base = {
    ...selected[0]!.source.scope,
    authority: selected[0]!.policyAuthority,
    actionIntentId: participantAdministrativeReadActions.policySet,
  };
  const authorities = uniqueAuthorities(
    selected.flatMap((item) => [item.policyAuthority, item.source.scope.authority]),
  );
  return inScope(
    pool,
    base,
    async (client) => {
      await assertActionIntent(client, base, 'READ', ['policy-sets']);
      await requireParticipantModule(
        client,
        base.participantId,
        base.privacyDomainId,
        policyLifecycleModuleId,
        verifier,
      );
      const sets = await client.query<{
        id: string;
        name: string;
        state: string;
        active_digests: string[];
      }>(
        `select p.policy_id::text id,p.policy_name name,p.state,
        array(select distinct 'sha256:'||encode(v.semantic_digest,'hex')
          from control.policy_generation g join control.policy_version v
          on (v.participant_id,v.privacy_domain_id,v.policy_version_id)=(g.participant_id,g.privacy_domain_id,g.policy_version_id)
          where (v.participant_id,v.privacy_domain_id,v.policy_id)=(p.participant_id,p.privacy_domain_id,p.policy_id)
          and g.active and g.state='ACTIVE') active_digests
       from control.policy p where p.participant_id=$1 and p.privacy_domain_id=$2 and p.policy_id=any($3::uuid[])
       and ${resourceReadAuthoritySql(participantAdministrativeReadActions.policySet, 'p.policy_id')}`,
        [
          base.participantId,
          base.privacyDomainId,
          [...new Set(selected.map((item) => item.source.policyId))],
          base.principalId,
          base.authority.sessionId,
        ],
      );
      const names = new Map(
        sets.rows.map((row) => {
          if (
            row.active_digests.length > 1 ||
            (row.state === 'RETIRED' && row.active_digests.length > 0)
          )
            throw new ContractError(policyErrors.unavailableAuthority);
          return [row.id, row.name];
        }),
      );
      if (selected.some((item) => !names.has(item.source.policyId)))
        throw new ContractError(policyErrors.unavailableAuthority);
      return names;
    },
    async () => ({ authorities: authorities.slice(1) }),
    { moduleRead: true },
  );
}
