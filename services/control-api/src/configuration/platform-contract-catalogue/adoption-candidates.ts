import { z } from 'zod';
import type { PoolClient } from 'pg';
import type { ReadContext } from '../persistence/scoped-read.js';
import { ConfigurationRepositoryError } from '../persistence/types.js';
import { policyAuthoritySelectionSql } from '../../../../identity-service/src/db/policy-authority-selection.js';

export const adoptionCandidateQuery = z.strictObject({
  platformContextId: z.uuid(),
  recipientParticipantId: z.uuid(),
  recipientPrivacyDomainId: z.uuid(),
  bindingId: z.uuid().optional(),
  afterId: z.uuid().optional(),
  limit: z.coerce.number().int().min(1).max(25).default(25),
});

/** The enclosing owner has already authenticated this exact Root/version read.
 * Recipient discovery still requires the same actor's genuine Participant read
 * permission. Matching a public contract never grants cross-tenant visibility. */
export async function readAdoptionCandidates(
  client: PoolClient,
  context: ReadContext,
  query: z.infer<typeof adoptionCandidateQuery>,
) {
  const proof = context.authorization;
  const authority = await client.query<{ assignmentId: string; authorityEnvelopeId: string }>(
    `select permitted.* from (${policyAuthoritySelectionSql}) permitted
     join control.assignment privacy_assignment
       on privacy_assignment.participant_id=$1 and privacy_assignment.assignment_id=permitted."assignmentId"::uuid
     join control.authority_envelope privacy_envelope
       on privacy_envelope.participant_id=$1 and privacy_envelope.authority_envelope_id=permitted."authorityEnvelopeId"::uuid
     where $12::text=any(privacy_assignment.privacy_domain_ids)
       and $12::text=any(privacy_envelope.privacy_domain_ids)`,
    [
      proof.participantId,
      proof.privacyDomainId,
      'ACT-PARTICIPANTS_READ_RESOURCE-V1',
      query.recipientParticipantId,
      proof.principalId,
      proof.sessionId,
      false,
      false,
      true,
      null,
      null,
      // The selected Root grant belongs to the administrator's home domain.
      // The recipient domain is a separately validated projection destination.
      proof.privacyDomainId,
    ],
  );
  if (
    authority.rowCount !== 1 ||
    authority.rows[0]?.assignmentId !== proof.assignmentId ||
    authority.rows[0]?.authorityEnvelopeId !== proof.authorityEnvelopeId
  )
    throw new ConfigurationRepositoryError('PC-AUTH-0005');
  const source = await client.query<{
    binding: Record<string, unknown>;
    digest: string;
    bytes: Buffer;
    abi: unknown;
  }>(
    `select version.binding,abi.abi_digest digest,abi.canonical_abi_bytes bytes,abi.canonical_abi abi
     from control.platform_contract_version version
     join control.platform_contract contract using(platform_context_id,platform_contract_id)
     join control.platform_abi_artifact abi using(platform_context_id,platform_abi_artifact_id)
     where version.platform_context_id=$1 and version.platform_contract_version_id=$2
       and version.state='ACTIVE' and contract.state='ACTIVE'`,
    [query.platformContextId, context.resourceId],
  );
  if (source.rowCount !== 1 || !source.rows[0])
    throw new ConfigurationRepositoryError('PC-FACT-4001');
  const value = source.rows[0];
  await client.query(
    `select openpc.set_request_context('PARTICIPANT',$1,$2,current_setting('openpc.operation_id')::uuid,$3,true)`,
    [query.recipientParticipantId, query.recipientPrivacyDomainId, context.actionIntentId],
  );
  const recipient = await client.query(
    `select 1 from control.participant participant
     join control.privacy_domain privacy on privacy.participant_id=participant.participant_id
     where participant.participant_id=$1 and privacy.privacy_domain_id=$2
       and participant.state='ACTIVE' and participant.archived_at is null and privacy.state='ACTIVE'`,
    [query.recipientParticipantId, query.recipientPrivacyDomainId],
  );
  if (recipient.rowCount !== 1) throw new ConfigurationRepositoryError('PC-AUTH-0005');
  const rows = await client.query<{
    id: string;
    name: string;
    abiVersion: string;
    revision: string;
    network: string;
    address: string;
  }>(
    `select binding.runtime_binding_id::text id,asset.display_name name,binding.abi_version as "abiVersion",
       binding.revision::text revision,binding.network_id network,binding.contract_address address
     from control.contract_runtime_binding binding
     join control.logical_contract_asset asset using(participant_id,privacy_domain_id,logical_contract_id)
     join control.abi_artifact abi using(participant_id,privacy_domain_id,abi_artifact_id)
     join control.participant recipient using(participant_id)
     join control.privacy_domain privacy using(participant_id,privacy_domain_id)
     where binding.participant_id=$1 and binding.privacy_domain_id=$2
       and recipient.state='ACTIVE' and recipient.archived_at is null and privacy.state='ACTIVE'
       and binding.state='BOUND' and abi.abi_digest=$3 and abi.canonical_abi_bytes=$4 and abi.canonical_abi=$5::jsonb
       and binding.chain_id=$6 and binding.network_id=$7 and binding.genesis_digest=$8
       and lower(binding.contract_address)=lower($9::text) and binding.code_digest=$10
       and lower(binding.proxy_address) is not distinct from lower($11::text)
       and lower(binding.implementation_address) is not distinct from lower($12::text)
       and binding.implementation_code_digest is not distinct from $13::text
       and not exists(select 1 from control.platform_contract_projection projection
         where projection.recipient_participant_id=binding.participant_id
           and projection.recipient_privacy_domain_id=binding.privacy_domain_id
           and projection.runtime_binding_id=binding.runtime_binding_id)
       and ($14::uuid is null or binding.runtime_binding_id=$14)
       and ($15::uuid is null or binding.runtime_binding_id>$15)
     order by binding.runtime_binding_id limit $16`,
    [
      query.recipientParticipantId,
      query.recipientPrivacyDomainId,
      value.digest,
      value.bytes,
      JSON.stringify(value.abi),
      value.binding.chainId,
      value.binding.networkId,
      value.binding.genesisDigest,
      value.binding.contractAddress,
      value.binding.codeDigest,
      value.binding.proxyAddress ?? null,
      value.binding.implementationAddress ?? null,
      value.binding.implementationCodeDigest ?? null,
      query.bindingId ?? null,
      query.afterId ?? null,
      query.limit + 1,
    ],
  );
  await client.query(
    `select openpc.set_request_context('PARTICIPANT',$1,$2,current_setting('openpc.operation_id')::uuid,$3,true)`,
    [proof.participantId, proof.privacyDomainId, context.actionIntentId],
  );
  const items = rows.rows.slice(0, query.limit);
  return { items, nextAfterId: rows.rows.length > query.limit ? items.at(-1)!.id : null };
}
