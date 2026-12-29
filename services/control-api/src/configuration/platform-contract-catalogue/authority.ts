import type { PoolClient } from 'pg';
import type { ReadContext } from '../persistence/scoped-read.js';
import { fenceEnvelopePlatformContext } from '../../../../identity-service/src/db/platform-context.js';
import { platformContractCatalogueOperation } from '../../../../../packages/security-kernel/src/platform-contract-catalogue-operations.js';
import { ConfigurationRepositoryError, type MutationContext } from '../persistence/types.js';

/** Bind canonical storage only after the existing atomic owner fenced the real
 * Maker and Checker. Keep its Root-owner privacy transaction/evidence scope. */
export async function withPlatformCatalogueMutation<T>(
  client: PoolClient,
  context: MutationContext,
  platformContextId: string,
  run: () => Promise<T>,
): Promise<T> {
  const operation = platformContractCatalogueOperation(context.catalogOperationId);
  if (
    !operation ||
    operation.actionIntentId !== context.actionIntentId ||
    context.expectedRevision !== '0'
  )
    throw new ConfigurationRepositoryError('PC-AUTH-0005');
  const proof = context.authorization;
  const selected = await client.query(
    `select 1 from control.session session
      join control.principal actor on actor.participant_id=session.participant_id and actor.principal_id=session.principal_id
      join control.participant owner on owner.participant_id=session.participant_id
      join control.assignment grant_source on grant_source.participant_id=session.participant_id
        and grant_source.assignment_id=$6
        and grant_source.principal_id=session.principal_id
        and grant_source.authority_envelope_id=$5
      where session.participant_id=$1 and session.session_id=$2 and session.principal_id=$3
        and session.context_mode='PLATFORM' and session.privacy_domain_id is null
        and actor.kind='PLATFORM_OPERATOR' and owner.root_privacy_domain_id=$4`,
    [
      proof.participantId,
      proof.sessionId,
      proof.principalId,
      proof.privacyDomainId,
      proof.authorityEnvelopeId,
      proof.assignmentId,
    ],
  );
  if (selected.rowCount !== 1) throw new ConfigurationRepositoryError('PC-AUTH-0005');
  const root = await fenceEnvelopePlatformContext(
    client,
    proof.participantId,
    proof.authorityEnvelopeId,
  );
  if (!root || root.platformContextId !== platformContextId)
    throw new ConfigurationRepositoryError('PC-AUTH-0005');
  await client.query(`select set_config('openpc.platform_catalogue_context_id',$1,true)`, [
    platformContextId,
  ]);
  // A failed callback rolls the complete owning transaction back. Do not mask
  // its original exception with another query in an aborted transaction.
  const result = await run();
  await client.query(`select set_config('openpc.platform_catalogue_context_id','',true)`);
  return result;
}

/** Read snapshot selection, without mutation locks in a read-only transaction. */
export async function withPlatformCatalogueRead<T>(
  client: PoolClient,
  context: ReadContext,
  platformContextId: string,
  run: () => Promise<T>,
): Promise<T> {
  const proof = context.authorization;
  const selected = await client.query(
    `select 1 from control.session session
      join control.principal actor on actor.participant_id=session.participant_id and actor.principal_id=session.principal_id
      join control.participant owner on owner.participant_id=session.participant_id
      join control.assignment grant_source on grant_source.participant_id=session.participant_id
        and grant_source.assignment_id=$6 and grant_source.principal_id=session.principal_id
        and grant_source.authority_envelope_id=$5
      join control.authority_envelope issuer on issuer.participant_id=session.participant_id and issuer.authority_envelope_id=$5
      join control.platform_context root on root.platform_context_id=issuer.platform_context_id
        and root.authority_epoch=issuer.platform_authority_epoch and root.state='ACTIVE'
        and root.owner_participant_id=session.participant_id
      where session.participant_id=$1 and session.session_id=$2 and session.principal_id=$3
        and session.context_mode='PLATFORM' and session.privacy_domain_id is null
        and actor.kind='PLATFORM_OPERATOR' and owner.root_privacy_domain_id=$4
        and root.platform_context_id=$7`,
    [
      proof.participantId,
      proof.sessionId,
      proof.principalId,
      proof.privacyDomainId,
      proof.authorityEnvelopeId,
      proof.assignmentId,
      platformContextId,
    ],
  );
  if (selected.rowCount !== 1) throw new ConfigurationRepositoryError('PC-AUTH-0005');
  await client.query(`select set_config('openpc.platform_catalogue_context_id',$1,true)`, [
    platformContextId,
  ]);
  const result = await run();
  await client.query(`select set_config('openpc.platform_catalogue_context_id','',true)`);
  return result;
}
