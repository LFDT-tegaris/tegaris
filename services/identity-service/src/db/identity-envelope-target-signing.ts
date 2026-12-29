import { envelopeSigningScope } from '../domain/identity-envelope-signing-scope.js';
export { envelopeSigningScope };
import type { PoolClient } from 'pg';
import { AuthorityFenceError, lockAuthorityFence } from './authority-fence.js';
import {
  inEnvelopeParticipantScope,
  type EnvelopeGovernanceScope,
  type StoredEnvelopeProposal,
} from './identity-envelope-proposal.js';
import { fenceIdentityEnvelopeSigningTrust } from './identity-envelope-signing-store.js';

export function inEnvelopeSigningScope<T>(
  client: PoolClient,
  owner: EnvelopeGovernanceScope,
  target: { participantId: string; privacyDomainId: string },
  operation: () => Promise<T>,
) {
  if (
    target.participantId === owner.participantId &&
    target.privacyDomainId === owner.privacyDomainId
  )
    return operation();
  return inEnvelopeParticipantScope(client, owner, target.participantId, async () => {
    await client.query(`select openpc.set_request_context('PARTICIPANT',$1,$2,$3,$4,true)`, [
      target.participantId,
      target.privacyDomainId,
      owner.operationId,
      owner.actionIntentId,
    ]);
    return operation();
  });
}

/** Read dependencies before locking. The caller holds both Participant roots;
 * no historical receipt or scope switch grants provider authority. */
export async function readEnvelopeSigningWorkloads(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string; environmentId: string },
  callerCredentialId: string,
) {
  const result = await client.query<{ credentialId: string; principalId: string }>(
    `select credential.credential_id::text as "credentialId",credential.principal_id::text as "principalId"
    from control.credential credential join control.principal principal
      on principal.participant_id=credential.participant_id and principal.principal_id=credential.principal_id
    where credential.participant_id=$1 and credential.kind='WORKLOAD_MTLS' and credential.state='ACTIVE'
      and credential.valid_from<=clock_timestamp() and credential.valid_until>clock_timestamp()
      and principal.kind='WORKLOAD' and principal.state='ACTIVE'
      and (credential.credential_id=$4 or credential.credential_id in (
        select key.workload_credential_id from control.identity_envelope_signing_selection selection
        join control.business_signing_key key on key.participant_id=selection.participant_id
          and key.privacy_domain_id=selection.privacy_domain_id and key.signer_id=selection.signer_id
        where selection.participant_id=$1 and selection.privacy_domain_id=$2 and selection.environment_id=$3))`,
    [scope.participantId, scope.privacyDomainId, scope.environmentId, callerCredentialId],
  );
  if (!result.rows.some((row) => row.credentialId === callerCredentialId))
    throw new AuthorityFenceError();
  return result.rows;
}

export async function fenceTargetEnvelopeSigning(
  client: PoolClient,
  owner: EnvelopeGovernanceScope,
  stored: StoredEnvelopeProposal,
  environmentId: string,
  callerCredentialId: string,
) {
  const target = envelopeSigningScope(owner, stored);
  return inEnvelopeSigningScope(client, owner, target, async () => {
    const workloads = await readEnvelopeSigningWorkloads(
      client,
      { ...target, environmentId },
      callerCredentialId,
    );
    await lockAuthorityFence(client, target.participantId, {
      principal: workloads.map((row) => ({ id: row.principalId })),
      credential: workloads.map((row) => ({ id: row.credentialId })),
    });
    return fenceIdentityEnvelopeSigningTrust(client, { ...target, environmentId }, stored.bytes);
  });
}
