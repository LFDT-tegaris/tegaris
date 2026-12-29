import type { PoolClient } from 'pg';
import { IdentityKernelError } from './identity-errors.js';
import type { VerifiedOidcIdentity } from './trust-adapter.js';

/** Bind a signed-installation operator only after its fresh OIDC proof. This
 * creates an identity membership and credential, never an authority grant. */
export async function bindInitialPlatformIdentity(
  client: PoolClient,
  participantId: string,
  principalId: string,
  identity: VerifiedOidcIdentity,
): Promise<void> {
  const denied = () => new IdentityKernelError('PC-AUTH-0002');
  await client.query(
    "select set_config('openpc.action_intent_id','ACT-PARTICIPANT_CREATE_MEMBER-V1',true)",
  );
  await client.query('set local role openpc_identity_binding_resolver');
  const subjects = await client.query<{ subject_id: string }>(
    'select openpc.resolve_proved_oidc_identity($1,$2,$3) subject_id',
    [identity.issuer, identity.subject, identity.audience],
  );
  await client.query('reset role');
  await client.query(
    "select set_config('openpc.action_intent_id','ACT-IDENTITY_CREATE_SESSION-V1',true)",
  );
  const subjectId = subjects.rows[0]?.subject_id;
  if (subjects.rowCount !== 1 || !subjectId) throw denied();
  const membership = await client.query<{ identity_subject_id: string }>(
    'select identity_subject_id from control.participant_membership where participant_id=$1 and membership_id=$2 for update',
    [participantId, principalId],
  );
  if (membership.rowCount === 0) {
    await client.query(
      'insert into control.participant_membership(membership_id,participant_id,identity_subject_id) values($1,$2,$3)',
      [principalId, participantId, subjectId],
    );
  } else if (membership.rowCount !== 1 || membership.rows[0]?.identity_subject_id !== subjectId) {
    throw denied();
  }
  const credentials = await client.query<{ principal_id: string; valid: boolean }>(
    `select principal_id,state='ACTIVE' and credential_epoch>0 and valid_from<=clock_timestamp()
      and (valid_until is null or valid_until>clock_timestamp()) valid from control.credential
     where participant_id=$1 and kind='OIDC_SUBJECT' and issuer=$2 and subject=$3 and audience=$4 for share`,
    [participantId, identity.issuer, identity.subject, identity.audience],
  );
  if (credentials.rowCount === 0) {
    await client.query(
      `insert into control.credential(participant_id,principal_id,kind,issuer,subject,audience,state,credential_epoch,valid_from)
       values($1,$2,'OIDC_SUBJECT',$3,$4,$5,'ACTIVE',1,clock_timestamp())`,
      [participantId, principalId, identity.issuer, identity.subject, identity.audience],
    );
  } else if (
    credentials.rowCount !== 1 ||
    credentials.rows[0]?.principal_id !== principalId ||
    credentials.rows[0]?.valid !== true
  ) {
    throw denied();
  }
}
