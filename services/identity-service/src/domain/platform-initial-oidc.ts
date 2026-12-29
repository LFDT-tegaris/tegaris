import { createHash, randomBytes } from 'node:crypto';
import type { Pool } from 'pg';
import { z } from 'zod';

import { runScopedTransaction } from '../db/scoped-transaction.js';
import { IdentityKernelError } from './identity-errors.js';
import { localOperationId } from './local-operation-id.js';
import {
  assertVerifiedOidcLoginTransaction,
  oidcLoginIdentityDigest,
} from './oidc-login-contexts.js';
import type { OidcTransactionCustody } from './oidc-authorization.js';
import { bindInitialPlatformIdentity } from './platform-initial-identity.js';
import {
  lockInitialPlatformOperator,
  readInitialPlatformKey,
  type InitialPlatformConfig,
} from './platform-initial-store.js';
import type { VerifiedOidcIdentity } from './trust-adapter.js';

const hash = (value: string | Buffer) => createHash('sha256').update(value).digest();
const denied = () => new IdentityKernelError('PC-AUTH-0002');

export interface InitialPlatformOidcInput {
  readonly transactionId: string;
  readonly custody: OidcTransactionCustody;
  readonly state: string;
  readonly identity: VerifiedOidcIdentity;
}

/** A proved initial operator receives a restricted ceremony session, not an app session. */
export async function proveInitialPlatformOperator(
  pool: Pool,
  config: InitialPlatformConfig,
  input: InitialPlatformOidcInput,
) {
  const trustKey = await readInitialPlatformKey(config.trustKeyFile);
  if (!trustKey) return undefined;
  return runScopedTransaction(
    pool,
    {
      participantId: config.participantId,
      privacyDomainId: config.privacyDomainId,
      actionIntentId: 'ACT-IDENTITY_CREATE_SESSION-V1',
    },
    localOperationId,
    async (client) => {
      const now = new Date();
      await assertVerifiedOidcLoginTransaction(
        client,
        input.transactionId,
        input.custody,
        input.state,
        input.identity,
        now,
      );
      const selected = await lockInitialPlatformOperator(client, config, trustKey, {
        subject: input.identity.subject,
      });
      if (!selected) return undefined;
      const actor = selected.operator;
      const principal = await client.query<{ authority_epoch: string; participant_epoch: string }>(
        `select p.authority_epoch::text,participant.authority_epoch::text participant_epoch
         from control.principal p join control.participant participant on participant.participant_id=p.participant_id
         where p.participant_id=$1 and p.principal_id=$2 and p.kind='PLATFORM_OPERATOR' and p.state='PROVISIONED'
           and participant.state='ACTIVE' for share of p,participant`,
        [config.participantId, actor.principal_id],
      );
      if (principal.rowCount !== 1) throw denied();
      await bindInitialPlatformIdentity(
        client,
        config.participantId,
        actor.principal_id,
        input.identity,
      );
      if (actor.session_id) {
        await client.query(
          `update control.session set state='REVOKED',revoked_at=clock_timestamp(),revoked_reason='initial-platform-reauthentication',row_version=row_version+1
           where participant_id=$1 and session_id=$2 and principal_id=$3 and state='ACTIVE'`,
          [config.participantId, actor.session_id, actor.principal_id],
        );
      }
      const sessionId = localOperationId();
      const custody = randomBytes(32).toString('base64url');
      const sessionToken = `${config.participantId}.${sessionId}.${custody}`;
      await client.query(
        `insert into control.session(session_id,participant_id,principal_id,opaque_token_digest,state,authority_epoch,participant_epoch,
         delegation_epoch,session_epoch,refresh_family_id,refresh_token_digest,refresh_used,csrf_secret,issued_at,last_seen_at,
         idle_expires_at,absolute_expires_at,client_fingerprint_digest)
         values($1,$2,$3,$4,'ACTIVE',$5,$6,0,1,$7,$8,false,$9,statement_timestamp(),statement_timestamp(),
         statement_timestamp()+interval '30 minutes',statement_timestamp()+interval '12 hours',$10)`,
        [
          sessionId,
          config.participantId,
          actor.principal_id,
          hash(`${config.participantId}.${sessionId}`),
          principal.rows[0]!.authority_epoch,
          principal.rows[0]!.participant_epoch,
          localOperationId(),
          hash(randomBytes(32)),
          randomBytes(32),
          hash('initial-platform-ceremony'),
        ],
      );
      const previous =
        actor.oidc_proof === null
          ? []
          : z.array(z.record(z.string(), z.unknown())).max(31).parse(actor.oidc_proof);
      const evidence = input.identity.proofEvidence!;
      const proof = [
        ...previous,
        {
          transactionId: input.transactionId,
          identityDigest: oidcLoginIdentityDigest(input.identity),
          nonceDigest: `sha256:${hash(input.identity.nonce).toString('hex')}`,
          idTokenDigest: evidence.idTokenDigest,
          signingKeyDigest: evidence.signingKeyDigest,
          claimsDigest: evidence.claimsDigest,
          verifiedAt: evidence.verifiedAt.toISOString(),
        },
      ];
      await client.query('set local role openpc_platform_initial_runtime');
      const updated = await client.query(
        `update control.platform_initial_operator set state=case when state='ENROLLED' then 'ENROLLED' else 'PROVED' end,
         session_id=$3,session_custody_digest=$4,oidc_proof=$5,proved_at=clock_timestamp()
         where installation_id=$1 and principal_id=$2 and state in ('PENDING','PROVED','ENROLLED')`,
        [
          selected.trust.installationId,
          actor.principal_id,
          sessionId,
          hash(custody),
          JSON.stringify(proof),
        ],
      );
      await client.query('reset role');
      if (updated.rowCount !== 1) throw denied();
      const consumed = await client.query(
        `update control.oidc_transaction set consumed_at=clock_timestamp() where transaction_id=$1 and consumed_at is null`,
        [input.transactionId],
      );
      if (consumed.rowCount !== 1) throw denied();
      return {
        sessionToken,
        participantId: config.participantId,
        state: actor.state === 'ENROLLED' ? ('ENROLLED' as const) : ('PROVED' as const),
      };
    },
  );
}
