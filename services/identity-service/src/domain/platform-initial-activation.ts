import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import type { Pool } from 'pg';
import { evidenceKeyId } from '../../../../packages/security-kernel/src/business-transition/cose.js';
import { IdentityKernelError } from './identity-errors.js';
import { localOperationId } from './local-operation-id.js';
import { verifyInitialConfirmations } from './platform-initial-confirmation.js';
import {
  decodePlatformSuperAdminGrant,
  encodePlatformSuperAdminGrant,
  signPlatformSuperAdminGrant,
  verifyPlatformSuperAdminGrant,
  type PlatformSuperAdminGrant,
} from './platform-super-admin-grant.js';
import { verifyCurrentInitialPlatformGrant } from './platform-initial-grant-verifier.js';
import { initialPlatformScope } from './platform-initial-scope.js';
import {
  lockInitialPlatformOperator,
  type InitialPlatformConfig,
} from './platform-initial-store.js';
import { type InitialPlatformTrust } from './platform-initial-trust.js';

const denied = () => new IdentityKernelError('PC-AUTH-0002');
const hash = (value: string | Buffer) => createHash('sha256').update(value).digest();
const bytes = (value: string) => Buffer.from(value.slice(7), 'hex');

/** Explicit installation only. The superuser connection is never exposed to an app route. */
export async function activateInitialPlatform(
  pool: Pool,
  config: InitialPlatformConfig,
  expectedTrust: InitialPlatformTrust,
  installationPublicKey: Buffer,
  grantKeys: { privateKey: Buffer; publicKey: Buffer },
) {
  const client = await pool.connect();
  try {
    await client.query('begin');
    const operationId = localOperationId();
    await client.query(
      "select pg_advisory_xact_lock(hashtextextended('openpc:initial-platform:local',0))",
    );
    await client.query(
      "select openpc.set_request_context('PARTICIPANT',$1,$2,$3,'ACT-IDENTITY_UPDATE_STEP_UP-V1',true)",
      [config.participantId, config.privacyDomainId, operationId],
    );
    const installation = await client.query<{ state: string }>(
      'select state from control.platform_initial_installation where installation_id=$1 and participant_id=$2 for update',
      [expectedTrust.installationId, config.participantId],
    );
    if (installation.rowCount !== 1) throw denied();
    if (installation.rows[0]!.state === 'ACTIVE') {
      await verifyInitialConfirmations(client, config, expectedTrust);
      for (const actor of expectedTrust.operators) {
        const assignments = await client.query<{
          assignment_id: string;
          authority_envelope_id: string;
        }>(
          `select assignment_id,authority_envelope_id from control.assignment
           where participant_id=$1 and principal_id=$2 and state='ACTIVE'`,
          [config.participantId, actor.principalId],
        );
        if (assignments.rowCount !== 1) throw denied();
        const grant = assignments.rows[0]!;
        const verified = await verifyCurrentInitialPlatformGrant(client, {
          participantId: config.participantId,
          principalId: actor.principalId,
          envelopeId: grant.authority_envelope_id,
          assignmentId: grant.assignment_id,
          trustKeyFile: config.trustKeyFile,
          scopedRead: true,
        });
        if (!verified) throw denied();
      }
      await client.query('commit');
      return { installationId: expectedTrust.installationId, operators: 2 };
    }
    if (installation.rows[0]!.state !== 'PREPARING') throw denied();
    const selected = await lockInitialPlatformOperator(client, config, installationPublicKey, {
      principalId: expectedTrust.operators[0].principalId,
    });
    if (!selected || !isDeepStrictEqual(selected.trust, expectedTrust)) throw denied();
    await client.query('set local role openpc_platform_initial_runtime');
    const lockedOperators = await client.query(
      'select principal_id from control.platform_initial_operator where installation_id=$1 order by principal_id for update',
      [selected.trust.installationId],
    );
    await client.query('reset role');
    if (lockedOperators.rowCount !== 2) throw denied();
    const verified = await verifyInitialConfirmations(client, config, selected.trust);
    const policy = verified.provisioning.policy;
    const scope = initialPlatformScope(selected.trust, policy);
    await client.query("select set_config('openpc.initial_confirmation_digest',$1,true)", [
      verified.intentDigest.slice(7),
    ]);
    const actors = [];
    for (const operator of selected.trust.operators) {
      const proof = verified.confirmations.find(
        (entry) => entry.principal_id === operator.principalId,
      );
      if (!proof) throw denied();
      const principal = await client.query<{ authority_epoch: string }>(
        `select p.authority_epoch::text from control.principal p
         join control.participant_membership m on m.participant_id=p.participant_id and m.membership_id=p.principal_id
         join control.credential c on c.participant_id=p.participant_id and c.principal_id=p.principal_id
          and c.kind='OIDC_SUBJECT' and c.state='ACTIVE' and c.issuer=$3 and c.subject=$4 and c.audience=$5
          and c.valid_from<=clock_timestamp() and (c.valid_until is null or c.valid_until>clock_timestamp())
         where p.participant_id=$1 and p.principal_id=$2 and p.kind='PLATFORM_OPERATOR' and p.state='PROVISIONED'
         for update of p`,
        [
          config.participantId,
          operator.principalId,
          selected.trust.issuer,
          operator.subject,
          selected.trust.audience,
        ],
      );
      if (principal.rowCount !== 1) throw denied();
      const existingAssignments = await client.query(
        'select 1 from control.assignment where participant_id=$1 and principal_id=$2 limit 1',
        [config.participantId, operator.principalId],
      );
      if (existingAssignments.rowCount !== 0) throw denied();
      actors.push({
        operator,
        proof,
        principalEpoch: String(BigInt(principal.rows[0]!.authority_epoch) + 1n),
      });
      if (actors.at(-1)!.principalEpoch !== '1') throw denied();
    }
    const existing = await client.query('select 1 from control.platform_context limit 1');
    if (existing.rowCount !== 0) throw denied();
    const participant = await client.query(
      "select 1 from control.participant where participant_id=$1 and state='ACTIVE' and authority_epoch=1 for update",
      [config.participantId],
    );
    if (participant.rowCount !== 1) throw denied();
    await client.query(
      `update control.session set state='REVOKED',revoked_at=clock_timestamp(),revoked_reason='initial-platform-activated',
       row_version=row_version+1,updated_at=clock_timestamp()
       where participant_id=$1 and principal_id=any($2::uuid[]) and state='ACTIVE' and client_fingerprint_digest=$3`,
      [
        config.participantId,
        selected.trust.operators.map((actor) => actor.principalId),
        hash('initial-platform-ceremony'),
      ],
    );
    for (const actor of actors) {
      const updated = await client.query(
        `update control.principal set state='ACTIVE',authority_epoch=authority_epoch+1,row_version=row_version+1,updated_at=clock_timestamp()
         where participant_id=$1 and principal_id=$2 and state='PROVISIONED'`,
        [config.participantId, actor.operator.principalId],
      );
      if (updated.rowCount !== 1) throw denied();
    }
    await client.query(
      "insert into control.platform_context(platform_context_id,owner_participant_id,state,authority_epoch,row_version) values($1,$2,'ACTIVE',1,1)",
      [selected.trust.platformContextId, config.participantId],
    );
    await client.query(
      `insert into control.platform_envelope_scope(platform_context_id,owner_participant_id,installation_privacy_domain_id,
       platform_authority_epoch,environment_id,installation_digest,scope_cbor,admission_preimage,admission_digest)
       values($1,$2,$3,1,'local',$4,$5,$6,$7)`,
      [
        selected.trust.platformContextId,
        config.participantId,
        config.privacyDomainId,
        scope.installationDigest,
        scope.scopeCbor,
        scope.admissionPreimage,
        bytes(scope.admissionDigest),
      ],
    );
    const now = (await client.query<{ now: Date }>('select clock_timestamp() now')).rows[0]!.now;
    if (now.getTime() >= policy.authorityValidUntilMs) throw denied();
    for (const actor of actors) {
      const grant: PlatformSuperAdminGrant = {
        installationId: selected.trust.installationId,
        installationDigest: scope.installationDigest,
        provisioningPolicyDigest: verified.provisioning.digest,
        confirmationDigest: verified.intentDigest,
        platformContextId: selected.trust.platformContextId,
        participantId: config.participantId,
        privacyDomainId: config.privacyDomainId,
        principalId: actor.operator.principalId,
        credentialId: actor.proof.credential_id,
        envelopeId: localOperationId(),
        assignmentId: localOperationId(),
        validFromMs: now.getTime(),
        validUntilMs: policy.authorityValidUntilMs,
        signerKeyId: evidenceKeyId(grantKeys.publicKey),
        participantEpoch: '1',
        principalEpoch: '1',
        credentialEpoch: actor.proof.credential_epoch,
        platformAuthorityEpoch: '1',
        authorityClass: selected.trust.authorityClass,
      };
      const payload = encodePlatformSuperAdminGrant(grant);
      const cose = signPlatformSuperAdminGrant(grant, grantKeys.privateKey, grantKeys.publicKey);
      if (
        !verifyPlatformSuperAdminGrant(grant, grantKeys.publicKey, cose) ||
        !isDeepStrictEqual(decodePlatformSuperAdminGrant(payload), grant)
      )
        throw denied();
      const grantDigest = hash(payload),
        until = new Date(grant.validUntilMs);
      await client.query(
        `insert into control.authority_envelope(authority_envelope_id,participant_id,principal_id,maker_principal_id,authority_epoch,
         delegation_epoch,state,valid_from,valid_until,semantic_cbor,semantic_digest,cose_sign1,privacy_domain_ids,action_intent_ids,
         resource_ids,risk_classes,maker_checker_required,step_up_required,onward_delegation_depth,platform_context_id,platform_authority_epoch)
         values($1,$2,$3,$3,$4,0,'ACTIVE',$5,$6,$7,$8,$9,$10,$11,$12,$13,true,true,0,$14,1)`,
        [
          grant.envelopeId,
          grant.participantId,
          grant.principalId,
          actor.principalEpoch,
          now,
          until,
          payload,
          grantDigest,
          cose,
          [grant.privacyDomainId],
          selected.trust.actionIntentIds,
          [selected.trust.resourceScope],
          ['HIGH', 'LOW', 'STANDARD'],
          grant.platformContextId,
        ],
      );
      await client.query(
        `insert into control.assignment(assignment_id,participant_id,principal_id,authority_envelope_id,delegation_epoch,scope_digest,
         privacy_domain_ids,action_intent_ids,resource_ids,risk_classes,maker_checker_required,step_up_required,onward_delegation_depth,
         valid_during,state,created_by_principal_id)
         values($1,$2,$3,$4,0,$5,$6,$7,$8,$9,true,true,0,tstzrange($10,$11,'[)'),'ACTIVE',$3)`,
        [
          grant.assignmentId,
          grant.participantId,
          grant.principalId,
          grant.envelopeId,
          grantDigest,
          [grant.privacyDomainId],
          selected.trust.actionIntentIds,
          [selected.trust.resourceScope],
          ['HIGH', 'LOW', 'STANDARD'],
          now,
          until,
        ],
      );
      const stored = await client.query<{
        semantic_cbor: Buffer;
        semantic_digest: Buffer;
        cose_sign1: Buffer;
      }>(
        'select semantic_cbor,semantic_digest,cose_sign1 from control.authority_envelope where participant_id=$1 and authority_envelope_id=$2',
        [grant.participantId, grant.envelopeId],
      );
      const row = stored.rows[0];
      if (
        !row ||
        !row.semantic_cbor.equals(payload) ||
        !row.semantic_digest.equals(hash(payload)) ||
        !verifyPlatformSuperAdminGrant(
          decodePlatformSuperAdminGrant(row.semantic_cbor),
          grantKeys.publicKey,
          row.cose_sign1,
        )
      )
        throw denied();
    }
    const activated = await client.query(
      "update control.platform_initial_installation set state='ACTIVE',activated_at=clock_timestamp() where installation_id=$1 and state='PREPARING'",
      [selected.trust.installationId],
    );
    if (activated.rowCount !== 1) throw denied();
    await client.query('set local role openpc_platform_initial_runtime');
    const foundation = await client.query(
      `update control.foundation_policy set state='ACTIVE',activated_at=clock_timestamp()
       where participant_id=$1 and installation_id=$2 and semantic_digest=$3 and state='PENDING'`,
      [config.participantId, selected.trust.installationId, bytes(verified.intentDigest)],
    );
    await client.query('reset role');
    if (foundation.rowCount !== 1) throw denied();
    await client.query('commit');
    return { installationId: selected.trust.installationId, operators: actors.length };
  } catch (error) {
    await client.query('rollback').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}
