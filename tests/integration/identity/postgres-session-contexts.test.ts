import { Pool } from 'pg';
import { expect, it } from 'vitest';
import { localOperationId as id } from '../../../services/identity-service/src/domain/local-operation-id.js';
import { runScopedTransaction } from '../../../services/identity-service/src/db/scoped-transaction.js';
import { contractAdministrationFixture } from './contract-administration-fixture.js';

const adminUrl = process.env.OPENPC_I02_ADMIN_DATABASE_URL;
const runtimeUrl = process.env.OPENPC_I02_RUNTIME_DATABASE_URL;
const integration = adminUrl && runtimeUrl ? it : it.skip;

integration(
  'discovers only active direct privacy contexts for the authenticated actor and rechecks current authority',
  async () => {
    const admin = new Pool({ connectionString: adminUrl, max: 1 });
    const participantId = id(),
      rootPrivacy = id(),
      allowed = id(),
      unassigned = id(),
      expired = id(),
      foreign = id();
    let fixture: Awaited<ReturnType<typeof contractAdministrationFixture>> | undefined;
    try {
      fixture = await contractAdministrationFixture(admin, runtimeUrl!, participantId, rootPrivacy);
      await admin.query(
        `insert into control.participant(participant_id,display_name,state,authority_epoch) values($1,'Other context tenant','ACTIVE',1)`,
        [foreign],
      );
      for (const [privacy, owner] of [
        [allowed, participantId],
        [unassigned, participantId],
        [expired, participantId],
        [id(), foreign],
      ])
        await admin.query(
          `insert into control.privacy_domain(privacy_domain_id,participant_id,domain_name,placement_profile,residency_profile,state) values($1::text::uuid,$2,$1::text,'PARTICIPANT_LOCAL','LOCAL','ACTIVE')`,
          [privacy, owner],
        );
      const authority = [];
      for (const privacy of [allowed, expired]) {
        const envelope = id(),
          assignment = id(),
          role = id();
        authority.push({ privacy, envelope, assignment, role });
        await admin.query(
          `insert into control.authority_role(authority_role_id,participant_id,role_id,display_name,action_intent_ids,origin,created_by_principal_id)
        values($1::text::uuid,$2,'urn:openpc:role:'||$1::text,$1::text,array['ACT-POLICY_READ_EFFECTIVE_ACCESS-V1'],'BOOTSTRAP',$3)`,
          [role, participantId, fixture.makerId],
        );
        await admin.query(
          `insert into control.authority_envelope(authority_envelope_id,participant_id,principal_id,maker_principal_id,checker_principal_id,
        authority_epoch,delegation_epoch,state,valid_from,valid_until,semantic_cbor,semantic_digest,cose_sign1,privacy_domain_ids,action_intent_ids,resource_ids,risk_classes,
        maker_checker_required,step_up_required,onward_delegation_depth)
        select $1::text::uuid,participant_id,principal_id,maker_principal_id,checker_principal_id,1,0,'ACTIVE',clock_timestamp()-interval '1 hour',
        case when $5::boolean then clock_timestamp()-interval '1 minute' else null end,semantic_cbor,sha256(convert_to($1::text,'UTF8')),cose_sign1,
        array[$2]::text[],array['ACT-POLICY_READ_EFFECTIVE_ACCESS-V1'],array['*'],risk_classes,false,false,0
        from control.authority_envelope where participant_id=$3 and principal_id=$4 order by authority_envelope_id limit 1`,
          [envelope, privacy, participantId, fixture.makerId, privacy === expired],
        );
        await admin.query(
          `insert into control.assignment(assignment_id,participant_id,principal_id,authority_envelope_id,delegation_epoch,scope_digest,
        valid_during,state,created_by_principal_id,privacy_domain_ids,action_intent_ids,resource_ids,risk_classes,maker_checker_required,step_up_required,onward_delegation_depth,role_id)
        select $1,participant_id,principal_id,authority_envelope_id,0,semantic_digest,tstzrange(clock_timestamp()-interval '1 hour',null,'[)'),
        'ACTIVE',principal_id,privacy_domain_ids,action_intent_ids,resource_ids,risk_classes,false,false,0,$3 from control.authority_envelope where authority_envelope_id=$2`,
          [assignment, envelope, `urn:openpc:role:${role}`],
        );
      }
      const { sessionToken } = await fixture.service.login('operator');
      const validate = async (token = sessionToken) => {
        const response = await fetch(
          `${fixture!.service.identityUrl}/internal/v1/local/session/validate`,
          {
            method: 'POST',
            headers: {
              'Authorization': `Bearer ${fixture!.service.identityInternalToken}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({ sessionToken: token }),
          },
        );
        return { status: response.status, body: await response.json() };
      };
      const initial = await validate();
      expect(initial.status).toBe(200);
      expect(initial.body.availableContexts).toEqual(
        [allowed, rootPrivacy]
          .sort()
          .map((privacyDomainId) => ({ participantId, privacyDomainId })),
      );
      const allowedAuthority = authority.find((a) => a.privacy === allowed)!;
      // A discovery response is not cached authority. Withdrawal must remove the hint.
      await admin.query(
        `update control.assignment set state='REVOKED',row_version=row_version+1,updated_at=clock_timestamp() where assignment_id=$1`,
        [allowedAuthority.assignment],
      );
      const changed = await validate();
      expect(changed.status).toBe(200);
      expect(changed.body.availableContexts).toEqual([
        { participantId, privacyDomainId: rootPrivacy },
      ]);
      await admin.query(
        `update control.session set state='REVOKED',revoked_at=clock_timestamp(),revoked_reason='context-discovery-test',row_version=row_version+1 where session_id=$1`,
        [sessionToken.split('.')[1]],
      );
      expect((await validate()).status).toBe(401);
    } finally {
      await fixture?.close();
      await admin.end();
    }
  },
  30000,
);

// These are downstream SQL admission checks on independently issued fixture
// sessions. They do not seed approvals, WebAuthn proofs or retained sessions.
const sessionRuntimeRoleSql = `
  select current_user as name, r.rolcanlogin, r.rolsuper, r.rolbypassrls,
         pg_has_role(current_user,'openpc_control_runtime','USAGE') as inherited_runtime,
         current_setting('row_security')='on' as row_security_on,
         c.relrowsecurity, c.relforcerowsecurity,
         has_table_privilege(current_user,'control.session','SELECT') as can_select,
         has_table_privilege(current_user,'control.session','INSERT') as can_insert,
         has_table_privilege(current_user,'control.session','UPDATE') as can_update
    from pg_roles r cross join pg_class c join pg_namespace n on n.oid=c.relnamespace
   where r.rolname=current_user and n.nspname='control' and c.relname='session'`;
const expectedSessionRuntimeRole = {
  name: 'openpc_identity_runtime',
  rolcanlogin: true,
  rolsuper: false,
  rolbypassrls: false,
  inherited_runtime: true,
  row_security_on: true,
  relrowsecurity: true,
  relforcerowsecurity: true,
  can_select: true,
  can_insert: true,
  can_update: true,
};

// Keep full bytes in memory and compare in SQL. Assertion output contains only
// booleans, so a failure cannot dump opaque token digests or CSRF secrets.
const sessionCustodySql = `jsonb_build_object(
  'sessions',(select coalesce(jsonb_agg(to_jsonb(s) order by s.session_id),'[]'::jsonb)
    from control.session s where s.participant_id=$1),
  'outbox',(select coalesce(jsonb_agg(to_jsonb(e) order by to_jsonb(e)::text),'[]'::jsonb)
    from control.outbox_event e where e.participant_id=$1),
  'idempotency',(select coalesce(jsonb_agg(to_jsonb(i) order by to_jsonb(i)::text),'[]'::jsonb)
    from control.idempotency_record i where i.participant_id=$1),
  'evidence',(select coalesce(jsonb_agg(to_jsonb(e) order by to_jsonb(e)::text),'[]'::jsonb)
    from control.mutation_evidence e where e.participant_id=$1))`;

const sessionFamilyInsertColumnsSql = `
  session_id,participant_id,principal_id,context_mode,privacy_domain_id,context_epoch,
  opaque_token_digest,state,authority_epoch,participant_epoch,delegation_epoch,session_epoch,
  refresh_family_id,refresh_token_digest,refresh_used,csrf_secret,issued_at,last_seen_at,
  idle_expires_at,absolute_expires_at,client_fingerprint_digest,
  duration_profile,idle_timeout_ms,absolute_timeout_ms`;

integration.each([
  {
    name: 'rejects a coherent issuance and absolute-deadline extension under the scoped runtime role',
    loginRole: 'viewer' as const,
    replacementId: false,
    replacementPrincipal: false,
    rotateBeforeInsert: false,
    sql: `update control.session
      set issued_at=issued_at+interval '1 minute',last_seen_at=last_seen_at+interval '1 minute',
          idle_expires_at=idle_expires_at+interval '1 minute',
          absolute_expires_at=absolute_expires_at+interval '1 minute',
          row_version=row_version+1,updated_at=clock_timestamp()
      where participant_id=$1 and session_id=$2 returning session_id`,
  },
  {
    name: 'rejects refresh-family identity replacement under the scoped runtime role',
    replacementId: true,
    replacementPrincipal: false,
    rotateBeforeInsert: false,
    sql: `update control.session set refresh_family_id=$3,
      row_version=row_version+1,updated_at=clock_timestamp()
      where participant_id=$1 and session_id=$2 returning session_id`,
  },
  {
    name: 'rejects a coherent duration-policy replacement on an already issued session',
    replacementId: false,
    replacementPrincipal: false,
    rotateBeforeInsert: false,
    sql: `update control.session
      set duration_profile='LOCAL_QA_10X',idle_timeout_ms=18000000,absolute_timeout_ms=432000000,
          absolute_expires_at=issued_at+interval '120 hours',
          idle_expires_at=least(last_seen_at+interval '5 hours',issued_at+interval '120 hours'),
          row_version=row_version+1,updated_at=clock_timestamp()
      where participant_id=$1 and session_id=$2 returning session_id`,
  },
  {
    name: 'rejects a new same-family row with coherently shifted issuance and absolute deadlines',
    replacementId: true,
    replacementPrincipal: false,
    rotateBeforeInsert: true,
    sql: `insert into control.session (${sessionFamilyInsertColumnsSql})
      select $3::uuid,participant_id,principal_id,context_mode,privacy_domain_id,context_epoch,
        sha256(convert_to($3::text||':session','UTF8')),'ACTIVE',
        authority_epoch,participant_epoch,delegation_epoch,session_epoch+1,
        refresh_family_id,sha256(convert_to($3::text||':refresh','UTF8')),false,
        sha256(convert_to($3::text||':csrf','UTF8')),
        issued_at+interval '1 minute',last_seen_at+interval '1 minute',
        idle_expires_at+interval '1 minute',absolute_expires_at+interval '1 minute',
        client_fingerprint_digest,duration_profile,idle_timeout_ms,absolute_timeout_ms
      from control.session where participant_id=$1 and session_id=$2 returning session_id`,
  },
  {
    name: 'rejects a new same-family row for another valid principal in the same Participant',
    replacementId: true,
    replacementPrincipal: true,
    rotateBeforeInsert: true,
    sql: `insert into control.session (${sessionFamilyInsertColumnsSql})
      select $3::uuid,participant_id,$4::uuid,context_mode,privacy_domain_id,context_epoch,
        sha256(convert_to($3::text||':session','UTF8')),'ACTIVE',
        authority_epoch,participant_epoch,delegation_epoch,session_epoch+1,
        refresh_family_id,sha256(convert_to($3::text||':refresh','UTF8')),false,
        sha256(convert_to($3::text||':csrf','UTF8')),
        issued_at,last_seen_at,idle_expires_at,absolute_expires_at,
        client_fingerprint_digest,duration_profile,idle_timeout_ms,absolute_timeout_ms
      from control.session where participant_id=$1 and session_id=$2 returning session_id`,
  },
])(
  '$name',
  async (testCase) => {
    const { sql, replacementId, replacementPrincipal, rotateBeforeInsert } = testCase;
    const loginRole = ('loginRole' in testCase ? testCase.loginRole : undefined) ?? 'operator';
    const admin = new Pool({ connectionString: adminUrl, max: 1 });
    const runtime = new Pool({ connectionString: runtimeUrl, max: 1 });
    const participantId = id(),
      privacyDomainId = id(),
      attemptedSessionId = id();
    let fixture: Awaited<ReturnType<typeof contractAdministrationFixture>> | undefined;
    try {
      fixture = await contractAdministrationFixture(
        admin,
        runtimeUrl!,
        participantId,
        privacyDomainId,
      );
      const session = await fixture.service.login(loginRole);
      const principalId =
        loginRole === 'viewer' ? fixture.governance.checker.principalId : fixture.makerId;
      expect(session.sessionToken === `${participantId}.${session.sessionId}`).toBe(true);
      const original = await admin.query(
        'select to_jsonb(s) as session from control.session s where participant_id=$1 and session_id=$2',
        [participantId, session.sessionId],
      );
      expect(original.rowCount).toBe(1);
      const before = await admin.query(`select ${sessionCustodySql} as custody`, [participantId]);
      const checkerId = fixture.governance.checker.principalId;
      await runScopedTransaction(
        runtime,
        { participantId, privacyDomainId, actionIntentId: 'ACT-IDENTITY_CREATE_SESSION-V1' },
        id,
        async (client) => {
          expect((await client.query(sessionRuntimeRoleSql)).rows).toEqual([
            expectedSessionRuntimeRole,
          ]);
          // A missing grant, wrong context or invisible target must fail this
          // preflight, rather than count as a successful duration-guard denial.
          const visible = await client.query(
            `select session_id,principal_id,context_mode,privacy_domain_id,state,duration_profile,
              idle_timeout_ms::text,absolute_timeout_ms::text,
              step_up_verified_at is not distinct from ($3::jsonb->>'step_up_verified_at')::timestamptz as original_step_up,
              to_jsonb(s)=$3::jsonb as original_bytes
             from control.session s where participant_id=$1 and session_id=$2`,
            [participantId, session.sessionId, original.rows[0]!.session],
          );
          expect(visible.rows).toEqual([
            {
              session_id: session.sessionId,
              principal_id: principalId,
              context_mode: 'PARTICIPANT',
              privacy_domain_id: privacyDomainId,
              state: 'ACTIVE',
              duration_profile: 'C17',
              idle_timeout_ms: '1800000',
              absolute_timeout_ms: '43200000',
              original_step_up: true,
              original_bytes: true,
            },
          ]);
          if (loginRole === 'viewer') {
            // The real viewer login issues no step-up proof. Retain that NULL;
            // moving an operator's issuance forward would independently
            // invalidate its original proof under session_step_up_ck.
            expect(
              (
                await client.query(
                  `with projected as (
                    select s.*,
                      issued_at+interval '1 minute' as projected_issued_at,
                      last_seen_at+interval '1 minute' as projected_last_seen_at,
                      idle_expires_at+interval '1 minute' as projected_idle_expires_at,
                      absolute_expires_at+interval '1 minute' as projected_absolute_expires_at
                    from control.session s where participant_id=$1 and session_id=$2
                  )
                  select step_up_verified_at is null as no_step_up,
                    projected_issued_at>issued_at and
                      projected_absolute_expires_at>absolute_expires_at as issuance_and_deadline_extended,
                    projected_last_seen_at>=projected_issued_at as seen_order,
                    projected_idle_expires_at=least(
                      projected_last_seen_at+idle_timeout_ms*interval '1 millisecond',
                      projected_absolute_expires_at) as idle_equation,
                    projected_absolute_expires_at=
                      projected_issued_at+absolute_timeout_ms*interval '1 millisecond' as absolute_equation,
                    duration_profile='C17' and idle_timeout_ms=1800000 and
                      absolute_timeout_ms=43200000 as normal_profile,
                    projected_idle_expires_at<=projected_absolute_expires_at as expiry_order,
                    step_up_verified_at is null or step_up_verified_at between
                      projected_issued_at and projected_absolute_expires_at as step_up_valid
                  from projected`,
                  [participantId, session.sessionId],
                )
              ).rows,
            ).toEqual([
              {
                no_step_up: true,
                issuance_and_deadline_extended: true,
                seen_order: true,
                idle_equation: true,
                absolute_equation: true,
                normal_profile: true,
                expiry_order: true,
                step_up_valid: true,
              },
            ]);
          }
          if (replacementPrincipal) {
            expect(
              (
                await client.query(
                  `select principal_id from control.principal
                where participant_id=$1 and principal_id=$2 and state='ACTIVE' and authority_epoch=1`,
                  [participantId, checkerId],
                )
              ).rows,
            ).toEqual([{ principal_id: checkerId }]);
          }
          const parameters = [participantId, session.sessionId];
          if (replacementId) parameters.push(attemptedSessionId);
          if (replacementPrincipal) parameters.push(checkerId);
          await client.query('savepoint session_guard_denial');
          if (rotateBeforeInsert) {
            // Match the owning rotation order: an old-row revocation precedes
            // successor insertion. The SQL savepoint must restore both steps;
            // this does not stand in for public refresh governance or proofs.
            expect(
              (
                await client.query(
                  `update control.session set state='REVOKED',refresh_used=true,
                revoked_at=clock_timestamp(),revoked_reason='duration-family-rollback',
                row_version=row_version+1,updated_at=clock_timestamp()
                where participant_id=$1 and session_id=$2 returning state,refresh_used`,
                  [participantId, session.sessionId],
                )
              ).rows,
            ).toEqual([{ state: 'REVOKED', refresh_used: true }]);
          }
          await expect(client.query(sql, parameters)).rejects.toMatchObject({
            code: 'P0001',
            message: 'PC-AUTH-0005-SESSION-DURATION',
          });
          await client.query('rollback to savepoint session_guard_denial');
          await client.query('release savepoint session_guard_denial');
          expect(
            (
              await client.query(
                `select to_jsonb(s)=$3::jsonb as unchanged from control.session s
              where participant_id=$1 and session_id=$2`,
                [participantId, session.sessionId, original.rows[0]!.session],
              )
            ).rows,
          ).toEqual([{ unchanged: true }]);
          expect(
            (
              await client.query(
                'select count(*)::integer as count from control.session where participant_id=$1 and session_id=$2',
                [participantId, attemptedSessionId],
              )
            ).rows,
          ).toEqual([{ count: 0 }]);
        },
      );
      // Compare after the scoped transaction COMMIT, not from another
      // connection while a possibly changed row is still uncommitted.
      expect(
        (
          await admin.query(`select ${sessionCustodySql}=$2::jsonb as unchanged`, [
            participantId,
            before.rows[0]!.custody,
          ])
        ).rows,
      ).toEqual([{ unchanged: true }]);
    } finally {
      try {
        await fixture?.close();
      } finally {
        await Promise.all([runtime.end(), admin.end()]);
      }
    }
  },
  30000,
);

integration(
  'allows same-policy SQL session touches, absolute clamping and revocation while retaining issuance custody',
  async () => {
    const admin = new Pool({ connectionString: adminUrl, max: 1 });
    const runtime = new Pool({ connectionString: runtimeUrl, max: 1 });
    const participantId = id(),
      privacyDomainId = id();
    let fixture: Awaited<ReturnType<typeof contractAdministrationFixture>> | undefined;
    try {
      fixture = await contractAdministrationFixture(
        admin,
        runtimeUrl!,
        participantId,
        privacyDomainId,
      );
      const session = await fixture.service.login('operator');
      const admitted = await fetch(
        `${fixture.service.identityUrl}/internal/v1/local/session/validate`,
        {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${fixture.service.identityInternalToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ sessionToken: session.sessionToken }),
          signal: AbortSignal.timeout(5000),
        },
      );
      expect(admitted.status).toBe(200);
      await admitted.arrayBuffer();
      const original = await admin.query(
        'select to_jsonb(s) as session from control.session s where participant_id=$1 and session_id=$2',
        [participantId, session.sessionId],
      );
      expect(original.rowCount).toBe(1);
      const before = await admin.query(`select ${sessionCustodySql} as custody`, [participantId]);
      await runScopedTransaction(
        runtime,
        { participantId, privacyDomainId, actionIntentId: 'ACT-IDENTITY_CREATE_SESSION-V1' },
        id,
        async (client) => {
          expect((await client.query(sessionRuntimeRoleSql)).rows).toEqual([
            expectedSessionRuntimeRole,
          ]);
          expect(
            (
              await client.query(
                `select state,duration_profile,idle_timeout_ms::text,absolute_timeout_ms::text,
              to_jsonb(s)=$3::jsonb as original_bytes from control.session s
              where participant_id=$1 and session_id=$2`,
                [participantId, session.sessionId, original.rows[0]!.session],
              )
            ).rows,
          ).toEqual([
            {
              state: 'ACTIVE',
              duration_profile: 'C17',
              idle_timeout_ms: '1800000',
              absolute_timeout_ms: '43200000',
              original_bytes: true,
            },
          ]);
          const touched = await client.query(
            `with touch as (select greatest(last_seen_at,statement_timestamp()) as seen
              from control.session where participant_id=$1 and session_id=$2)
             update control.session s
              set last_seen_at=touch.seen,
                  idle_expires_at=least(touch.seen+s.idle_timeout_ms*interval '1 millisecond',s.absolute_expires_at),
                  row_version=s.row_version+1,updated_at=clock_timestamp()
              from touch where s.participant_id=$1 and s.session_id=$2
              returning s.last_seen_at>=s.issued_at as seen_order,
                s.idle_expires_at=least(s.last_seen_at+s.idle_timeout_ms*interval '1 millisecond',s.absolute_expires_at) as idle_equation,
                (to_jsonb(s)-ARRAY['last_seen_at','idle_expires_at','row_version','updated_at'])=
                  ($3::jsonb-ARRAY['last_seen_at','idle_expires_at','row_version','updated_at']) as custody_preserved`,
            [participantId, session.sessionId, original.rows[0]!.session],
          );
          expect(touched.rows).toEqual([
            { seen_order: true, idle_equation: true, custody_preserved: true },
          ]);
          // Exercise the SQL clamp on this fresh independent row. Its original
          // absolute deadline is unchanged; this is not an elapsed-time or
          // public-session expiry qualification.
          const clamped = await client.query(
            `update control.session s
              set last_seen_at=absolute_expires_at-interval '1 millisecond',
                  idle_expires_at=absolute_expires_at,row_version=row_version+1,updated_at=clock_timestamp()
              where participant_id=$1 and session_id=$2
              returning idle_expires_at=absolute_expires_at as clamped,
                (to_jsonb(s)-ARRAY['last_seen_at','idle_expires_at','row_version','updated_at'])=
                  ($3::jsonb-ARRAY['last_seen_at','idle_expires_at','row_version','updated_at']) as custody_preserved`,
            [participantId, session.sessionId, original.rows[0]!.session],
          );
          expect(clamped.rows).toEqual([{ clamped: true, custody_preserved: true }]);
          const revoked = await client.query(
            `update control.session s
              set state='REVOKED',revoked_at=clock_timestamp(),revoked_reason='session-duration-regression',
                  row_version=row_version+1,updated_at=clock_timestamp()
              where participant_id=$1 and session_id=$2
              returning state,revoked_at is not null as revoked,
                (to_jsonb(s)-ARRAY['last_seen_at','idle_expires_at','row_version','updated_at','state','revoked_at','revoked_reason'])=
                  ($3::jsonb-ARRAY['last_seen_at','idle_expires_at','row_version','updated_at','state','revoked_at','revoked_reason']) as custody_preserved`,
            [participantId, session.sessionId, original.rows[0]!.session],
          );
          expect(revoked.rows).toEqual([
            { state: 'REVOKED', revoked: true, custody_preserved: true },
          ]);
        },
      );
      const retained = await admin.query(
        `select state,revoked_at is not null as revoked,idle_expires_at=absolute_expires_at as clamped,
          (to_jsonb(s)-ARRAY['last_seen_at','idle_expires_at','row_version','updated_at','state','revoked_at','revoked_reason'])=
            ($3::jsonb-ARRAY['last_seen_at','idle_expires_at','row_version','updated_at','state','revoked_at','revoked_reason']) as custody_preserved
          from control.session s where participant_id=$1 and session_id=$2`,
        [participantId, session.sessionId, original.rows[0]!.session],
      );
      expect(retained.rows).toEqual([
        { state: 'REVOKED', revoked: true, clamped: true, custody_preserved: true },
      ]);
      expect(
        (
          await admin.query(
            `select (${sessionCustodySql}-'sessions')=($2::jsonb-'sessions') as effects_unchanged`,
            [participantId, before.rows[0]!.custody],
          )
        ).rows,
      ).toEqual([{ effects_unchanged: true }]);
      expect(
        (
          await admin.query(
            `select (select jsonb_agg(to_jsonb(s) order by s.session_id) from control.session s
            where s.participant_id=$1 and s.session_id<>$3::uuid)
          is not distinct from
          (select jsonb_agg(value order by (value->>'session_id')::uuid)
            from jsonb_array_elements($2::jsonb->'sessions')
            where (value->>'session_id')::uuid<>$3::uuid) as siblings_unchanged`,
            [participantId, before.rows[0]!.custody, session.sessionId],
          )
        ).rows,
      ).toEqual([{ siblings_unchanged: true }]);
      const denied = await fetch(
        `${fixture.service.identityUrl}/internal/v1/local/session/validate`,
        {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${fixture.service.identityInternalToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ sessionToken: session.sessionToken }),
          signal: AbortSignal.timeout(5000),
        },
      );
      expect(denied.status).toBe(401);
      await denied.arrayBuffer();
    } finally {
      try {
        await fixture?.close();
      } finally {
        await Promise.all([runtime.end(), admin.end()]);
      }
    }
  },
  30000,
);
