import { pathToFileURL } from 'node:url';
import { Pool } from 'pg';
import { z } from 'zod';
import { onboardingActions } from '../../packages/security-kernel/src/onboarding-identifiers.ts';
import { sha256 } from '../../services/control-api/src/configuration/digest.ts';
import { ProviderRetryQualificationStore } from '../../services/control-api/src/configuration/operations/provider-retry-qualification.ts';
import { localOperationId } from '../../services/identity-service/src/domain/local-operation-id.ts';
import { parseConfigurationJson, readConfigurationBytes } from './installation-config-inputs.mjs';
import { readPlatformRecoveryDatabaseUrl } from './installation-platform-recovery.mjs';

const operation = Object.freeze({
  enroll: 'enroll',
  remove: 'remove',
  publish: 'publish',
  withdraw: 'withdraw',
  admitRetry: 'admit-retry',
});
const maximumDocumentBytes = 8 * 1024 * 1024;
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const scope = z.strictObject({
  participantId: z.uuidv7(),
  privacyDomainId: z.uuidv7(),
  environmentId: z.string().regex(/^[a-z][a-z0-9-]{2,31}$/u),
});
const enrollment = scope.extend({
  requirement: z.string().min(1).max(256),
  publisher: z.string().regex(/^[a-z][a-z0-9_]{0,62}$/u),
});
const generation = scope.extend({ generationId: z.uuidv7() });
const source = generation.extend({ requirement: enrollment.shape.requirement });
const publication = source.extend({
  candidateDigest: digest,
  effectiveDigest: digest,
  observedAtMs: z.number().int().positive(),
  validUntilMs: z.number().int().positive(),
  sourceDigest: digest,
  referenceDigest: digest.optional(),
  stagedDigest: digest.optional(),
  record: z.record(z.string(), z.unknown()).optional(),
});
const withdrawal = source.extend({ withdraw: digest });
const hex = z.string().regex(/^(?:[a-f0-9]{2})+$/u).transform((value) => Buffer.from(value, 'hex'));
const envelope = z.strictObject({ payload: hex, cose: hex });
const qualification = generation.extend({
  input: envelope,
  receipt: envelope.extend({ document: hex }),
});

async function register(client, mode, input) {
  const { participantId, privacyDomainId, environmentId, requirement, publisher } = input;
  const values = [participantId, privacyDomainId, environmentId, requirement, publisher];
  await client.query("select pg_advisory_xact_lock(hashtextextended('operations-generation:'||$1,0))", [environmentId]);
  if (mode === operation.remove) {
    await client.query(
      `delete from control.operations_source_owner where participant_id=$1 and privacy_domain_id=$2
       and environment_id=$3 and requirement_id=$4 and publisher=to_regrole($5)::oid`,
      values,
    );
    return;
  }
  await client.query(
    `insert into control.operations_source_owner
       (participant_id,privacy_domain_id,environment_id,requirement_id,publisher)
     select $1,$2,$3,$4,oid from pg_roles where rolname=$5 and rolcanlogin
       and not (rolsuper or rolbypassrls or rolcreaterole)
       and pg_has_role(oid,'openpc_operations_publisher','MEMBER')
     on conflict do nothing`,
    values,
  );
  const owner = await client.query(
    `select 1 from control.operations_source_owner where participant_id=$1 and privacy_domain_id=$2
       and environment_id=$3 and requirement_id=$4 and publisher=to_regrole($5)::oid`,
    values,
  );
  if (owner.rowCount !== 1) throw Error('Source enrollment unavailable');
}

export async function submitReadiness(pool, mode, original) {
  if (!Object.values(operation).includes(mode)) throw Error('Invalid operation');
  if (mode === operation.admitRetry) {
    const { environmentId, generationId, input, receipt, ...identity } = qualification.parse(original);
    return new ProviderRetryQualificationStore(pool).admit(
      { ...identity, requestId: localOperationId() },
      environmentId,
      generationId,
      { input, receipt },
    );
  }
  const bootstrap = mode === operation.enroll || mode === operation.remove;
  const schema = bootstrap ? enrollment : mode === operation.withdraw ? withdrawal : publication;
  const input = schema.parse(original);
  const client = await pool.connect();
  try {
    await client.query('begin isolation level read committed');
    await client.query(bootstrap
      ? 'set local role openpc_operations_qualification_bootstrap'
      : 'set local role openpc_operations_publisher');
    await client.query(
      "select openpc.set_request_context('PARTICIPANT',$1,$2,$3,$4,true)",
      [input.participantId, input.privacyDomainId, localOperationId(), onboardingActions.readEffectiveAccess],
    );
    let result;
    if (bootstrap) {
      await register(client, mode, input);
      result = { operation: mode };
    } else {
      const { participantId, privacyDomainId, environmentId, generationId, ...document } = input;
      if (document.record && sha256(document.record) !== document.sourceDigest)
        throw Error('Source digest mismatch');
      const response = await client.query(
        'select openpc.publish_operations_source($1,$2,$3,$4::jsonb) as digest',
        [environmentId, generationId, document.requirement,
          mode === operation.withdraw ? { withdraw: document.withdraw } : document],
      );
      result = { operation: mode, generationId, digest: response.rows[0].digest };
    }
    await client.query('commit');
    return result;
  } catch (error) {
    await client.query('rollback');
    throw error;
  } finally {
    client.release();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let pool;
  try {
    const [mode, file, databaseFile, ...extra] = process.argv.slice(2);
    if (extra.length) throw Error('Invalid operation');
    const input = parseConfigurationJson(
      await readConfigurationBytes(file, maximumDocumentBytes), maximumDocumentBytes,
    );
    const connectionString = await readPlatformRecoveryDatabaseUrl(databaseFile);
    pool = new Pool({ connectionString, max: 1, connectionTimeoutMillis: 10000, query_timeout: 30000 });
    const result = await submitReadiness(pool, mode, input);
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } catch {
    process.stderr.write('OPS_READINESS_UNAVAILABLE\n');
    process.exitCode = 2;
  } finally {
    await pool?.end();
  }
}
