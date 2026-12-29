import { generateMigration } from 'drizzle-kit/api';
import { canonicalAuthorizationJson } from '../contracts/authorization.ts';
const table = 'control.authentication_occurrence';
const name = 'authentication_occurrence_initial_enrollment_source';
/** Drizzle emits one additive policy from its owning schema. Other historical
 * snapshot differences are deliberately not imported into this transition. */
export async function renderInitialEnrollmentMigration(previous, current) {
  const old = previous.tables?.[table],
    now = current.tables?.[table],
    policy = now?.policies?.[name];
  if (
    !old ||
    old.policies?.[name] ||
    !policy ||
    policy.name !== name ||
    policy.for !== 'SELECT' ||
    policy.as !== 'PERMISSIVE' ||
    canonicalAuthorizationJson(policy.to) !==
      canonicalAuthorizationJson(['openpc_control_runtime']) ||
    !policy.using?.includes('openpc.initial_enrollment_session_id') ||
    !policy.using?.includes('openpc.initial_enrollment_principal_id')
  )
    throw new Error('Initial enrollment policy source/predecessor rejected');
  const next = structuredClone(previous);
  next.id = current.id;
  next.prevId = previous.id;
  next.tables[table].policies[name] = policy;
  const sql = await generateMigration(previous, next);
  if (
    sql.length !== 1 ||
    !sql[0].startsWith(
      `CREATE POLICY "${name}" ON "control"."authentication_occurrence" AS PERMISSIVE FOR SELECT TO "openpc_control_runtime" USING (`,
    )
  )
    throw new Error('Initial enrollment Drizzle transition rejected');
  return { snapshot: next, sql: sql[0] + '\n' };
}
