import { ptvAdmissionRulesSql } from './admission-rules-guards.mjs';
import { ptvFactProfileGuardsSql } from './fact-profile-guards.mjs';
import { targetDispositionCurrentSourcesSql } from '../target-disposition/restore-source-guards.mjs';
import { targetDispositionOwnerAssertionSql } from '../target-disposition/registration.mjs';

function declaration(source, name) {
  const begin = source.indexOf(`CREATE OR REPLACE FUNCTION openpc.${name}(`);
  const body = source.indexOf('AS $$', begin);
  const end = source.indexOf('$$;', body);
  if (begin < 0 || body < begin || end < body) throw new Error('Missing scoped owner declaration');
  return source.slice(begin, end + 3);
}

/** Replace only the existing binding/disposition functions and their exact
 * assertion. Earlier migrations, tables, policies and grants remain intact. */
export function providerBindingRenewalMigration(base, marker) {
  if (!base.includes('Custom SQL migration') || base.replace(/--[^\n]*/gu, '').trim())
    throw new Error('Provider binding renewal requires an empty custom migration');
  return `${marker}\nSET ROLE openpc_control_owner;\n${ptvAdmissionRulesSql}\n${declaration(ptvFactProfileGuardsSql, 'ptv_profile_binding_current')}\n${declaration(targetDispositionCurrentSourcesSql, 'lock_runtime_target_current_sources')}\n${targetDispositionOwnerAssertionSql}\n`;
}
