import { runtimeCapsuleSourceSql } from '../runtime-capsule-source-guards.mjs';
import { createHash } from 'node:crypto';
import { open, lstat, readdir } from 'node:fs/promises';
import { constants } from 'node:fs';
import { Client } from 'pg';
import { runtimeRetryRefreshSourceSql } from '../runtime-retry-source-guards.mjs';

const selected = [
  'guard_cigl_activation_selection',
  'runtime_generation_retry_failure_payload',
  'guard_runtime_generation_retry',
];

export function extractFunctions(owners, names) {
  const definitions = names.map((name, index) => {
    const headers = [
      ...owners[index].matchAll(/^CREATE OR REPLACE FUNCTION openpc\.([a-z_]+)\(/gmu),
    ];
    const matches = headers.filter((match) => match[1] === name);
    if (matches.length !== 1) throw new Error('Missing or duplicate owning CIGL function');
    const start = matches[0].index;
    const next = headers.find((match) => match.index > start)?.index ?? owners[index].length;
    const terminator = '\nEND $$;';
    const end = owners[index].indexOf(terminator, start);
    if (end < start || end + terminator.length > next)
      throw new Error('Incomplete owning CIGL function body');
    const definition = owners[index].slice(start, end + terminator.length);
    if (!definition.includes('SECURITY INVOKER') || definition.includes('SECURITY DEFINER'))
      throw new Error('Foreign CIGL function security owner');
    return definition;
  });
  return definitions;
}

/** Closed forward update for provider-only transitions; no registration effects. */
export function renderCiglConfigurationTransitionFunctions(activationSql) {
  const names = [
    'cigl_configuration_transition_current',
    'guard_cigl_activation_selection',
    'require_cigl_activation_selection',
  ];
  const definitions = extractFunctions(
    names.map(() => activationSql),
    names,
  );
  const grants = [
    'REVOKE ALL ON FUNCTION openpc.cigl_configuration_transition_current(control.runtime_configuration_generation,text) FROM PUBLIC;',
    'GRANT EXECUTE ON FUNCTION openpc.cigl_configuration_transition_current(control.runtime_configuration_generation,text)\n TO openpc_control_runtime,openpc_control_worker,openpc_control_reader;',
  ];
  for (const grant of grants)
    if (!activationSql.includes(grant)) throw new Error('Missing owning CIGL transition grant');
  return `${definitions.join('\n\n')}\n${grants.join('\n')}\n`;
}

/** Use the current owning declarations; no table, trigger or registration DDL. */
export function renderCiglSuccessorFunctions(activationSql, retrySql) {
  const owners = [activationSql, retrySql, retrySql];
  const definitions = extractFunctions(owners, selected);
  const grants = [
    'REVOKE ALL ON FUNCTION openpc.runtime_generation_retry_failure_payload(control.runtime_configuration_generation,control.configuration_work) FROM PUBLIC;',
    'GRANT EXECUTE ON FUNCTION openpc.runtime_generation_retry_failure_payload(control.runtime_configuration_generation,control.configuration_work) TO openpc_control_runtime;',
    'REVOKE ALL ON FUNCTION openpc.guard_runtime_generation_retry() FROM PUBLIC;',
  ];
  for (const grant of grants)
    if (!retrySql.includes(grant)) throw new Error('Missing owning CIGL execute declaration');
  return `${definitions.join('\n\n')}\n${grants.join('\n')}\n`;
}

/** Function-only forward correction; immutable applied migrations stay intact. */
export function renderRuntimeRestoredRetryMigration(customSql, retrySql) {
  if (!customSql.includes('Custom SQL migration') || customSql.replace(/--[^\n]*/gu, '').trim())
    throw new Error('Runtime retry requires a new empty custom migration');
  const [definition] = extractFunctions([retrySql], ['guard_runtime_generation_retry']);
  const revoke = 'REVOKE ALL ON FUNCTION openpc.guard_runtime_generation_retry() FROM PUBLIC;';
  if (!retrySql.includes(revoke)) throw new Error('Missing runtime retry function owner');
  return `${definition}\n${revoke}\n`;
}

/** Historical refresh read plus the existing retry trigger body. No table,
 * trigger or business-record replacement is part of this forward correction. */
export function renderRuntimeRetryRefreshMigration(customSql, retrySql) {
  return `SET ROLE openpc_control_owner;\n${runtimeRetryRefreshSourceSql}\n${renderRuntimeRestoredRetryMigration(customSql, retrySql)}`;
}

export function assertNewCiglFunctionMigration({ latest, expected, source, journal, applied }) {
  if (!/^[0-9]{4}_[a-z0-9_]+\.sql$/u.test(expected) || latest !== expected)
    throw new Error('CIGL migration latest file mismatch');
  const entry = journal.entries.at(-1);
  if (!entry || `${entry.tag}.sql` !== expected || entry.idx !== Number(expected.slice(0, 4)))
    throw new Error('CIGL migration metadata mismatch');
  if (applied.some((row) => row.path.split('/').at(-1) === expected))
    throw new Error('CIGL migration already applied');
  if (!source.includes('Custom SQL migration') || source.replace(/--[^\n]*/gu, '').trim())
    throw new Error('CIGL migration must be a fresh empty custom migration');
  if (applied.length !== Number(expected.slice(0, 4)))
    throw new Error('CIGL migration requires the exact applied predecessor');
}

/** Observe under the original migration namespace, then fence held inputs at write. */
export async function publishNewCiglFunctionMigration(
  directory,
  latest,
  source,
  expected,
  migrationSql,
  { allowRetainedUnjournaled = false } = {},
) {
  const url = process.env.OPENPC_CIGL_FUNCTION_GENERATION_DATABASE_URL;
  if (!url) throw new Error('CIGL migration actual installation reader unavailable');
  const client = new Client({
    connectionString: url,
    connectionTimeoutMillis: 5000,
    query_timeout: 10000,
  });
  const held = [];
  let began = false;
  let primary;
  const identity = (value) =>
    ['dev', 'ino', 'uid', 'gid', 'mode', 'nlink', 'size', 'mtimeNs', 'ctimeNs']
      .map((key) => String(value[key]))
      .join(':');
  async function capture(path, directoryInput = false) {
    const handle = await open(
      path,
      constants.O_RDONLY | constants.O_NOFOLLOW | (directoryInput ? constants.O_DIRECTORY : 0),
    );
    const before = await handle.stat({ bigint: true });
    const record = { path, handle, before };
    held.push(record);
    if (
      before.uid !== BigInt(process.getuid()) ||
      (directoryInput ? !before.isDirectory() : !before.isFile() || before.nlink !== 1n)
    )
      throw new Error('Foreign CIGL migration input owner');
    if (identity(before) !== identity(await lstat(path, { bigint: true })))
      throw new Error('Changed CIGL migration input incarnation');
    return record;
  }
  try {
    const owningDirectory = new URL(
      '../../../../../migrations/postgres/control-api/',
      import.meta.url,
    );
    if (directory.href !== owningDirectory.href)
      throw new Error('Foreign CIGL migration namespace');
    if (latest !== expected || !/^[0-9]{4}_[a-z0-9_]+\.sql$/u.test(latest))
      throw new Error('Foreign CIGL migration target name');
    const targetPath = new URL(latest, directory);
    const targetHandle = await open(targetPath, constants.O_RDWR | constants.O_NOFOLLOW);
    const target = {
      path: targetPath,
      handle: targetHandle,
      before: await targetHandle.stat({ bigint: true }),
    };
    held.push(target);
    if (
      !target.before.isFile() ||
      target.before.uid !== BigInt(process.getuid()) ||
      target.before.nlink !== 1n
    )
      throw new Error('Foreign CIGL migration target owner');
    if ((await targetHandle.readFile('utf8')) !== source)
      throw new Error('Changed CIGL custom migration source');
    await capture(directory, true);
    await capture(new URL('meta/', directory), true);
    const journalRecord = await capture(new URL('meta/_journal.json', directory));
    const journal = JSON.parse(await journalRecord.handle.readFile('utf8'));
    for (const name of (await readdir(new URL('meta/', directory))).filter((name) =>
      /^[0-9]{4}_snapshot\.json$/u.test(name),
    ))
      await capture(new URL('meta/' + name, directory));
    await client.connect();
    await client.query('begin read only');
    began = true;
    await client.query("set local statement_timeout='5s'");
    const role = (
      await client.query('select current_user,rolsuper from pg_roles where rolname=current_user')
    ).rows[0];
    if (role.current_user !== 'openpc_control' || role.rolsuper !== true)
      throw new Error('CIGL migration installation reader owner mismatch');
    const ledgerQuery =
      "select path,sha256 from openpc_local.migration where path like '%/control-api/%' or path like 'control-api/%' order by path";
    const applied = (await client.query(ledgerQuery)).rows;
    const registeredApplied = allowRetainedUnjournaled
      ? applied.filter((row) =>
          journal.entries.some((entry) => `${entry.tag}.sql` === row.path.split('/').at(-1)),
        )
      : applied;
    assertNewCiglFunctionMigration({
      latest,
      expected,
      source,
      journal,
      applied: registeredApplied,
    });
    for (const row of applied) {
      const name = row.path.split('/').at(-1);
      if (
        !/^[0-9]{4}_[a-z0-9_-]+\.sql$/u.test(name) ||
        (journal.entries.filter((entry) => `${entry.tag}.sql` === name).length !== 1 &&
          !(
            allowRetainedUnjournaled &&
            (allowRetainedUnjournaled === true || allowRetainedUnjournaled === name) &&
            Number(name.slice(0, 4)) < Number(expected.slice(0, 4)) &&
            journal.entries.every((entry) => `${entry.tag}.sql` !== name)
          ))
      )
        throw new Error('Foreign CIGL migration ledger path');
      const record = await capture(new URL(name, directory));
      if (
        createHash('sha256')
          .update(await record.handle.readFile())
          .digest('hex') !== row.sha256
      )
        throw new Error('Changed applied CIGL migration bytes');
    }
    // Network/byte observation is complete before the short filesystem commit.
    const currentApplied = (await client.query(ledgerQuery)).rows;
    if (JSON.stringify(currentApplied) !== JSON.stringify(applied))
      throw new Error('Changed CIGL migration ledger');
    const names = (await readdir(directory))
      .filter((name) => /^[0-9]{4}_.*\.sql$/u.test(name))
      .sort();
    if (names.at(-1) !== latest) throw new Error('Changed CIGL migration latest inventory');
    const deadline = performance.now() + 2000;
    for (const record of held) {
      if (
        identity(await record.handle.stat({ bigint: true })) !== identity(record.before) ||
        identity(await lstat(record.path, { bigint: true })) !== identity(record.before)
      )
        throw new Error('Changed held CIGL migration generation');
      if (performance.now() >= deadline) throw new Error('CIGL migration commit deadline');
    }
    const bytes = Buffer.from(migrationSql);
    const written = await targetHandle.write(bytes, 0, bytes.length, 0);
    if (written.bytesWritten !== bytes.length) throw new Error('Incomplete CIGL migration write');
    await targetHandle.truncate(bytes.length);
    await targetHandle.sync();
    if (performance.now() >= deadline) throw new Error('CIGL migration commit deadline');
  } catch (error) {
    primary = error;
  } finally {
    try {
      if (began) await client.query('rollback');
    } catch (error) {
      primary ??= error;
    } finally {
      try {
        await client.end();
      } catch (error) {
        primary ??= error;
      }
      for (const record of held) {
        try {
          await record.handle.close();
        } catch (error) {
          primary ??= error;
        }
      }
    }
  }
  if (primary) throw primary;
}

/** One append-only correction generated from the actual owning declarations. */
export function renderPolicyActivationContinuityMigration(activationSql, retrySql) {
  const [lineage] =
    activationSql.match(
      /CREATE OR REPLACE FUNCTION openpc\.cigl_profile_has_installed_lineage\([\s\S]*?\n\$\$;/u,
    ) ?? [];
  if (!lineage || !lineage.includes('SECURITY INVOKER'))
    throw Error('Missing installed-lineage owner');
  const guards = extractFunctions(
    [activationSql, retrySql],
    ['guard_cigl_activation_selection', 'guard_runtime_generation_retry'],
  );
  return `SET ROLE openpc_control_owner;\n${runtimeCapsuleSourceSql}\n${lineage}\n${guards.join('\n\n')}\n`;
}
