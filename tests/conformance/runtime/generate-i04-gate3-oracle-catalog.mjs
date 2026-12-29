import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const packageRoot = process.env.OPENPC_C17_PACKAGE_ROOT;
if (!packageRoot) throw new Error('OPENPC_C17_PACKAGE_ROOT is required');

const af30 = path.join(packageRoot, 'CONFORMANCE/AF30');
const sources = {
  bindings: path.join(af30, 'r1-oracle-bindings.jsonl'),
  cases: path.join(af30, 'requirement-conformance-cases.jsonl'),
  scenarios: path.join(af30, 'r1-scenarios.jsonl'),
  profiles: path.join(af30, 'assertion-profiles.jsonl'),
};
const sha256 = (value) => createHash('sha256').update(value).digest('hex');
const parseRows = (text) =>
  text
    .split('\n')
    .filter(Boolean)
    .map((raw) => ({ raw, value: JSON.parse(raw), rawSha256: sha256(raw) }));

const sourceBytes = Object.fromEntries(
  await Promise.all(
    Object.entries(sources).map(async ([key, source]) => [key, await readFile(source)]),
  ),
);
const bindings = parseRows(sourceBytes.bindings.toString('utf8')).filter(
  ({ value }) => value.implementationStage === 'I04',
);
const cases = new Map(
  parseRows(sourceBytes.cases.toString('utf8')).map((row) => [row.value.testId, row]),
);
const scenarios = new Map(
  parseRows(sourceBytes.scenarios.toString('utf8')).map((row) => [row.value.scenarioId, row]),
);

const ownerFamily = (contractSetId) => {
  if (contractSetId.includes('ENVOY_XDS') || contractSetId.includes('FAILURE_RECOVERY'))
    return 'FLEET_ENVOY_RUNTIME_FAILURE';
  if (
    contractSetId.includes('IDENTITY') ||
    contractSetId.includes('SECURITY') ||
    contractSetId.includes('SIMULATOR')
  )
    return 'PDS_LOCAL_AUTHORITY';
  if (
    contractSetId.includes('RPC') ||
    contractSetId.includes('SUBSCRIPTIONS') ||
    contractSetId.includes('FACTS')
  )
    return 'BROKER_PROVIDER_RESPONSE';
  if (contractSetId.includes('CONFIG') || contractSetId.includes('MIGRATION'))
    return 'RUNTIME_AGENT_ACTIVATION';
  return 'SHARED_RUNTIME_EVIDENCE';
};

const rows = bindings
  .map((binding) => {
    const testCase = cases.get(binding.value.testId);
    const scenario = scenarios.get(binding.value.scenarioId);
    if (!testCase || !scenario) throw new Error(`Incomplete oracle join: ${binding.value.testId}`);
    return {
      schemaVersion: '1.0',
      testId: binding.value.testId,
      requirementId: binding.value.requirementId,
      scenarioId: binding.value.scenarioId,
      contractSetId: testCase.value.contractSetId,
      surfaceId: testCase.value.surfaceId,
      caseClass: testCase.value.caseClass,
      ownerFamily: ownerFamily(testCase.value.contractSetId),
      applicableProfileIds: binding.value.applicableProfileIds,
      assertionIds: binding.value.assertionIds,
      implementationOutputPaths: binding.value.implementationOutputPaths,
      bindingRawSha256: binding.rawSha256,
      caseRawSha256: testCase.rawSha256,
      scenarioRawSha256: scenario.rawSha256,
      expectedDigest: sha256(JSON.stringify(testCase.value.expected)),
      negativeFixtureDigest: sha256(JSON.stringify(scenario.value.negativeFixture)),
      forbiddenSideEffectsDigest: sha256(JSON.stringify(scenario.value.forbiddenSideEffects)),
    };
  })
  .sort((left, right) => left.testId.localeCompare(right.testId));

if (rows.length !== 377 || new Set(rows.map(({ testId }) => testId)).size !== 377) {
  throw new Error(`Expected 377 unique I04 rows, received ${rows.length}`);
}

const output = `${rows.map((row) => JSON.stringify(row)).join('\n')}\n`;
const generatedRoot = path.join(repositoryRoot, 'tests/conformance/runtime/generated');
await mkdir(generatedRoot, { recursive: true });
await writeFile(path.join(generatedRoot, 'i04-gate3-oracle-catalog.jsonl'), output);
await writeFile(
  path.join(generatedRoot, 'i04-gate3-oracle-manifest.json'),
  `${JSON.stringify(
    {
      schemaVersion: '1.0',
      stage: 'I04',
      gate: 'IMPLEMENTATION_OBLIGATIONS',
      rowCount: rows.length,
      orderedCatalogSha256: sha256(output),
      sources: Object.fromEntries(
        Object.entries(sourceBytes).map(([key, value]) => [key, sha256(value)]),
      ),
      interpretation:
        'DENOMINATOR_AUTHENTICATION_ONLY; concrete executable owner tests are separately required',
    },
    null,
    2,
  )}\n`,
);
