import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');

test('I09 observability runner sends all signals, checks redaction, and exercises bounded exporter failure', async () => {
  const runner = await readFile(
    resolve(root, 'tests/recovery/run-i09-local-observability-smoke.sh'),
    'utf8',
  );
  assert.match(runner, /OPENPC_I09_TMP_ROOT is required/);
  assert.match(runner, /DOCKER_CONFIG is required/);
  assert.match(runner, /for signal in metrics logs traces/);
  assert.match(runner, /TOP_SECRET\|enduser/);
  assert.match(runner, /Dropping data\|sending queue is full\|Exporting failed/);
  assert.match(runner, /signals:\{metrics:30,logs:1,traces:1\}/);
  assert.match(
    runner,
    /PERFORMANCE_QUALIFICATION_CERTIFICATION_SLA_SUPPORT_PROVIDER_PRODUCTION_EXTERNAL_NOT_PROVEN_OPEN/,
  );
  assert.match(runner, /down --volumes --remove-orphans/);
  assert.doesNotMatch(runner, /--privileged/);
});
