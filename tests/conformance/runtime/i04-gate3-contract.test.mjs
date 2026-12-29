import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const generated = path.join(root, 'tests/conformance/runtime/generated');
const sha256 = (value) => createHash('sha256').update(value).digest('hex');

test('authenticates the complete 377-row I04 oracle denominator', async () => {
  const catalog = await readFile(path.join(generated, 'i04-gate3-oracle-catalog.jsonl'), 'utf8');
  const manifest = JSON.parse(
    await readFile(path.join(generated, 'i04-gate3-oracle-manifest.json'), 'utf8'),
  );
  const rows = catalog
    .split('\n')
    .filter(Boolean)
    .map((line) => JSON.parse(line));
  assert.equal(rows.length, 377);
  assert.equal(new Set(rows.map(({ testId }) => testId)).size, 377);
  assert.equal(manifest.rowCount, 377);
  assert.equal(manifest.orderedCatalogSha256, sha256(catalog));
  assert.equal(
    manifest.interpretation,
    'DENOMINATOR_AUTHENTICATION_ONLY; concrete executable owner tests are separately required',
  );
  for (const row of rows) {
    assert.deepEqual(row.implementationOutputPaths, [
      'crates/pc-runtime-types',
      'services/pds',
      'services/runtime-agent',
      'services/broker',
      'services/fleet-controller',
      'envoy/bootstrap',
      'envoy/xds',
      'tests/conformance/runtime',
      'tests/recovery/runtime',
    ]);
    for (const field of [
      'bindingRawSha256',
      'caseRawSha256',
      'scenarioRawSha256',
      'expectedDigest',
      'negativeFixtureDigest',
      'forbiddenSideEffectsDigest',
    ]) {
      assert.match(row[field], /^[0-9a-f]{64}$/u);
    }
  }
});

test('keeps Envoy 1.39 protected HTTP and WebSocket routing fail closed', async () => {
  const bootstrap = await readFile(path.join(root, 'envoy/bootstrap/bootstrap.yaml'), 'utf8');
  const snapshot = await readFile(
    path.join(root, 'envoy/xds/runtime-target-snapshot.yaml'),
    'utf8',
  );
  const staticValidation = await readFile(
    path.join(root, 'envoy/xds/static-validation.yaml'),
    'utf8',
  );
  assert.match(bootstrap, /transport_api_version: V3/u);
  assert.match(bootstrap, /tls_minimum_protocol_version: TLSv1_3/u);
  assert.match(bootstrap, /tls_maximum_protocol_version: TLSv1_3/u);
  assert.match(snapshot, /envoyVersion: ['"]1\.39\.0['"]/u);
  assert.match(snapshot, /failure_mode_allow: false/u);
  assert.doesNotMatch(snapshot, /failure_mode_allow: true/u);
  assert.match(snapshot, /upgrade_type: websocket/u);
  assert.match(snapshot, /request_headers_to_remove:/u);
  assert.match(snapshot, /x-openpc-broker-capability/u);
  assert.match(snapshot, /\/run\/openpc\/pds\/ext-proc\.sock/u);
  assert.match(snapshot, /\/run\/openpc\/broker\/jsonrpc\.sock/u);
  assert.match(snapshot, /max_retries: 0/u);
  assert.match(snapshot, /require_client_certificate: true/u);
  assert.match(staticValidation, /failure_mode_allow: false/u);
  assert.doesNotMatch(staticValidation, /failure_mode_allow: true/u);
  assert.match(staticValidation, /request_headers_to_remove:/u);
  assert.match(staticValidation, /upgrade_type: websocket/u);
  assert.match(staticValidation, /max_retries: 0/u);
  assert.match(staticValidation, /require_client_certificate: true/u);
  const targetScopedNames = snapshot.match(
    /openpc\/018f1e44-7b2c-7abd-8def-0123456789ac\/(?:cluster|route|listener|secret)\/[a-z-]+\/v1/gu,
  );
  assert.ok(targetScopedNames && targetScopedNames.length >= 10);
});

test('keeps runtime product owners separate from the Gate2 signer overlay', async () => {
  const files = [
    'crates/pc-runtime-types/src/lib.rs',
    'services/pds/src/lib.rs',
    'services/runtime-agent/src/lib.rs',
    'services/broker/src/lib.rs',
    'services/fleet-controller/src/lib.rs',
  ];
  for (const file of files) {
    const source = await readFile(path.join(root, file), 'utf8');
    assert.doesNotMatch(source, /i04-pkcs11|SoftHSM|local-assertion-envelope/iu);
    assert.doesNotMatch(source, /failure_mode_allow\s*[:=]\s*true/iu);
  }
});
