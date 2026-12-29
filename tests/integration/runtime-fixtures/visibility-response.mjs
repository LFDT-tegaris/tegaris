import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

export function assertRequestEvidence(
  prior,
  current,
  { responseDigest, traceId, forwarded = false },
) {
  for (const [id, record] of Object.entries(prior.records)) {
    assert.deepEqual(current.records[id], record, 'earlier request evidence must remain unchanged');
  }
  const records = Object.entries(current.records)
    .filter(([id]) => !Object.hasOwn(prior.records, id))
    .map(([, record]) => record);
  if (responseDigest !== undefined) {
    assert.equal(records.length, 1, 'the current request must produce exactly one release');
    assert.equal(records[0].status.Released?.response_digest, responseDigest);
  } else {
    assert.equal(records.filter((record) => record.status.Released).length, 0);
    if (forwarded) {
      assert.equal(records.length, 1, 'the withheld request must retain its forwarding decision');
      assert.equal(records[0].status.Committed?.effect, 'ALLOW_FORWARD');
    }
  }
  if (traceId !== undefined) {
    for (const record of records) assert.equal(record.trace_id, traceId);
  }
}

async function main() {
  const [mode, status, requestId, root, requests, before] = process.argv.slice(2);
  const load = async (name) => JSON.parse(await readFile(join(root, name), 'utf8'));
  if (mode === 'restart-custody') {
    const prior = await load('decisions-event-allowed.json');
    const current = await load('decisions-restarted.json');
    assertRequestEvidence(prior, current, {});
    assert.ok(Object.values(prior.records).some((record) => record.status.Released));
  } else if (['transaction', 'receipt', 'event'].includes(mode)) {
    const variant = requests;
    const body = await load(`response-${mode}-${variant}.json`);
    if (variant === 'denied') {
      assert.notEqual(status, '200');
      assert.equal(body.result, undefined);
      assertRequestEvidence(
        await load(`decisions-before-${mode}-${variant}.json`),
        await load(`decisions-${mode}-${variant}.json`),
        { traceId: body.error?.data?.traceId },
      );
    } else {
      assert.equal(status, '200', JSON.stringify(body));
      assert.equal(body.id, Number(requestId));
      if (mode === 'transaction') {
        assert.deepEqual(body.result, {
          from: `0x${'33'.repeat(20)}`,
          to: `0x${'11'.repeat(20)}`,
          value: '0x7',
        });
      } else {
        const logs = mode === 'receipt' ? body.result.logs : body.result;
        assert.equal(logs.length, 1);
        assert.equal(logs[0].data, `0x${'0'.repeat(63)}7`);
        assert.equal(logs[0].removed, false);
        if (mode === 'receipt') {
          assert.equal(body.result.logsBloom, `0x${'00'.repeat(256)}`);
          assert.equal(body.result.gasUsed, '0x5208');
          assert.equal(body.result.cumulativeGasUsed, '0x5208');
          assert.equal(body.result.contractAddress, null);
        }
      }
      const responseDigest = createHash('sha256')
        .update(await readFile(join(root, `response-${mode}-${variant}.json`)))
        .digest('hex');
      assertRequestEvidence(
        await load(`decisions-before-${mode}-${variant}.json`),
        await load(`decisions-${mode}-${variant}.json`),
        { responseDigest },
      );
    }
  } else if (mode === 'evidence') {
    const current = await load(`decisions-${status}.json`);
    const priorRequest = await load(`decisions-before-${status}.json`);
    if (status === 'denied') {
      const response = await load(`response-${status}.json`);
      assertRequestEvidence(priorRequest, current, {
        forwarded: true,
        traceId: response.error?.data?.traceId,
      });
    } else {
      const response = await readFile(join(root, `response-${status}.json`));
      const digest = createHash('sha256').update(response).digest('hex');
      assertRequestEvidence(priorRequest, current, { responseDigest: digest });
      if (status === 'restarted') {
        const prior = await load('decisions-allowed.json');
        for (const [id, record] of Object.entries(prior.records)) {
          if (record.status.Released) assert.deepEqual(current.records[id], record);
        }
      }
    }
  } else {
    const calls = (await readFile(requests, 'utf8'))
      .trim()
      .split('\n')
      .slice(Number(before))
      .map(JSON.parse);
    assert.ok(
      calls.some((call) => call.method === 'eth_call'),
      'real provider call required',
    );
    const body = await load(`response-${mode}.json`);
    if (mode === 'denied') {
      assert.ok(['403', '500', '502', '503'].includes(status), `unexpected denial: ${status}`);
      assert.equal(body.result, undefined, 'withheld result must not reach the workload');
      if (status === '502') {
        assert.equal(body.error?.code, -32009);
        assert.equal(body.error?.data?.pcCode, 'PC-RUNTIME-3009');
        assert.equal(body.error?.data?.truthState, 'FAILED');
      }
    } else {
      assert.equal(status, '200', JSON.stringify(body));
      assert.deepEqual(body, {
        jsonrpc: '2.0',
        id: Number(requestId),
        result: `0x${'00'.repeat(30)}1234`,
      });
      assert.doesNotMatch(
        await readFile(join(root, `response-${mode}.headers`), 'utf8'),
        /^(set-cookie|x-provider-private|content-encoding):/imu,
      );
    }
  }
  process.stdout.write(`OPENPC_STATE_READ_RESPONSE|PASS|${mode}|${status}\n`);
}

if (import.meta.main) await main();
