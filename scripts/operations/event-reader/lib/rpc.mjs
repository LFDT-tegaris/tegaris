import https from 'node:https';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import WebSocket from 'ws';
import { config, projectRoot, readerRoot } from './config.mjs';
import { requestHeaders, sha256 } from './wallet.mjs';
import { privateJson } from './state.mjs';
import { capture, composeArgs } from './process.mjs';
import { upgradeDigest } from './native.mjs';
import { eventReadClientTimeout } from './event-read-budget.mjs';
import { serviceConfiguration } from '../service-configuration.mjs';
const EVENT_CONTEXT_HEADER = 'x-openpc-event-context';

async function runtimeCa(run) {
  if (!run.installation) {
    try {
      return await readFile(resolve(projectRoot, config.runtime.caFile));
    } catch (error) {
      if (readerRoot !== projectRoot || error.code !== 'EACCES') throw error;
    }
  }
  return capture(
    'docker',
    composeArgs(run, [
      'exec',
      '-T',
      serviceConfiguration(run).services.target,
      'cat',
      '/runtime/tls/ads-ca.pem',
    ]),
  );
}

export async function protectedHttp(run, name, body, { ca } = {}) {
  if (typeof body !== 'string' || Buffer.byteLength(body) > config.limits.maximumResponseBytes)
    throw Error('Original JSON-RPC body required within request budget');
  const url = new URL(config.runtime.endpoint);
  url.protocol = 'https:';
  const headers = await requestHeaders(run, name, sha256(body));
  ca ??= await runtimeCa(run);
  const eventTimeout = eventReadClientTimeout(run, body);
  return new Promise((resolveResult, rejectResult) => {
    let totalTimer;
    const resolve = (value) => {
      clearTimeout(totalTimer);
      resolveResult(value);
    };
    const reject = (error) => {
      clearTimeout(totalTimer);
      rejectResult(error);
    };
    const request = https.request(
      url,
      {
        method: 'POST',
        ca,
        family: 4,
        minVersion: 'TLSv1.3',
        headers: {
          ...headers,
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
        },
      },
      (response) => {
        const chunks = [];
        let bytes = 0;
        response.on('data', (part) => {
          bytes += part.length;
          if (bytes > config.limits.maximumResponseBytes) response.destroy();
          else chunks.push(part);
        });
        response.on('error', () =>
          reject(Error('Protected response interrupted; reconcile original request')),
        );
        response.on('end', async () => {
          try {
            resolve({
              httpStatus: response.statusCode,
              requestDigest: sha256(body),
              eventContext: response.headers[EVENT_CONTEXT_HEADER],
              body: JSON.parse(Buffer.concat(chunks).toString()),
            });
          } catch {
            const bytes = Buffer.concat(chunks);
            await privateJson(
              join(run.directory, `rpc-non-json-${name}-${Date.now()}.private.json`),
              {
                httpStatus: response.statusCode,
                contentType: response.headers['content-type'],
                requestDigest: sha256(body),
                responseDigest: sha256(bytes),
                responseBytes: bytes.length,
                responseBase64: bytes.toString('base64'),
                observedAt: new Date().toISOString(),
              },
            ).catch(() => {});
            reject(
              Error(
                `Protected response was not JSON: HTTP ${response.statusCode}; inspect retained native/transport evidence`,
              ),
            );
          }
        });
      },
    );
    request.setTimeout(eventTimeout ?? config.limits.requestMs, () => request.destroy());
    if (eventTimeout !== undefined)
      totalTimer = setTimeout(
        () => request.destroy(Error('Event HTTP client deadline exhausted')),
        eventTimeout,
      );
    request.on('error', () =>
      reject(Error('Protected transport failed; reconcile original request')),
    );
    request.end(body); // Exactly once: especially important for signed writes.
  });
}

/** A bounded external client, not an application event viewer. The maintained
 * ws transport owns framing. Its finishRequest hook exposes the ACTUAL upgrade
 * headers before sending, so the fresh proof cannot sign an invented key. */
export async function requireUnsubscribe(run, actor, client, subscriptionId, label) {
  const readback = join(run.directory, `${label}-${actor}-unsubscribe-${Date.now()}.private.json`);
  let ack;
  try {
    ack = await client.command('eth_unsubscribe', [subscriptionId]);
  } catch (error) {
    await privateJson(readback, { actor, transportError: error.message });
    throw Error(`Event unsubscribe failed for ${actor}: ${error.message}`, { cause: error });
  }
  const { pcCode, traceId } = ack.error?.data ?? {};
  await privateJson(readback, { actor, result: ack.result, pcCode, traceId });
  if (ack.error || ack.result !== true)
    throw Error(
      `Event unsubscribe failed for ${actor}: ${pcCode ?? 'missing true'}${traceId ? ' (' + traceId + ')' : ''}`,
    );
}

export async function connectEvents(
  run,
  name,
  { ca, headersForDigest, canonicalUpgradeDigest = upgradeDigest, persist = privateJson } = {},
) {
  ca ??= await runtimeCa(run);
  const client = new EventClient();
  const socket = new WebSocket(config.runtime.endpoint, {
    ca,
    family: 4,
    minVersion: 'TLSv1.3',
    perMessageDeflate: false,
    followRedirects: false,
    handshakeTimeout: config.limits.requestMs,
    maxPayload: config.limits.maximumResponseBytes,
    finishRequest(request) {
      void (async () => {
        const intent = {
          method: request.method,
          authority: String(request.getHeader('host')),
          path: request.path,
          websocketKey: String(request.getHeader('sec-websocket-key')),
          websocketVersion: String(request.getHeader('sec-websocket-version')),
        };
        const digest = await canonicalUpgradeDigest(intent);
        const headers = headersForDigest
          ? await headersForDigest(digest)
          : await requestHeaders(run, name, digest);
        if (request.destroyed) throw Error('Upgrade expired before proof dispatch');
        for (const [key, value] of Object.entries(headers)) request.setHeader(key, value);
        request.end();
      })().catch(() => request.destroy(Error('Fresh upgrade proof could not be dispatched')));
    },
  });
  client.attach(socket);
  socket.once('upgrade', (response) => {
    client.eventContext = response.headers[EVENT_CONTEXT_HEADER];
  });
  await new Promise((resolve, reject) => {
    socket.once('open', resolve);
    socket.once('error', () => reject(Error('Protected WebSocket connection failed')));
    socket.once('unexpected-response', (request, response) => {
      const chunks = [];
      let bytes = 0;
      response.on('data', (part) => {
        bytes += part.length;
        if (bytes > config.limits.maximumResponseBytes) response.destroy();
        else chunks.push(part);
      });
      response.once('end', async () => {
        let body;
        try {
          body = JSON.parse(Buffer.concat(chunks).toString());
        } catch {
          // A proxy may return plain text. Preserve the HTTP status without logging the body.
        }
        const error = Error(
          `Protected WebSocket upgrade not established: HTTP ${response.statusCode}`,
        );
        error.observation = {
          httpStatus: response.statusCode,
          body,
          headers: Object.fromEntries(
            ['upgrade', 'connection', 'content-type', 'content-length', 'server']
              .filter((key) => response.headers[key] !== undefined)
              .map((key) => [key, response.headers[key]]),
          ),
          classification:
            response.statusCode === 101 ? 'INVALID_UPGRADE_RESPONSE' : 'HTTP_RESPONSE',
        };
        try {
          await persist(
            join(run.directory, `wss-upgrade-${name}-${Date.now()}.private.json`),
            error.observation,
          );
        } catch {
          request.destroy();
          reject(Error('Upgrade diagnostics could not be retained'));
          return;
        }
        request.destroy();
        reject(error);
      });
      response.once('error', () => reject(Error('Upgrade denial response interrupted')));
    });
  });
  return client;
}
class EventClient {
  pending = new Map();
  records = [];
  queuedBytes = 0;
  recordBytes = new WeakMap();
  waiters = [];
  nextId = 1;
  closed = false;
  attach(socket) {
    this.socket = socket;
    socket.on('message', (data, binary) => {
      try {
        if (binary) throw Error('Unexpected binary event frame');
        const value = JSON.parse(data.toString());
        if (value.jsonrpc !== '2.0') throw Error('Invalid event response');
        if (value.method === 'eth_subscription') {
          if (!value.params?.subscription || !value.params.result)
            throw Error('Malformed event notification');
          this.recordObserver?.(value);
          const waiter = this.waiters.shift();
          if (waiter) waiter.resolve(value);
          else {
            const bytes = Buffer.byteLength(data);
            this.recordBytes.set(value, bytes);
            this.queuedBytes += bytes;
            this.records.push(value);
            if (
              this.records.length > config.limits.maximumQueuedRecords ||
              this.queuedBytes > config.limits.maximumResponseBytes
            )
              throw Error('External client event queue overflow');
          }
        } else {
          const pending = this.pending.get(value.id);
          if (!pending) throw Error('Uncorrelated command acknowledgement');
          this.pending.delete(value.id);
          clearTimeout(pending.timer);
          pending.resolve(value);
        }
      } catch {
        this.fail('External client rejected an event frame');
      }
    });
    socket.on('close', () => this.fail('Protected event socket closed'));
    socket.on('error', () => this.fail('Protected event socket failed'));
  }
  fail(message) {
    if (this.closed) return;
    this.closed = true;
    this.failure = message;
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(Error(message));
    }
    this.pending.clear();
    for (const waiter of this.waiters.splice(0)) waiter.reject(Error(message));
    this.socket.terminate();
  }
  command(method, params) {
    if (this.closed) return Promise.reject(Error(this.failure));
    if (this.pending.size) throw Error('Complete the original command before sending another');
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.fail('Original event command timed out; reconcile without retry');
      }, config.limits.requestMs);
      this.pending.set(id, { resolve, reject, timer });
      this.socket.send(JSON.stringify({ jsonrpc: '2.0', id, method, params }), (error) => {
        if (error) this.fail('Event command transport failed');
      });
    });
  }
  nextRecord(timeoutMs = config.limits.eventWaitMs) {
    if (this.records.length) {
      const value = this.records.shift();
      this.queuedBytes -= this.recordBytes.get(value);
      return Promise.resolve(value);
    }
    if (this.closed) return Promise.reject(Error(this.failure));
    return new Promise((resolve, reject) => {
      const waiter = {
        resolve: (value) => {
          clearTimeout(timer);
          resolve(value);
        },
        reject: (error) => {
          clearTimeout(timer);
          reject(error);
        },
      };
      const timer = setTimeout(() => {
        this.waiters = this.waiters.filter((item) => item !== waiter);
        reject(Error('No matching event within bounded observation'));
      }, timeoutMs);
      this.waiters.push(waiter);
    });
  }
  drainRecords(subscriptionId) {
    if (this.closed) throw Error(this.failure);
    const records = this.records.splice(0);
    this.queuedBytes = 0;
    if (records.some((record) => record.params?.subscription !== subscriptionId)) {
      this.fail('Recovery buffer contains a foreign subscription');
      throw Error(this.failure);
    }
    return records;
  }
  observeRecords(observer) {
    if (this.recordObserver || typeof observer !== 'function' || this.closed)
      throw Error('One live notification observer required');
    this.recordObserver = observer;
    try {
      for (const record of this.records) observer(record);
    } catch (error) {
      this.recordObserver = undefined;
      throw error;
    }
    return () => {
      if (this.recordObserver === observer) this.recordObserver = undefined;
    };
  }
  async close() {
    if (this.closed) return;
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.socket.terminate();
        resolve();
      }, 5000);
      this.socket.once('close', () => {
        clearTimeout(timer);
        resolve();
      });
      this.socket.close();
    });
  }
}
