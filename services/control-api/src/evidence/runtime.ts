import {
  evidenceWorkerConfiguration as configuration,
  evidenceWorkerAbsolutePath as absolutePath,
} from './runtime-configuration.js';
import { constants } from 'node:fs';
import { open, readFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { Pool } from 'pg';
import { z } from 'zod';
import { EvidenceCustody } from './custody.js';
import { EvidenceExportWorker } from './export-worker.js';
import { LocalEvidenceVault } from './local-vault.js';
import { evidenceScope, EvidenceCustodyError } from './segment.js';
import { RpcArchiveAcknowledgementPublisher } from './rpc-archive-acknowledgement.js';
import { archiveProtectedProof } from './protected-custody.js';
import { LocalProtectedProofVault } from './protected-vault.js';
import { openStoreRetirementRuntime } from './store-retirement-runtime.js';
import { openRemoteArchiveRuntime } from './remote-archive-runtime.js';

async function readKey(path: string) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size !== 32 || (stat.mode & 0o077) !== 0)
      throw new Error('invalid evidence key');
    const key = await file.readFile();
    if (key.length !== 32) throw new Error('invalid evidence key');
    return key;
  } finally {
    await file.close();
  }
}

/** Dedicated service executable: only its own worker database login and mounted
 * encryption keys are loaded here. Public HTTP handlers never receive this pool.
 * Configuration is host-owned; no request can select scopes, keys or retention.
 */
async function main() {
  const args = process.argv.slice(2);
  if (args.length > 1 || (args[0] !== undefined && args[0] !== '--once'))
    throw new Error('invalid worker argument');
  const path = absolutePath.parse(process.env.OPENPC_EVIDENCE_WORKER_CONFIG_FILE);
  const config = configuration.parse(JSON.parse(await readFile(path, 'utf8')));
  const password = (await readFile(config.database.passwordFile, 'utf8')).trim();
  if (password.length < 32 || password.length > 256 || !/^\S+$/u.test(password))
    throw new Error('invalid worker secret');
  const sink = await LocalEvidenceVault.open(config.vaultDirectory, config.sinkId);
  const protectedSink = await LocalProtectedProofVault.open(config.vaultDirectory, config.sinkId);
  if (
    new Set(
      config.protectedScopes.map((scope) => `${scope.participantId}:${scope.privacyDomainId}`),
    ).size !== config.protectedScopes.length
  )
    throw new Error('duplicate protected custody scope');
  const pool = new Pool({
    host: config.database.host,
    port: config.database.port,
    database: config.database.database,
    user: config.database.user,
    password,
    max: 2,
    connectionTimeoutMillis: 5000,
    statement_timeout: 30000,
  });
  const stopping = new AbortController();
  const stop = () => stopping.abort();
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
  const keySets = new Map<string, Map<string, Buffer>>();
  const remoteArchives: Awaited<ReturnType<typeof openRemoteArchiveRuntime>>[] = [];
  const storeRetirements: Awaited<ReturnType<typeof openStoreRetirementRuntime>>[] = [];
  const scopeKey = (scope: z.infer<typeof evidenceScope>) =>
    JSON.stringify([scope.participantId, scope.privacyDomainId, scope.streamId]);
  try {
    for (const retirement of config.storeRetirements) {
      const runtime = await openStoreRetirementRuntime(pool, retirement);
      if (storeRetirements.some((item) => item.hostDigest === runtime.hostDigest)) {
        runtime.close();
        throw new Error('Duplicate retirement host');
      }
      storeRetirements.push(runtime);
    }
    for (const entry of config.scopes) {
      const key = scopeKey(entry);
      if (keySets.has(key)) throw new Error('duplicate evidence scope');
      const keys = new Map<string, Buffer>();
      keySets.set(key, keys);
      for (const item of entry.keys) {
        if (keys.has(item.keyId)) throw new Error('duplicate evidence key');
        keys.set(item.keyId, await readKey(item.keyFile));
      }
      if (!keys.has(entry.activeKeyId)) throw new Error('missing active evidence key');
    }
    for (const remote of config.remoteArchives) {
      if (
        remote.trust.sinkId === config.sinkId ||
        remoteArchives.some(
          (existing) =>
            existing.sinkId === remote.trust.sinkId &&
            existing.scopes.some(
              (s) =>
                s.participantId === remote.trust.participantId &&
                s.privacyDomainId === remote.trust.privacyDomainId,
            ),
        )
      )
        throw new Error('duplicate archive sink authority');
      remoteArchives.push(await openRemoteArchiveRuntime(pool, remote, config.scopes));
    }
    const custody = new EvidenceCustody(pool);
    const exporters = new Map<string, EvidenceExportWorker>();
    const acknowledgements = new Map<string, RpcArchiveAcknowledgementPublisher>();
    for (const entry of config.scopes) {
      if (entry.rpcAcknowledgement) {
        acknowledgements.set(
          scopeKey(entry),
          await RpcArchiveAcknowledgementPublisher.open(entry.rpcAcknowledgement),
        );
      }
      const chosen = entry.exportSinkId ?? config.sinkId;
      const remote = remoteArchives.find(
        (item) =>
          item.sinkId === chosen && item.scopes.some((s) => scopeKey(s) === scopeKey(entry)),
      );
      if (chosen !== config.sinkId && !remote?.reader)
        throw new Error('missing export sink authority');
      exporters.set(
        scopeKey(entry),
        new EvidenceExportWorker(pool, remote?.reader ?? sink, async (scope, keyId) => {
          const key = keySets.get(scopeKey(scope))?.get(keyId);
          if (!key) throw new EvidenceCustodyError('UNAVAILABLE');
          return key;
        }),
      );
    }
    let failed = false;
    do {
      for (const entry of config.scopes) {
        if (stopping.signal.aborted) break;
        const scope = {
          participantId: entry.participantId,
          privacyDomainId: entry.privacyDomainId,
          streamId: entry.streamId,
        };
        const retentionUntil = new Date(Date.now() + entry.retentionSeconds * 1000)
          .toISOString()
          .replace(/\.(\d{3})Z$/u, '.$1000Z');
        const encryption = {
          keyId: entry.activeKeyId,
          key: keySets.get(scopeKey(scope))!.get(entry.activeKeyId)!,
        };
        const ingest = () => {
          if (entry.source === 'RUNTIME_ARTIFACT')
            return custody.ingestRuntimeArtifact(
              scope,
              entry.runtimeArtifact!,
              encryption,
              retentionUntil,
              entry.capacityBytes,
              async (keyId) => {
                const key = keySets.get(scopeKey(scope))?.get(keyId);
                if (!key) throw new EvidenceCustodyError('UNAVAILABLE');
                return key;
              },
            );
          if (entry.source === 'CANDIDATE')
            return custody.ingestCandidate(
              scope,
              entry.candidate!.source,
              entry.candidate!.request,
              encryption,
              retentionUntil,
              entry.capacityBytes,
              async (keyId) => {
                const key = keySets.get(scopeKey(scope))?.get(keyId);
                if (!key) throw new EvidenceCustodyError('UNAVAILABLE');
                return key;
              },
            );
          if (entry.source === 'RPC')
            return custody.ingestRpc(
              scope,
              entry.rpc!,
              encryption,
              retentionUntil,
              entry.capacityBytes,
            );
          if (entry.source === 'FACT')
            return custody.ingestFact(
              scope,
              entry.fact!,
              encryption,
              retentionUntil,
              entry.capacityBytes,
            );
          const method = {
            BUSINESS_TRANSITION: 'ingestBusiness',
            AUTHENTICATION: 'ingestAuthentication',
            EFFECT: 'ingestEffect',
            FACT_FAILURE: 'ingestFactFailure',
            NOTIFICATION_OUTCOME: 'ingestNotificationOutcomes',
          } as const;
          return custody[method[entry.source]](
            scope,
            encryption,
            retentionUntil,
            entry.capacityBytes,
          );
        };
        const phases = [
          ['ingest', ingest],
          ['archive', () => custody.exportNext(scope, sink)],
          ['holds', () => custody.reconcileHolds(scope, sink)],
          ['export', () => exporters.get(scopeKey(scope))!.runNext(scope)],
          [
            'runtime-acknowledgement',
            async () => {
              const publisher = acknowledgements.get(scopeKey(scope));
              if (publisher && entry.rpc) await publisher.publish(pool, scope, entry.rpc, sink);
            },
          ],
        ] as const;
        // A blocked new admission must not prevent previously admitted data
        // from reaching its sink or an already-approved export from completing.
        for (const [phase, run] of phases)
          try {
            await run();
          } catch (error) {
            failed = true;
            // No scope identities, receipt bytes, keys, SQL or environment appear in logs.
            process.stderr.write(
              JSON.stringify({
                event: 'evidence_worker_retry',
                phase,
                code: error instanceof EvidenceCustodyError ? error.code : 'UNAVAILABLE',
              }) + '\n',
            );
          }
        for (const remote of remoteArchives) {
          if (stopping.signal.aborted) break;
          if (!remote.scopes.some((s) => scopeKey(s) === scopeKey(scope))) continue;
          const archive = remote.forScope(scope);
          for (const [phase, run] of [
            ['remote-archive', () => archive.exportNext(stopping.signal)],
            ['remote-holds', () => archive.reconcileHolds(stopping.signal)],
          ] as const) {
            if (stopping.signal.aborted) break;
            try {
              await run();
            } catch {
              failed = true;
              process.stderr.write(
                JSON.stringify({ event: 'evidence_worker_retry', phase, code: 'UNAVAILABLE' }) +
                  '\n',
              );
            }
          }
        }
      }
      for (const scope of config.protectedScopes) {
        if (stopping.signal.aborted) break;
        try {
          await archiveProtectedProof(pool, scope, protectedSink);
        } catch (error) {
          failed = true;
          process.stderr.write(
            JSON.stringify({
              event: 'evidence_worker_retry',
              phase: 'protected-archive',
              code: error instanceof EvidenceCustodyError ? error.code : 'UNAVAILABLE',
            }) + '\n',
          );
        }
      }
      for (const retirement of storeRetirements) {
        if (stopping.signal.aborted) break;
        try {
          await retirement.runPending(stopping.signal);
        } catch {
          failed = true;
          process.stderr.write(
            JSON.stringify({
              event: 'evidence_worker_retry',
              phase: 'store-retirement',
              code: 'UNAVAILABLE',
            }) + '\n',
          );
        }
      }
      if (args[0] === '--once') break;
      await delay(config.pollIntervalMs, undefined, { signal: stopping.signal }).catch(
        () => undefined,
      );
    } while (!stopping.signal.aborted);
    if (failed && args[0] === '--once') process.exitCode = 1;
  } finally {
    stopping.abort();
    for (const keys of keySets.values()) for (const key of keys.values()) key.fill(0);
    for (const remote of remoteArchives) remote.close();
    for (const retirement of storeRetirements) retirement.close();
    await pool.end();
    process.removeListener('SIGTERM', stop);
    process.removeListener('SIGINT', stop);
  }
}

void main().catch(() => {
  process.stderr.write('{"event":"evidence_worker_stopped","code":"UNAVAILABLE"}\n');
  process.exitCode = 1;
});
