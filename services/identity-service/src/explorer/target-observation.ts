import { request } from 'node:https';
import { z } from 'zod';
import { chainIdSchema } from '../domain/chain-id.js';
import { explorerOpaqueToken } from './login-contract.js';
import type { ExplorerRegistration } from './registration.js';

const observationPath = '/internal/v1/explorer/identity-observation:read';
const installationPath = '/internal/v1/explorer/installation-observation:read';
const maximumResponseBytes = 16 * 1024;
const observationDeadlineMs = 2000;
const maximumWallets = 64;
const revision = z.string().regex(/^[1-9][0-9]*$/u);

const installationReply = z.strictObject({
  participant_id: z.uuid(),
  privacy_domain_id: z.uuid(),
  target_id: z.uuid(),
  chain_id: chainIdSchema,
  genesis_hash: z.string().regex(/^0x[0-9a-f]{64}$/u),
  explorer_binding: explorerOpaqueToken,
  valid_until_ms: z.number().int().positive(),
  capsule_generation: revision,
  identity_snapshot_digest: z.string().regex(/^[0-9a-f]{64}$/u),
  activated_at_ms: z.number().int().positive(),
});

const responseShape = installationReply.extend({
  human_id: z.uuid(),
  principal_id: z.uuid(),
  wallet_revisions: z
    .array(z.strictObject({ wallet_binding_id: z.uuid(), binding_epoch: revision }))
    .max(maximumWallets),
});

export interface ExplorerObservationScope {
  readonly participant_id: string;
  readonly privacy_domain_id: string;
  readonly target_id: string;
  readonly identity_subject_id: string;
  readonly principal_id: string;
  readonly explorer_binding: Buffer;
}

export interface ExplorerTargetReadback {
  readonly participantId: string;
  readonly privacyDomainId: string;
  readonly targetId: string;
  readonly identitySubjectId: string;
  readonly principalId: string;
  readonly chainId: string;
  readonly genesisHash: string;
  readonly installationBinding: Buffer;
  readonly validUntil: Date;
  readonly activeWallets: ReadonlyMap<string, string>;
  readonly activatedAt: Date;
  readonly identitySnapshotDigest: string;
  readonly capsuleGeneration: string;
}

export type ObserveExplorerTarget = (
  registration: ExplorerRegistration,
  scope: ExplorerObservationScope,
) => Promise<ExplorerTargetReadback | undefined>;

export interface ExplorerObservationTransport {
  readonly origin: URL;
  readonly ca: Buffer;
  readonly cert: Buffer;
  readonly key: Buffer;
}

/** Approved per-target settings supply the endpoint and dedicated Identity
 * certificate. No viewer value determines the destination or trust roots. */
export function createExplorerTargetObserver(
  approvedTransport: ResolveExplorerTargetTransport,
): ObserveExplorerTarget {
  return async (registration, scope) => {
    if (
      !registration.participants.some(
        (entry) =>
          entry.participant_id === scope.participant_id &&
          entry.privacy_domain_id === scope.privacy_domain_id &&
          entry.target_id === scope.target_id,
      ) ||
      scope.explorer_binding.byteLength !== 32
    )
      return undefined;
    const tls = await approvedTransport(scope.target_id);
    if (!tls || tls.origin.protocol !== 'https:' || tls.origin.href !== `${tls.origin.origin}/`)
      return undefined;
    const explorer_binding = scope.explorer_binding.toString('base64url');
    const input = {
      participant_id: scope.participant_id,
      privacy_domain_id: scope.privacy_domain_id,
      target_id: scope.target_id,
      human_id: scope.identity_subject_id,
      principal_id: scope.principal_id,
      explorer_binding,
    };
    const result = await requestObservation(tls, observationPath, input);
    const response = responseShape.safeParse(result);
    if (!response.success) return undefined;
    const row = response.data;
    if (
      row.participant_id !== input.participant_id ||
      row.privacy_domain_id !== input.privacy_domain_id ||
      row.target_id !== input.target_id ||
      row.human_id !== input.human_id ||
      row.principal_id !== input.principal_id ||
      row.chain_id !== registration.chain_id ||
      row.genesis_hash !== registration.genesis_hash ||
      row.explorer_binding !== explorer_binding ||
      row.activated_at_ms > Date.now() ||
      row.valid_until_ms <= Date.now()
    )
      return undefined;
    const activeWallets = new Map(
      row.wallet_revisions.map(({ wallet_binding_id, binding_epoch }) => [
        wallet_binding_id,
        binding_epoch,
      ]),
    );
    if (activeWallets.size !== row.wallet_revisions.length) return undefined;
    return {
      participantId: input.participant_id,
      privacyDomainId: input.privacy_domain_id,
      targetId: input.target_id,
      identitySubjectId: input.human_id,
      principalId: input.principal_id,
      chainId: row.chain_id,
      genesisHash: row.genesis_hash,
      installationBinding: scope.explorer_binding,
      validUntil: new Date(row.valid_until_ms),
      activeWallets,
      activatedAt: new Date(row.activated_at_ms),
      identitySnapshotDigest: row.identity_snapshot_digest,
      capsuleGeneration: row.capsule_generation,
    };
  };
}

type InstallationScope = ExplorerRegistration['participants'][number];
export type ResolveExplorerTargetTransport = (
  targetId: string,
) => Promise<ExplorerObservationTransport | undefined>;
export type ObserveExplorerInstallation = (
  registration: ExplorerRegistration,
  scope: InstallationScope,
) => Promise<z.infer<typeof installationReply> | undefined>;

export function createExplorerInstallationObserver(
  approvedTransport: ResolveExplorerTargetTransport,
): ObserveExplorerInstallation {
  return async (registration, scope) => {
    if (
      !registration.participants.some(
        (entry) =>
          entry.participant_id === scope.participant_id &&
          entry.privacy_domain_id === scope.privacy_domain_id &&
          entry.target_id === scope.target_id,
      )
    )
      return undefined;
    const tls = await approvedTransport(scope.target_id);
    if (!tls || tls.origin.protocol !== 'https:' || tls.origin.href !== `${tls.origin.origin}/`)
      return undefined;
    const result = installationReply.safeParse(
      await requestObservation(tls, installationPath, scope),
    );
    if (!result.success) return undefined;
    const row = result.data;
    if (
      row.participant_id !== scope.participant_id ||
      row.privacy_domain_id !== scope.privacy_domain_id ||
      row.target_id !== scope.target_id ||
      row.chain_id !== registration.chain_id ||
      row.genesis_hash !== registration.genesis_hash ||
      row.activated_at_ms > Date.now() ||
      row.valid_until_ms <= Date.now()
    )
      return undefined;
    return row;
  };
}

function requestObservation(tls: ExplorerObservationTransport, path: string, input: object) {
  return new Promise<unknown>((resolve) => {
    const call = request(
      new URL(path, tls.origin),
      {
        method: 'POST',
        headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
        ca: tls.ca,
        cert: tls.cert,
        key: tls.key,
        minVersion: 'TLSv1.3',
        maxVersion: 'TLSv1.3',
        signal: AbortSignal.timeout(observationDeadlineMs),
      },
      (reply) => {
        if (reply.statusCode !== 200 || reply.headers['content-type'] !== 'application/json') {
          reply.destroy();
          resolve(undefined);
          return;
        }
        const chunks: Buffer[] = [];
        let length = 0;
        reply.on('data', (chunk: Buffer) => {
          length += chunk.byteLength;
          if (length > maximumResponseBytes) {
            reply.destroy();
            resolve(undefined);
            return;
          }
          chunks.push(chunk);
        });
        reply.on('error', () => resolve(undefined));
        reply.on('aborted', () => resolve(undefined));
        reply.on('end', () => {
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          } catch {
            resolve(undefined);
          }
        });
      },
    );
    call.on('error', () => resolve(undefined));
    call.end(JSON.stringify(input));
  });
}
