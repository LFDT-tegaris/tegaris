import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { Wallet } from 'ethers';
import { z } from 'zod';
import { sourceExports } from './source.mjs';
import { config, projectRoot } from './config.mjs';
import { readJson, privateJson, privateJsonOnce } from './state.mjs';
import { databaseRead } from './process.mjs';
let protocolPromise;
export const protocol = () =>
  (protocolPromise ??= sourceExports('packages/security-kernel/src/wallet-rpc.ts', [
    'walletRpcProtocol',
    'walletRpcAudience',
    'walletRpcChallengeMessage',
    'walletRpcRequestMessage',
  ]));
const leaseSchema = z.object({
  leaseId: z.uuidv7(),
  token: z.string().min(1),
  tokenType: z.literal('Bearer'),
  expiresAt: z.iso.datetime(),
  issuedAt: z.iso.datetime(),
  audience: z.string(),
  requestProofMaximumMs: z.number().int().positive().max(60000),
  authority: z.literal('AUTHENTICATION_ONLY'),
  targetState: z.literal('PUBLICATION_PENDING_INSTALLATION'),
});
export const sha256 = (value) => createHash('sha256').update(value).digest('hex');
export async function signingWallet(name) {
  const alias = config.wallets.aliases[name];
  if (!alias || !/^[A-Z0-9_]+$/u.test(alias)) throw Error('Unknown wallet alias');
  const text = await readFile(resolve(projectRoot, config.wallets.file), 'utf8');
  const match = new RegExp(`^${alias}_PRIVATE_KEY\\s*=\\s*(.*?)\\s*$`, 'mu').exec(text);
  if (!match) throw Error('Wallet material unavailable');
  const key = match[1].replace(/^(['"])(.*)\1$/u, '$2');
  try {
    return new Wallet(key.startsWith('0x') ? key : `0x${key}`);
  } catch {
    throw Error('Wallet material invalid; inspect the private source without logging it');
  }
}
export function walletScope(run, name) {
  const { participant, actors, runtimeTargetId } = run.state.resources;
  const binding = actors?.[name]?.walletBindingId;
  if (!participant || !binding || !runtimeTargetId) throw Error('Wallet scope incomplete');
  return z
    .strictObject({
      participantId: z.uuidv7(),
      privacyDomainId: z.uuidv7(),
      targetRuntimeId: z.uuidv7(),
      walletBindingId: z.uuidv7(),
    })
    .parse({
      participantId: participant.participantId,
      privacyDomainId: participant.privacyDomainId,
      targetRuntimeId: runtimeTargetId,
      walletBindingId: binding,
    });
}
function leaseDirectory(run) {
  const round = run.state.activeLeaseRound;
  if (
    round !== undefined &&
    (run.state.kind !== 'ACCEPTANCE_CHILD' || !/^[a-z][a-z0-9-]{0,47}$/u.test(round))
  )
    throw Error('Invalid explicit lease round');
  return round === undefined ? join(run.directory, 'leases') : join(run.directory, 'leases', round);
}
export const leasePath = (run, name) => {
  if (!['A', 'B', 'C'].includes(name)) throw Error('Unknown reader credential');
  return join(leaseDirectory(run), `${name}.private.json`);
};

/** New event-scenario lease only. Existing or ambiguous original issuance is
 * reconciled rather than silently renewed or replaced. */
export async function issueLease(run, name) {
  try {
    await readJson(leasePath(run, name));
    throw Error('Event lease already exists; inspect its original validity');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const p = await protocol(),
    scope = walletScope(run, name),
    wallet = await signingWallet(name);
  const path = join(leaseDirectory(run), `${name}-issuance.private.json`);
  let journal = await readJson(path).catch((error) => {
    if (error.code !== 'ENOENT') throw error;
    return undefined;
  });
  const send = async (resource, body) => {
    const response = await fetch(
      `${config.application.baseUrl}/v1/identity/wallet-rpc/${resource}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        redirect: 'error',
        signal: AbortSignal.timeout(config.limits.requestMs),
      },
    );
    if (!response.ok) throw Error(`Wallet ${resource} failed: HTTP ${response.status}`);
    return response.json();
  };
  if (!journal) {
    journal = { offered: await send('challenges', scope) };
    await privateJson(path, journal);
  }
  const offered = journal.offered;
  if (
    Object.entries(scope).some(([key, value]) => offered.challenge[key] !== value) ||
    offered.challenge.walletAddress.toLowerCase() !== wallet.address.toLowerCase() ||
    offered.challenge.chainId !== config.chain.chainId ||
    offered.message !== p.walletRpcChallengeMessage(offered.challenge)
  )
    throw Error('Wallet challenge identity/binding differs');
  if (journal.startedAt) {
    const id = offered.challenge.challengeId;
    if (!/^[a-f0-9-]{36}$/u.test(id)) throw Error('Challenge identity invalid');
    const [owner] = await databaseRead(
      run,
      'control',
      `SELECT json_build_object('leaseId',consumed_lease_id,'valid',expires_at_ms>extract(epoch from clock_timestamp())*1000) FROM control.wallet_rpc_challenge WHERE challenge_id='${id}' AND participant_id='${scope.participantId}' AND privacy_domain_id='${scope.privacyDomainId}' AND target_runtime_id='${scope.targetRuntimeId}'`,
    );
    if (!owner || owner.leaseId || !owner.valid)
      throw Error('Original lease issuance requires owner reconciliation; no replacement issued');
  }
  const { walletBindingId: _binding, ...context } = scope;
  const request = journal.request || {
    ...context,
    challengeId: offered.challenge.challengeId,
    signature: (await wallet.signMessage(offered.message)).toLowerCase(),
  };
  journal = { ...journal, request, startedAt: journal.startedAt || new Date().toISOString() };
  await privateJson(path, journal);
  const lease = await send('leases', request);
  leaseSchema.parse(lease);
  if (
    lease.audience !== p.walletRpcAudience(scope.targetRuntimeId) ||
    Date.parse(lease.expiresAt) <= Date.now()
  )
    throw Error('Lease binding/validity differs');
  await privateJsonOnce(leasePath(run, name), lease);
  return { leaseId: lease.leaseId, expiresAt: lease.expiresAt };
}
export async function requestHeaders(run, name, digest, { leaseFile } = {}) {
  const p = await protocol(),
    lease = leaseSchema.parse(await readJson(leaseFile ?? leasePath(run, name)));
  const { walletBindingId: _binding, ...scope } = walletScope(run, name);
  const now = Date.now(),
    expiry = Date.parse(lease.expiresAt);
  if (
    !Number.isFinite(expiry) ||
    expiry <= now ||
    lease.audience !== p.walletRpcAudience(scope.targetRuntimeId)
  )
    throw Error('Original event lease expired or mismatched; no automatic renewal');
  const proof = {
    ...scope,
    leaseId: lease.leaseId,
    audience: lease.audience,
    leaseDigest: sha256(lease.token),
    requestDigest: digest,
    nonce: randomBytes(32).toString('hex'),
    issuedAtMs: String(now),
    expiresAtMs: String(Math.min(expiry, now + lease.requestProofMaximumMs)),
  };
  const signature = (
    await (await signingWallet(name)).signMessage(p.walletRpcRequestMessage(proof))
  ).toLowerCase();
  if (Date.now() >= Number(proof.expiresAtMs)) throw Error('Proof expired before dispatch');
  return {
    Authorization: `Bearer ${lease.token}`,
    [p.walletRpcProtocol.proofHeader]: Buffer.from(
      JSON.stringify({ ...proof, signature }),
    ).toString('base64url'),
  };
}
