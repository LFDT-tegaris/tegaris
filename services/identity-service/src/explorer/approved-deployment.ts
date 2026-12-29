import { oidcCallbackPath } from '../../../../packages/security-kernel/src/explorer-login-steps.js';
//! Identity loads only a deployment pinned by the reviewed reader registration.
import { createHash, createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { Pool, type PoolConfig } from 'pg';
import { z } from 'zod';
import { explorerManifestMaximumBytes } from '../../../../packages/security-kernel/src/explorer-reader.js';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { loadModuleReleaseCatalog } from '../../../module-registry/src/module-release-catalog.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { createHttpOidcIdentityProofAdapter } from '../domain/http-oidc-trust-adapter.js';
import { localOperationId } from '../domain/local-operation-id.js';
import type { OidcClientConfiguration } from '../domain/oidc-authorization.js';
import type { ApprovedLocalExplorerIdentity } from '../local-runtime.js';
import { explorerFlowStateCustody } from './flow-custody.js';
import { explorerInviteCustody } from './invite-custody.js';
import { explorerCertificatePeer } from './private-http.js';
import { explorerRegistrationSchema } from './registration.js';
import { createExplorerViewerProofSigner } from './viewer-proof.js';
import { explorerWalletMessageCustody } from './wallet-message-custody.js';

const maxKeyFileBytes = 128 * 1024;
const publicationApprovalMaximumAgeMs = 5_000;
const ownerStatementDeadlineMs = 1500;
const hexDigest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const mount = z
  .string()
  .regex(/^\/(?:run\/(?:secrets|openpc)|etc\/openpc)\/[a-zA-Z0-9_-][a-zA-Z0-9_./-]{0,511}$/u)
  .refine((value) => !value.split('/').some((part) => part === '..' || part === '.'));
const sourceFile = z.strictObject({ file: mount, digest: hexDigest });
const credential = z.strictObject({ ca: sourceFile, cert: sourceFile, key: mount });
const origins = z
  .url()
  .refine(
    (value) =>
      new URL(value).origin + '/' === new URL(value).href && new URL(value).protocol === 'https:',
  );
const deployment = z.strictObject({
  environment_id: z.string().regex(/^[a-z][a-z0-9-]{2,31}$/u),
  controlling_participant: z.uuid(),
  controlling_privacy_domain: z.uuid(),
  registration: explorerRegistrationSchema,
  identity_listen: z.strictObject({
    host: z.string().regex(/^[a-zA-Z0-9.:-]+$/u),
    port: z.number().int().min(1).max(65_535),
  }),
  identity_tls: credential,
  browser_origin: origins,
  oidc_authorization: z.url().refine((value) => {
    const url = new URL(value);
    return (
      url.protocol === 'https:' &&
      !url.username &&
      !url.password &&
      !value.includes('?') &&
      !value.includes('#')
    );
  }),
  module_catalog: mount,
  module_trust: sourceFile,
  proof_key: mount,
  proof_public_key_digest: hexDigest,
  flow_key: mount,
  invite_key: mount,
  challenge_key: mount,
  fleet_targets: z
    .array(
      z.object({
        target_id: z.uuid(),
        identity_peer: z.string().min(1),
        identity_fingerprint: z.string().regex(/^[A-Za-z0-9_-]{43}$/u),
      }),
    )
    .min(1)
    .max(64),
  target_transports: z
    .array(z.strictObject({ target_id: z.uuid(), origin: origins, tls: credential }))
    .min(1)
    .max(64),
});

const sha256 = (bytes: Buffer) => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;

async function source(reference: z.infer<typeof sourceFile>) {
  const bytes = await readFile(reference.file);
  if (bytes.length > maxKeyFileBytes || sha256(bytes) !== reference.digest)
    throw Error('Explorer input rejected');
  return bytes;
}

async function readCredential(input: z.infer<typeof credential>) {
  const [ca, cert, key] = await Promise.all([
    source(input.ca),
    source(input.cert),
    readFile(input.key),
  ]);
  if (
    key.length > maxKeyFileBytes ||
    !new X509Certificate(cert).checkPrivateKey(createPrivateKey(key))
  )
    throw Error('Explorer TLS key rejected');
  return { ca, cert, key };
}

export async function loadApprovedExplorerIdentity(
  database: PoolConfig,
  file: string | undefined,
  provider: OidcClientConfiguration,
  clientSecret: string | undefined,
): Promise<ApprovedLocalExplorerIdentity | undefined> {
  if (file === undefined) return undefined;
  let pool: Pool | undefined;
  let owned = false;
  try {
    const bytes = await readFile(mount.parse(file));
    if (bytes.length > explorerManifestMaximumBytes) return undefined;
    const config = deployment.parse(JSON.parse(bytes.toString('utf8')));
    const digest = sha256(bytes);
    // Bind flows, sessions and the published installation to these exact bytes.
    const registration = { ...config.registration, registration_id: digest };
    if (
      new URL(provider.issuer).protocol !== 'https:' ||
      provider.issuer !== registration.oidc_issuer ||
      provider.clientId !== registration.oidc_client_id ||
      provider.redirectUri !== new URL(oidcCallbackPath, config.browser_origin).href
    )
      return undefined;
    const transports = new Map(
      config.target_transports.map((target) => [target.target_id, target]),
    );
    const targets = new Map(config.fleet_targets.map((target) => [target.target_id, target]));
    if (
      targets.size !== config.fleet_targets.length ||
      targets.size !== transports.size ||
      transports.size !== config.target_transports.length ||
      transports.size !== registration.participants.length ||
      !registration.participants.every(
        ({ target_id }) => transports.has(target_id) && targets.has(target_id),
      )
    )
      return undefined;

    // A stalled optional deployment read must not exhaust Identity's normal
    // pool or keep the workbench from starting.
    const approvalPool = new Pool({
      ...database,
      max: 1,
      connectionTimeoutMillis: ownerStatementDeadlineMs,
      query_timeout: ownerStatementDeadlineMs,
    });
    pool = approvalPool;
    approvalPool.on('error', () => {
      publicationDeadline = 0;
    });
    let publicationDeadline = 0;
    const participantDeadline = async (scope: (typeof registration.participants)[number]) =>
      runScopedTransaction(
        approvalPool,
        {
          participantId: scope.participant_id,
          privacyDomainId: scope.privacy_domain_id,
          actionIntentId: onboardingActions.readEffectiveAccess,
        },
        localOperationId,
        async (client) => {
          await client.query("select set_config('statement_timeout',$1,true)", [
            String(ownerStatementDeadlineMs),
          ]);
          const result = await client.query<{ deadline: string | null }>(
            'select openpc.explorer_reader_deadline($1,$2,$3,$4,$5,$6)::text as deadline',
            [
              config.environment_id,
              digest,
              scope.target_id,
              registration.chain_id,
              registration.client_id,
              registration.redirect_uri,
            ],
          );
          const until = Number(result.rows[0]?.deadline);
          return Number.isSafeInteger(until) && until > Date.now() ? until : undefined;
        },
      ).catch(() => undefined);

    const deadline = async () => {
      let earliest = Number.MAX_SAFE_INTEGER;
      for (const scope of registration.participants) {
        const until = await participantDeadline(scope);
        if (!until) return undefined;
        earliest = Math.min(earliest, until);
      }
      return earliest;
    };
    const initialDeadline = await deadline();
    if (!initialDeadline) return undefined;
    publicationDeadline = Math.min(initialDeadline, Date.now() + publicationApprovalMaximumAgeMs);
    const refreshPublication = async () => {
      const current = await deadline();
      publicationDeadline = current
        ? Math.min(current, Date.now() + publicationApprovalMaximumAgeMs)
        : 0;
      return current;
    };
    const [catalog, listenerTls, signingBytes, flowKey, inviteKey, challengeKey] =
      await Promise.all([
        loadModuleReleaseCatalog(
          config.module_catalog,
          config.module_trust.file,
          config.module_trust.digest,
        ),
        readCredential(config.identity_tls),
        readFile(config.proof_key),
        readFile(config.flow_key),
        readFile(config.invite_key),
        readFile(config.challenge_key),
      ]);
    const key = createPrivateKey(signingBytes);
    if (
      sha256(createPublicKey(key).export({ type: 'spki', format: 'der' })) !==
        config.proof_public_key_digest ||
      new Set([flowKey, inviteKey, challengeKey].map(sha256)).size !== 3
    )
      return undefined;
    const sign = createExplorerViewerProofSigner(key, registration.signing_key_id);
    const settings = {
      registration,
      browserOrigin: new URL(config.browser_origin).origin,
      stateCustody: explorerFlowStateCustody(flowKey),
      inviteCustody: explorerInviteCustody(inviteKey),
      walletCustody: explorerWalletMessageCustody(challengeKey),
    };
    owned = true;
    return {
      listen: config.identity_listen,
      close: () => approvalPool.end(),
      listener: {
        tls: { ca: listenerTls.ca, certificate: listenerTls.cert, privateKey: listenerTls.key },
        verifyRelease: catalog.verifyRetained,
        provider: {
          configuration: provider,
          authorizationEndpoint: config.oidc_authorization,
          adapter: createHttpOidcIdentityProofAdapter(
            clientSecret === undefined ? {} : { clientSecret },
          ),
        },
        resolveTargetTransport: async (target) => {
          const transport = transports.get(target);
          const expected = targets.get(target);
          if (!transport || !expected || !(await deadline())) return undefined;
          const credential = await readCredential(transport.tls);
          const leaf = new X509Certificate(credential.cert);
          if (
            explorerCertificatePeer(leaf) !== expected.identity_peer ||
            createHash('sha256').update(leaf.raw).digest('base64url') !==
              expected.identity_fingerprint
          )
            return undefined;
          return { ...credential, origin: new URL(transport.origin) };
        },
        readApprovedSettings: async () => {
          const until = await refreshPublication();
          if (!until) return undefined;
          return {
            ...settings,
            sign: async (...[registered, viewer, now]: Parameters<typeof sign>) => {
              if (Date.now() >= until) throw Error('Explorer deployment unavailable');
              return sign(
                registered,
                {
                  ...viewer,
                  authorizationDeadline: new Date(
                    Math.min(until, viewer.authorizationDeadline.getTime()),
                  ),
                },
                now,
              );
            },
          };
        },
        readLogoutRegistration: async () => ((await deadline()) ? registration : undefined),
      },
      readPublication: () =>
        Date.now() < publicationDeadline
          ? { registration, verifyRelease: catalog.verifyRetained }
          : undefined,
      refreshPublication: async () => {
        await refreshPublication();
      },
    };
  } catch {
    return undefined;
  } finally {
    if (pool && !owned) await pool.end().catch(() => undefined);
  }
}
