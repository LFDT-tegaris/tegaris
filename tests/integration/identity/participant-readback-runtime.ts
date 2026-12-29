import { createLocalIdentityRuntimeVerifier } from '../../../services/identity-service/src/domain/identity-runtime-crypto.js';
import type { DirectoryProfileRegistry } from '../../../services/identity-service/src/domain/directory-profiles.js';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';

import {
  buildLocalIdentityRuntime,
  readLocalIdentityRuntimeConfig,
} from '../../../services/identity-service/src/local-runtime.js';
import { buildPostgresParticipantService } from '../../../services/participant-service/src/app.js';
import { createLocalParticipantIdentityAdapters } from '../../../services/participant-service/src/local-runtime.js';

/** Real HTTP owners; the caller supplies initial database trust and owns its business fixture. */
export async function participantReadbackRuntime(input: {
  runtime: Pool;
  identityDatabaseUrl: string;
  participantId: string;
  privacyDomainId: string;
  operatorPrincipalId: string;
  checkerPrincipalId: string;
  oidc?: { issuer: string; clientId: string; redirectUri: string };
  directoryProfiles?: DirectoryProfileRegistry;
}) {
  const parent = process.env.OPENPC_TEST_TMP_ROOT;
  if (!parent?.startsWith('/')) throw new Error('Absolute external test scratch is required');
  await mkdir(parent, { recursive: true });
  const root = await mkdtemp(join(parent, 'participant-readback-'));
  let identity: Awaited<ReturnType<typeof buildLocalIdentityRuntime>> | undefined;
  let participant: FastifyInstance | undefined;
  const close = async () => {
    await participant?.close();
    await identity?.app.close();
    await identity?.pool.end();
    await rm(root, { recursive: true });
  };
  try {
    const database = new URL(input.identityDatabaseUrl);
    const internalToken = randomBytes(32).toString('hex');
    const key = generateKeyPairSync('ed25519');
    const file = (name: string) => join(root, name);
    await Promise.all([
      writeFile(file('internal'), internalToken, { mode: 0o600 }),
      writeFile(file('database'), decodeURIComponent(database.password), { mode: 0o600 }),
      writeFile(file('private.der'), key.privateKey.export({ type: 'pkcs8', format: 'der' }), {
        mode: 0o600,
      }),
      writeFile(file('public.der'), key.publicKey.export({ type: 'spki', format: 'der' })),
    ]);
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:P-256',
        '-nodes',
        '-keyout',
        file('tls.key'),
        '-out',
        file('tls.crt'),
        '-days',
        '1',
        '-subj',
        '/CN=OpenPC isolated readback test',
      ],
      { stdio: 'ignore' },
    );
    const config = await readLocalIdentityRuntimeConfig({
      OPENPC_LOCAL_RUNTIME: '1',
      IDENTITY_DATABASE_HOST: database.hostname,
      IDENTITY_DATABASE_PORT: database.port,
      IDENTITY_DATABASE_NAME: database.pathname.slice(1),
      IDENTITY_DATABASE_USER: decodeURIComponent(database.username),
      IDENTITY_DATABASE_PASSWORD_FILE: file('database'),
      IDENTITY_INTERNAL_TOKEN_FILE: file('internal'),
      IDENTITY_RUNTIME_SIGNING_PRIVATE_KEY_FILE: file('private.der'),
      IDENTITY_RUNTIME_SIGNING_PUBLIC_KEY_FILE: file('public.der'),
      IDENTITY_RUNTIME_TRUSTED_PUBLIC_KEY_FILES: file('public.der'),
      IDENTITY_LOCAL_OPERATOR_CREDENTIAL_FILE: file('internal'),
      IDENTITY_LOCAL_VIEWER_CREDENTIAL_FILE: file('internal'),
      IDENTITY_LOCAL_OPERATOR_PRINCIPAL_ID: input.operatorPrincipalId,
      IDENTITY_LOCAL_VIEWER_PRINCIPAL_ID: input.checkerPrincipalId,
      IDENTITY_LOCAL_PARTICIPANT_ID: input.participantId,
      IDENTITY_LOCAL_PRIVACY_DOMAIN_ID: input.privacyDomainId,
      IDENTITY_OIDC_ISSUER: input.oidc?.issuer ?? 'http://127.0.0.1:1',
      IDENTITY_OIDC_CLIENT_ID: input.oidc?.clientId ?? 'isolated-readback',
      IDENTITY_OIDC_REDIRECT_URI: input.oidc?.redirectUri ?? 'http://127.0.0.1:1/callback',
      IDENTITY_MTLS_CA_FILE: file('tls.crt'),
      IDENTITY_WORKLOAD_ISSUER_URL: 'http://127.0.0.1:1',
      IDENTITY_WORKLOAD_ISSUER_TOKEN_FILE: file('internal'),
      IDENTITY_MTLS_SERVER_CERT_FILE: file('tls.crt'),
      IDENTITY_MTLS_SERVER_KEY_FILE: file('tls.key'),
      IDENTITY_MTLS_LISTEN: '127.0.0.1:1',
      IDENTITY_LISTEN: '127.0.0.1:1',
    });
    identity = await buildLocalIdentityRuntime(config, input.directoryProfiles);
    const identityUrl = await identity.app.listen({ host: '127.0.0.1', port: 0 });
    const identityDenials: { path: string; status: number; code?: string }[] = [];
    const adapters = createLocalParticipantIdentityAdapters(
      {
        PARTICIPANT_IDENTITY_URL: identityUrl,
        PARTICIPANT_LOCAL_PRIVACY_DOMAIN_ID: input.privacyDomainId,
        identityInternalToken: internalToken,
      },
      async (url, init) => {
        const response = await fetch(url, init);
        if (!response.ok) {
          const problem = (await response
            .clone()
            .json()
            .catch(() => ({}))) as { code?: string };
          identityDenials.push({
            path: new URL(typeof url === 'string' || url instanceof URL ? url : url.url).pathname,
            status: response.status,
            code: problem.code,
          });
          if (identityDenials.length > 8) identityDenials.shift();
        }
        return response;
      },
    );
    const startParticipant = async () => {
      participant = buildPostgresParticipantService(
        input.runtime,
        adapters.authentication,
        adapters.signals,
        adapters.mutationAuthorization,
        createLocalIdentityRuntimeVerifier([await readFile(file('public.der'))]),
        adapters.directoryGroups,
      );
      return participant.listen({ host: '127.0.0.1', port: 0 });
    };
    let url = await startParticipant();
    return {
      identityUrl,
      directory: root,
      identityDenials: () => [...identityDenials],
      identityInternalToken: internalToken,
      participantUrl: () => url,
      async login(role: 'operator' | 'viewer') {
        const response = await fetch(`${identityUrl}/internal/v1/local/session/login`, {
          method: 'POST',
          headers: {
            'authorization': `Bearer ${internalToken}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ role, credential: internalToken }),
          signal: AbortSignal.timeout(5000),
        });
        if (response.status !== 201)
          throw new Error(`Initial trust login failed: ${response.status}`);
        return (await response.json()) as { sessionToken: string; sessionId: string };
      },
      async get(
        sessionToken: string,
        resourceId: string,
        privacyDomainId = input.privacyDomainId,
        resource:
          | 'envelopes'
          | 'assignments'
          | 'delegations'
          | 'roles'
          | 'role-proposals'
          | 'grant-proposals' = 'assignments',
      ) {
        const response = await fetch(
          `${url}/v1/participants/${input.participantId}/${resource}/${resourceId}`,
          {
            headers: {
              'Authorization': `Bearer ${sessionToken}`,
              'OpenPC-Privacy-Domain-ID': `urn:openpc:privacy-domain:${privacyDomainId}`,
            },
            signal: AbortSignal.timeout(5_000),
          },
        );
        return {
          status: response.status,
          cacheControl: response.headers.get('cache-control'),
          body: (await response.json()) as unknown,
        };
      },
      async restartParticipant() {
        await participant!.close();
        url = await startParticipant();
      },
      async restartIdentity() {
        await identity!.app.close();
        await identity!.pool.end();
        identity = await buildLocalIdentityRuntime(config, input.directoryProfiles);
        await identity.app.listen({ host: '127.0.0.1', port: Number(new URL(identityUrl).port) });
      },
      close,
    };
  } catch (error) {
    await close();
    throw error;
  }
}
