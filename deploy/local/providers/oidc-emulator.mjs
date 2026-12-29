import { createHash, generateKeyPairSync, randomBytes, sign, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const qaRedirectUri = 'http://localhost:8080/api/v1/ui/oidc-session/callback';

export function scenarioAccounts(path) {
  if (!path) return {};
  const value = JSON.parse(readFileSync(path, 'utf8'));
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    Object.values(value).some((id) => typeof id !== 'string' || !/^[0-9a-f-]{36}$/u.test(id))
  ) {
    throw new Error('Invalid scenario accounts');
  }
  return value;
}

export function readQaAccounts(path) {
  const accounts = JSON.parse(readFileSync(path, 'utf8'));
  if (
    !accounts ||
    Object.keys(accounts).sort().join(',') !== 'qa-a-checker,qa-a-maker,qa-b-checker,qa-b-maker' ||
    Object.values(accounts).some(
      (account) =>
        !/^[0-9a-f-]{36}$/u.test(account.principalId) ||
        !/^[0-9a-f-]{36}$/u.test(account.participantId) ||
        !/^[A-Za-z0-9_-]{32}$/u.test(account.password),
    ) ||
    new Set(Object.values(accounts).map((account) => account.principalId)).size !== 4
  )
    throw new Error('Invalid local QA accounts');
  return accounts;
}
export function qaPasswordMatches(account, password) {
  return (
    typeof password === 'string' &&
    Buffer.byteLength(password) === Buffer.byteLength(account.password) &&
    timingSafeEqual(Buffer.from(password), Buffer.from(account.password))
  );
}
export function startOidcEmulator() {
  const issuer = process.env.OIDC_EMULATOR_ISSUER;
  const principalId = process.env.OIDC_EMULATOR_PRINCIPAL_ID;
  const viewerPrincipalId = process.env.OIDC_EMULATOR_VIEWER_PRINCIPAL_ID;
  const participantId = process.env.OIDC_EMULATOR_PARTICIPANT_ID;
  if (!issuer || !principalId || !viewerPrincipalId || !participantId) process.exit(64);

  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const publicJwk = publicKey.export({ format: 'jwk' });
  const kid = createHash('sha256').update(JSON.stringify(publicJwk)).digest('base64url');
  const accounts = {
    operator: principalId,
    viewer: viewerPrincipalId,
    ...JSON.parse(process.env.OIDC_EMULATOR_EXTRA_ACCOUNTS ?? '{}'),
  };
  const codes = new Map();
  const qa =
    process.env.OIDC_EMULATOR_LOCAL_QA === '1'
      ? readQaAccounts(process.env.OIDC_EMULATOR_QA_ACCOUNTS_FILE)
      : undefined;
  if (process.env.OIDC_EMULATOR_LOCAL_QA && process.env.OIDC_EMULATOR_LOCAL_QA !== '1')
    process.exit(64);
  const logins = new Map();
  const issue = (response, parameters, account, participant) => {
    const code = randomBytes(32).toString('base64url');
    codes.set(code, {
      ...Object.fromEntries(parameters),
      account,
      participant,
      expiresAt: Date.now() + 300000,
    });
    const redirect = new URL(parameters.get('redirect_uri'));
    redirect.searchParams.set('code', code);
    redirect.searchParams.set('state', parameters.get('state'));
    // A native password-form submission must become a GET at the callback.
    response.writeHead(303, { 'location': redirect.href, 'cache-control': 'no-store' });
    response.end();
  };
  const subjects = JSON.parse(process.env.OIDC_EMULATOR_SUBJECTS ?? '{}');
  const encoded = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const sendJson = (response, status, body) => {
    response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify(body));
  };

  return createServer(async (request, response) => {
    const url = new URL(request.url, issuer);
    if (request.method === 'GET' && url.pathname === '/healthz')
      return sendJson(response, 200, { status: 'ok' });
    if (request.method === 'GET' && url.pathname === '/.well-known/openid-configuration') {
      return sendJson(response, 200, {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/jwks`,
        response_types_supported: ['code'],
        code_challenge_methods_supported: ['S256'],
        id_token_signing_alg_values_supported: ['RS256'],
      });
    }
    if (request.method === 'GET' && url.pathname === '/jwks') {
      return sendJson(response, 200, { keys: [{ ...publicJwk, kid, use: 'sig', alg: 'RS256' }] });
    }
    if (qa && request.method === 'POST' && url.pathname === '/authorize') {
      let body = '';
      for await (const chunk of request) {
        body += chunk;
        if (body.length > 4096) return sendJson(response, 400, { error: 'invalid_request' });
      }
      const form = new URLSearchParams(body),
        nonce = form.get('nonce'),
        pending = logins.get(nonce);
      logins.delete(nonce);
      if (
        !pending ||
        pending.expiresAt <= Date.now() ||
        !qaPasswordMatches(qa[pending.hint], form.get('password'))
      )
        return sendJson(response, 403, { error: 'invalid_local_qa_login' });
      return issue(
        response,
        pending.parameters,
        qa[pending.hint].principalId,
        qa[pending.hint].participantId,
      );
    }
    if (request.method === 'GET' && url.pathname === '/authorize') {
      const required = ['client_id', 'redirect_uri', 'state', 'nonce', 'code_challenge'];
      if (
        required.some((name) => !url.searchParams.get(name)) ||
        url.searchParams.get('response_type') !== 'code' ||
        url.searchParams.get('code_challenge_method') !== 'S256'
      )
        return sendJson(response, 400, { error: 'invalid_request' });
      if (qa) {
        const hint = url.searchParams.get('login_hint');
        if (
          !Object.hasOwn(qa, hint ?? '') ||
          url.searchParams.get('client_id') !== 'openpc-local-workbench' ||
          url.searchParams.get('redirect_uri') !== qaRedirectUri
        )
          return sendJson(response, 400, { error: 'invalid_local_qa_request' });
        for (const [key, pending] of logins)
          if (pending.expiresAt <= Date.now()) logins.delete(key);
        if (logins.size >= 128) return sendJson(response, 429, { error: 'too_many_requests' });
        const nonce = randomBytes(32).toString('base64url');
        logins.set(nonce, {
          hint,
          parameters: new URLSearchParams(url.searchParams),
          expiresAt: Date.now() + 300000,
        });
        response.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          // Form navigation checks also cover its cross-origin callback redirect.
          // Keep the allowlist tied to the same exact URI admitted above.
          'content-security-policy': `default-src 'none'; form-action 'self' ${qaRedirectUri}; base-uri 'none'; frame-ancestors 'none'`,
        });
        return response.end(
          `<!doctype html><html lang="en"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Tegaris local QA sign-in</title><h1>Local QA fixture sign-in</h1><p>This isolated test account uses synthetic initial identity trust. It does not prove installation or onboarding.</p><p>Account: ${hint}</p><form method="post" action="/authorize"><input type="hidden" name="nonce" value="${nonce}"><label>Private QA account password <input type="password" name="password" autocomplete="current-password" required maxlength="64"></label><button type="submit">Sign in</button></form></html>`,
        );
      }
      let scopedAccounts = {};
      if (process.env.OIDC_EMULATOR_SCENARIO_ACCOUNTS_FILE) {
        try {
          scopedAccounts = scenarioAccounts(process.env.OIDC_EMULATOR_SCENARIO_ACCOUNTS_FILE);
        } catch {
          return sendJson(response, 503, { error: 'scenario_accounts_unavailable' });
        }
      }
      const account = { ...accounts, ...scopedAccounts }[
        url.searchParams.get('login_hint') ?? 'operator'
      ];
      if (!account) return sendJson(response, 400, { error: 'unknown_account' });
      const code = randomBytes(32).toString('base64url');
      codes.set(code, { ...Object.fromEntries(url.searchParams), account });
      const redirect = new URL(url.searchParams.get('redirect_uri'));
      redirect.searchParams.set('code', code);
      redirect.searchParams.set('state', url.searchParams.get('state'));
      response.writeHead(302, { 'location': redirect.href, 'cache-control': 'no-store' });
      return response.end();
    }
    if (request.method === 'POST' && url.pathname === '/token') {
      let body = '';
      for await (const chunk of request) {
        body += chunk;
        if (qa && body.length > 4096) return sendJson(response, 400, { error: 'invalid_request' });
      }
      const form = new URLSearchParams(body);
      const code = form.get('code');
      const grant = code ? codes.get(code) : undefined;
      if (
        !grant ||
        (grant.expiresAt !== undefined && grant.expiresAt <= Date.now()) ||
        form.get('grant_type') !== 'authorization_code' ||
        form.get('client_id') !== grant.client_id ||
        form.get('redirect_uri') !== grant.redirect_uri ||
        createHash('sha256')
          .update(form.get('code_verifier') ?? '')
          .digest('base64url') !== grant.code_challenge
      )
        return sendJson(response, 400, { error: 'invalid_grant' });
      codes.delete(code);
      const now = Math.floor(Date.now() / 1000);
      const header = encoded({ alg: 'RS256', typ: 'JWT', kid });
      const payload = encoded({
        iss: issuer,
        aud: grant.client_id,
        azp: grant.client_id,
        sub: qa
          ? grant.account
          : (grant.openpc_test_subject ??
            subjects[grant.login_hint ?? 'operator'] ??
            grant.account),
        nonce: grant.nonce,
        iat: now,
        auth_time:
          qa || grant.openpc_test_auth_time === undefined
            ? now
            : Number(grant.openpc_test_auth_time),
        exp: now + 300,
        openpc_principal_id: qa ? grant.account : (grant.openpc_test_principal_id ?? grant.account),
        openpc_participant_id: qa ? grant.participant : participantId,
      });
      const signature = sign(
        'RSA-SHA256',
        Buffer.from(`${header}.${payload}`),
        privateKey,
      ).toString('base64url');
      return sendJson(response, 200, {
        token_type: 'Bearer',
        expires_in: 300,
        id_token: `${header}.${payload}.${signature}`,
      });
    }
    return sendJson(response, 404, { error: 'not_found' });
  }).listen(Number(process.env.OIDC_EMULATOR_PORT ?? 3006), '0.0.0.0');
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) startOidcEmulator();
