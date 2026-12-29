import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';

export function selectedOperators(): [string, string] | undefined {
  const maker = process.env.OPENPC_LOCAL_PLATFORM_MAKER;
  const checker = process.env.OPENPC_LOCAL_PLATFORM_CHECKER;
  if (maker === undefined && checker === undefined) return undefined;
  if (!maker || !checker || maker.trim() !== maker || checker.trim() !== checker || maker === checker)
    throw new Error('Specify two distinct local Platform usernames');
  return [maker, checker];
}

function operatorNames(root: string, selected?: [string, string]): [string, string] {
  const path = join(root, 'local-browser-identities/actors.json');
  if (!existsSync(path)) {
    if (selected) return selected;
    throw new Error('Set OPENPC_LOCAL_PLATFORM_MAKER and OPENPC_LOCAL_PLATFORM_CHECKER');
  }
  const actors = z
    .record(
      z.string(),
      z.strictObject({
        username: z.string().min(1),
        password: z.string().min(1),
        installationMarker: z.string(),
      }),
    )
    .parse(JSON.parse(readFileSync(path, 'utf8')));
  const maker = actors['platform-maker'];
  const checker = actors['platform-checker'];
  if (!maker || !checker || maker.username === checker.username)
    throw new Error('Two local provider accounts are required');
  if (selected && (selected[0] !== maker.username || selected[1] !== checker.username))
    throw new Error('Selected Platform accounts differ from retained accounts');
  return [maker.username, checker.username];
}

export async function providerSubjects(root: string, selected?: [string, string]) {
  const usernames = operatorNames(root, selected);
  const password = readFileSync(join(root, 'secrets/keycloak_admin_password'), 'utf8').trim();
  const tokenResponse = await fetch(
    'http://openpc-idp.localhost:53006/realms/master/protocol/openid-connect/token',
    {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        client_id: 'admin-cli',
        username: 'openpc-local-admin',
        password,
      }),
    },
  );
  if (!tokenResponse.ok) throw new Error('Local identity provider administration unavailable');
  const { access_token: token } = z
    .object({ access_token: z.string().min(1) })
    .parse(await tokenResponse.json());
  const subjects: string[] = [];
  for (const username of usernames) {
    const url = new URL('http://openpc-idp.localhost:53006/admin/realms/openpc/users');
    url.search = new URLSearchParams({ username, exact: 'true' }).toString();
    const response = await fetch(url, { headers: { authorization: `Bearer ${token}` } });
    if (!response.ok) throw new Error('Local identity provider account lookup failed');
    const matches = z
      .array(z.object({ id: z.string().min(1), username: z.string(), enabled: z.boolean() }))
      .parse(await response.json())
      .filter((user) => user.username === username && user.enabled);
    if (matches.length !== 1)
      throw new Error('Local identity provider account is missing or ambiguous');
    subjects.push(matches[0]!.id);
  }
  if (subjects[0] === subjects[1]) throw new Error('Initial Platform accounts must be distinct');
  return subjects as [string, string];
}
