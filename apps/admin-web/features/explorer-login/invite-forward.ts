import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import { flowCustody, millisecondsPerSecond, uniqueFields } from './contract';
import {
  explorerInviteOperation,
  explorerInvitePagePath,
  explorerInviteProviderCookie,
  explorerInviteStep,
  explorerInviteWalletCookie,
  inviteCookieValue,
  invitePublicAction,
  inviteReturnReply,
  inviteStartReply,
} from './invite-contract';
import { askExplorerIdentity, readExplorerUiSettings } from './private-identity';

const maximumInputBytes = 4096;
const flowTimeoutSeconds = 300;
const headers = { 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' };
const startBody = z.strictObject({ token: flowCustody });
const statusBody = z.strictObject({});
const challengeBody = z.strictObject({ csrf_token: flowCustody });
const verifyBody = challengeBody.extend({
  challenge_id: z.uuidv7(),
  signature: z.string().regex(/^0x[0-9a-f]{130}$/u),
});

function error(status: 400 | 403 | 409 | 503) {
  const code = {
    400: 'invalid_request',
    403: 'access_denied',
    409: 'restart_verification',
    503: 'temporarily_unavailable',
  }[status];
  return NextResponse.json({ error: { code } }, { status, headers });
}

function setCookie(response: NextResponse, name: string, value: string, maxAge: number) {
  response.cookies.set(name, value, {
    path: '/',
    maxAge,
    secure: true,
    httpOnly: true,
    sameSite: 'lax',
  });
}

type BrowserInput =
  | { failure: NextResponse }
  | { settings: NonNullable<Awaited<ReturnType<typeof readExplorerUiSettings>>>; input: unknown };

async function validatedBrowserInput(request: NextRequest): Promise<BrowserInput> {
  const settings = await readExplorerUiSettings();
  if (!settings) return { failure: error(503) } as const;
  if (request.headers.get('Origin') !== settings.browserOrigin.origin)
    return { failure: error(403) } as const;
  if (
    request.nextUrl.search ||
    !request.headers.get('content-type')?.startsWith('application/json')
  ) {
    return { failure: error(400) } as const;
  }
  try {
    const text = await request.text();
    if (Buffer.byteLength(text, 'utf8') > maximumInputBytes)
      return { failure: error(400) } as const;
    const names = /"(?:[^"\\]|\\[\s\S])*"(\s*:)?/gu;
    const fields = [...text.matchAll(names)].flatMap(([token, colon]) =>
      colon ? [[JSON.parse(token.slice(0, -colon.length)), true] as [string, unknown]] : [],
    );
    if (!uniqueFields(fields)) return { failure: error(400) } as const;
    return { settings, input: JSON.parse(text) as unknown } as const;
  } catch {
    return { failure: error(400) } as const;
  }
}

export async function startExplorerInvite(request: NextRequest) {
  const incoming = await validatedBrowserInput(request);
  if ('failure' in incoming) return incoming.failure;
  const input = startBody.safeParse(incoming.input);
  if (!input.success) return error(400);
  const reply = await askExplorerIdentity(
    incoming.settings,
    `wallet/invitations:${explorerInviteOperation.Start}`,
    input.data,
  );
  const result = inviteStartReply.safeParse(reply.body);
  if (reply.status !== 200 || !result.success) return error(503);
  const provider = new URL(result.data.location);
  if (
    result.data.location.split('?')[0] !== incoming.settings.providerAuthorizationUrl ||
    provider.hash ||
    provider.searchParams.getAll('state').length !== 1 ||
    provider.searchParams.get('state') !== result.data.state
  )
    return error(503);
  const response = NextResponse.json(
    { step: explorerInviteStep.SignIn },
    { headers: { ...headers, Location: provider.href } },
  );
  setCookie(
    response,
    explorerInviteProviderCookie,
    `${result.data.state}.${result.data.ticket}`,
    flowTimeoutSeconds,
  );
  setCookie(response, explorerInviteWalletCookie, '', 0);
  return response;
}

export async function acceptExplorerInviteProviderReturn(request: NextRequest) {
  const value = request.cookies.get(explorerInviteProviderCookie)?.value;
  if (!value) return undefined;
  const separator = value.indexOf('.');
  const state = value.slice(0, separator);
  const results = uniqueFields(request.nextUrl.searchParams);
  if (!flowCustody.safeParse(state).success || results?.state !== state) return undefined;

  const settings = await readExplorerUiSettings();
  if (!settings) return error(503);
  const redirect = (accepted: boolean) =>
    NextResponse.redirect(
      new URL(
        accepted ? explorerInvitePagePath : `${explorerInvitePagePath}?unavailable=1`,
        settings.browserOrigin,
      ),
      {
        headers,
        status: 303,
      },
    );
  const endFailed = () => {
    const response = redirect(false);
    setCookie(response, explorerInviteProviderCookie, '', 0);
    setCookie(response, explorerInviteWalletCookie, '', 0);
    return response;
  };
  const ticket = inviteCookieValue.safeParse(value.slice(separator + 1));
  if (
    !ticket.success ||
    typeof results.code !== 'string' ||
    !results.code ||
    results.error !== undefined
  )
    return endFailed();
  const reply = await askExplorerIdentity(
    settings,
    `wallet/invitations:${explorerInviteOperation.Return}`,
    {
      ticket: ticket.data,
      state,
      code: results.code,
    },
  );
  const result = inviteReturnReply.safeParse(reply.body);
  if (reply.status !== 200 || !result.success) return endFailed();
  const expires = Math.min(
    flowTimeoutSeconds,
    result.data.expires_at - Math.floor(Date.now() / millisecondsPerSecond),
  );
  if (expires <= 0) return endFailed();
  const response = redirect(true);
  setCookie(response, explorerInviteProviderCookie, '', 0);
  setCookie(response, explorerInviteWalletCookie, result.data.ticket, expires);
  return response;
}

export async function forwardExplorerInvite(request: NextRequest, operation: string) {
  const action = invitePublicAction.safeParse(operation);
  if (!action.success) return error(400);
  const incoming = await validatedBrowserInput(request);
  if ('failure' in incoming) return incoming.failure;
  const ticket = inviteCookieValue.safeParse(
    request.cookies.get(explorerInviteWalletCookie)?.value,
  );
  if (!ticket.success) return error(403);
  const validators = {
    [explorerInviteOperation.Status]: statusBody,
    [explorerInviteOperation.Challenge]: challengeBody,
    [explorerInviteOperation.Verify]: verifyBody,
  };
  const input = validators[action.data].safeParse(incoming.input);
  if (!input.success) return error(400);
  const reply = await askExplorerIdentity(incoming.settings, `wallet/invitations:${action.data}`, {
    ...input.data,
    ticket: ticket.data,
  });
  if (
    reply.status === 400 ||
    reply.status === 403 ||
    reply.status === 409 ||
    reply.status === 503
  ) {
    return error(reply.status);
  }
  if ((reply.status !== 200 && reply.status !== 202) || reply.body === undefined) return error(503);
  const response = NextResponse.json(reply.body, { status: reply.status, headers });
  if (action.data === explorerInviteOperation.Verify && reply.status === 202) {
    setCookie(response, explorerInviteWalletCookie, '', 0);
  }
  return response;
}
