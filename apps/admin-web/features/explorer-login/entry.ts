import { NextResponse, type NextRequest } from 'next/server';
import {
  explorerAuthorizePath,
  explorerFlowCookie,
  explorerPageHeader,
  flowCustody,
  millisecondsPerSecond,
  resumeQuery,
  resumeReply,
  startQuery,
  startReply,
  uniqueFields,
} from './contract';
import { askExplorerIdentity, readExplorerUiSettings } from './private-identity';

const flowDeadlineSeconds = 300;
const headers = { 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' };

export function explorerLoginError(status: number) {
  const result = [400, 403, 503].includes(status) ? status : 503;
  const message =
    result === 400
      ? 'This sign-in request is invalid or expired.'
      : result === 403
        ? 'This sign-in request could not be verified.'
        : 'Privacy Explorer sign-in is temporarily unavailable.';
  return new NextResponse(
    `<!doctype html><html lang="en"><title>Privacy Explorer</title><h1>${message}</h1></html>`,
    {
      status: result,
      headers: { ...headers, 'Content-Type': 'text/html; charset=utf-8' },
    },
  );
}

export async function handleExplorerEntry(request: NextRequest, requestHeaders: Headers) {
  const values = uniqueFields(request.nextUrl.searchParams);
  if (!values) return explorerLoginError(400);
  const settings = await readExplorerUiSettings();
  if (!settings) return explorerLoginError(503);
  const start = startQuery.safeParse(values);
  if (start.success) {
    if (start.data.redirect_uri !== settings.callbackUrl) return explorerLoginError(400);
    const response = await askExplorerIdentity(settings, 'start', start.data);
    if (response.status !== 201) return explorerLoginError(response.status);
    const flow = startReply.safeParse(response.body);
    if (!flow.success) return explorerLoginError(503);
    const lifetime = Math.min(
      flowDeadlineSeconds,
      flow.data.expires_at - Math.floor(Date.now() / millisecondsPerSecond),
    );
    if (lifetime <= 0) return explorerLoginError(400);
    const location = new URL(explorerAuthorizePath, settings.browserOrigin);
    location.searchParams.set('flow_id', flow.data.flow_id);
    const redirect = NextResponse.redirect(location, { status: 303, headers });
    redirect.cookies.set(explorerFlowCookie, flow.data.custody, {
      path: '/',
      maxAge: lifetime,
      secure: true,
      httpOnly: true,
      sameSite: 'lax',
    });
    return redirect;
  }
  const resume = resumeQuery.safeParse(values);
  if (!resume.success) return explorerLoginError(400);
  const custody = flowCustody.safeParse(request.cookies.get(explorerFlowCookie)?.value);
  if (!custody.success) return explorerLoginError(403);
  const response = await askExplorerIdentity(settings, 'resume', {
    ...resume.data,
    custody: custody.data,
  });
  if (response.status !== 200) return explorerLoginError(response.status);
  const step = resumeReply.safeParse(response.body);
  if (!step.success) return explorerLoginError(503);
  requestHeaders.set(
    explorerPageHeader,
    Buffer.from(
      JSON.stringify({
        flow_id: resume.data.flow_id,
        view: step.data,
      }),
      'utf8',
    ).toString('base64url'),
  );
  return NextResponse.next({ request: { headers: requestHeaders }, headers });
}
