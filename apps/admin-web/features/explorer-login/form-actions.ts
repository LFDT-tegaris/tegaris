import { NextResponse, type NextRequest } from 'next/server';
import {
  actionReply,
  ExplorerLoginStep,
  explorerAuthorizePath,
  explorerCallbackError,
  explorerFlowCookie,
  explorerFormActions,
  flowCustody,
  flowForm,
  uniqueFields,
} from './contract';
import { explorerLoginError } from './entry';
import { askExplorerIdentity, readExplorerUiSettings } from './private-identity';

export const explorerProviderCookie = '__Host-openpc_explorer_provider_flow';
const temporaryFlowSeconds = 300;
const noStore = { 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' };

type FormAction = (typeof explorerFormActions)[keyof typeof explorerFormActions];

function explorerFormRedirect(request: NextRequest, target: URL) {
  const headers = { ...noStore, Vary: 'Accept' };
  if (request.headers.get('Accept') === 'application/json') {
    return NextResponse.json({ location: target.href }, { headers });
  }
  return NextResponse.redirect(target, { status: 303, headers });
}

function validatedOpenOsCallback(location: string, callbackUrl: string) {
  const target = new URL(location);
  if (target.hash || location.slice(0, location.indexOf('?')) !== callbackUrl) return undefined;
  const keys = uniqueFields(target.searchParams);
  if (
    !keys ||
    !flowCustody.safeParse(keys.state).success ||
    Object.keys(keys).length !== 2 ||
    (keys.code !== undefined
      ? !flowCustody.safeParse(keys.code).success
      : keys.error !== explorerCallbackError.Denied &&
        keys.error !== explorerCallbackError.Unavailable)
  ) {
    return undefined;
  }
  return target;
}

function clearExplorerCookies(response: NextResponse, names: readonly string[]) {
  for (const name of names) {
    response.cookies.set(name, '', {
      path: '/',
      maxAge: 0,
      secure: true,
      httpOnly: true,
      sameSite: 'lax',
    });
  }
  return response;
}

export async function handleExplorerForm(request: NextRequest, action: FormAction) {
  const settings = await readExplorerUiSettings();
  if (!settings) return explorerLoginError(503);
  if (request.headers.get('Origin') !== settings.browserOrigin.origin)
    return explorerLoginError(403);
  if (
    !request.headers.get('content-type')?.startsWith('application/x-www-form-urlencoded') ||
    request.nextUrl.search
  )
    return explorerLoginError(400);
  const form = await request.formData().catch(() => undefined);
  const parsed = flowForm.safeParse(form ? uniqueFields(form.entries()) : undefined);
  const custody = flowCustody.safeParse(request.cookies.get(explorerFlowCookie)?.value);
  if (!parsed.success) return explorerLoginError(400);
  if (!custody.success) return explorerLoginError(403);
  const upstream = await askExplorerIdentity(settings, action, {
    ...parsed.data,
    custody: custody.data,
  });
  if (upstream.status !== 200) return explorerLoginError(upstream.status);
  const result = actionReply.safeParse(upstream.body);
  if (!result.success) return explorerLoginError(503);
  if (result.data.step === ExplorerLoginStep.Redirect) {
    const target = validatedOpenOsCallback(result.data.location, settings.callbackUrl);
    if (!target) return explorerLoginError(503);
    return clearExplorerCookies(explorerFormRedirect(request, target), [
      explorerFlowCookie,
      explorerProviderCookie,
    ]);
  }
  if (action !== explorerFormActions.Confirm) return explorerLoginError(503);
  if (result.data.step === ExplorerLoginStep.Wallet) {
    const location = new URL(explorerAuthorizePath, settings.browserOrigin);
    location.searchParams.set('flow_id', parsed.data.flow_id);
    return explorerFormRedirect(request, location);
  }
  const { authorization } = result.data;
  if (authorization.location.split('?')[0] !== settings.providerAuthorizationUrl)
    return explorerLoginError(503);
  const target = new URL(authorization.location);
  if (
    target.hash ||
    target.searchParams.getAll('state').length !== 1 ||
    target.searchParams.get('state') !== authorization.state
  )
    return explorerLoginError(503);
  const response = explorerFormRedirect(request, target);
  response.cookies.set(explorerProviderCookie, `${parsed.data.flow_id}.${authorization.state}`, {
    path: '/',
    maxAge: temporaryFlowSeconds,
    secure: true,
    httpOnly: true,
    sameSite: 'lax',
  });
  return response;
}

export async function handleExplorerProviderReturn(request: NextRequest) {
  const cookie = request.cookies.get(explorerProviderCookie)?.value;
  const [flowId, providerState, extra] = cookie?.split('.') ?? [];
  if (
    extra ||
    !flowCustody.safeParse(flowId).success ||
    !flowCustody.safeParse(providerState).success
  )
    return undefined;
  const values = uniqueFields(request.nextUrl.searchParams);
  if (values?.state !== providerState) return undefined;
  const providerResponse =
    typeof values.code === 'string' && values.code.length > 0 && values.error === undefined
      ? { provider_code: values.code }
      : typeof values.error === 'string' && values.code === undefined
        ? {
            provider_error:
              values.error === explorerCallbackError.Unavailable || values.error === 'server_error'
                ? explorerCallbackError.Unavailable
                : explorerCallbackError.Denied,
          }
        : undefined;
  if (!providerResponse) return explorerLoginError(403);
  const custody = flowCustody.safeParse(request.cookies.get(explorerFlowCookie)?.value);
  if (!custody.success) return explorerLoginError(403);
  const settings = await readExplorerUiSettings();
  if (!settings) return explorerLoginError(503);
  const result = await askExplorerIdentity(settings, 'provider-return', {
    flow_id: flowId,
    custody: custody.data,
    provider_state: providerState,
    ...providerResponse,
  });
  if (result.status === 200) {
    const parsed = actionReply.safeParse(result.body);
    if (!parsed.success || parsed.data.step !== ExplorerLoginStep.Redirect)
      return explorerLoginError(503);
    const target = validatedOpenOsCallback(parsed.data.location, settings.callbackUrl);
    if (!target || !target.searchParams.has('error')) return explorerLoginError(503);
    return clearExplorerCookies(NextResponse.redirect(target, { status: 303, headers: noStore }), [
      explorerFlowCookie,
      explorerProviderCookie,
    ]);
  }
  if (result.status !== 204) return explorerLoginError(result.status);
  const location = new URL(explorerAuthorizePath, settings.browserOrigin);
  location.searchParams.set('flow_id', flowId!);
  const response = NextResponse.redirect(location, { status: 303, headers: noStore });
  return clearExplorerCookies(response, [explorerProviderCookie]);
}
