import { NextResponse, type NextRequest } from 'next/server';
import { explorerFlowCookie, flowCustody, flowForm, uniqueFields } from './contract';
import { askExplorerIdentity, readExplorerUiSettings } from './private-identity';
import { explorerWalletOperationSchema } from './wallet-contract';

const maximumRequestBytes = 4096;
const headers = { 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' };
const error = (status: number, code: string) =>
  NextResponse.json({ error: { code } }, { status, headers });

function readBody(text: string): unknown {
  const stringKeys = /"(?:[^"\\]|\\[\s\S])*"(\s*:)?/gu;
  const decoded = [...text.matchAll(stringKeys)].flatMap(([token, colon]) =>
    colon ? [[JSON.parse(token.slice(0, -colon.length)), true] as [string, unknown]] : [],
  );
  if (!uniqueFields(decoded)) throw new Error('Duplicate wallet setup fields');
  return JSON.parse(text);
}

export async function forwardExplorerWallet(request: NextRequest, operationName: string) {
  const operation = explorerWalletOperationSchema.safeParse(operationName);
  if (!operation.success || request.nextUrl.search) return error(400, 'invalid_request');
  const settings = await readExplorerUiSettings();
  if (!settings) return error(503, 'temporarily_unavailable');
  if (request.headers.get('Origin') !== settings.browserOrigin.origin)
    return error(403, 'access_denied');
  if (!request.headers.get('content-type')?.startsWith('application/json'))
    return error(400, 'invalid_request');
  const custody = flowCustody.safeParse(request.cookies.get(explorerFlowCookie)?.value);
  if (!custody.success) return error(403, 'access_denied');

  let input: unknown;
  try {
    const text = await request.text();
    if (Buffer.byteLength(text, 'utf8') > maximumRequestBytes) return error(400, 'invalid_request');
    input = readBody(text);
  } catch {
    return error(400, 'invalid_request');
  }
  if (
    !input ||
    typeof input !== 'object' ||
    Array.isArray(input) ||
    Object.hasOwn(input, 'custody')
  ) {
    return error(400, 'invalid_request');
  }
  const { flow_id, csrf_token } = input as Record<string, unknown>;
  if (!flowForm.safeParse({ flow_id, csrf_token }).success) return error(400, 'invalid_request');
  const result = await askExplorerIdentity(settings, `wallet/${operation.data}`, {
    ...input,
    custody: custody.data,
  });
  if (![200, 202, 400, 401, 403, 409, 503].includes(result.status) || result.body === undefined) {
    return error(503, 'temporarily_unavailable');
  }
  return NextResponse.json(result.body, { status: result.status, headers });
}
