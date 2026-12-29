import { NextResponse, type NextRequest } from 'next/server';
import { localRuntimeConfig } from '../local-runtime';
import { readOidcContexts } from '../oidc-contexts';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  const selection = runtime ? readOidcContexts(request, runtime) : undefined;
  return NextResponse.json(
    { contexts: selection?.contexts ?? [] },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
