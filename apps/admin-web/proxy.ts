import { NextResponse, type NextRequest } from 'next/server';
import { explorerAuthorizePath, explorerPageHeader } from './features/explorer-login/contract';
import { handleExplorerEntry } from './features/explorer-login/entry';

export async function proxy(request: NextRequest) {
  const nonce = crypto.randomUUID().replaceAll('-', '');
  const policy = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    `style-src 'self' 'nonce-${nonce}'`,
    "style-src-attr 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "font-src 'self'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'",
  ].join('; ');
  const headers = new Headers(request.headers);
  headers.set('x-nonce', nonce);
  headers.set('Content-Security-Policy', policy);
  headers.delete(explorerPageHeader);
  const response =
    request.method === 'GET' && request.nextUrl.pathname === explorerAuthorizePath
      ? await handleExplorerEntry(request, headers)
      : NextResponse.next({ request: { headers } });
  response.headers.set('Content-Security-Policy', policy);
  return response;
}

export const config = { matcher: '/:path*' };
