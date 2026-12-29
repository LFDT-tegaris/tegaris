import type { NextRequest } from 'next/server';

import { reconcileLocalWebAuthnAssertion } from '../../../local-webauthn-runtime';

export const dynamic = 'force-dynamic';

export function POST(request: NextRequest) {
  return reconcileLocalWebAuthnAssertion(request);
}
