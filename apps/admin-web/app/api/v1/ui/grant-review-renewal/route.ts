import type { NextRequest } from 'next/server';
import { mutateGrantRenewal } from '../local-grant-renewal';
export const dynamic = 'force-dynamic';
export function POST(request: NextRequest) {
  return mutateGrantRenewal(request);
}
