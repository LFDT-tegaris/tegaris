import type { NextRequest } from 'next/server';
import { readEventContracts } from './read';

export const dynamic = 'force-dynamic';
export function GET(request: NextRequest) {
  return readEventContracts(request);
}
