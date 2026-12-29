import type { NextRequest } from 'next/server';
import { readPlatformParticipants } from '../local-platform-participants';
export const dynamic = 'force-dynamic';
export const GET = (request: NextRequest) => readPlatformParticipants(request);
