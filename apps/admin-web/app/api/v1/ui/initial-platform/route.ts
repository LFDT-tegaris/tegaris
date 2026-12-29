import { type NextRequest } from 'next/server';
import { initialPlatformWorkbench } from '../local-initial-platform';

export const dynamic = 'force-dynamic';
export const GET = (request: NextRequest) => initialPlatformWorkbench(request);
export const POST = (request: NextRequest) => initialPlatformWorkbench(request);
export const DELETE = (request: NextRequest) => initialPlatformWorkbench(request);
