import type { NextRequest } from 'next/server';
import { foundationPolicyWorkbench } from '../local-foundation-policy';

export const dynamic = 'force-dynamic';
export const POST = (request: NextRequest) => foundationPolicyWorkbench(request);
