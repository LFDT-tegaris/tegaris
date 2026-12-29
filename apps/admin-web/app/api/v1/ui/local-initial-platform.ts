import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';
import {
  participantAdministrationModel,
  platformAdministrationModel,
} from '../../../../../../packages/security-kernel/src/administrative-authority-classes';

import {
  hasJsonContentType,
  localOwnerFetch,
  localRuntimeConfig,
  openBffPayload,
  parsePublicCommand,
  safeProblem,
  sameOrigin,
  sealBffPayload,
  type LocalConfig,
} from './local-runtime';

const cookieName = '__Host-openpc_initial_platform';
const maxAgeMs = 30 * 60 * 1000;
const noStore = { 'Cache-Control': 'no-store' };
const token = z.string().regex(/^[0-9a-f-]{36}\.[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$/u);
const custodySchema = z.strictObject({
  sessionToken: token,
  issuedAt: z.number().int().nonnegative(),
});
export const initialPlatformOidcResponse = z.strictObject({
  status: z.literal('initial_platform_enrollment_required'),
  participantId: z.uuidv7(),
  sessionToken: token,
  state: z.enum(['PROVED', 'ENROLLED']),
});
const commandSchema = z.discriminatedUnion('command', [
  z.strictObject({ command: z.literal('READ') }),
  z.strictObject({ command: z.literal('ENROLL_OPTIONS') }),
  z.strictObject({
    command: z.literal('ENROLL_COMPLETE'),
    enrollmentId: z.uuidv7(),
    response: z.unknown(),
  }),
  z.strictObject({ command: z.literal('CONFIRM_OPTIONS') }),
  z.strictObject({
    command: z.literal('CONFIRM'),
    intentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    challenge: z.string().min(32).max(256),
    assertion: z.string().min(1).max(32768),
  }),
]);
const stateSchema = z.strictObject({
  state: z.enum(['PROVED', 'ENROLLED']),
  displayName: z.string().min(1).max(160),
  confirmed: z.boolean().optional(),
  intentDigest: z
    .string()
    .regex(/^sha256:[0-9a-f]{64}$/u)
    .optional(),
  operators: z.array(z.string().min(1).max(160)).length(2).optional(),
  platformAuthorityModel: z.literal(platformAdministrationModel).optional(),
  participantAdministrationModel: z.literal(participantAdministrationModel).optional(),
  platformActionIntentIds: z.array(z.string()).max(256).optional(),
  actionIntentIds: z.array(z.string()).max(256).optional(),
  foundationMutations: z
    .array(z.strictObject({ operation: z.string(), action: z.string() }))
    .max(256)
    .optional(),
  foundationReadActions: z.array(z.string()).max(256).optional(),
  foundationApprovalActions: z.array(z.string()).max(256).optional(),
  foundationSignerKeyId: z
    .string()
    .regex(/^sha256:[0-9a-f]{64}$/u)
    .optional(),
  foundationValidFrom: z.iso.datetime().optional(),
  foundationValidUntil: z.iso.datetime().optional(),
  authorityValidUntil: z.iso.datetime().optional(),
});
const optionsSchema = z.strictObject({ enrollmentId: z.uuidv7(), publicKey: z.unknown() });
const confirmationOptionsSchema = z.strictObject({
  challenge: z.string().min(32).max(256),
  intentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  rpId: z.string().min(1),
  credentialIds: z.array(z.string().min(1)).length(1),
  userVerification: z.literal('required'),
});

export function setInitialPlatformCustody(
  response: NextResponse,
  sessionToken: string,
  runtime: LocalConfig,
) {
  response.cookies.set(
    cookieName,
    sealBffPayload({ sessionToken, issuedAt: Date.now() }, runtime.cookieKey, 'initial-platform'),
    {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/',
      maxAge: maxAgeMs / 1000,
    },
  );
}

function custody(request: NextRequest, runtime: LocalConfig) {
  const parsed = custodySchema.safeParse(
    openBffPayload(request.cookies.get(cookieName)?.value, runtime.cookieKey, 'initial-platform'),
  );
  if (
    !parsed.success ||
    parsed.data.issuedAt > Date.now() ||
    Date.now() - parsed.data.issuedAt >= maxAgeMs
  )
    return undefined;
  return parsed.data;
}

export function clearInitialPlatformCustody(response: NextResponse) {
  response.cookies.set(cookieName, '', {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/',
    maxAge: 0,
  });
}

export async function initialPlatformWorkbench(request: NextRequest) {
  const runtime = await localRuntimeConfig().catch(() => undefined);
  if (!runtime) return safeProblem('PC-AUTH-0005', request);
  if (request.method === 'DELETE') {
    if (!sameOrigin(request)) return safeProblem('PC-AUTH-0002', request);
    const response = NextResponse.json({ status: 'cleared' }, { headers: noStore });
    clearInitialPlatformCustody(response);
    return response;
  }
  const current = custody(request, runtime);
  if (!current && request.method === 'GET')
    return NextResponse.json({ available: false }, { headers: noStore });
  if (!current) return safeProblem('PC-AUTH-0002', request);
  let command: z.infer<typeof commandSchema> = { command: 'READ' };
  if (request.method === 'POST') {
    if (!sameOrigin(request) || !hasJsonContentType(request.headers.get('content-type')))
      return safeProblem('PC-AUTH-0002', request);
    const parsed = commandSchema.safeParse(parsePublicCommand(await request.text(), 65536));
    if (!parsed.success) return safeProblem('PC-DATA-6004', request);
    command = parsed.data;
  } else if (request.method !== 'GET') return safeProblem('PC-AUTH-0002', request);
  const response = await localOwnerFetch(
    `${runtime.identityUrl}/internal/v1/local/initial-platform`,
    {
      method: 'POST',
      cache: 'no-store',
      headers: {
        'Authorization': `Bearer ${runtime.identityToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ sessionToken: current.sessionToken, request: command }),
    },
  ).catch(() => undefined);
  if (!response?.ok || !hasJsonContentType(response.headers.get('content-type')))
    return safeProblem('PC-AUTH-0002', request);
  const result: unknown = await response.json().catch(() => undefined);
  const parsed =
    command.command === 'ENROLL_OPTIONS'
      ? optionsSchema.safeParse(result)
      : command.command === 'CONFIRM_OPTIONS'
        ? confirmationOptionsSchema.safeParse(result)
        : stateSchema.safeParse(result);
  if (!parsed.success) return safeProblem('PC-INTEGRATION-5001', request);
  return NextResponse.json(
    request.method === 'GET' ? { available: true, ...parsed.data } : parsed.data,
    { headers: noStore },
  );
}
