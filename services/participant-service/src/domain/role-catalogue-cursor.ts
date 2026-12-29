import { createHmac, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { authorityRoleClasses } from '../../../../packages/security-kernel/src/authority-role-classes.js';

const cursorPayload = z.strictObject({
  version: z.literal(1),
  participantId: z.uuid(),
  privacyDomainId: z.uuid(),
  principalId: z.uuid(),
  sessionId: z.uuid(),
  search: z.string().max(160),
  state: z.enum(['ALL', 'ACTIVE', 'ARCHIVED']),
  roleClass: z.enum(authorityRoleClasses).optional(),
  limit: z.number().int().min(1).max(50),
  after: z.uuid(),
});
type CursorPayload = z.infer<typeof cursorPayload>;
type CursorContext = Omit<CursorPayload, 'version' | 'after'>;

function signature(sessionToken: string, encoded: string) {
  return createHmac('sha256', sessionToken)
    .update('openpc:participant-role-catalogue:v1\0')
    .update(encoded)
    .digest();
}

/** Signed and bound to the caller and exact catalogue query. */
export function encodeRoleCatalogueCursor(
  context: CursorContext,
  after: string,
  sessionToken: string,
) {
  const encoded = Buffer.from(JSON.stringify({ version: 1, ...context, after })).toString(
    'base64url',
  );
  return `role1.${encoded}.${signature(sessionToken, encoded).toString('base64url')}`;
}

export function decodeRoleCatalogueCursor(
  cursor: string,
  context: CursorContext,
  sessionToken: string,
): string | undefined {
  const parts = cursor.split('.');
  if (parts.length !== 3 || parts[0] !== 'role1' || !parts[1] || !parts[2]) return undefined;
  try {
    const supplied = Buffer.from(parts[2], 'base64url');
    const expected = signature(sessionToken, parts[1]);
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected))
      return undefined;
    const parsed = cursorPayload.safeParse(
      JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')),
    );
    if (
      !parsed.success ||
      parsed.data.roleClass !== context.roleClass ||
      Object.entries(context).some(
        ([key, value]) => parsed.data[key as keyof CursorContext] !== value,
      )
    )
      return undefined;
    return parsed.data.after;
  } catch {
    return undefined;
  }
}
