import { createHmac, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { ContractError, policyErrors } from './domain/errors.js';

const cursorSchema = z.strictObject({
  binding: z.string().regex(/^[0-9a-f]{64}$/u),
  assignmentId: z.uuidv7(),
  walletBindingId: z.uuidv7().nullable(),
});
const mac = (sessionToken: string, payload: string) =>
  createHmac('sha256', sessionToken)
    .update('openpc:human-simulation-cursor:v1\0')
    .update(payload)
    .digest();
export function readHumanSimulationCursor(
  cursor: string | undefined,
  sessionToken: string,
  binding: string,
) {
  if (cursor === undefined) return undefined;
  try {
    const match = /^pc1\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/u.exec(cursor);
    if (!match) throw new Error('Invalid cursor');
    const expected = mac(sessionToken, match[1]!);
    const actual = Buffer.from(match[2]!, 'base64url');
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected))
      throw new Error('Invalid cursor');
    const value = cursorSchema.parse(
      JSON.parse(Buffer.from(match[1]!, 'base64url').toString('utf8')),
    );
    if (value.binding !== binding) throw new Error('Cursor context changed');
    return { assignmentId: value.assignmentId, walletBindingId: value.walletBindingId };
  } catch {
    throw new ContractError(policyErrors.invalidInput, 'Invalid simulation cursor');
  }
}
export function nextHumanSimulationCursor(
  next: { assignmentId: string; walletBindingId: string | null } | undefined,
  sessionToken: string,
  binding: string,
) {
  if (!next) return null;
  const payload = Buffer.from(
    JSON.stringify({
      binding,
      assignmentId: next.assignmentId,
      walletBindingId: next.walletBindingId,
    }),
  ).toString('base64url');
  return `pc1.${payload}.${mac(sessionToken, payload).toString('base64url')}`;
}
