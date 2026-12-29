import { z } from 'zod';
import { invitationActor } from './invitation-workflow';

export const invitationCatalogueQuery = z.strictObject({
  search: z.string().trim().max(160).default(''),
  state: z.enum(['ALL', 'PENDING', 'EXPIRED', 'REVOKED', 'ACCEPTED']).default('ALL'),
  cursor: z.string().min(1).max(8192).optional(),
  limit: z.coerce.number().int().min(1).max(50).default(25),
  view: z.literal('summary').optional(),
});
export const invitationSummary = z.strictObject({
  invitationId: z.uuid(),
  displayName: z.string(),
  recipient: z.string(),
  state: z.enum(['PENDING', 'EXPIRED', 'REVOKED', 'ACCEPTED']),
  roleId: z.uuid().nullable(),
  createdAt: z.iso.datetime(),
  expiresAt: z.iso.datetime(),
});
export const invitationListItem = invitationSummary.pick({
  invitationId: true,
  displayName: true,
  state: true,
  createdAt: true,
  expiresAt: true,
});
export const invitationCataloguePage = z.strictObject({
  actor: invitationActor,
  items: z.array(invitationSummary),
  nextCursor: z.string().nullable(),
});
export type InvitationSummary = z.infer<typeof invitationSummary>;
export const invitationListPage = invitationCataloguePage.extend({
  items: z.array(invitationListItem),
});
