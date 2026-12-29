import { sql } from 'drizzle-orm';
import { customType, pgPolicy, pgRole, pgSchema, timestamp } from 'drizzle-orm/pg-core';

export const control = pgSchema('control');
export const runtime = pgRole('openpc_control_runtime', { inherit: false });
export const worker = pgRole('openpc_control_worker', { inherit: false });
export const platform = pgRole('openpc_control_platform_runtime', { inherit: false });
export const reader = pgRole('openpc_control_reader', { inherit: false });
export const bytea = customType<{ data: Buffer; driverData: Buffer }>({ dataType: () => 'bytea' });
export const auditTime = (name: string) =>
  timestamp(name, { withTimezone: true, precision: 6, mode: 'string' });
export const tenant = (participant: unknown) =>
  pgPolicy('participant_isolation', {
    as: 'permissive',
    for: 'all',
    to: [runtime, worker, platform, reader],
    using: sql`openpc.matches_participant(${participant})`,
    withCheck: sql`openpc.matches_participant(${participant})`,
  });
export const privacy = (participant: unknown, domain: unknown) =>
  pgPolicy('privacy_domain_isolation', {
    as: 'restrictive',
    for: 'all',
    to: [runtime, worker, platform, reader],
    using: sql`openpc.matches_participant(${participant}) and openpc.matches_privacy(${domain})`,
    withCheck: sql`openpc.matches_participant(${participant}) and openpc.matches_privacy(${domain})`,
  });
