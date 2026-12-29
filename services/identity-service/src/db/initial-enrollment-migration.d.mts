import type { DrizzleSnapshotJSON } from 'drizzle-kit/api';
export function renderInitialEnrollmentMigration(
  previous: DrizzleSnapshotJSON,
  current: DrizzleSnapshotJSON,
): Promise<{ snapshot: DrizzleSnapshotJSON; sql: string }>;
