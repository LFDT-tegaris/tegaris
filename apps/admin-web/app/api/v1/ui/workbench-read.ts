import { z } from 'zod';

/** Explicit projections leave legacy callers unchanged while allowing demand-driven reads. */
export const workbenchRead = z.enum(['context', 'approvals', 'resource']);
