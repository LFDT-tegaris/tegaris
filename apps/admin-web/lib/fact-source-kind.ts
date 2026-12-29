import { z } from 'zod';
export const factSourceKind = z.enum(['source', 'projection']);
export type FactSourceKind = z.infer<typeof factSourceKind>;
export const factSourceReference = z
  .string()
  .regex(
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
  );
