import { z } from 'zod';

const positiveUint64 = /^[1-9][0-9]{0,19}$/u;
const maxUint64 = 18_446_744_073_709_551_615n;

export const chainIdSchema = z
  .string()
  .refine((value) => positiveUint64.test(value) && BigInt(value) <= maxUint64);
