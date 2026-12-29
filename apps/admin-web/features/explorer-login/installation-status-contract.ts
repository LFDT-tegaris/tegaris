import { z } from 'zod';
import { ExplorerInstallationStatus } from '../../../../packages/security-kernel/src/explorer-installation-status';

export { ExplorerInstallationStatus };
export const installationStatusPath = '/api/v1/ui/explorer-installation-status';
const version = z.string().regex(/^[A-Za-z0-9_-]{43}$/u);
const time = z.iso.datetime();
const snapshotDigest = z.string().regex(/^[0-9a-f]{64}$/u);

export const installationStatus = z.strictObject({
  status: z.enum(ExplorerInstallationStatus),
  participant_id: z.uuid().optional(),
  privacy_domain_id: z.uuid().optional(),
  target_id: z.uuid().optional(),
  chain_id: z
    .string()
    .regex(/^[1-9][0-9]*$/u)
    .optional(),
  scope_id: z.string().optional(),
  committed: z.strictObject({ version, at: time }).optional(),
  identity: z
    .strictObject({
      published_version: snapshotDigest,
      published_at: time,
      current_at_target: z.boolean().optional(),
    })
    .optional(),
  applied: z
    .strictObject({
      version,
      at: time,
      identity_snapshot_digest: snapshotDigest,
      generation: z.string().regex(/^[1-9][0-9]*$/u),
      valid_until_ms: z.number().int().positive(),
    })
    .optional(),
});
