import { z } from 'zod';
import { runtimeTargetResponseSchema } from '../../../../../services/control-api/src/configuration/resource-contracts';
import { eventActorSchema } from './event-contracts';

/** Deployment metadata only. Current target/RPC authority is checked separately. */
export const eventRuntimeEndpointSetting = 'OPENPC_PUBLIC_RUNTIME_ENDPOINTS_JSON';
export const eventRuntimeAccessSchema = z.strictObject({
  actor: eventActorSchema,
  target: runtimeTargetResponseSchema,
  endpoint: z.string().url().nullable(),
});
export function configuredEventRuntimeEndpoint(
  setting: string | undefined,
  targetRef: string,
): string | null {
  if (!setting) return null;
  const entries = z.record(z.string(), z.string().url()).parse(JSON.parse(setting));
  const selected = entries[targetRef];
  if (!selected) return null;
  const url = new URL(selected);
  if (url.protocol !== 'wss:' || url.username || url.password || url.search || url.hash)
    throw new Error('Public runtime endpoint must be a credential-free WSS URL');
  return url.href;
}
