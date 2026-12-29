import { request as httpsRequest, Agent } from 'node:https';
import { z } from 'zod';
import type { FoundationPolicy } from './foundation-policy.js';
import type { FoundationPolicySigningAuthorization } from './foundation-policy-signing-authorization.js';

/** Only the Identity owner calls this purpose-specific signer over pinned mTLS. */
export function createFoundationPolicySignerClient(config: {
  readonly origin: string;
  readonly certificate: Buffer;
  readonly privateKey: Buffer;
  readonly trustCa: Buffer;
}) {
  const origin = new URL(config.origin);
  if (
    origin.protocol !== 'https:' ||
    origin.pathname !== '/' ||
    origin.search ||
    origin.hash ||
    origin.username ||
    origin.password
  )
    throw new Error('Invalid foundation policy signer origin');
  const agent = new Agent({
    cert: config.certificate,
    key: config.privateKey,
    ca: config.trustCa,
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    rejectUnauthorized: true,
    keepAlive: true,
  });
  return {
    close: () => agent.destroy(),
    sign: (
      policy: FoundationPolicy,
      authorization: FoundationPolicySigningAuthorization,
      signature: Buffer,
    ) =>
      new Promise<Buffer>((resolve, reject) => {
        const body = Buffer.from(
          JSON.stringify({ policy, authorization, signature: signature.toString('base64url') }),
        );
        const request = httpsRequest(
          new URL('/v1/foundation-policy/sign', origin),
          {
            method: 'POST',
            agent,
            headers: { 'content-type': 'application/json', 'content-length': body.length },
          },
          (response) => {
            const chunks: Buffer[] = [];
            let length = 0;
            response.on('data', (chunk: Buffer) => {
              length += chunk.length;
              if (length > 65536) response.destroy();
              else chunks.push(chunk);
            });
            response.on('error', reject);
            response.on('end', () => {
              try {
                if (response.statusCode !== 200) throw new Error('Foundation policy signer denied');
                const parsed = z
                  .strictObject({ signature: z.string().regex(/^[A-Za-z0-9_-]+$/u) })
                  .parse(JSON.parse(Buffer.concat(chunks).toString('utf8')));
                const result = Buffer.from(parsed.signature, 'base64url');
                if (result.toString('base64url') !== parsed.signature)
                  throw new Error('Invalid signature');
                resolve(result);
              } catch (error) {
                reject(error);
              }
            });
          },
        );
        const timer = setTimeout(
          () => request.destroy(new Error('Foundation policy signer unavailable')),
          5000,
        );
        request.on('close', () => clearTimeout(timer));
        request.on('error', reject);
        request.end(body);
      }),
  };
}
