import { createPrivateKey, createPublicKey, timingSafeEqual, X509Certificate } from 'node:crypto';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { TLSSocket } from 'node:tls';
import { z } from 'zod';
import {
  foundationPolicySchema,
  signFoundationPolicy,
} from '../../services/identity-service/src/domain/foundation-policy.js';
import {
  foundationPolicySigningAuthorizationSchema,
  verifyFoundationPolicySigningAuthorization,
} from '../../services/identity-service/src/domain/foundation-policy-signing-authorization.js';

const endpoint = '/v1/foundation-policy/sign';
const requestSchema = z.strictObject({
  authorization: foundationPolicySigningAuthorizationSchema,
  policy: foundationPolicySchema,
  signature: z.string().regex(/^[A-Za-z0-9_-]+$/u),
});

/** Extend the existing local provider with one purpose-bound, mTLS-protected operation. */
export function installFoundationPolicySigner(
  server: Server,
  read: (name: string) => Promise<Buffer>,
) {
  const original = server.listeners('request');
  server.removeAllListeners('request');
  server.on('request', (request: IncomingMessage, response: ServerResponse) => {
    if (request.url !== endpoint) {
      for (const listener of original) listener.call(server, request, response);
      return;
    }
    void (async () => {
      try {
        const peer = request.socket as TLSSocket;
        const expected = new X509Certificate(await read('foundation_policy_client_cert')).raw;
        const certificate = peer.getPeerCertificate(true).raw;
        if (
          request.method !== 'POST' ||
          !peer.authorized ||
          peer.getProtocol() !== 'TLSv1.3' ||
          !certificate ||
          certificate.length !== expected.length ||
          !timingSafeEqual(certificate, expected)
        )
          throw new Error('Denied');
        const chunks: Buffer[] = [];
        let length = 0;
        for await (const chunk of request) {
          const bytes = Buffer.from(chunk);
          length += bytes.length;
          if (length > 65536) throw new Error('Denied');
          chunks.push(bytes);
        }
        const body = requestSchema.parse(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        const proof = Buffer.from(body.signature, 'base64url');
        if (
          proof.toString('base64url') !== body.signature ||
          !verifyFoundationPolicySigningAuthorization(
            body.authorization,
            body.policy,
            await read('foundation_policy_authorization_public_key'),
            proof,
            Date.now(),
          )
        )
          throw new Error('Denied');
        const privateKey = await read('platform_control_policy_private_key');
        try {
          const publicKey = createPublicKey(
            createPrivateKey({ key: privateKey, type: 'pkcs8', format: 'der' }),
          ).export({ type: 'spki', format: 'der' });
          const signature = signFoundationPolicy(body.policy, privateKey, publicKey);
          response.writeHead(200, {
            'content-type': 'application/json',
            'cache-control': 'no-store',
          });
          response.end(JSON.stringify({ signature: signature.toString('base64url') }));
        } finally {
          privateKey.fill(0);
        }
      } catch {
        if (!response.headersSent)
          response.writeHead(403, {
            'content-type': 'application/json',
            'cache-control': 'no-store',
          });
        response.end('{"code":"DENIED"}');
      }
    })();
  });
}
