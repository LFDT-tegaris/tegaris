import { X509Certificate } from 'node:crypto';
import { TLSSocket } from 'node:tls';
import type { FastifyInstance, FastifyReply, RawServerBase, RouteGenericInterface } from 'fastify';

export type ExplorerReply<Server extends RawServerBase> = FastifyReply<
  RouteGenericInterface,
  Server
>;

export const explorerRequestBytes = 4096;

/** Admit only the one registered URI from a TLS-authenticated leaf.
 * Explorer workload IDs are separate from participant-native workload IDs.
 */
export function explorerAdmissionPeer(socket: unknown): string | undefined {
  if (!(socket instanceof TLSSocket) || !socket.authorized || socket.getProtocol() !== 'TLSv1.3')
    return undefined;
  const raw = socket.getPeerCertificate().raw;
  if (!raw) return undefined;
  return explorerCertificatePeer(new X509Certificate(raw));
}

export function explorerCertificatePeer(certificate: X509Certificate): string | undefined {
  const now = Date.now();
  if (certificate.validFromDate.getTime() > now || certificate.validToDate.getTime() <= now) {
    return undefined;
  }
  const names = certificate.subjectAltName?.split(', ').filter((name) => name.startsWith('URI:'));
  return names?.length === 1 ? names[0]?.slice('URI:'.length) : undefined;
}

/** All internal flow inputs are flat objects with string values. Validate
 * decoded member names here because JSON.parse alone accepts duplicate keys.
 */
function parseExplorerBody(text: string): unknown {
  const tokens = /"(?:[^"\\]|\\[\s\S])*"(\s*:)?/gu;
  const keys = new Set();
  for (const [token, colon] of text.matchAll(tokens)) {
    if (!colon) continue;
    const key: unknown = JSON.parse(token.slice(0, -colon.length));
    if (keys.has(key)) throw new Error('Duplicate Explorer login field');
    keys.add(key);
  }
  return JSON.parse(text);
}

export function registerExplorerJsonParser<RawServer extends RawServerBase>(
  app: FastifyInstance<RawServer>,
): void {
  app.removeContentTypeParser('application/json');
  app.addContentTypeParser('application/json', { parseAs: 'string' }, (_request, text, done) => {
    try {
      done(null, parseExplorerBody(String(text)));
    } catch {
      done(null, undefined);
    }
  });
}

export function explorerNoStore<RawServer extends RawServerBase>(reply: ExplorerReply<RawServer>) {
  return reply.header('Cache-Control', 'no-store').header('Referrer-Policy', 'no-referrer');
}
