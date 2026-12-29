import { decodeCbor } from '../canonical-cbor.js';
import { identityEnvelopeContext } from './generated.js';
import { participantEnvelopeContext } from './participant-generated.js';

export type EnvelopeContext = typeof identityEnvelopeContext | typeof participantEnvelopeContext;

/** Exact signed definition selection only; it establishes no current authority. */
export function envelopeContextForBytes(bytes: Buffer): EnvelopeContext {
  const value = decodeCbor(bytes);
  const digest = value instanceof Map ? value.get(0) : undefined;
  if (Buffer.isBuffer(digest)) {
    for (const context of [identityEnvelopeContext, participantEnvelopeContext]) {
      if (digest.equals(Buffer.from(context.definitionDigest.slice(7), 'hex'))) return context;
    }
  }
  throw new Error('Unknown authority envelope definition');
}
