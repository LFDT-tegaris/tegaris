import { z } from 'zod';
import { protectedObjectBinding, protectedProofSource } from '../lib/protected-proof';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
const common = { purpose: z.string(), caseReference: z.string() };
const retention = z.object({ ...common, source: protectedProofSource, retainUntil: z.string() });
const access = z.object({
  ...common,
  object: protectedObjectBinding,
  recipientPrincipalId: z.string(),
  expiresAt: z.string(),
});
export function ProtectedProofSummary({
  kind,
  candidate,
}: {
  kind: string;
  candidate: Record<string, unknown>;
}) {
  const retained =
      kind === 'protected-proof-retention' ? retention.safeParse(candidate) : undefined,
    requested = kind === 'protected-proof-access' ? access.safeParse(candidate) : undefined;
  if (!retained?.success && !requested?.success) return null;
  const source = retained?.success ? retained.data.source : requested!.data!.object.source,
    value = retained?.success ? retained.data : requested!.data!;
  return (
    <section className="mt-5">
      <h2 className="text-base font-semibold">
        Exact protected {retained?.success ? 'source' : 'access'}
      </h2>
      <dl className="mt-3">
        <DetailRow label="Evidence" help="The source authentication occurrence.">
          <CopyValue value={source.evidenceId} label="evidence reference" />
        </DetailRow>
        <DetailRow label="Occurrence" help="The immutable Identity occurrence.">
          <CopyValue value={source.occurrenceId} label="occurrence ID" />
        </DetailRow>
        {requested?.success && (
          <>
            <DetailRow label="Object" help="The exact retained object and version.">
              <CopyValue value={requested.data.object.objectRef} label="object reference" /> ·{' '}
              {requested.data.object.objectVersion}
            </DetailRow>
            <DetailRow label="Object digest" help="The digest of the retained protected object.">
              <CopyValue value={requested.data.object.objectDigest} label="object digest" />
            </DetailRow>
            <DetailRow label="Recipient" help="The principal named in the access request.">
              <CopyValue value={requested.data.recipientPrincipalId} label="recipient" />
            </DetailRow>
          </>
        )}
        <DetailRow label="Purpose" help="The approved purpose for this protected proof.">
          {value.purpose}
        </DetailRow>
        <DetailRow label="Case" help="The case associated with the protected proof.">
          {value.caseReference}
        </DetailRow>
        <DetailRow
          label={retained?.success ? 'Retain until' : 'Access expires'}
          help="The owner-bound UTC deadline."
        >
          {retained?.success ? retained.data.retainUntil : requested!.data!.expiresAt}
        </DetailRow>
        <DetailRow label="Source proof digest" help="The immutable Identity proof digest.">
          <CopyValue value={source.proofDigest} label="source proof digest" />
        </DetailRow>
      </dl>
    </section>
  );
}
