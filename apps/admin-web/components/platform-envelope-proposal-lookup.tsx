'use client';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import { platformMakerActor, samePlatformMakerActor } from '../lib/platform-envelope-maker';
import { BackLink } from './back-link';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingInput } from './floating-field';
import { DetailRow } from './info';
import { useSession } from './session';
import { StatusBadge } from './status-badge';

const selectionSchema = z
  .object({
    envelopeId: z.uuid(),
    targetParticipantId: z.uuid(),
    issuerPrivacyDomainId: z.uuid(),
    creationApprovalRequestId: z.uuid(),
  })
  .strict();
type Selection = z.infer<typeof selectionSchema>;
const strings = z.array(z.string()).max(256);
const dimensions = z.object({
  participantIds: strings,
  privacyDomainIds: strings,
  resourceIds: strings,
  dataClasses: strings,
  targetProfileIds: strings,
  riskClasses: strings,
});
const scope = z.object({
  administration: dimensions.extend({ actionIntentIds: strings }),
  runtime: dimensions.extend({ capabilityIds: strings }),
  validFromNs: z.string().regex(/^(0|[1-9][0-9]*)$/),
  validUntilNs: z.string().regex(/^(0|[1-9][0-9]*)$/),
  makerCheckerRequired: z.boolean(),
  stepUpRequired: z.boolean(),
  onwardDelegationDepth: z.number().int().nonnegative(),
});
const resultSchema = z.object({
  selection: selectionSchema,
  actor: z.object({ principalId: z.uuid(), participantId: z.uuid(), contextEpoch: z.string() }),
  state: z.enum(['DRAFT', 'SUBMITTED', 'APPROVED']),
  semanticDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  lastOperationId: z.uuid(),
  creationOperationId: z.uuid(),
  disclosurePrivacyDomainIds: z.array(z.uuid()),
  usable: scope,
  grantable: scope,
  runtimePermission: z.literal('NONE'),
});
const legacyKey = 'openpc:participant-envelope-recovery:v1';
const names: [keyof Selection, string][] = [
  ['envelopeId', 'Envelope ID'],
  ['targetParticipantId', 'Recipient Participant ID'],
  ['issuerPrivacyDomainId', 'Issuer privacy domain ID'],
  ['creationApprovalRequestId', 'Creation approval ID'],
];
function Scope({ label, value }: { label: string; value: z.infer<typeof scope> }) {
  return (
    <section className="mt-6 border-t border-[var(--ui-border)] pt-4">
      <h2 className="text-base font-semibold">{label}</h2>
      <dl className="mt-3">
        <DetailRow
          label="Administration actions"
          help="Actions in the historical creation proposal."
        >
          {value.administration.actionIntentIds.length}
        </DetailRow>
        <DetailRow
          label="Runtime capabilities"
          help="Capabilities in the historical creation proposal."
        >
          {value.runtime.capabilityIds.length}
        </DetailRow>
        <DetailRow
          label="Independent approval"
          help="Whether the historical scope requires maker and checker."
        >
          {value.makerCheckerRequired ? 'Required' : 'Not required'}
        </DetailRow>
      </dl>
      <details className="mt-3 text-sm">
        <summary className="cursor-pointer text-[var(--ui-link)]">
          View complete historical scope
        </summary>
        <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
          {JSON.stringify(value, null, 2)}
        </pre>
      </details>
    </section>
  );
}
export function PlatformEnvelopeProposalLookup({ participantId }: { participantId: string }) {
  const session = useSession();
  const parsed = platformMakerActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Proposal']} status="Loading workspace…" />;
  if (
    session.isError ||
    !session.data?.authenticated ||
    session.data.contextMode !== 'PLATFORM' ||
    !parsed.success
  )
    return (
      <Box className="state">
        <h2>Platform context required</h2>
        <p>Sign in with an authorized Platform session to read the proposal.</p>
      </Box>
    );
  return (
    <Scoped
      key={`${parsed.data.sessionId}:${parsed.data.contextEpoch}:${participantId}`}
      participantId={participantId}
      actor={parsed.data}
    />
  );
}
function Scoped({
  participantId,
  actor,
}: {
  participantId: string;
  actor: z.infer<typeof platformMakerActor>;
}) {
  const [fields, setFields] = useState<Selection>({
    envelopeId: '',
    targetParticipantId: participantId,
    issuerPrivacyDomainId: '',
    creationApprovalRequestId: '',
  });
  const [selection, setSelection] = useState<Selection>();
  const [message, setMessage] = useState('');
  const key = `openpc:participant-envelope-proposal-lookup:v2:${participantId}`;
  useEffect(() => {
    try {
      const current = localStorage.getItem(key);
      const raw = current ?? localStorage.getItem(legacyKey);
      if (!raw) return;
      const parsed = (current ? selectionSchema : selectionSchema.strip()).safeParse(
        JSON.parse(raw),
      );
      if (parsed.success && parsed.data.targetParticipantId === participantId)
        setFields(parsed.data);
      else
        setMessage(
          'Saved identifiers belong to another target or cannot be read. They remain unchanged.',
        );
    } catch {
      setMessage('Saved identifiers could not be read. They remain unchanged.');
    }
  }, [key, participantId]);
  const query = useQuery({
    queryKey: [
      'participant-envelope-proposal',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      selection,
    ],
    enabled: !!selection,
    retry: false,
    staleTime: 0,
    gcTime: 0,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!selection) throw Error('Selection unavailable');
      const response = await fetch(
        `/api/v1/ui/participant-workbench?${new URLSearchParams(selection)}`,
        { cache: 'no-store', signal },
      );
      const result = resultSchema.parse(response.ok ? await response.json() : undefined);
      if (
        names.some(([name]) => result.selection[name] !== selection[name]) ||
        result.actor.principalId !== actor.principalId ||
        result.actor.participantId !== actor.participantId ||
        result.actor.contextEpoch !== actor.contextEpoch ||
        result.disclosurePrivacyDomainIds.some((v) => v !== selection.issuerPrivacyDomainId)
      )
        throw Error('Proposal context changed');
      const current = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
      const session = z
        .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
        .and(platformMakerActor)
        .parse(current.ok ? await current.json() : undefined);
      if (!samePlatformMakerActor(session, actor)) throw Error('Session changed');
      return result;
    },
  });
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/platform/participants/${participantId}/authority`}>
        Permission envelopes
      </BackLink>
      <h1>Find an envelope proposal</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Use the original creation identifiers to read the proposal from its authorized owners.
        Historical scope does not establish current authority or runtime access.
      </Text>
      <form
        className="mt-6 max-w-[800px]"
        onSubmit={(event) => {
          event.preventDefault();
          const next = selectionSchema.safeParse(fields);
          if (!next.success || next.data.targetParticipantId !== participantId) {
            setMessage('Enter the exact identifiers for this Participant.');
            setSelection(undefined);
            return;
          }
          let storageMessage = '';
          try {
            localStorage.setItem(key, JSON.stringify(next.data));
          } catch {
            storageMessage =
              'Identifiers could not be retained; the owner read can still be attempted.';
          }
          setMessage(storageMessage);
          if (selection && JSON.stringify(selection) === JSON.stringify(next.data))
            void query.refetch();
          else setSelection(next.data);
        }}
      >
        <div className="grid gap-x-4 md:grid-cols-2">
          {names.map(([name, label]) => (
            <FloatingInput
              key={name}
              label={label}
              required
              value={fields[name]}
              disabled={name === 'targetParticipantId'}
              onChange={(event) => {
                setFields((old) => ({ ...old, [name]: event.target.value.trim() }));
                setSelection(undefined);
                setMessage('');
              }}
            />
          ))}
        </div>
        <Flex className="mt-4 justify-end">
          <Button type="submit" className="primary" disabled={query.isFetching}>
            Find proposal
          </Button>
        </Flex>
      </form>
      {message && (
        <Text role="status" className="mt-4 text-sm">
          {message}
        </Text>
      )}
      {selection && query.isLoading && (
        <DetailsSkeleton labels={['Proposal', 'Status', 'Scope']} status="Reading proposal…" />
      )}
      {selection && query.isError && (
        <Box className="state mt-5">
          <h2>Proposal unavailable</h2>
          <p>Check the identifiers and current access, then try again.</p>
          <Button variant="outline" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      )}
      {selection && query.data && (
        <section className="mt-6 border-t border-[var(--ui-border)] pt-5">
          <h2 className="text-base font-semibold">Recorded proposal</h2>
          <dl className="mt-3">
            <DetailRow
              label="Status"
              help="The owner-recorded state, separate from runtime access."
            >
              <StatusBadge label={query.data.state} />
            </DetailRow>
            <DetailRow
              label="Proposal digest"
              help="The Identity owner's recorded proposal digest."
            >
              <CopyValue value={query.data.semanticDigest} label="proposal digest" />
            </DetailRow>
            <DetailRow
              label="Creation operation"
              help="The exact operation recorded by the creation candidate."
            >
              <CopyValue value={query.data.creationOperationId} label="creation operation" />
            </DetailRow>
            <DetailRow
              label="Last operation"
              help="The last committed operation recorded by the owner."
            >
              <CopyValue value={query.data.lastOperationId} label="last operation" />
            </DetailRow>
            <DetailRow
              label="Disclosed privacy domains"
              help="Domains visible in this authorized read."
            >
              {query.data.disclosurePrivacyDomainIds.length ? (
                <span className="flex flex-wrap gap-3">
                  {query.data.disclosurePrivacyDomainIds.map((domain) => (
                    <CopyValue key={domain} value={domain} label="privacy domain" />
                  ))}
                </span>
              ) : (
                'None'
              )}
            </DetailRow>
          </dl>
          <Scope label="Usable scope" value={query.data.usable} />
          <Scope label="Grantable scope" value={query.data.grantable} />
        </section>
      )}
    </Box>
  );
}
