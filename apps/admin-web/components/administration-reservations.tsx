'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import {
  administrationReservationSchema,
  reservationBindingSchema,
} from '../../../services/module-registry/src/administration-resource-reservation-contract';
import { administrationReservationKey } from '../lib/administration-reservation-custody';
import { lifecycleOriginalPresent } from '../lib/release-maker';
import { activationGovernanceOriginalPresent } from '../lib/activation-governance';
import { legacyDeploymentPresent } from '../lib/deployment-custody';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { usePolicyReleaseLease } from '../lib/use-workflow-lease';
import { verifySessionActor } from '../lib/verify-session-actor';
import { BackLink } from './back-link';
import { FloatingChakraSelect } from './chakra-select';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingInput } from './floating-field';
import { DetailRow } from './info';
import { useSession } from './session';

const requestSchema = reservationBindingSchema.extend({
  predecessorOperationId: z.uuidv7().optional(),
  requestKey: z.uuid(),
});
const originalSchema = z
  .object({
    actor: simulationActor,
    request: requestSchema,
    phase: z.enum(['REQUESTING', 'CONFIRMED']),
    reservation: administrationReservationSchema.optional(),
  })
  .refine((v) => (v.phase === 'CONFIRMED' ? !!v.reservation : !v.reservation));
type Original = z.infer<typeof originalSchema>;
const readSchema = z.object({
  actor: simulationActor,
  reservation: administrationReservationSchema,
});
const historyKey = 'openpc:administration-reservation-history:v1';
function matches(v: Original) {
  try {
    const raw = localStorage.getItem(administrationReservationKey);
    return (
      !!raw &&
      JSON.stringify(originalSchema.parse(JSON.parse(raw))) ===
        JSON.stringify(originalSchema.parse(v))
    );
  } catch {
    return false;
  }
}
function reservationMatches(
  value: z.infer<typeof administrationReservationSchema>,
  original: Original,
) {
  const r = original.request,
    a = original.actor;
  return (
    value.participantId === a.participantId &&
    value.privacyDomainId === a.privacyDomainId &&
    value.makerPrincipalId === a.principalId &&
    value.purpose === r.purpose &&
    value.businessActionIntentId === r.businessActionIntentId &&
    value.businessResourceId === r.businessResourceId &&
    value.expectedBusinessRevision === r.expectedBusinessRevision &&
    value.checkerPrincipalId === r.checkerPrincipalId &&
    value.predecessorOperationId === r.predecessorOperationId
  );
}
export function AdministrationReservations() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Reservation']} status="Loading workspace…" />;
  if (!session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT' || !actor.success)
    return (
      <Box className="state">
        <h2>Participant context required</h2>
      </Box>
    );
  return <Scoped key={`${actor.data.sessionId}:${actor.data.contextEpoch}`} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const lease = usePolicyReleaseLease(),
    [original, setOriginal] = useState<Original | null>(),
    [purpose, setPurpose] = useState('APPROVAL_REQUEST'),
    [action, setAction] = useState(''),
    [resource, setResource] = useState(''),
    [revision, setRevision] = useState('0'),
    [checker, setChecker] = useState(''),
    [predecessor, setPredecessor] = useState(''),
    [lookup, setLookup] = useState(''),
    [savedIds, setSavedIds] = useState<string[]>([]),
    [found, setFound] = useState<z.infer<typeof administrationReservationSchema>>(),
    [message, setMessage] = useState(''),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    if (lease.state !== 'held') return;
    try {
      const raw = localStorage.getItem(administrationReservationKey);
      const saved = raw !== null ? originalSchema.parse(JSON.parse(raw)) : null;
      if (saved?.reservation && !reservationMatches(saved.reservation, saved))
        throw Error('Saved reservation binding changed');
      setOriginal(saved);
      const legacyKey = `openpc:administration-names:v1:${actor.participantId}:${actor.privacyDomainId}:${actor.principalId}`;
      const legacyRaw = localStorage.getItem(legacyKey);
      const legacy =
        legacyRaw !== null ? z.array(z.uuidv7()).max(64).parse(JSON.parse(legacyRaw)) : [];
      const historyRaw = localStorage.getItem(historyKey);
      const history =
        historyRaw !== null ? z.array(originalSchema).parse(JSON.parse(historyRaw)) : [];
      const ownIds = history.flatMap((entry) =>
        entry.actor.participantId === actor.participantId &&
        entry.actor.privacyDomainId === actor.privacyDomainId &&
        entry.actor.principalId === actor.principalId &&
        entry.reservation
          ? [entry.reservation.operationId]
          : [],
      );
      setSavedIds([...new Set([...legacy, ...ownIds])]);
    } catch {
      setOriginal(undefined);
      setMessage('Saved reservation could not be read. It remains unchanged.');
    }
  }, [
    lease.state,
    actor.sessionId,
    actor.contextEpoch,
    actor.participantId,
    actor.privacyDomainId,
    actor.principalId,
  ]);
  async function current() {
    if (!lease.isHeld()) throw Error('Workspace changed');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (!lease.isHeld()) throw Error('Workspace changed');
  }
  function save(value: Original, expected?: Original) {
    const v = originalSchema.parse(value);
    if (!lease.isHeld()) throw Error('Lease unavailable');
    if (expected ? !matches(expected) : localStorage.getItem(administrationReservationKey) !== null)
      throw Error('Original changed');
    localStorage.setItem(administrationReservationKey, JSON.stringify(v));
    if (!matches(v)) throw Error('Original unavailable');
    setOriginal(v);
  }
  async function submit() {
    if (busy || original !== null || !lease.isHeld()) return;
    setBusy(true);
    setMessage('');
    let pending: Original | undefined;
    let confirmed = false;
    let dispatched = false;
    try {
      const request = requestSchema.parse({
        purpose,
        businessActionIntentId: action.trim(),
        businessResourceId: resource.trim(),
        expectedBusinessRevision: revision.trim(),
        checkerPrincipalId: checker.trim() || null,
        ...(predecessor.trim() ? { predecessorOperationId: predecessor.trim() } : {}),
        requestKey: crypto.randomUUID(),
      });
      if (
        request.purpose === 'POLICY_ACTIVATION_OCCURRENCE' &&
        (request.businessActionIntentId !== 'ACT-POLICY_ACTIVATE_RELEASE-V1' ||
          !request.checkerPrincipalId)
      )
        throw Error('Activation requires its action and checker');
      await current();
      if (
        lifecycleOriginalPresent(actor) ||
        activationGovernanceOriginalPresent() ||
        legacyDeploymentPresent()
      ) {
        setMessage(
          'Resolve the saved lifecycle or activation request before reserving another name.',
        );
        return;
      }
      pending = { actor, request, phase: 'REQUESTING' };
      save(pending);
      dispatched = true;
      const response = await fetch('/api/v1/ui/administration-names', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: 'RESERVE', ...request }),
      });
      const body = z
        .object({ reservation: administrationReservationSchema })
        .parse(response.ok ? await response.json() : undefined);
      if (!matches(pending) || !lease.isHeld() || !reservationMatches(body.reservation, pending))
        throw Error('Reservation changed');
      const confirmedOriginal: Original = {
        ...pending,
        phase: 'CONFIRMED',
        reservation: body.reservation,
      };
      save(confirmedOriginal, pending);
      confirmed = true;
      await current();
      setMessage('The owner confirmed this reservation. It does not grant authority.');
    } catch {
      setMessage(
        confirmed
          ? 'The owner returned the reservation, but the current session could not be confirmed. The original remains saved.'
          : dispatched
            ? 'The original reservation is unconfirmed. Preserve it and check the owner before any new request.'
            : 'Check the required fields and current session; no reservation was sent.',
      );
    } finally {
      setBusy(false);
    }
  }
  async function read(value = lookup) {
    if (busy) return;
    const parsed = z.uuidv7().safeParse(value.trim());
    if (!parsed.success) {
      setMessage('Enter a valid operation ID.');
      return;
    }
    setBusy(true);
    setFound(undefined);
    try {
      await current();
      const response = await fetch(
        `/api/v1/ui/administration-names?${new URLSearchParams({ operationId: parsed.data })}`,
        { cache: 'no-store' },
      );
      const result = readSchema.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(result.actor, actor) ||
        result.reservation.operationId !== parsed.data ||
        result.reservation.participantId !== actor.participantId ||
        result.reservation.privacyDomainId !== actor.privacyDomainId ||
        result.reservation.makerPrincipalId !== actor.principalId ||
        (original?.reservation?.operationId === parsed.data &&
          !reservationMatches(result.reservation, original))
      )
        throw Error('Owner changed');
      await current();
      setFound(result.reservation);
      setMessage(
        'The owner returned this reservation. A separate read does not identify an unknown request.',
      );
    } catch {
      setMessage('The reservation could not be read in this workspace.');
    } finally {
      setBusy(false);
    }
  }
  async function retain() {
    if (
      !original ||
      original.phase !== 'CONFIRMED' ||
      !sameSimulationActor(original.actor, actor) ||
      busy
    )
      return;
    setBusy(true);
    try {
      await current();
      if (!matches(original)) throw Error('Original changed');
      const raw = localStorage.getItem(historyKey),
        history = raw !== null ? z.array(originalSchema).parse(JSON.parse(raw)) : [];
      const normalized = originalSchema.parse(original);
      const previous = history.find((x) => x.request.requestKey === normalized.request.requestKey);
      if (previous && JSON.stringify(previous) !== JSON.stringify(normalized))
        throw Error('History mismatch');
      if (!previous) history.push(normalized);
      localStorage.setItem(historyKey, JSON.stringify(history));
      if (
        !z
          .array(originalSchema)
          .parse(JSON.parse(localStorage.getItem(historyKey) ?? 'null'))
          .some((x) => JSON.stringify(x) === JSON.stringify(normalized)) ||
        !matches(original) ||
        !lease.isHeld()
      )
        throw Error('History unavailable');
      localStorage.removeItem(administrationReservationKey);
      if (normalized.reservation)
        setSavedIds((old) => [...new Set([...old, normalized.reservation!.operationId])]);
      setOriginal(null);
      setMessage('The confirmed reservation was retained.');
    } catch {
      setMessage('The original could not be retained. It remains saved.');
    } finally {
      setBusy(false);
    }
  }
  const own = original && sameSimulationActor(original.actor, actor),
    item = found ?? (own && original.reservation ? original.reservation : undefined);
  return (
    <Box className="max-w-[1000px]">
      <BackLink href="/lifecycle/releases">Policy lifecycle</BackLink>
      <h1>Reserve an administration name</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Reserve an exact approval or activation name before granting access. A reservation grants no
        authority and expires.
      </Text>
      {lease.state !== 'held' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          Another lifecycle workflow is open, or browser coordination is unavailable.
        </Text>
      )}
      {original && !own && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved reservation belongs to another workspace. Preserve the original.
        </Text>
      )}
      {own && original.phase === 'REQUESTING' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          The original reservation is unconfirmed. Do not submit another request.
        </Text>
      )}
      {own && original.phase === 'CONFIRMED' && !found && (
        <Text className="mt-4 text-sm text-[var(--ui-muted)]">
          This is the retained owner response. Read the current owner record before relying on it.
        </Text>
      )}
      {original === null && (
        <form
          className="mt-6"
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <div className="grid gap-x-4 md:grid-cols-2">
            <div className="my-4">
              <FloatingChakraSelect
                label="Name purpose"
                placeholder="Choose a purpose"
                required
                value={purpose}
                onChange={(value) => {
                  setPurpose(value);
                  if (value === 'POLICY_ACTIVATION_OCCURRENCE')
                    setAction('ACT-POLICY_ACTIVATE_RELEASE-V1');
                }}
                options={[
                  { value: 'APPROVAL_REQUEST', label: 'Approval request' },
                  { value: 'POLICY_ACTIVATION_OCCURRENCE', label: 'Policy activation occurrence' },
                ]}
              />
            </div>
            <FloatingInput
              label="Business action ID"
              required
              value={action}
              onChange={(e) => setAction(e.target.value)}
            />
            <FloatingInput
              label="Business resource ID"
              required
              value={resource}
              onChange={(e) => setResource(e.target.value)}
            />
            <FloatingInput
              label="Expected business revision"
              required
              value={revision}
              onChange={(e) => setRevision(e.target.value)}
            />
            <FloatingInput
              label="Checker principal ID"
              required={purpose === 'POLICY_ACTIVATION_OCCURRENCE'}
              value={checker}
              onChange={(e) => setChecker(e.target.value)}
            />
            <FloatingInput
              label="Expired predecessor operation ID"
              value={predecessor}
              onChange={(e) => setPredecessor(e.target.value)}
            />
          </div>
          <Flex className="mt-4 justify-end">
            <Button className="primary" type="submit" disabled={busy || lease.state !== 'held'}>
              Reserve name
            </Button>
          </Flex>
        </form>
      )}
      {item && (
        <dl
          className="mt-6"
          aria-label={found ? 'Looked-up reservation' : 'Confirmed original reservation'}
        >
          <DetailRow label="Reserved resource" help="The exact name; use requires fresh authority.">
            <CopyValue value={item.reservedResourceId} label="reserved resource ID" />
          </DetailRow>
          <DetailRow label="Operation" help="The owner-recorded reservation operation.">
            <CopyValue value={item.operationId} label="operation ID" />
          </DetailRow>
          <DetailRow label="Valid until" help="The owner-issued expiry.">
            {new Date(item.validUntil).toLocaleString()}
          </DetailRow>
        </dl>
      )}
      {own && original.phase === 'CONFIRMED' && (
        <Flex className="mt-4 justify-end gap-2">
          <Button
            variant="outline"
            disabled={busy || !original.reservation}
            onClick={() => original.reservation && void read(original.reservation.operationId)}
          >
            Check current reservation
          </Button>
          <Button variant="outline" disabled={busy} onClick={() => void retain()}>
            Retain and finish
          </Button>
        </Flex>
      )}
      <details className="mt-8 border-t border-[var(--ui-border)] pt-4 text-sm">
        <summary className="cursor-pointer text-[var(--ui-link)]">
          Find a reservation by operation ID
        </summary>
        <Text className="mt-3 text-[var(--ui-muted)]">
          A separate read does not identify an unconfirmed original without its operation ID.
        </Text>
        <form
          className="mt-3 max-w-[600px]"
          onSubmit={(e) => {
            e.preventDefault();
            void read();
          }}
        >
          <FloatingInput
            label="Operation ID"
            value={lookup}
            onChange={(e) => {
              setLookup(e.target.value);
              setFound(undefined);
            }}
          />
          <Flex className="mt-3 justify-end">
            <Button type="submit" variant="outline" disabled={busy || lease.state !== 'held'}>
              Find reservation
            </Button>
          </Flex>
        </form>
      </details>
      {savedIds.length > 0 && (
        <details className="mt-4 text-sm">
          <summary className="cursor-pointer text-[var(--ui-link)]">
            Saved reservation identifiers ({savedIds.length})
          </summary>
          <Text className="mt-3 text-[var(--ui-muted)]">
            Each selection is rechecked against the current owner and does not confer authority.
          </Text>
          <ul className="mt-3 space-y-2">
            {savedIds.map((id) => (
              <li key={id} className="flex flex-wrap items-center gap-3">
                <CopyValue value={id} label="reservation operation ID" />
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy || lease.state !== 'held'}
                  onClick={() => {
                    setLookup(id);
                    void read(id);
                  }}
                >
                  Read reservation
                </Button>
              </li>
            ))}
          </ul>
        </details>
      )}
      {message && (
        <Text role="status" className="mt-4 text-sm">
          {message}
        </Text>
      )}
    </Box>
  );
}
