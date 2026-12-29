'use client';
import { Box, Flex, IconButton, Text } from '@chakra-ui/react';
import { Check, Copy } from 'lucide-react';
import { useState } from 'react';
import { DetailRow } from './info';
import { EventTargetAccess } from './event-target-access';
import { RoleLink } from './role-link';

function RequestExample({
  title,
  description,
  request,
}: {
  title: string;
  description: string;
  request: Record<string, unknown>;
}) {
  const json = JSON.stringify(request, null, 2);
  const [status, setStatus] = useState<'idle' | 'copied' | 'error'>('idle');
  async function copy() {
    try {
      await navigator.clipboard.writeText(json);
      setStatus('copied');
    } catch {
      setStatus('error');
    }
  }
  return (
    <Box className="overflow-hidden rounded-md border border-[var(--ui-border)]">
      <Flex className="items-start justify-between gap-4 border-b border-[var(--ui-border)] px-4 py-3">
        <Box>
          <h3 className="text-sm font-semibold text-[var(--ui-text)]">{title}</h3>
          <Text className="mt-1 text-xs text-[var(--ui-muted)]">{description}</Text>
        </Box>
        <IconButton
          aria-label={`Copy ${title} request`}
          title={`Copy ${title} request`}
          onClick={() => void copy()}
          className="h-8 w-8 min-w-0 shrink-0 cursor-pointer rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] p-0 text-[var(--ui-muted)]"
        >
          {status === 'copied' ? <Check size={16} /> : <Copy size={16} />}
        </IconButton>
      </Flex>
      <pre
        tabIndex={0}
        aria-label={`${title} request`}
        className="overflow-x-auto bg-[var(--ui-subtle)] p-4 text-xs leading-6 text-[var(--ui-text)]"
      >
        <code>{json}</code>
      </pre>
      <span className="sr-only" aria-live="polite">
        {status === 'copied' ? 'Copied' : status === 'error' ? 'Copy failed' : ''}
      </span>
    </Box>
  );
}
export function EventClientReference({
  kind,
  address,
  topics,
  roleName,
  roleId,
  setId,
  versionId,
}: {
  kind: 'UPSERT' | 'WITHDRAW';
  address: string | null;
  topics: (string | null | undefined)[];
  roleName: string | null;
  roleId: string;
  setId: string;
  versionId: string;
}) {
  const validAddress = address && /^0x[0-9a-fA-F]{40}$/.test(address);
  const validTopics =
    topics.length > 0 &&
    topics.every((topic) => typeof topic === 'string' && /^0x[0-9a-fA-F]{64}$/.test(topic));
  const filter =
    kind === 'UPSERT' && validAddress && validTopics
      ? { address, topics: [topics.length === 1 ? topics[0] : topics] }
      : undefined;
  return (
    <Box className="max-w-[900px]">
      <h2 className="text-base font-semibold">Connect an event reader</h2>
      <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
        Use the reader’s own runtime authority and an external client. These examples do not
        establish access or open a connection.
      </Text>
      <dl className="m-0 max-w-[1000px] mt-4">
        <DetailRow
          label="Runtime role"
          help="The role associated with this saved policy; current assignments and runtime permissions are checked separately."
        >
          <RoleLink roleId={roleId} label={roleName} />
        </DetailRow>
        <DetailRow
          label="Authorization"
          help="The client must use an eligible reader wallet and its dedicated wallet RPC lease."
        >
          <code>Bearer &lt;lease-token&gt;</code>
        </DetailRow>
        <DetailRow
          label="Wallet proof"
          help="Use a fresh wallet proof for the exact request; the administrator browser session does not authenticate RPC."
        >
          <code>x-openpc-wallet-proof: &lt;fresh-proof&gt;</code>
        </DetailRow>
      </dl>
      <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
        Sign the canonical WebSocket upgrade intent for the exact GET authority and path, WebSocket
        key and version 13. Each HTTP backfill request needs its own proof over the original request
        body.
      </Text>
      <EventTargetAccess />
      <Box className="mt-8 border-t border-[var(--ui-border)] pt-6">
        <h2 className="text-base font-semibold">RPC request examples</h2>
        <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
          Examples use this saved version’s contract and event topics. Replace placeholders with
          values permitted for your reader.
        </Text>
        {filter ? (
          <Box className="mt-4 grid gap-4">
            <RequestExample
              title="Subscribe to logs"
              description="Send over the authenticated WebSocket connection."
              request={{
                jsonrpc: '2.0',
                id: 1,
                method: 'eth_subscribe',
                params: ['logs', filter],
              }}
            />
            <RequestExample
              title="Unsubscribe"
              description="Use the subscription ID acknowledged on this same socket."
              request={{
                jsonrpc: '2.0',
                id: 2,
                method: 'eth_unsubscribe',
                params: ['<this-socket-subscription-id>'],
              }}
            />
            <RequestExample
              title="Read permitted historical logs"
              description="Send an authenticated HTTP request with its own fresh proof."
              request={{
                jsonrpc: '2.0',
                id: 3,
                method: 'eth_getLogs',
                params: [
                  {
                    ...filter,
                    fromBlock: '<permitted-block-quantity>',
                    toBlock: '<same-block-quantity>',
                  },
                ],
              }}
            />
            <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
              This filter requests candidates. Current authorization determines which whole logs may
              be released, including indexed predicates and block bounds.
            </Text>
          </Box>
        ) : (
          <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
            {kind === 'WITHDRAW'
              ? 'This version withdraws its event grant. Remaining peer policies determine access.'
              : 'Request examples are unavailable because the saved contract address or event topics are incomplete.'}
          </Text>
        )}
      </Box>
      <Box className="mt-8 border-t border-[var(--ui-border)] pt-6">
        <h2 className="text-base font-semibold">Reconnect and recover</h2>
        <ol className="mt-4 grid list-decimal gap-2 pl-5 text-sm leading-6 text-[var(--ui-muted)]">
          <li>
            Retain the authenticated <code>x-openpc-event-context</code> response header and last
            consumed occurrence. The context is comparison metadata, not a permission or a bearer
            checkpoint.
          </li>
          <li>
            Reauthenticate with fresh authority, subscribe, and receive the subscription
            acknowledgement.
          </li>
          <li>
            Request permitted bounded backfill, validate the checkpoint, and deduplicate overlaps.
          </li>
          <li>If the context changed or a gap cannot be proved, start a fresh initialization.</li>
        </ol>
        <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
          The socket remains bounded by its lease, current Identity authority, policy and provider
          routing. Changes to policy or routing can close affected streams. Automatic lossless
          replay is not promised.
        </Text>
      </Box>
    </Box>
  );
}
