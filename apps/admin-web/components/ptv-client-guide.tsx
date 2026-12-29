'use client';
import { BackLink } from './back-link';
import { Box, Text } from '@chakra-ui/react';
import Link from 'next/link';

import { CopyValue } from './copy-value';
const example = `// client is an authenticated WalletRpcClient using the sender's own wallet.\n// signedRawTransaction was signed and retained privately by the caller.\nconst result = await client.request({\n  jsonrpc: '2.0',\n  id: 'submit',\n  method: 'eth_sendRawTransaction',\n  params: [signedRawTransaction, {\n    privateFor: [{ kind: 'HUMAN', identitySubjectId: viewerSubjectId }],\n  }],\n});`;
const readExample = `// readerClient uses the reader's own current installed lease and wallet proof.\nconst result = await readerClient.request({\n  jsonrpc: '2.0',\n  id: 'read',\n  method: 'eth_getTransactionByHash',\n  params: [transactionHash],\n});`;
function Example({ title, value }: { title: string; value: string }) {
  return (
    <section className="mt-6">
      <div className="mb-2 flex items-center justify-between">
        <h3 className="text-sm font-semibold">{title}</h3>
        <CopyValue value={value} label={title} showValue={false} />
      </div>
      <pre className="overflow-x-auto rounded-md bg-[var(--ui-subtle)] p-4 font-mono text-xs leading-5 text-[var(--ui-text)]">
        <code>{value}</code>
      </pre>
    </section>
  );
}
export function PtvClientGuide() {
  return (
    <Box className="max-w-[900px]">
      <BackLink href="/contracts">Contracts</BackLink>
      <h1>Private transaction client guidance</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Share this guidance with the team operating the external wallet client.
      </Text>
      <section className="mt-8">
        <h2 className="text-base font-semibold">Before using protected RPC</h2>
        <Text className="mt-3 text-sm leading-6 text-[var(--ui-text)]">
          Confirm the selected runtime target, its protected RPC endpoint and trusted CA with the
          operator. The caller needs a scoped assignment and wallet binding. The existing
          WalletRpcClient challenges the caller-owned signer, obtains a lease and signs each request
          proof. Confirm the lease and required policy and Fact data are installed at the target
          before interpreting a read. Current private submission requires a human sender and does
          not support Named Set restrictions.
        </Text>
        <div className="mt-3 flex flex-wrap gap-x-5 gap-y-2 text-sm">
          <Link className="text-[var(--ui-link)]" href="/assignments">
            Permission assignments
          </Link>
          <Link className="text-[var(--ui-link)]" href="/readers">
            Simulation readers
          </Link>
          <Link className="text-[var(--ui-link)]" href="/wallet-bindings/reviews">
            Wallet binding reviews
          </Link>
          <Link className="text-[var(--ui-link)]" href="/targets">
            Runtime targets
          </Link>
        </div>
      </section>
      <Example title="Submit with an additional viewer" value={example} />
      <Text className="mt-3 text-sm leading-6 text-[var(--ui-text)]">
        The optional privateFor list contains Identity subjects, not wallet addresses or principal
        IDs. Omitting it selects no additional viewers. Eligibility policy and current authority
        still apply; a viewer role by itself does not add someone to a transaction audience.
      </Text>
      <Example title="Read a transaction" value={readExample} />
      <Text className="mt-3 text-sm leading-6 text-[var(--ui-text)]">
        A successful submission is not proof of mining, Fact admission or installation. Each reader
        uses their own current authorization and proof. Event subscriptions use separate
        event-policy permissions.
      </Text>
      <section className="mt-6 rounded-md border-l-[3px] border-[var(--ui-emphasis-border)] bg-[var(--ui-subtle)] p-4 text-sm leading-6 text-[var(--ui-muted)]">
        <strong>Keep the original attempt.</strong> A timeout or 503 can leave submission in
        progress. Preserve the original signed bytes, hash, nonce, audience and operation references
        privately, then reconcile that same attempt before considering any retry. Never put keys,
        raw signed transactions or proofs in shared examples or screenshots.
      </section>
    </Box>
  );
}
