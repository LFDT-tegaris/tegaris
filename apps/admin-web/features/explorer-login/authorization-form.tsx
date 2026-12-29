'use client';

import { Box, Button, chakra, Flex, Heading, Input, Text } from '@chakra-ui/react';
import { useState, type FormEvent } from 'react';
import type { z } from 'zod';
import { ExplorerWalletSetupPanel } from './wallet-setup-panel';
import {
  ExplorerLoginStep,
  explorerAuthorizePath,
  explorerFormActions,
  explorerFormNavigation,
  type resumePage,
} from './contract';

export function ExplorerAuthorizationForm({ flow }: { flow: z.infer<typeof resumePage> }) {
  const { view } = flow;
  const ready = view.step === ExplorerLoginStep.Confirm;
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string>();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    const submitter = (event.nativeEvent as SubmitEvent).submitter;
    const action =
      submitter instanceof HTMLButtonElement && submitter.value === explorerFormActions.Cancel
        ? explorerFormActions.Cancel
        : explorerFormActions.Confirm;
    setSubmitting(true);
    setError(undefined);
    try {
      const result = await fetch(`${explorerAuthorizePath}/${action}`, {
        method: 'POST',
        mode: 'cors',
        credentials: 'same-origin',
        redirect: 'error',
        headers: { Accept: 'application/json' },
        body: new URLSearchParams({ flow_id: flow.flow_id, csrf_token: view.csrf_token }),
      });
      if (result.status === 400 || result.status === 403) {
        setError('This sign-in request could not be verified. Open Explorer again to restart.');
        return;
      }
      if (result.ok) {
        const navigation = explorerFormNavigation.safeParse(await result.json());
        if (navigation.success) {
          window.location.assign(navigation.data.location);
          return;
        }
      }
      setError('Privacy Explorer sign-in is temporarily unavailable.');
    } catch {
      setError('Privacy Explorer sign-in is temporarily unavailable.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Box className="w-full max-w-[480px] rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
      <Heading size="lg">Privacy Explorer</Heading>
      {view.step === ExplorerLoginStep.Wallet ? (
        <Text className="mt-3">
          A verified wallet is required for {view.participant.display_name}.
        </Text>
      ) : (
        <Text className="mt-3">
          {ready
            ? `Continue as a member of ${view.participant.display_name}.`
            : 'Sign in with your Tegaris account to continue.'}
        </Text>
      )}
      {view.step === ExplorerLoginStep.Wallet && (
        <ExplorerWalletSetupPanel
          key={flow.flow_id}
          flow_id={flow.flow_id}
          csrf_token={view.csrf_token}
          expires_at={view.expires_at}
        />
      )}
      <chakra.form
        method="post"
        onSubmit={submit}
        action={`${explorerAuthorizePath}/${explorerFormActions.Confirm}`}
        className="mt-5"
      >
        <Input type="hidden" name="flow_id" value={flow.flow_id} readOnly />
        <Input type="hidden" name="csrf_token" value={view.csrf_token} readOnly />
        <Flex gap="3">
          {view.step !== ExplorerLoginStep.Wallet && (
            <Button type="submit" loading={submitting} disabled={submitting}>
              {ready ? 'Continue to Explorer' : 'Sign in'}
            </Button>
          )}
          <Button
            type="submit"
            variant="outline"
            disabled={submitting}
            value={explorerFormActions.Cancel}
            formAction={`${explorerAuthorizePath}/${explorerFormActions.Cancel}`}
          >
            Cancel
          </Button>
        </Flex>
        {error && (
          <Text role="alert" className="mt-3">
            {error}
          </Text>
        )}
      </chakra.form>
    </Box>
  );
}
