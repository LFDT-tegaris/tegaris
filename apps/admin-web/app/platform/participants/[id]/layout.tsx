import type { ReactNode } from 'react';
import { PlatformParticipantLayout } from '../../../../components/platform-participant-layout';

export default async function Layout({
  children,
  params,
}: {
  children: ReactNode;
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return <PlatformParticipantLayout id={id}>{children}</PlatformParticipantLayout>;
}
