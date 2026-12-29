'use client';
import { PlatformInvitationCustody } from './platform-invitation-custody';
import { actorKey, useSession } from './session';

export function PlatformParticipantInvitation({ id }: { id: string }) {
  const session = useSession();
  if (!session.data?.authenticated || session.data.contextMode !== 'PLATFORM') return null;
  return <PlatformInvitationCustody participantId={id} actor={actorKey(session.data)} />;
}
