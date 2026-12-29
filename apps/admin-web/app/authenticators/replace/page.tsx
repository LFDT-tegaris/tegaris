import { Gate } from '../../../components/gate';
import { CredentialReplacement } from '../../../components/credential-replacement';
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ credential?: string }>;
}) {
  const query = await searchParams;
  return (
    <Gate>
      <CredentialReplacement credentialId={query.credential} />
    </Gate>
  );
}
