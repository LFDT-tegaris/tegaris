import { Gate } from '../../../components/gate';
import { EvidenceMaker } from '../../../components/evidence-maker';
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{
    kind?: string;
    exportId?: string;
    deletionId?: string;
    evidenceId?: string;
  }>;
}) {
  const query = await searchParams;
  return (
    <Gate>
      <EvidenceMaker
        initialKind={query.kind}
        initialExportId={query.exportId}
        initialDeletionId={query.deletionId}
        initialEvidenceId={query.evidenceId}
      />
    </Gate>
  );
}
