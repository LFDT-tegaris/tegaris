import { Gate } from '../../../../components/gate';
import { EvidenceExportDetail } from '../../../../components/evidence-export-detail';
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <Gate>
      <EvidenceExportDetail id={id} />
    </Gate>
  );
}
