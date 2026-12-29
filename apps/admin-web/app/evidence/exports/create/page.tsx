import { Gate } from '../../../../components/gate';
import { EvidenceExportCreate } from '../../../../components/evidence-export-create';
export default function Page() {
  return (
    <Gate>
      <EvidenceExportCreate />
    </Gate>
  );
}
