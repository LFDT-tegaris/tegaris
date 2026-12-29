import { Gate } from '../../../components/gate';
import { ContractInventory } from '../../../components/contract-inventory';
export default function Page() {
  return (
    <Gate>
      <ContractInventory category="assets" />
    </Gate>
  );
}
