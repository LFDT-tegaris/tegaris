import { Gate } from '../../components/gate';
import { Catalogue } from '../../components/catalogue';
import { ContractTabs } from '../../components/contract-inventory';
export default function Contracts() {
  return (
    <>
      <div className="page-head">
        <div>
          <h1>Contracts</h1>
          <p>View contracts, methods and events assigned to your Participant.</p>
        </div>
      </div>
      <Gate>
        <>
          <ContractTabs selected="bindings" />
          <Catalogue kind="contracts" />
        </>
      </Gate>
    </>
  );
}
