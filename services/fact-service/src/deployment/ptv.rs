//! Installed profile selection and actual target-key pins. RPC callers cannot
//! choose the source profile, publication authority or signature verification key.
use super::*;
use crate::ptv::{PtvAdmissionError, PtvAdmissionResult, PtvFactBridge};
use openpc_multi_rpc::journal::PtvCandidatePin;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PtvDeploymentInput {
    fact_profile_id: Uuid,
    agent_public_key_file: PathBuf,
}
impl DeployedFactBridge {
    pub(crate) fn ptv_configured(&self) -> bool {
        self.input.ptv.is_some()
    }
    fn ptv_material(&self) -> Result<(String, PtvCandidatePin), PtvAdmissionError> {
        let selected = self
            .input
            .ptv
            .as_ref()
            .ok_or(PtvAdmissionError::Candidate)?;
        if selected.fact_profile_id.get_version_num() != 7 {
            return Err(PtvAdmissionError::Candidate);
        }
        let key =
            read(&selected.agent_public_key_file, 32).map_err(|_| PtvAdmissionError::Candidate)?;
        if key.len() != 32 {
            return Err(PtvAdmissionError::Candidate);
        }
        Ok((
            selected.fact_profile_id.to_string(),
            PtvCandidatePin {
                participant_id: self.input.participant_id.to_string(),
                privacy_domain_id: self.input.privacy_domain_id.to_string(),
                runtime_target_id: self.input.runtime_target_id.to_string(),
                agent_public_key: key,
            },
        ))
    }
    fn ptv_context(&self) -> RuntimeIdentityContext {
        RuntimeIdentityContext {
            participant_id: self.input.participant_id.to_string(),
            privacy_domain_id: self.input.privacy_domain_id.to_string(),
            target_runtime_id: self.input.runtime_target_id.to_string(),
        }
    }
    fn ptv_owner<'a>(
        &'a self,
        facts: &'a FactStore,
        signer: &'a PurposeBoundFactSigner,
        authenticator: &'a FactWorkloadAuthenticator,
    ) -> Result<PtvFactBridge<'a>, PtvAdmissionError> {
        Ok(PtvFactBridge {
            sources: &self.sources,
            authenticator,
            identity_trust: &self.identity_trust,
            facts,
            signer,
            providers: &self.providers,
            provider_directory: &self.input.provider_directory,
            artifact_directory: self
                .input
                .artifact_directory
                .as_deref()
                .ok_or(PtvAdmissionError::Candidate)?,
        })
    }
    pub(crate) async fn admit_ptv_candidate(
        &self,
        facts: &FactStore,
        signer: &PurposeBoundFactSigner,
        cose: &[u8],
    ) -> Result<PtvAdmissionResult, PtvAdmissionError> {
        let (profile, pin) = self.ptv_material()?;
        let authenticator = self
            .input
            .authenticator()
            .map_err(|_| PtvAdmissionError::Candidate)?;
        self.ptv_owner(facts, signer, &authenticator)?
            .consume(self.ptv_context(), &profile, &pin, cose)
            .await
    }
    pub(crate) async fn maintain_ptv(
        &self,
        facts: &FactStore,
        signer: &PurposeBoundFactSigner,
    ) -> Result<(), PtvAdmissionError> {
        if !self.ptv_configured() {
            return Ok(());
        }
        let (profile, pin) = self.ptv_material()?;
        let authenticator = self
            .input
            .authenticator()
            .map_err(|_| PtvAdmissionError::Candidate)?;
        self.ptv_owner(facts, signer, &authenticator)?
            .maintain(self.ptv_context(), &profile, &pin)
            .await
    }
}
