//! Target-local disposition custody. The host installs the authenticated Control
//! transport once; request callers cannot submit a readiness flag or a lease.
use crate::{RuntimeAgent, activation::CanonicalJournal};
use pc_runtime_types::{
    Digest, PurposeSigner, RuntimeError, RuntimeResult,
    target_disposition::{
        TARGET_DISPOSITION_ACK_PURPOSE, TargetDispositionAcknowledgement, TargetDispositionAction,
        TargetDispositionCause, TargetDispositionDependency, TargetDispositionIdentity,
        TargetDispositionInstalledState, TargetDispositionOrder, TargetDispositionSource,
        TargetDispositionVerifier, VerifiedTargetDispositionDelivery,
        encode_target_disposition_acknowledgement,
    },
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const CURRENT_WINDOW: Duration = Duration::from_secs(5);
mod admission;
use admission::Admission;
pub(crate) use admission::AdmissionGuard;
mod diagnostics;
mod predecessor;
use diagnostics::{CurrentFailure, CurrentRenewal, RenewalStage};
pub use predecessor::{DISPOSITION_READ_MAX_BYTES, HistoricalDataPredecessor};
#[derive(Clone, Debug)]
pub enum AuthorityError {
    Unavailable,
    Rejected(RuntimeError),
}
impl AuthorityError {
    fn runtime_error(self) -> RuntimeError {
        match self {
            Self::Unavailable => RuntimeError::RuntimeUnavailable,
            Self::Rejected(error) => error,
        }
    }
}
pub type AuthorityFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, AuthorityError>> + Send + 'a>>;
#[derive(Clone, Debug)]
pub enum DispositionReconciliation {
    Verified(TargetDispositionAction),
    ObservationUnavailable,
}

/// Exact internal ReadCurrent projection. It has no public operation that marks
/// a target ready: only the installed transport is consumed by reconciliation.
pub struct CurrentTargetDisposition {
    pub challenge: Vec<u8>,
    pub established: bool,
    pub revision: u64,
    pub admission_digest: String,
    pub signed_delivery: Vec<u8>,
    pub signed_acknowledgement: Vec<u8>,
    pub historical_predecessor: Option<HistoricalDataPredecessor>,
}

/// Expired original confirmation custody. Deliberately not a current-read type.
pub struct HistoricalTargetConfirmation {
    pub challenge: Vec<u8>,
    pub revision: u64,
    pub admission_digest: String,
    pub signed_delivery: Vec<u8>,
    pub signed_acknowledgement: Vec<u8>,
    pub historical_predecessor: Option<HistoricalDataPredecessor>,
}

/// Shared journal input contains no currentness or lifetime authority. Only the
/// successful two-read current path may establish process-local admission.
struct DispositionCustody<'a> {
    revision: u64,
    admission_digest: &'a str,
    signed_delivery: &'a [u8],
    signed_acknowledgement: &'a [u8],
    historical_predecessor: Option<&'a HistoricalDataPredecessor>,
}
impl CurrentTargetDisposition {
    fn custody(&self) -> RuntimeResult<DispositionCustody<'_>> {
        if !self.established {
            return Err(RuntimeError::RuntimeUnavailable);
        }
        Ok(DispositionCustody {
            revision: self.revision,
            admission_digest: &self.admission_digest,
            signed_delivery: &self.signed_delivery,
            signed_acknowledgement: &self.signed_acknowledgement,
            historical_predecessor: self.historical_predecessor.as_ref(),
        })
    }
}
impl HistoricalTargetConfirmation {
    fn custody(&self) -> DispositionCustody<'_> {
        DispositionCustody {
            revision: self.revision,
            admission_digest: &self.admission_digest,
            signed_delivery: &self.signed_delivery,
            signed_acknowledgement: &self.signed_acknowledgement,
            historical_predecessor: self.historical_predecessor.as_ref(),
        }
    }
}

/// Trusted host composition, like ArtifactAdmission. Production installs the
/// concrete certificate-verifying Control client, never a request-owned callback.
/// Both operations must authenticate the server and actual target workload.
pub trait TargetDispositionAuthority: Send + Sync {
    fn read_current(&self, challenge: [u8; 32]) -> AuthorityFuture<'_, CurrentTargetDisposition>;
    fn read_original_confirmation(
        &self,
        _challenge: [u8; 32],
    ) -> AuthorityFuture<'_, HistoricalTargetConfirmation> {
        Box::pin(async { Err(AuthorityError::Unavailable) })
    }
    fn acknowledge<'a>(
        &'a self,
        digest: &'a Digest,
        acknowledgement: &'a [u8],
    ) -> AuthorityFuture<'a, ()>;
}

pub(crate) struct DispositionOwner {
    target: TargetDispositionIdentity,
    source: TargetDispositionSource,
    verifier: TargetDispositionVerifier,
    historical_verifier: Option<TargetDispositionVerifier>,
    historical_target: Option<TargetDispositionIdentity>,
    signer: PurposeSigner,
    authority: Arc<dyn TargetDispositionAuthority>,
    reconcile: tokio::sync::Mutex<()>,
    admission: Arc<Mutex<Admission>>,
    last_diagnostic_failure: Mutex<Option<(CurrentFailure, Instant)>>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JournalDisposition {
    sequence: u64,
    observed: Option<ObservedHead>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prior_observed: Option<ObservedHead>,
    installed: Option<InstalledDisposition>,
}
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ObservedHead {
    revision: u64,
    admission_digest: Digest,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InstalledDisposition {
    source: TargetDispositionSource,
    signed_delivery: Vec<u8>,
    signed_acknowledgement: Vec<u8>,
}

/// Retained signed bytes from the existing exclusive journal. This is history,
/// not a current-read result or a serving/ACK capability. The installed owner
/// must verify both signatures, sequence, source and current desired head.
pub struct RetainedDispositionCustody {
    source: TargetDispositionSource,
    signed_delivery: Vec<u8>,
    signed_acknowledgement: Vec<u8>,
    journal_sequence: u64,
    observed_revision: u64,
    observed_admission_digest: Digest,
}
impl RetainedDispositionCustody {
    pub fn source(&self) -> &TargetDispositionSource {
        &self.source
    }
    pub fn signed_delivery(&self) -> &[u8] {
        &self.signed_delivery
    }
    pub fn signed_acknowledgement(&self) -> &[u8] {
        &self.signed_acknowledgement
    }
    pub fn journal_sequence(&self) -> u64 {
        self.journal_sequence
    }
    pub fn observed_revision(&self) -> u64 {
        self.observed_revision
    }
    pub fn observed_admission_digest(&self) -> &Digest {
        &self.observed_admission_digest
    }
}
impl JournalDisposition {
    pub(crate) fn retained_custody(&self) -> RuntimeResult<Option<RetainedDispositionCustody>> {
        let Some(installed) = &self.installed else {
            if self.sequence != 0 {
                return Err(RuntimeError::GenerationMismatch);
            }
            return Ok(None);
        };
        let observed = self
            .observed
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        if self.sequence == 0 {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(Some(RetainedDispositionCustody {
            source: installed.source.clone(),
            signed_delivery: installed.signed_delivery.clone(),
            signed_acknowledgement: installed.signed_acknowledgement.clone(),
            journal_sequence: self.sequence,
            observed_revision: observed.revision,
            observed_admission_digest: observed.admission_digest.clone(),
        }))
    }
}

impl DispositionOwner {
    fn validate_credential_adoption(
        &self,
        previous: Option<&VerifiedTargetDispositionDelivery>,
        delivery: &VerifiedTargetDispositionDelivery,
    ) -> RuntimeResult<()> {
        let unstarted_activation_withdrawal = delivery.claims().action
            == TargetDispositionAction::Withdraw
            && matches!(
                delivery.claims().cause,
                TargetDispositionCause::Activation {
                    execution_attempt_id: None,
                    ..
                }
            );
        // A predecessor pin is not installed custody. This narrow rotation
        // bridge must never turn a missing journal into an initial withdrawal.
        if self.historical_target.is_some()
            && previous.is_none()
            && (unstarted_activation_withdrawal
                || delivery.claims().is_workload_credential_withdrawal())
        {
            return Err(RuntimeError::TargetIdentity);
        }
        if let Some(previous) = previous
            && previous.claims().target != self.target
        {
            let platform_withdrawal = matches!(
                delivery.claims().cause,
                TargetDispositionCause::Dependency {
                    owner: TargetDispositionDependency::Platform,
                    ..
                }
            );
            if self.historical_target.as_ref() != Some(&previous.claims().target)
                || delivery.claims().action != TargetDispositionAction::Withdraw
                || !(platform_withdrawal
                    || unstarted_activation_withdrawal
                    || delivery.claims().is_workload_credential_withdrawal())
                || delivery.claims().source != previous.claims().source
                || delivery.compare_previous(Some(previous))? != TargetDispositionOrder::Successor
            {
                return Err(RuntimeError::TargetIdentity);
            }
        }
        Ok(())
    }

    fn installed(
        &self,
        state: &JournalDisposition,
    ) -> RuntimeResult<Option<VerifiedTargetDispositionDelivery>> {
        let Some(installed) = &state.installed else {
            if state.sequence != 0 {
                return Err(RuntimeError::GenerationMismatch);
            }
            return Ok(None);
        };
        // Only this private retained-journal reader may use the authenticated
        // predecessor. Network deliveries always use the strict current verifier.
        let (delivery, verifier) = match self
            .verifier
            .verify_delivery(&installed.signed_delivery, &installed.source)
        {
            Ok(delivery) => (delivery, &self.verifier),
            Err(_) => {
                if installed.source != self.source {
                    return Err(RuntimeError::TargetIdentity);
                }
                let verifier = self
                    .historical_verifier
                    .as_ref()
                    .ok_or(RuntimeError::TargetIdentity)?;
                (
                    verifier.verify_delivery(&installed.signed_delivery, &installed.source)?,
                    verifier,
                )
            }
        };
        let ack = verifier.verify_acknowledgement(&installed.signed_acknowledgement, &delivery)?;
        let observed = state
            .observed
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        if ack.claims().journal_sequence != state.sequence
            || observed.revision < delivery.claims().revision
            || (observed.revision == delivery.claims().revision
                && observed.admission_digest != delivery.claims().committed_admission_digest)
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(Some(delivery))
    }
}

impl RuntimeAgent {
    /// Host composition only; presence grants neither freshness nor serving.
    pub fn has_target_disposition_owner(&self) -> bool {
        self.disposition_owner.get().is_some()
    }
    /// Install actual host trust and authenticated transport before listeners.
    /// The original source is resolved by the signed bootstrap owner; it is not
    /// copied from ReadCurrent. This never restores serving by itself.
    pub fn install_target_disposition_owner(
        &self,
        target: TargetDispositionIdentity,
        source: TargetDispositionSource,
        control_public_key: &[u8],
        acknowledgement_secret: [u8; 32],
        authority: Arc<dyn TargetDispositionAuthority>,
    ) -> RuntimeResult<()> {
        self.install_target_disposition_owner_with_credential_predecessor(
            target,
            source,
            control_public_key,
            acknowledgement_secret,
            authority,
            None,
        )
    }

    /// Trusted Fleet-signed host composition only. The predecessor supplies
    /// historical verification, never a current serving or network-ACK owner.
    #[allow(clippy::too_many_arguments)] // Existing host-key contract plus one authenticated predecessor.
    pub fn install_target_disposition_owner_with_credential_predecessor(
        &self,
        target: TargetDispositionIdentity,
        source: TargetDispositionSource,
        control_public_key: &[u8],
        acknowledgement_secret: [u8; 32],
        authority: Arc<dyn TargetDispositionAuthority>,
        credential_predecessor: Option<TargetDispositionIdentity>,
    ) -> RuntimeResult<()> {
        if target.target_id != self.target_id {
            return Err(RuntimeError::TargetIdentity);
        }
        if let Some(previous) = &credential_predecessor {
            previous.validate()?;
            if previous.participant_id != target.participant_id
                || previous.privacy_domain_id != target.privacy_domain_id
                || previous.target_id != target.target_id
                || previous.principal_id != target.principal_id
                || previous.principal_epoch != target.principal_epoch
                || previous.credential_id == target.credential_id
                || previous.certificate_digest == target.certificate_digest
                || previous.credential_epoch.checked_add(1) != Some(target.credential_epoch)
            {
                return Err(RuntimeError::TargetIdentity);
            }
        }
        source.validate()?;
        let signer = PurposeSigner::from_secret_bytes(
            TARGET_DISPOSITION_ACK_PURPOSE,
            acknowledgement_secret,
        )?;
        let owner = DispositionOwner {
            verifier: TargetDispositionVerifier::from_host_keys(
                target.clone(),
                control_public_key,
                &signer.verifier().sec1_bytes(),
            )?,
            historical_verifier: credential_predecessor
                .as_ref()
                .map(|previous| {
                    TargetDispositionVerifier::from_host_keys(
                        previous.clone(),
                        control_public_key,
                        &signer.verifier().sec1_bytes(),
                    )
                })
                .transpose()?,
            historical_target: credential_predecessor,
            target,
            source,
            signer,
            authority,
            reconcile: tokio::sync::Mutex::new(()),
            admission: Arc::new(Mutex::new(Admission::default())),
            last_diagnostic_failure: Mutex::new(None),
        };
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        if self.disposition_owner.get().is_some() {
            return Err(RuntimeError::InvalidTransition);
        }
        let mut journal = guard.state()?.clone();
        let state = journal
            .canonical
            .as_mut()
            .ok_or(RuntimeError::GenerationMismatch)?;
        self.match_disposition_source(state, &owner.source)?;
        if let Some(disposition) = &state.target_disposition {
            let installed = owner.installed(disposition)?;
            if installed
                .as_ref()
                .is_some_and(|delivery| delivery.claims().target != owner.target)
            {
                // Authenticate the predecessor with the pinned original keys
                // first, then preserve its journal before any new observation.
                guard.retain_committed_snapshot()?;
            }
        } else {
            state.target_disposition = Some(JournalDisposition::default());
            guard.commit(journal)?;
        }
        self.disposition_owner
            .set(owner)
            .map_err(|_| RuntimeError::InvalidTransition)
    }

    fn match_disposition_source(
        &self,
        state: &CanonicalJournal,
        source: &TargetDispositionSource,
    ) -> RuntimeResult<()> {
        let owner = self.wire()?;
        let (capsule, token) = crate::data_refresh::disposition_base(owner, state)?;
        if capsule.capsule_id != source.runtime_configuration_generation_id
            || capsule.digest()? != source.capsule_digest
            || capsule.previous_capsule_digest != source.predecessor_capsule_digest
            || token.desired_generation_digest != source.capsule_digest
            || token.xds_version_digest != source.xds_version_digest
            || token.expected_previous_generation_digest != source.predecessor_capsule_digest
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(())
    }

    /// Invoked under the same journal guard as activation and request admission.
    /// A persisted disposition cannot be bypassed by reopening without its owner.
    pub(crate) fn require_disposition_current(
        &self,
        state: &CanonicalJournal,
    ) -> RuntimeResult<Option<AdmissionGuard>> {
        let Some(disposition) = &state.target_disposition else {
            // Component/first-activation custody has no current serving grant.
            // Deployed listeners always install the owner before they start.
            return match self.disposition_owner.get() {
                None => Ok(None),
                Some(owner) => Err(owner.current_failure(
                    CurrentFailure::MissingDisposition,
                    RuntimeError::RuntimeUnavailable,
                    None,
                )),
            };
        };
        let owner = self
            .disposition_owner
            .get()
            .ok_or(RuntimeError::RuntimeUnavailable)?;
        let revision = disposition.observed.as_ref().map(|head| head.revision);
        let admission = AdmissionGuard::acquire(&owner.admission).map_err(|error| {
            owner.current_failure(CurrentFailure::MissingGrant, error, revision)
        })?;
        let installed = owner
            .installed(disposition)
            .map_err(|error| {
                owner.current_failure(CurrentFailure::InvalidInstalledCustody, error, revision)
            })?
            .ok_or_else(|| {
                owner.current_failure(
                    CurrentFailure::MissingInstalledCustody,
                    RuntimeError::RuntimeUnavailable,
                    revision,
                )
            })?;
        if !matches!(
            installed.claims().action,
            TargetDispositionAction::Restore | TargetDispositionAction::ConfirmActivation
        ) || installed.claims().target != owner.target
            || installed.claims().source != owner.source
            || disposition.observed.as_ref().map(|head| head.revision)
                != Some(installed.claims().revision)
        {
            return Err(owner.current_failure(
                CurrentFailure::InstalledBindingMismatch,
                RuntimeError::RuntimeUnavailable,
                revision,
            ));
        }
        self.match_disposition_source(state, &owner.source)
            .map_err(|error| {
                owner.current_failure(CurrentFailure::SourceMismatch, error, revision)
            })?;
        Ok(Some(admission))
    }

    pub fn require_current_target_disposition(&self) -> RuntimeResult<()> {
        if self.disposition_owner.get().is_none() {
            return Err(RuntimeError::RuntimeUnavailable);
        }
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        self.require_disposition_current(
            guard
                .state()?
                .canonical
                .as_ref()
                .ok_or(RuntimeError::GenerationMismatch)?,
        )
        .map(|_| ())
    }

    /// Exact signed renewal withdrawal permits only the local data installer to
    /// stay available. It never establishes request admission.
    pub fn require_credential_refresh_withdrawal(&self) -> RuntimeResult<()> {
        let owner = self
            .disposition_owner
            .get()
            .ok_or(RuntimeError::RuntimeUnavailable)?;
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let state = guard
            .state()?
            .canonical
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        let disposition = state
            .target_disposition
            .as_ref()
            .ok_or(RuntimeError::RuntimeUnavailable)?;
        let installed = owner
            .installed(disposition)?
            .ok_or(RuntimeError::RuntimeUnavailable)?;
        // A newer unsigned head does not erase acknowledged denial custody.
        // Control still fences the exact latest head before any data effect.
        let claims = installed.claims();
        if !claims.is_workload_credential_withdrawal()
            || claims.target != owner.target
            || claims.source != owner.source
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        self.match_disposition_source(state, &owner.source)
    }

    /// Local transport/bootstrap failure can only remove admission, never grant
    /// it or acknowledge a disposition. Serialize with already admitted work.
    pub fn fence_target_disposition(&self) -> RuntimeResult<()> {
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        guard.state()?;
        self.invalidate_disposition_current()
    }

    /// Activation may consume its own one-use authority, but never carries a
    /// serving reconciliation across a generation switch. Called with journal held.
    pub(crate) fn invalidate_disposition_current(&self) -> RuntimeResult<()> {
        if let Some(owner) = self.disposition_owner.get() {
            owner
                .admission
                .lock()
                .map_err(|_| RuntimeError::RuntimeUnavailable)?
                .fence()?;
        }
        Ok(())
    }

    /// Reconcile authenticated owner custody without turning observation latency
    /// into local authority. A post-ACK fresh read must confirm the exact bytes
    /// before admission is established. Unavailability preserves only existing
    /// admission; explicit fences invalidate its epoch, including during I/O.
    pub async fn reconcile_target_disposition(&self) -> RuntimeResult<DispositionReconciliation> {
        let owner = self
            .disposition_owner
            .get()
            .ok_or(RuntimeError::RuntimeUnavailable)?;
        let _reconcile = owner.reconcile.lock().await;
        let mut renewal = CurrentRenewal::new(owner);
        let started = renewal.started;
        {
            let guard = self
                .journal
                .lock()
                .map_err(|_| RuntimeError::RuntimeUnavailable)?;
            guard.state()?;
        }
        renewal.advance(RenewalStage::ReadCurrent);
        let Some(response) = renewal.observe(read_current(owner).await)? else {
            if owner.historical_target.is_none()
                && self.require_expired_confirmation_custody(owner).is_ok()
            {
                // Historical settlement may acknowledge an expired original; never grants serving.
                self.acknowledge_expired_confirmation(owner).await?;
            }
            return Ok(DispositionReconciliation::ObservationUnavailable);
        };
        renewal.advance(RenewalStage::Install);
        let (action, digest, acknowledgement) = self
            .install_disposition_custody(owner, &response.custody()?)
            .map_err(|error| renewal.failed(error))?;
        renewal.advance(RenewalStage::Acknowledge);
        let acknowledgement_result = tokio::time::timeout(
            CURRENT_WINDOW,
            owner.authority.acknowledge(&digest, &acknowledgement),
        )
        .await
        .unwrap_or(Err(AuthorityError::Unavailable));
        if renewal.observe(acknowledgement_result)?.is_none() {
            return Ok(DispositionReconciliation::ObservationUnavailable);
        }
        if action == TargetDispositionAction::Withdraw {
            return Ok(DispositionReconciliation::Verified(action));
        }
        renewal.advance(RenewalStage::Confirm);
        let Some(confirmed) = renewal.observe(read_current(owner).await)? else {
            return Ok(DispositionReconciliation::ObservationUnavailable);
        };
        self.observe_disposition_head(owner, &confirmed.custody()?)
            .map_err(|error| renewal.failed(error))?;
        if confirmed.signed_delivery != response.signed_delivery
            || confirmed.signed_acknowledgement != acknowledgement
        {
            return Err(renewal.failed(RuntimeError::GenerationMismatch));
        }
        if started.elapsed() >= CURRENT_WINDOW {
            renewal.observe::<()>(Err(AuthorityError::Unavailable))?;
            return Ok(DispositionReconciliation::ObservationUnavailable);
        }
        renewal.advance(RenewalStage::Commit);
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let state = guard
            .state()?
            .canonical
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        self.match_disposition_source(state, &owner.source)
            .map_err(|error| renewal.failed(error))?;
        owner
            .admission
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?
            .establish(renewal.admission_epoch)?;
        renewal.confirmed = true;
        Ok(DispositionReconciliation::Verified(action))
    }

    fn require_expired_confirmation_custody(&self, owner: &DispositionOwner) -> RuntimeResult<()> {
        let guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let state = guard
            .state()?
            .canonical
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        self.match_disposition_source(state, &owner.source)?;
        let active = state
            .active
            .as_ref()
            .ok_or(RuntimeError::GenerationMismatch)?;
        let wire = self.wire()?;
        let capsule = wire.validate(&active.custody)?;
        let receipt = wire.validate_activation(active)?;
        let now = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| RuntimeError::RuntimeUnavailable)?
                .as_nanos(),
        )
        .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        if now < capsule.hard_expiry_ns
            || receipt.status != 1
            || receipt.observed_at_ns < capsule.not_before_ns
            || receipt.observed_at_ns >= capsule.hard_expiry_ns
            || receipt.agent_sequence != state.sequence
            || !state.receipts.contains(&active.receipt)
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        Ok(())
    }

    async fn acknowledge_expired_confirmation(
        &self,
        owner: &DispositionOwner,
    ) -> RuntimeResult<()> {
        self.require_expired_confirmation_custody(owner)?;
        let mut challenge = [0; 32];
        SystemRandom::new()
            .fill(&mut challenge)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let original = tokio::time::timeout(
            CURRENT_WINDOW,
            owner.authority.read_original_confirmation(challenge),
        )
        .await
        .map_err(|_| RuntimeError::RuntimeUnavailable)?
        .map_err(AuthorityError::runtime_error)?;
        if original.challenge != challenge {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let delivery = owner
            .verifier
            .verify_delivery(&original.signed_delivery, &owner.source)?;
        if delivery.claims().action != TargetDispositionAction::ConfirmActivation {
            return Err(RuntimeError::InvalidAuthorization);
        }
        // Recheck after network I/O. Installation also binds the same active
        // source under the journal lock, so an intervening activation denies.
        self.require_expired_confirmation_custody(owner)?;
        let (_, digest, acknowledgement) =
            self.install_disposition_custody(owner, &original.custody())?;
        tokio::time::timeout(
            CURRENT_WINDOW,
            owner.authority.acknowledge(&digest, &acknowledgement),
        )
        .await
        .map_err(|_| RuntimeError::RuntimeUnavailable)?
        .map_err(AuthorityError::runtime_error)?;
        // Historical acknowledgement never establishes local admission or listeners.
        Ok(())
    }

    fn observe_disposition_head(
        &self,
        owner: &DispositionOwner,
        response: &DispositionCustody<'_>,
    ) -> RuntimeResult<()> {
        if response.revision == 0 || response.revision > i64::MAX as u64 {
            return Err(RuntimeError::RuntimeUnavailable);
        }
        let head = ObservedHead {
            revision: response.revision,
            admission_digest: Digest::parse(response.admission_digest)?,
        };
        if head.admission_digest.as_str() != response.admission_digest {
            return Err(RuntimeError::InvalidDigest);
        }
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let mut journal = guard.state()?.clone();
        let state = journal
            .canonical
            .as_mut()
            .ok_or(RuntimeError::GenerationMismatch)?;
        let disposition = state
            .target_disposition
            .as_mut()
            .ok_or(RuntimeError::RuntimeUnavailable)?;
        let installed = owner.installed(disposition)?;
        if !response.signed_delivery.is_empty() {
            let delivery = owner
                .verifier
                .verify_delivery(response.signed_delivery, &owner.source)?;
            if delivery.claims().revision != head.revision
                || delivery.claims().committed_admission_digest != head.admission_digest
            {
                return Err(RuntimeError::GenerationMismatch);
            }
            owner.validate_credential_adoption(installed.as_ref(), &delivery)?;
            if matches!(delivery.claims().cause, TargetDispositionCause::UnsignedWithdrawalRecovery { .. }
                | TargetDispositionCause::UndeliveredConfirmationRecovery { .. })
                || matches!(&delivery.claims().cause,
                    TargetDispositionCause::Dependency { undelivered_admissions, .. }
                    if delivery.claims().is_workload_credential_withdrawal() && !undelivered_admissions.is_empty())
            {
                let installed=installed.as_ref().ok_or(RuntimeError::GenerationMismatch)?;
                if delivery.compare_previous(Some(installed))? != TargetDispositionOrder::ExactReplay {
                    let observed=disposition.observed.as_ref().ok_or(RuntimeError::GenerationMismatch)?;
                    let floor=if observed.revision == delivery.claims().revision {
                        disposition.prior_observed.as_ref().ok_or(RuntimeError::GenerationMismatch)?
                    } else { observed };
                    delivery.check_recovery_floor(installed,floor.revision,&floor.admission_digest)?;
                }
            }
        }
        if let Some(previous) = &disposition.observed {
            if head.revision < previous.revision
                || (head.revision == previous.revision && head != *previous)
            {
                return Err(RuntimeError::GenerationMismatch);
            }
            if head == *previous {
                return Ok(());
            }
        }
        disposition.prior_observed = disposition.observed.clone();
        disposition.observed = Some(head);
        guard.commit(journal)
    }

    fn install_disposition_custody(
        &self,
        owner: &DispositionOwner,
        response: &DispositionCustody<'_>,
    ) -> RuntimeResult<(TargetDispositionAction, Digest, Vec<u8>)> {
        let trace = |phase: &str, status: &str| {
            if response.signed_acknowledgement.is_empty() {
                eprintln!(
                    "{}",
                    serde_json::json!({
                    "event":"target_disposition_installation_step", "targetId":self.target_id,
                    "revision":response.revision,"phase":phase,"status":status})
                );
            }
        };
        trace("delivery_verification", "START");
        self.observe_disposition_head(owner, response)?;
        let delivery = owner
            .verifier
            .verify_delivery(response.signed_delivery, &owner.source)?;
        if delivery.claims().revision != response.revision
            || delivery.claims().committed_admission_digest.as_str() != response.admission_digest
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        trace("delivery_verification", "COMPLETE");
        trace("source_binding", "START");
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let mut journal = guard.state()?.clone();
        let state = journal
            .canonical
            .as_mut()
            .ok_or(RuntimeError::GenerationMismatch)?;
        self.match_disposition_source(state, &owner.source)?;
        let disposition = state
            .target_disposition
            .as_mut()
            .ok_or(RuntimeError::RuntimeUnavailable)?;
        let previous = owner.installed(disposition)?;
        owner.validate_credential_adoption(previous.as_ref(), &delivery)?;
        trace("source_binding", "COMPLETE");
        trace("predecessor_selection", "START");
        let refreshed_predecessor = if delivery.claims().action
            == TargetDispositionAction::ConfirmActivation
            && previous.as_ref().is_some_and(|previous| {
                previous.claims().action == TargetDispositionAction::Withdraw
                    && delivery.claims().source.predecessor_capsule_digest.as_ref()
                        != Some(&previous.claims().source.capsule_digest)
            }) {
            let wire = self.wire()?;
            let source = &previous
                .as_ref()
                .ok_or(RuntimeError::GenerationMismatch)?
                .claims()
                .source;
            // A valid immediate previous slot may already be another data descendant.
            // Never use a cryptographic failure as permission to bypass local custody.
            let local = state
                .previous
                .as_ref()
                .map(|p| {
                    wire.validate_activation(p)?;
                    let actual = wire.validate(&p.custody)?;
                    Ok::<_, RuntimeError>((actual, p.custody.policy_lineage.as_ref()))
                })
                .transpose()?;
            let expected = delivery
                .claims()
                .source
                .predecessor_capsule_digest
                .as_ref()
                .ok_or(RuntimeError::GenerationMismatch)?;
            let (actual, base, token) = if let Some((actual, lineage)) = local
                .as_ref()
                .filter(|(actual, _)| actual.digest().is_ok_and(|digest| &digest == expected))
            {
                let lineage = lineage.ok_or(RuntimeError::GenerationMismatch)?;
                let (base, token) = lineage.verify_historical_base(&wire.verifier, actual)?;
                (actual.clone(), base, token)
            } else {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"target_confirmation_predecessor",
                    "targetId":self.target_id,"revision":response.revision,"phase":"historical_verification","status":"START"})
                );
                let proof = response
                    .historical_predecessor
                    .ok_or(RuntimeError::GenerationMismatch)?;
                let verified = proof.verify(
                    &wire.verifier,
                    &wire.signer.verifier(),
                    &wire.trust.agent_signer_id,
                    &wire.trust.target_id,
                    expected,
                )?;
                let actual = verified.capsule().clone();
                let (base, token) = verified
                    .lineage()
                    .verify_historical_base(&wire.verifier, &actual)?;
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"target_confirmation_predecessor",
                    "targetId":self.target_id,"revision":response.revision,"phase":"historical_verification","status":"COMPLETE"})
                );
                (actual, base, token)
            };
            if base.capsule_id != source.runtime_configuration_generation_id
                || base.previous_capsule_digest != source.predecessor_capsule_digest
                || token.xds_version_digest != source.xds_version_digest
            {
                return Err(RuntimeError::GenerationMismatch);
            }
            Some((actual.digest()?, base.digest()?))
        } else {
            None
        };
        trace("predecessor_selection", "COMPLETE");
        trace("transition_comparison", "START");
        let order = delivery.compare_previous_with_refresh(
            previous.as_ref(),
            refreshed_predecessor
                .as_ref()
                .map(|(actual, base)| (actual, base)),
        )?;
        trace("transition_comparison", "COMPLETE");
        // Enforce an authenticated withdrawal under the journal guard before
        // any ACK I/O. Existing release guards must fail even if Control cannot
        // receive its acknowledgement yet.
        if delivery.claims().action == TargetDispositionAction::Withdraw {
            self.invalidate_disposition_current()?;
        }
        if order == TargetDispositionOrder::ExactReplay {
            let original = disposition
                .installed
                .as_ref()
                .ok_or(RuntimeError::GenerationMismatch)?;
            if !response.signed_acknowledgement.is_empty()
                && response.signed_acknowledgement != original.signed_acknowledgement
            {
                return Err(RuntimeError::Replay);
            }
            return Ok((
                delivery.claims().action,
                delivery.signed_digest().clone(),
                original.signed_acknowledgement.clone(),
            ));
        }
        // An ACK retained by Control but absent from this journal indicates a
        // restored/rolled-back local snapshot, not permission to mint a new ACK.
        if !response.signed_acknowledgement.is_empty() {
            return Err(RuntimeError::Replay);
        }
        let sequence = disposition
            .sequence
            .checked_add(1)
            .ok_or(RuntimeError::ReplayCapacity)?;
        let acknowledgement = encode_target_disposition_acknowledgement(&owner.signer.sign(
            TargetDispositionAcknowledgement {
                version: 1,
                target: owner.target.clone(),
                delivery_digest: delivery.signed_digest().clone(),
                disposition_revision: delivery.claims().revision,
                journal_sequence: sequence,
                installed_state: match delivery.claims().action {
                    TargetDispositionAction::Withdraw => {
                        TargetDispositionInstalledState::NewUseDenied
                    }
                    TargetDispositionAction::Restore => {
                        TargetDispositionInstalledState::SuspensionCleared
                    }
                    TargetDispositionAction::ConfirmActivation => {
                        TargetDispositionInstalledState::ActivationConfirmed
                    }
                },
            },
        )?)?;
        owner
            .verifier
            .verify_acknowledgement(&acknowledgement, &delivery)?;
        disposition.sequence = sequence;
        disposition.prior_observed = None;
        disposition.installed = Some(InstalledDisposition {
            source: owner.source.clone(),
            signed_delivery: response.signed_delivery.to_vec(),
            signed_acknowledgement: acknowledgement.clone(),
        });
        trace("journal_commit", "START");
        guard.commit(journal)?;
        trace("journal_commit", "COMPLETE");
        Ok((
            delivery.claims().action,
            delivery.signed_digest().clone(),
            acknowledgement,
        ))
    }
}

async fn read_current(
    owner: &DispositionOwner,
) -> Result<CurrentTargetDisposition, AuthorityError> {
    let mut challenge = [0; 32];
    SystemRandom::new()
        .fill(&mut challenge)
        .map_err(|_| AuthorityError::Rejected(RuntimeError::RuntimeUnavailable))?;
    let response = tokio::time::timeout(CURRENT_WINDOW, owner.authority.read_current(challenge))
        .await
        .map_err(|_| AuthorityError::Unavailable)??;
    if response.challenge != challenge {
        return Err(AuthorityError::Rejected(RuntimeError::InvalidAuthorization));
    }
    Ok(response)
}
