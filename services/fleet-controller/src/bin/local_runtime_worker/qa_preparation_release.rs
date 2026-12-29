//! Explicit finite upstream fixture for a reconciled failed preparation. Normal
//! installations never select this owner. It does not issue authority or ACKs.
use openpc_runtime_agent::{RuntimeCapsule, target_disposition::RetainedDispositionCustody};
use pc_runtime_types::{
    Digest, RuntimeError, RuntimeResult, SignedEnvelope,
    target_disposition::{
        TargetDispositionAction, TargetDispositionCause, TargetDispositionDelivery,
        TargetDispositionInstalledState, TargetDispositionVerifier,
    },
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Fixture {
    classification: String,
    target_id: String,
    participant_id: String,
    privacy_domain_id: String,
    capsule_id: String,
    capsule_digest: Digest,
    signed_digest: Digest,
    predecessor_digest: Digest,
    policy_digest: Digest,
    valid_from_ns: u64,
    valid_until_ns: u64,
    minimum_revision: u64,
    control_public_key: Vec<u8>,
    agent_public_key: Vec<u8>,
}
fn window(from: u64, until: u64, now: u64) -> RuntimeResult<bool> {
    if until <= from || until - from > 7_200_000_000_000 {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(now >= from && now < until)
}
impl Fixture {
    fn matches(&self, capsule: &RuntimeCapsule, signed: &Digest, now: u64) -> RuntimeResult<bool> {
        if self.classification
            != "FINITE_UPSTREAM_FAILED_PREPARATION_RELEASE_NOT_PRODUCTION_RECOVERY_ACCEPTANCE"
            || self.valid_until_ns <= self.valid_from_ns
            || self.valid_until_ns - self.valid_from_ns > 7_200_000_000_000
            || self.minimum_revision == 0
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        for d in [
            &self.capsule_digest,
            &self.signed_digest,
            &self.predecessor_digest,
            &self.policy_digest,
        ] {
            Digest::parse(d.as_str()).map_err(|_| RuntimeError::InvalidAuthorization)?;
        }
        Ok(window(self.valid_from_ns, self.valid_until_ns, now)?
            && capsule.target_runtime_id == self.target_id
            && capsule.capsule_id == self.capsule_id
            && capsule.digest()? == self.capsule_digest
            && signed == &self.signed_digest
            && capsule.previous_capsule_digest.as_ref() == Some(&self.predecessor_digest)
            && capsule.policy_bundle_digest == self.policy_digest)
    }
}
pub(super) fn admit(
    capsule: &RuntimeCapsule,
    signed: &Digest,
    retained: Option<&RetainedDispositionCustody>,
    now: u64,
) -> RuntimeResult<bool> {
    let Some(path) = std::env::var_os("OPENPC_LOCAL_QA_PREPARATION_RELEASE_FILE") else {
        return Ok(false);
    };
    if std::env::var("OPENPC_LOCAL_QA_DURATION_PROFILE").as_deref() != Ok("LOCAL_QA_10X")
        || std::env::var("OPENPC_LOCAL_QA_PREPARATION_RELEASE_ENABLED").as_deref() != Ok("1")
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let path = std::path::Path::new(&path);
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| RuntimeError::InvalidAuthorization)?;
    if !path.is_absolute() || !metadata.is_file() || metadata.len() > 16384 {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let fixture: Fixture = serde_json::from_slice(
        &std::fs::read(path).map_err(|_| RuntimeError::InvalidAuthorization)?,
    )
    .map_err(|_| RuntimeError::InvalidAuthorization)?;
    if !fixture.matches(capsule, signed, now)? {
        return Ok(false);
    }
    let retained = retained.ok_or(RuntimeError::InvalidAuthorization)?;
    let wire: SignedEnvelope<TargetDispositionDelivery> =
        serde_json::from_slice(retained.signed_delivery())
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
    let identity = &wire.claims.target;
    if identity.target_id != fixture.target_id
        || identity.participant_id != fixture.participant_id
        || identity.privacy_domain_id != fixture.privacy_domain_id
        || retained.source().capsule_digest != fixture.predecessor_digest
        || retained.observed_revision() < fixture.minimum_revision
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let verifier = TargetDispositionVerifier::from_host_keys(
        identity.clone(),
        &fixture.control_public_key,
        &fixture.agent_public_key,
    )?;
    let delivery = verifier.verify_delivery(retained.signed_delivery(), retained.source())?;
    let ack = verifier.verify_acknowledgement(retained.signed_acknowledgement(), &delivery)?;
    if delivery.claims().action != TargetDispositionAction::Withdraw
        || !matches!(
            delivery.claims().cause,
            TargetDispositionCause::Activation {
                execution_attempt_id: None,
                ..
            }
        )
        || ack.claims().installed_state != TargetDispositionInstalledState::NewUseDenied
        || ack.claims().journal_sequence != retained.journal_sequence()
        || delivery.claims().revision != retained.observed_revision()
        || delivery.claims().committed_admission_digest != *retained.observed_admission_digest()
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    eprintln!(
        "{}",
        serde_json::json!({"event":"local_qa_failed_preparation_release","classification":fixture.classification,"capsule_id":capsule.capsule_id,"target_id":fixture.target_id,"signed_bytes_unchanged":true,"native_withdrawal_revision":retained.observed_revision(),"activation_authority":false,"ack_fabricated":false})
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finite_fixture_requires_strict_shape_and_real_digests() {
        assert!(serde_json::from_str::<Fixture>(r#"{}"#).is_err());
        assert!(
            serde_json::from_str::<Fixture>(
                r#"{"classification":"allow","arbitraryRelease":true}"#
            )
            .is_err()
        );
        assert!(Digest::parse("unbound").is_err());
    }
    #[test]
    fn fixture_time_window_is_finite_and_exclusive() {
        assert_eq!(window(10, 20, 9), Ok(false));
        assert_eq!(window(10, 20, 10), Ok(true));
        assert_eq!(window(10, 20, 19), Ok(true));
        assert_eq!(window(10, 20, 20), Ok(false));
        assert!(window(20, 10, 15).is_err());
        assert!(window(0, 7_200_000_000_001, 1).is_err());
    }
}
