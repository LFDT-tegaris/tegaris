use super::protocol::{Reply, Request, decode, unpack};
use super::*;
use base64ct::{Base64, Encoding};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
/// The target host verifies/persists the existing signed bootstrap and updates
/// its live manifest only after the real native activation receipt exists.
pub trait DataRefreshHost: Send + Sync {
    fn prepare_transport(
        &self,
        capsule: &RuntimeCapsule,
        artifacts: &std::collections::BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<()>;
    fn retain_activation<'a>(
        &'a self,
        agent: &RuntimeAgent,
        bootstrap: &[u8],
        next: &RuntimeCapsule,
    ) -> RuntimeResult<Box<dyn DataRefreshHostFence + 'a>>;
}
/// Retains the target host's bootstrap/current-source fence through the native
/// effect and pointer persistence. A preflight boolean cannot replace it.
pub trait DataRefreshHostFence {
    fn revalidate(&self) -> RuntimeResult<()>;
    fn activated(
        &mut self,
        agent: &RuntimeAgent,
        bootstrap: &[u8],
        receipt: &[u8],
    ) -> RuntimeResult<()>;
}
fn activation_stage(stage: &str, error: RuntimeError) -> RuntimeError {
    eprintln!(
        "{}",
        serde_json::json!({"event":"runtime_data_refresh_activation_rejected","stage":stage,"code":error.pc_code()})
    );
    error
}
fn handle(
    agent: &RuntimeAgent,
    host: &dyn DataRefreshHost,
    request: Request,
) -> RuntimeResult<Reply> {
    let now = crate::target_state::wall_clock_ns()?;
    match request {
        Request::Current | Request::CurrentWithReadRestrictions | Request::CurrentWithWriteGrantRestrictions => {
            let owner = agent.wire()?;
            let guard = agent
                .journal
                .lock()
                .map_err(|_| RuntimeError::RuntimeUnavailable)?;
            let active = guard
                .state()?
                .canonical
                .as_ref()
                .and_then(|state| state.active.as_ref())
                .ok_or(RuntimeError::GenerationMismatch)?;
            let capsule = owner.validate(&active.custody)?;
            let state = guard
                .state()?
                .canonical
                .as_ref()
                .ok_or(RuntimeError::GenerationMismatch)?;
            let snapshot = super::custody_snapshot(capsule, active, state, &owner.verifier)?;
            drop(guard);
            Ok(Reply::Current { snapshot })
        }
        Request::Prepare {
            signed_capsule_base64,
            artifacts,
        } => {
            let signed = decode(&signed_capsule_base64)?;
            let artifacts = unpack(&artifacts)?;
            let capsule = agent.wire()?.verifier.verify_capsule(&signed)?;
            let digest = agent.prepare_data_refresh(signed, artifacts.clone(), now)?;
            host.prepare_transport(&capsule, &artifacts)?;
            Ok(Reply::Prepared { digest })
        }
        Request::RecoverCurrent {
            signed_capsule_base64,
            artifacts,
        } => {
            let signed = decode(&signed_capsule_base64)?;
            let capsule = agent.wire()?.verifier.verify_capsule(&signed)?;
            if agent
                .active_canonical_generation()?
                .is_none_or(|(digest, _, _)| capsule.digest().as_ref() != Ok(&digest))
            {
                return Err(RuntimeError::GenerationMismatch);
            }
            let digest = agent.recover_active_capsule(signed, unpack(&artifacts)?, now)?;
            Ok(Reply::Prepared { digest })
        }
        Request::Activate {
            activation_token_base64,
            freshness_lease_base64,
            bootstrap_base64,
        } => {
            let token = decode(&activation_token_base64)?;
            let bootstrap = decode(&bootstrap_base64)?;
            let freshness = decode(&freshness_lease_base64)?;
            let next = agent
                .data_refresh_candidate(&token)
                .map_err(|error| activation_stage("prepared_custody", error))?;
            let lease = agent.wire()?.verify_lease_identity(&freshness)?;
            if now < lease.issued_at_ns
                || now >= lease.expires_at_ns
                || lease.expires_at_ns > next.hard_expiry_ns
                || lease.minimum_emergency_generation < next.emergency_deny_generation
            {
                return Err(RuntimeError::ExpiredAuthorization);
            }
            let mut fence = host
                .retain_activation(agent, &bootstrap, &next)
                .map_err(|error| activation_stage("bootstrap_and_transport", error))?;
            fence
                .revalidate()
                .map_err(|error| activation_stage("bootstrap_revalidation", error))?;
            let receipt = agent
                .activate_data_refresh_authorized(
                    &token,
                    &freshness,
                    crate::target_state::wall_clock_ns()?,
                )
                .map_err(|error| activation_stage("native_commit", error))?;
            let handoff = (|| fence.activated(agent, &bootstrap, &receipt))();
            if let Err(error) = handoff {
                agent.fence_target_disposition()?;
                return Err(activation_stage("committed_handoff", error));
            }
            Ok(Reply::Activated {
                receipt_base64: Base64::encode_string(&receipt),
            })
        }
    }
}
pub async fn serve_data_refresh(
    listener: crate::ipc::OwnedUnixListener,
    agent: Arc<RuntimeAgent>,
    host: Arc<dyn DataRefreshHost>,
    limits: DataRefreshLimits,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> RuntimeResult<()> {
    limits.validate()?;
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        let accepted = tokio::select! {
            biased;
            changed = stop.changed() => { if changed.is_err() { return Ok(()); } continue; },
            accepted = listener.accept() => accepted,
        };
        let (mut stream, _) = match accepted {
            Ok(peer) => peer,
            Err(RuntimeError::TargetIdentity) => {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"runtime_data_refresh_peer_rejected", "code":RuntimeError::TargetIdentity.pc_code()})
                );
                continue;
            }
            Err(error) => return Err(error),
        };
        let input = async {
            let length = stream
                .read_u32()
                .await
                .map_err(|_| RuntimeError::RuntimeUnavailable)? as usize;
            if length == 0 || length > limits.maximum_message_bytes {
                return Err(RuntimeError::BudgetExhausted);
            }
            let mut bytes = vec![0; length];
            stream
                .read_exact(&mut bytes)
                .await
                .map_err(|_| RuntimeError::RuntimeUnavailable)?;
            serde_json::from_slice::<Request>(&bytes).map_err(|_| RuntimeError::InvalidInput)
        };
        let request = match tokio::time::timeout(
            std::time::Duration::from_millis(limits.timeout_ms),
            input,
        )
        .await
        {
            Ok(Ok(request)) => request,
            _ => {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"runtime_data_refresh_input_rejected", "code":RuntimeError::InvalidInput.pc_code()})
                );
                continue;
            }
        };
        let effect_agent = Arc::clone(&agent);
        let effect_host = Arc::clone(&host);
        // Once native custody starts, join its actual result even if transport
        // expires or shutdown begins. Never detach an activation/fsync worker.
        let result = tokio::task::spawn_blocking(move || {
            handle(&effect_agent, effect_host.as_ref(), request)
        })
        .await
        .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let output = async {
            let reply = match result {
                Ok(reply) => reply,
                Err(error) => {
                    eprintln!(
                        "{}",
                        serde_json::json!({"event":"runtime_data_refresh_rejected","code":error.pc_code()})
                    );
                    Reply::Rejected {
                        code: error.pc_code().into(),
                    }
                }
            };
            let bytes = serde_json::to_vec(&reply).map_err(|_| RuntimeError::InvalidInput)?;
            if bytes.len() > limits.maximum_message_bytes {
                return Err(RuntimeError::BudgetExhausted);
            }
            stream
                .write_u32(u32::try_from(bytes.len()).map_err(|_| RuntimeError::BudgetExhausted)?)
                .await
                .map_err(|_| RuntimeError::RuntimeUnavailable)?;
            stream
                .write_all(&bytes)
                .await
                .map_err(|_| RuntimeError::RuntimeUnavailable)?;
            Ok(())
        };
        match tokio::time::timeout(std::time::Duration::from_millis(limits.timeout_ms), output)
            .await
        {
            Err(_) => eprintln!(
                "{}",
                serde_json::json!({"event":"runtime_data_refresh_transport_expired","code":RuntimeError::BudgetExhausted.pc_code()})
            ),
            Ok(Err(error)) => eprintln!(
                "{}",
                serde_json::json!({"event":"runtime_data_refresh_transport_failed","code":error.pc_code()})
            ),
            Ok(Ok(())) => {}
        }
    }
}
