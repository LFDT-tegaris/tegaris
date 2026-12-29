//! Host-owned RPC evidence storage configuration and off-path maintenance.
//! Archive custody grants no runtime or caller authority.
use super::*;
use openpc_runtime_agent::decision_evidence::acknowledgement::{
    ArchiveAcknowledgementTrust, MAXIMUM_ACKNOWLEDGEMENT_BYTES,
};
use pc_runtime_types::evidence_storage::EvidenceStorageProfile;
use serde::Deserialize;
use std::{fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Configuration {
    pub profile: EvidenceStorageProfile,
    acknowledgement_file: PathBuf,
    acknowledgement_public_key_file: PathBuf,
    acknowledgement_key_id: String,
    sink_id: String,
    poll_interval_millis: u64,
}

fn read_private(path: &Path, maximum: usize) -> RuntimeResult<Option<Vec<u8>>> {
    if !path.is_absolute() {
        return Err(RuntimeError::InvalidInput);
    }
    // Linux O_NOFOLLOW, matching the target's supported host boundary.
    const O_NOFOLLOW: i32 = 0o400000;
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(RuntimeError::RuntimeUnavailable),
    };
    let metadata = file
        .metadata()
        .map_err(|_| RuntimeError::RuntimeUnavailable)?;
    if !metadata.is_file() || metadata.mode() & 0o077 != 0 || metadata.len() > maximum as u64 {
        return Err(RuntimeError::InvalidInput);
    }
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RuntimeError::RuntimeUnavailable)?;
    if bytes.len() > maximum {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(Some(bytes))
}

impl Configuration {
    pub fn from_environment(evidence_key_file: &Path) -> TargetResult<Option<Self>> {
        const CONFIGURATION_FILENAME: &str = "evidence_storage_configuration.json";
        let explicit = env::var("OPENPC_TARGET_EVIDENCE_STORAGE_CONFIG_FILE");
        let (path, required) = match explicit {
            Ok(path) if !path.is_empty() => (PathBuf::from(path), true),
            Ok(_) | Err(env::VarError::NotPresent) => (
                evidence_key_file
                    .parent()
                    .ok_or("evidence credential directory absent")?
                    .join(CONFIGURATION_FILENAME),
                false,
            ),
            Err(_) => return Err("evidence storage configuration rejected".into()),
        };
        let bytes = match read_private(&path, 16 * 1024)
            .map_err(|_| "evidence storage configuration unavailable")?
        {
            Some(bytes) => bytes,
            None if !required => return Ok(None),
            None => return Err("evidence storage configuration absent".into()),
        };
        let config: Self = serde_json::from_slice(&bytes)
            .map_err(|_| "evidence storage configuration rejected")?;
        config
            .profile
            .validate()
            .map_err(|_| "evidence storage profile rejected")?;
        if !config.acknowledgement_file.is_absolute()
            || !config.acknowledgement_public_key_file.is_absolute()
            || !(100..=60_000).contains(&config.poll_interval_millis)
            || config.sink_id.is_empty()
            || config.sink_id.len() > 160
        {
            return Err("evidence maintenance configuration rejected".into());
        }
        let key = read_key(&config.acknowledgement_public_key_file)?;
        if config.acknowledgement_key_id != format!("sha256:{}", Digest::of(key).as_str()) {
            return Err("evidence acknowledgement trust rejected".into());
        }
        Ok(Some(config))
    }

    pub fn maintain_once(
        &self,
        store: &DecisionEvidenceStore,
        binding: &openpc_runtime_agent::decision_evidence::EvidenceSpoolBinding,
    ) -> RuntimeResult<()> {
        let Some(bytes) = read_private(&self.acknowledgement_file, MAXIMUM_ACKNOWLEDGEMENT_BYTES)?
        else {
            return Ok(());
        };
        let trust = ArchiveAcknowledgementTrust {
            binding: binding.clone(),
            sink_id: self.sink_id.clone(),
            key_id: self.acknowledgement_key_id.clone(),
            public_key: read_key(&self.acknowledgement_public_key_file)
                .map_err(|_| RuntimeError::RuntimeUnavailable)?,
        };
        store.acknowledge_archive(&trust.verify(&bytes)?, wall_clock_ns()?)
    }

    pub async fn run(
        &self,
        store: &DecisionEvidenceStore,
        binding: &openpc_runtime_agent::decision_evidence::EvidenceSpoolBinding,
    ) -> RuntimeResult<()> {
        let mut interval = tokio::time::interval(Duration::from_millis(self.poll_interval_millis));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_error = None;
        loop {
            interval.tick().await;
            let error = tokio::task::block_in_place(|| self.maintain_once(store, binding)).err();
            if error != last_error {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"runtime_evidence_maintenance",
                    "state":if error.is_some() {"BLOCKED"} else {"CURRENT"},
                    "pcCode":error.as_ref().map(RuntimeError::pc_code)})
                );
                last_error = error;
            }
        }
    }
}
