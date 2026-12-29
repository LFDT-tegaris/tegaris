//! Synchronous native-owner adapter; callers run it on a blocking worker.
use super::protocol::{Reply, Request, decode, pack};
use super::*;
use base64ct::{Base64, Encoding};
use std::{
    io::{Read, Write},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::PathBuf,
    time::Duration,
};
#[derive(Clone)]
pub struct DataRefreshClient {
    socket: PathBuf,
    owner_uid: u32,
    group_gid: u32,
    limits: DataRefreshLimits,
}
impl DataRefreshClient {
    pub fn new(
        socket: PathBuf,
        owner_uid: u32,
        group_gid: u32,
        limits: DataRefreshLimits,
    ) -> RuntimeResult<Self> {
        limits.validate()?;
        if !socket.is_absolute() {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            socket,
            owner_uid,
            group_gid,
            limits,
        })
    }
    fn request(&self, request: Request) -> RuntimeResult<Reply> {
        tokio::runtime::Handle::try_current().map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let metadata = std::fs::symlink_metadata(&self.socket)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != self.owner_uid
            || metadata.gid() != self.group_gid
        {
            return Err(RuntimeError::TargetIdentity);
        }
        let stream = std::os::unix::net::UnixStream::connect(&self.socket)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        stream
            .set_nonblocking(true)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let asynchronous = tokio::net::UnixStream::from_std(stream)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let peer = asynchronous
            .peer_cred()
            .map_err(|_| RuntimeError::TargetIdentity)?;
        if peer.uid() != self.owner_uid || peer.gid() != self.group_gid {
            return Err(RuntimeError::TargetIdentity);
        }
        let mut stream = asynchronous
            .into_std()
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        stream
            .set_nonblocking(false)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let duration = Some(Duration::from_millis(self.limits.timeout_ms));
        stream
            .set_read_timeout(duration)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        stream
            .set_write_timeout(duration)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let body = serde_json::to_vec(&request).map_err(|_| RuntimeError::InvalidInput)?;
        if body.len() > self.limits.maximum_message_bytes {
            return Err(RuntimeError::BudgetExhausted);
        }
        let length = u32::try_from(body.len()).map_err(|_| RuntimeError::BudgetExhausted)?;
        stream
            .write_all(&length.to_be_bytes())
            .and_then(|_| stream.write_all(&body))
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let mut prefix = [0; 4];
        stream
            .read_exact(&mut prefix)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let length = u32::from_be_bytes(prefix) as usize;
        if length == 0 || length > self.limits.maximum_message_bytes {
            return Err(RuntimeError::BudgetExhausted);
        }
        let mut body = vec![0; length];
        stream
            .read_exact(&mut body)
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        let reply: Reply = serde_json::from_slice(&body).map_err(|_| RuntimeError::InvalidInput)?;
        match &reply {
            Reply::Rejected { code } => {
                Err(RuntimeError::from_local_code(code).unwrap_or(RuntimeError::RuntimeUnavailable))
            }
            _ => Ok(reply),
        }
    }
    pub fn current(&self) -> RuntimeResult<ActiveDataSnapshot> {
        self.read_current(Request::Current)
    }
    pub fn current_with_read_restrictions(&self) -> RuntimeResult<ActiveDataSnapshot> {
        self.read_current(Request::CurrentWithReadRestrictions)
    }
    pub fn current_with_write_grant_restrictions(&self) -> RuntimeResult<ActiveDataSnapshot> {
        self.read_current(Request::CurrentWithWriteGrantRestrictions)
    }

    fn read_current(&self, request: Request) -> RuntimeResult<ActiveDataSnapshot> {
        match self.request(request)? {
            Reply::Current { snapshot } => Ok(snapshot),
            _ => Err(RuntimeError::InvalidInput),
        }
    }
    pub fn prepare(
        &self,
        signed: Vec<u8>,
        artifacts: BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<Digest> {
        self.preparation(signed, artifacts, false)
    }
    pub fn recover_current(
        &self,
        signed: Vec<u8>,
        artifacts: BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<Digest> {
        self.preparation(signed, artifacts, true)
    }
    fn preparation(
        &self,
        signed: Vec<u8>,
        artifacts: BTreeMap<Digest, Vec<u8>>,
        current: bool,
    ) -> RuntimeResult<Digest> {
        let signed_capsule_base64 = Base64::encode_string(&signed);
        let artifacts = pack(&artifacts);
        let request = if current {
            Request::RecoverCurrent {
                signed_capsule_base64,
                artifacts,
            }
        } else {
            Request::Prepare {
                signed_capsule_base64,
                artifacts,
            }
        };
        match self.request(request)? {
            Reply::Prepared { digest } => Ok(digest),
            _ => Err(RuntimeError::InvalidInput),
        }
    }
    pub fn activate(
        &self,
        token: &[u8],
        freshness: &[u8],
        bootstrap: &[u8],
    ) -> RuntimeResult<Vec<u8>> {
        match self.request(Request::Activate {
            activation_token_base64: Base64::encode_string(token),
            freshness_lease_base64: Base64::encode_string(freshness),
            bootstrap_base64: Base64::encode_string(bootstrap),
        })? {
            Reply::Activated { receipt_base64 } => decode(&receipt_base64),
            _ => Err(RuntimeError::InvalidInput),
        }
    }
}
