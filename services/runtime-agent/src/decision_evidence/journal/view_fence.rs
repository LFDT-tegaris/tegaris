//! Short filesystem snapshot fence, independent of the lifetime writer lock.
//! Readers release it before database/vault work; no request authority is held.
use pc_runtime_types::{RuntimeError, RuntimeResult};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(super) struct ViewFence {
    _file: File,
}
pub(super) const NAME: &str = "spool-view.lock";
impl ViewFence {
    pub fn acquire(directory: &Path, writer: bool) -> RuntimeResult<Self> {
        let unavailable = |_| RuntimeError::RuntimeUnavailable;
        let directory_metadata = fs::symlink_metadata(directory).map_err(unavailable)?;
        if !directory_metadata.is_dir() || directory_metadata.mode() & 0o077 != 0 {
            return Err(RuntimeError::RuntimeUnavailable);
        }
        let path = directory.join(NAME);
        if let Ok(metadata) = fs::symlink_metadata(&path)
            && (!metadata.is_file() || metadata.mode() & 0o077 != 0)
        {
            return Err(RuntimeError::RuntimeUnavailable);
        }
        let file = OpenOptions::new()
            .read(true)
            .write(writer)
            .create(writer)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(unavailable)?;
        if writer {
            file.lock().map_err(unavailable)?;
        } else {
            file.lock_shared().map_err(unavailable)?;
        }
        let held = file.metadata().map_err(unavailable)?;
        let named = fs::symlink_metadata(&path).map_err(unavailable)?;
        let current_directory = fs::symlink_metadata(directory).map_err(unavailable)?;
        if !held.is_file()
            || held.mode() & 0o077 != 0
            || (held.dev(), held.ino()) != (named.dev(), named.ino())
            || (directory_metadata.dev(), directory_metadata.ino())
                != (current_directory.dev(), current_directory.ino())
        {
            return Err(RuntimeError::RuntimeUnavailable);
        }
        Ok(Self { _file: file })
    }
}
