// Copyright (c) 2026 The Kata Containers Authors
// SPDX-License-Identifier: Apache-2.0

use std::{fs::File, sync::Arc, time::Instant};

use anyhow::Result;
use async_trait::async_trait;

/// Whether capture completion also guarantees local payload persistence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SnapshotPersistence {
    /// Synchronize native payloads before acknowledging capture.
    #[default]
    Durable,
    /// Finish writes into a local cache admitted only during this host boot.
    NodeCache,
}

impl SnapshotPersistence {
    pub fn sync_payload(self, file: &File) -> Result<()> {
        if self == Self::Durable {
            file.sync_all()?;
        }
        Ok(())
    }
}

pub fn host_boot_id() -> Result<String> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let id = id.trim();
    anyhow::ensure!(
        id.len() == 36
            && id
                .bytes()
                .enumerate()
                .all(|(i, b)| if [8, 13, 18, 23].contains(&i) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }),
        "invalid host boot identity"
    );
    Ok(id.to_owned())
}

/// Native operations below the Sandbox transaction. Capture holds vCPUs and
/// device writers; load keeps vCPUs paused after binding host resources, while
/// restored devices may finish pending IO. The caller owns the artifact
/// directory and joins storage jobs before release. Formats remain backend-local.
#[async_trait]
pub trait SnapshotHypervisor: Send + Sync {
    async fn validate_snapshot(&self, generation: u64, deadline: Instant) -> Result<()>;
    async fn hold_snapshot(&self, generation: u64, deadline: Instant) -> Result<()>;
    /// Confirm the existing generation is held without changing VM execution.
    async fn verify_snapshot_held(&self, generation: u64, deadline: Instant) -> Result<()>;
    async fn save_snapshot(
        &self,
        generation: u64,
        deadline: Instant,
        directory: Arc<File>,
        persistence: SnapshotPersistence,
    ) -> Result<()>;
    /// Submit deferred payload writeback after metadata seals. Exporters that
    /// already queued their ranges need no additional work.
    async fn start_snapshot_writeback(&self, _generation: u64, _deadline: Instant) -> Result<()> {
        Ok(())
    }
    async fn load_snapshot(
        &self,
        generation: u64,
        deadline: Instant,
        directory: Arc<File>,
        // Opened immutable boot image admitted against the captured SHA-256.
        image: Arc<File>,
    ) -> Result<()>;
    async fn resume_snapshot(&self, generation: u64, deadline: Instant) -> Result<()>;
    async fn release_snapshot(&self, deadline: Instant) -> Result<()>;
    async fn finalize_snapshot_restore(&self, deadline: Instant) -> Result<bool>;
}

/// Open a single native artifact. Only immutable RAM layers may have additional
/// links; writable outputs and backend metadata retain single-link ownership.
pub fn open_native_file(directory: &File, name: &str) -> Result<File> {
    use std::os::unix::{
        fs::MetadataExt,
        io::{AsRawFd, FromRawFd},
    };
    anyhow::ensure!(
        !name.is_empty() && name != "." && name != ".." && !name.contains('/'),
        "invalid native artifact component"
    );
    let component = std::ffi::CString::new(name)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            component.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    anyhow::ensure!(
        fd >= 0,
        "open native artifact: {}",
        std::io::Error::last_os_error()
    );
    let file = unsafe { File::from_raw_fd(fd) };
    let m = file.metadata()?;
    let inherited = name == "memory.bin"
        || name
            .strip_prefix("memory-parent-")
            .and_then(|name| name.strip_suffix(".bin"))
            .is_some_and(|index| !index.is_empty() && index.bytes().all(|v| v.is_ascii_digit()));
    anyhow::ensure!(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o022 == 0
            && (m.nlink() == 1 || (inherited && m.mode() & 0o222 == 0)),
        "native artifact is not privately controlled"
    );
    Ok(file)
}

#[cfg(test)]
mod persistence_tests {
    use super::*;
    #[test]
    fn durable_capture_propagates_sync_error() {
        let file = File::open("/dev/null").unwrap();
        assert_eq!(SnapshotPersistence::default(), SnapshotPersistence::Durable);
        assert!(SnapshotPersistence::Durable.sync_payload(&file).is_err());
        assert!(SnapshotPersistence::NodeCache.sync_payload(&file).is_ok());
    }
}
