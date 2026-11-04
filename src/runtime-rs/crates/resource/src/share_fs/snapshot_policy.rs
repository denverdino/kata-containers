// Copyright 2026 The Kata Containers Authors
// SPDX-License-Identifier: Apache-2.0

use anyhow::{ensure, Context, Result};
use serde::Serialize;
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::Path,
    time::Instant,
};

#[derive(Debug, Serialize)]
pub struct SnapshotFsResource {
    pub id: String,
    pub policy: String,
    pub device: u64,
    pub inode: u64,
}

#[derive(Debug, Serialize)]
pub struct SnapshotFsPolicy {
    pub version: u32,
    pub phase: String,
    pub operation_id: String,
    pub activation_id: String,
    pub plan_identity: String,
    pub deadline_unix_ms: u64,
    pub resources: Vec<SnapshotFsResource>,
}

#[derive(Debug)]
pub(crate) struct SnapshotFsControl {
    pub directory: File,
}

impl SnapshotFsControl {
    pub fn create(parent: &Path) -> Result<Self> {
        let path = parent.join("snapshot-control");
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let metadata = directory.metadata()?;
        ensure!(
            metadata.is_dir()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o077 == 0,
            "snapshot control directory is not private"
        );
        Ok(Self { directory })
    }

    /// Called by the checkpoint/restore supervisor's blocking worker. That
    /// worker retains the operation fence until all writes return, even when
    /// the transport caller has timed out or disconnected.
    pub fn publish(&self, policy: &SnapshotFsPolicy, deadline: Instant) -> Result<()> {
        ensure!(
            Instant::now() < deadline,
            "snapshot policy deadline expired"
        );
        let bytes = serde_json::to_vec(policy)?;
        ensure!(
            bytes.len() <= 256 * 1024,
            "snapshot filesystem policy exceeds limit"
        );
        let directory = format!("/proc/self/fd/{}", self.directory.as_raw_fd());
        // NamedTempFile owns this attempt's path. Error or panic before persist
        // removes only that file; a later operation can retry normally.
        let mut file = tempfile::Builder::new()
            .prefix(".active-")
            .tempfile_in(&directory)?;
        file.write_all(&bytes)
            .context("write snapshot filesystem policy")?;
        file.as_file().sync_all()?;
        ensure!(
            Instant::now() < deadline,
            "snapshot policy deadline expired before publication"
        );
        file.persist(Path::new(&directory).join("active.json"))
            .map_err(|error| error.error)
            .context("publish snapshot filesystem policy")?;
        self.directory.sync_all()?;
        ensure!(
            Instant::now() < deadline,
            "snapshot policy deadline expired after publication"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn snapshot_policy_publication_replaces_one_complete_document() {
        let root = tempfile::tempdir().unwrap();
        let control = SnapshotFsControl::create(root.path()).unwrap();
        let mut policy = SnapshotFsPolicy {
            version: 1,
            phase: "capture".into(),
            operation_id: "first".into(),
            activation_id: "activation".into(),
            plan_identity: "a".repeat(64),
            deadline_unix_ms: 1,
            resources: vec![],
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        control.publish(&policy, deadline).unwrap();
        let old = File::open(root.path().join("snapshot-control/active.json")).unwrap();
        policy.operation_id = "second".into();
        control.publish(&policy, deadline).unwrap();
        let saved: serde_json::Value = serde_json::from_reader(old).unwrap();
        assert_eq!(saved["operation_id"], "first");
        let current: serde_json::Value = serde_json::from_slice(
            &fs::read(root.path().join("snapshot-control/active.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(current["operation_id"], "second");
        assert!(control.publish(&policy, Instant::now()).is_err());
        assert_eq!(
            fs::read_dir(root.path().join("snapshot-control"))
                .unwrap()
                .count(),
            1
        );
    }

    #[test]
    fn snapshot_policy_failed_rename_cleans_owned_temp_and_allows_retry() {
        let root = tempfile::tempdir().unwrap();
        let control = SnapshotFsControl::create(root.path()).unwrap();
        let policy = SnapshotFsPolicy {
            version: 1,
            phase: "capture".into(),
            operation_id: "operation".into(),
            activation_id: "activation".into(),
            plan_identity: "a".repeat(64),
            deadline_unix_ms: 1,
            resources: vec![],
        };
        let directory = root.path().join("snapshot-control");
        let active = directory.join("active.json");
        fs::create_dir(&active).unwrap();
        let original = fs::metadata(&active).unwrap().ino();
        let deadline = Instant::now() + Duration::from_secs(30);
        assert!(control.publish(&policy, deadline).is_err());
        assert_eq!(fs::metadata(&active).unwrap().ino(), original);
        assert_eq!(
            fs::read_dir(&directory).unwrap().count(),
            1,
            "failed publication leaked its temporary file"
        );
        fs::remove_dir(&active).unwrap();
        control.publish(&policy, deadline).unwrap();
        let document: serde_json::Value =
            serde_json::from_slice(&fs::read(&active).unwrap()).unwrap();
        assert_eq!(document["operation_id"], "operation");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    }
}
