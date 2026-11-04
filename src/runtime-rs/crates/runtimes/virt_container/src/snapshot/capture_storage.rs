// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::{self, OpenOptions},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::PathBuf,
    time::Instant,
};

use anyhow::{ensure, Context, Result};
use common::snapshot::operation::{Fidelity, StorageKind, StoragePolicy};
use resource::snapshot::{archive, SnapshotSource};
use serde::{Deserialize, Serialize};

use super::storage::{BoundStoragePlan, BoundStorageResource};

/// File shape and provenance only. Standard SHA-256 is verified at persistence
/// and transfer boundaries by the caller; this receipt never claims a hash.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ArchivedResource {
    pub resource_id: String,
    pub kind: StorageKind,
    pub path: String,
    pub logical_bytes: u64,
    pub modified_seconds: i64,
    pub modified_nanoseconds: i64,
}

pub(super) fn selected(resource: &BoundStorageResource, fidelity: Fidelity) -> bool {
    resource.declaration.policy == StoragePolicy::Private
        && (resource.declaration.kind == StorageKind::Volume || fidelity != Fidelity::Volumes)
}

impl BoundStoragePlan {
    /// Exclude guest mountpoints from the tree underneath them. Every consumer
    /// of a shared resource must expose the same excluded subtrees; otherwise
    /// exclusion could discard private data visible to another task.
    fn exclusions(&self, resource: &BoundStorageResource) -> Result<Vec<PathBuf>> {
        let mut canonical = None;
        for (task, destination) in &resource.destinations {
            let mut excluded = Vec::new();
            for other in &self.resources {
                if other.declaration.id == resource.declaration.id {
                    continue;
                }
                for (other_task, other_destination) in &other.destinations {
                    if other_task == task {
                        if let Ok(path) = other_destination.strip_prefix(destination) {
                            if !path.as_os_str().is_empty() {
                                excluded.push(path.to_path_buf());
                            }
                        }
                    }
                }
            }
            excluded.sort();
            excluded.dedup();
            if let Some(canonical) = &canonical {
                ensure!(
                    canonical == &excluded,
                    "shared resource has inconsistent nested mounts"
                );
            } else {
                canonical = Some(excluded);
            }
        }
        Ok(canonical.unwrap_or_default())
    }

    pub(super) fn validate_capture(&self, fidelity: Fidelity) -> Result<()> {
        for resource in self
            .resources
            .iter()
            .filter(|resource| selected(resource, fidelity))
        {
            resource.source.verify_current()?;
            ensure!(
                !resource.source.readonly && resource.source.handle.metadata()?.is_dir(),
                "private snapshot resource must be a writable directory"
            );
            self.exclusions(resource)?;
        }
        Ok(())
    }

    /// Run beside native RAM export while all writers remain held. Scoped jobs
    /// join on success, error and panic before any caller can release the hold
    /// or remove the candidate. Concurrency is bounded independently of task count.
    pub(super) fn capture(
        &self,
        output: &SnapshotSource,
        fidelity: Fidelity,
        deadline: Instant,
    ) -> Result<Vec<ArchivedResource>> {
        ensure!(Instant::now() < deadline, "storage capture deadline");
        self.validate_capture(fidelity)?;
        self.validate_output_source(output)?;
        ensure!(
            output.handle.metadata()?.is_dir(),
            "capture output is not a directory"
        );
        let output_path = PathBuf::from(format!("/proc/self/fd/{}", output.handle.as_raw_fd()));
        let mut jobs = Vec::new();
        for resource in self
            .resources
            .iter()
            .filter(|resource| selected(resource, fidelity))
        {
            kata_sys_util::validate::verify_id(&resource.declaration.id)?;
            jobs.push((resource, self.exclusions(resource)?));
        }
        for (kind, directory) in [(StorageKind::Rootfs, "rootfs"), (StorageKind::Volume, "fs")] {
            if jobs
                .iter()
                .any(|(resource, _)| resource.declaration.kind == kind)
            {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(output_path.join(directory))?;
            }
        }
        let count = jobs.len().min(4);
        let results = std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for worker in 0..count {
                let jobs = &jobs;
                let output_path = &output_path;
                workers.push(scope.spawn(move || -> Result<Vec<ArchivedResource>> {
                    let mut records = Vec::new();
                    for (resource, exclusions) in jobs.iter().skip(worker).step_by(count) {
                        ensure!(Instant::now() < deadline, "storage capture deadline");
                        let directory = if resource.declaration.kind == StorageKind::Rootfs {
                            "rootfs"
                        } else {
                            "fs"
                        };
                        let path = format!("{directory}/{}.tar", resource.declaration.id);
                        let mut file = OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                            .open(output_path.join(&path))?;
                        archive::create(
                            &resource.source,
                            &mut file,
                            resource.declaration.kind == StorageKind::Rootfs,
                            exclusions,
                            deadline,
                        )?;
                        file.sync_all()
                            .context("sync captured filesystem archive")?;
                        let metadata = file.metadata()?;
                        records.push(ArchivedResource {
                            resource_id: resource.declaration.id.clone(),
                            kind: resource.declaration.kind,
                            path,
                            logical_bytes: metadata.len(),
                            modified_seconds: metadata.mtime(),
                            modified_nanoseconds: metadata.mtime_nsec(),
                        });
                    }
                    Ok(records)
                }));
            }
            // Join every worker even when an earlier one failed.
            let mut records = Vec::new();
            let mut failures = Vec::new();
            for worker in workers {
                match worker.join() {
                    Ok(Ok(mut result)) => records.append(&mut result),
                    Ok(Err(error)) => failures.push(format!("{error:#}")),
                    Err(_) => failures.push("storage capture worker panicked".into()),
                }
            }
            ensure!(
                failures.is_empty(),
                "storage capture failed: {}",
                failures.join("; ")
            );
            Ok::<_, anyhow::Error>(records)
        })?;
        for directory in ["rootfs", "fs"] {
            if results
                .iter()
                .any(|record| record.path.starts_with(&format!("{directory}/")))
            {
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(output_path.join(directory))?
                    .sync_all()?;
            }
        }
        output.handle.sync_all()?;
        output.verify_current()?;
        ensure!(Instant::now() < deadline, "storage capture deadline");
        let mut results = results;
        results.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::snapshot::operation::{StoragePlan, StorageResource};
    use resource::snapshot::{SnapshotMount, SnapshotResourceBinding};
    use std::{fs::File, path::Path, time::Duration};

    fn binding(id: &str, destination: &str, path: &Path) -> SnapshotResourceBinding {
        SnapshotResourceBinding {
            id: id.into(),
            mount: SnapshotMount {
                destination: destination.into(),
                source: SnapshotSource::open(path, false).unwrap(),
            },
        }
    }

    fn declaration(
        id: &str,
        kind: StorageKind,
        policy: StoragePolicy,
        tasks: &[&str],
    ) -> StorageResource {
        StorageResource {
            id: id.into(),
            kind,
            policy,
            tasks: tasks.iter().map(|task| task.to_string()).collect(),
        }
    }

    #[test]
    fn checkpoint_storage_capture_selects_fidelity_and_excludes_live_and_regenerated_trees() {
        let directory = tempfile::tempdir().unwrap();
        for name in [
            "root",
            "data",
            "live",
            "identity",
            "memory-output",
            "volume-output",
            "restore",
            "root-restore",
            "expired",
        ] {
            fs::create_dir(directory.path().join(name)).unwrap();
        }
        let root = directory.path().join("root");
        let data = directory.path().join("data");
        fs::create_dir(root.join("data")).unwrap();
        fs::write(root.join("data/hidden"), b"hidden under volume").unwrap();
        fs::create_dir(root.join("state-copy")).unwrap();
        fs::write(
            root.join("state-copy/hidden"),
            b"hidden under repeated volume",
        )
        .unwrap();
        fs::create_dir(root.join("identity")).unwrap();
        fs::write(
            root.join("identity/hidden"),
            b"hidden under identity volume",
        )
        .unwrap();
        fs::create_dir(data.join("live")).unwrap();
        fs::write(data.join("live/hidden"), b"hidden under CSI").unwrap();
        fs::write(root.join("image-change"), b"root change").unwrap();
        fs::write(data.join("state"), b"durable state").unwrap();
        let tasks = vec!["main".to_string()];
        let plan = StoragePlan {
            version: 1,
            activation_id: "activation-1".into(),
            fidelity: Fidelity::Memory,
            resources: vec![
                declaration(
                    "root",
                    StorageKind::Rootfs,
                    StoragePolicy::Private,
                    &["main"],
                ),
                declaration(
                    "data",
                    StorageKind::Volume,
                    StoragePolicy::Private,
                    &["main"],
                ),
                declaration(
                    "live",
                    StorageKind::Volume,
                    StoragePolicy::ExternalLive,
                    &["main"],
                ),
                declaration(
                    "identity",
                    StorageKind::Volume,
                    StoragePolicy::Regenerated,
                    &["main"],
                ),
            ],
        };
        let bound = BoundStoragePlan::resolve(
            &plan,
            &tasks,
            vec![(
                "main".into(),
                vec![
                    binding("root", "/", &root),
                    binding("data", "/data", &data),
                    binding("data", "/state-copy", &data),
                    binding("live", "/data/live", &directory.path().join("live")),
                    binding("live", "/state-copy/live", &directory.path().join("live")),
                    binding("identity", "/identity", &directory.path().join("identity")),
                ],
            )],
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let memory = directory.path().join("memory-output");
        let records = bound
            .capture(
                &SnapshotSource::open(&memory, false).unwrap(),
                Fidelity::Memory,
                deadline,
            )
            .unwrap();
        assert_eq!(
            records
                .iter()
                .map(|record| record.path.as_str())
                .collect::<Vec<_>>(),
            ["fs/data.tar", "rootfs/root.tar"]
        );
        for record in &records {
            assert_eq!(
                record.logical_bytes,
                fs::metadata(memory.join(&record.path)).unwrap().len()
            );
        }
        let restored = directory.path().join("restore");
        archive::extract(
            &mut File::open(memory.join("fs/data.tar")).unwrap(),
            &SnapshotSource::open(&restored, false).unwrap(),
            false,
            deadline,
        )
        .unwrap();
        assert_eq!(fs::read(restored.join("state")).unwrap(), b"durable state");
        assert!(restored.join("live").is_dir());
        assert_eq!(fs::read_dir(restored.join("live")).unwrap().count(), 0);
        let mut archive = tar::Archive::new(File::open(memory.join("rootfs/root.tar")).unwrap());
        let paths: Vec<_> = archive
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().path().unwrap().into_owned())
            .collect();
        for name in ["data", "state-copy", "identity"] {
            assert!(
                paths.contains(&PathBuf::from(name)),
                "missing mountpoint {name}"
            );
            assert!(!paths
                .iter()
                .any(|path| path != Path::new(name) && path.starts_with(name)));
        }
        let root_restored = directory.path().join("root-restore");
        archive::extract(
            &mut File::open(memory.join("rootfs/root.tar")).unwrap(),
            &SnapshotSource::open(&root_restored, false).unwrap(),
            true,
            deadline,
        )
        .unwrap();
        for name in ["data", "state-copy", "identity"] {
            assert!(root_restored.join(name).is_dir());
            assert_eq!(fs::read_dir(root_restored.join(name)).unwrap().count(), 0);
        }
        let volume = directory.path().join("volume-output");
        let records = bound
            .capture(
                &SnapshotSource::open(&volume, false).unwrap(),
                Fidelity::Volumes,
                deadline,
            )
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].path, "fs/data.tar");
        assert!(!volume.join("rootfs").exists());
        let expired = directory.path().join("expired");
        assert!(bound
            .capture(
                &SnapshotSource::open(&expired, false).unwrap(),
                Fidelity::Memory,
                Instant::now()
            )
            .is_err());
        assert_eq!(fs::read_dir(expired).unwrap().count(), 0);
        let overlapping = root.join("candidate");
        fs::create_dir(&overlapping).unwrap();
        assert!(bound
            .capture(
                &SnapshotSource::open(&overlapping, false).unwrap(),
                Fidelity::Memory,
                deadline
            )
            .is_err());
        assert_eq!(fs::read_dir(overlapping).unwrap().count(), 0);
    }

    #[test]
    fn checkpoint_storage_capture_rejects_inconsistent_shared_mount_exclusions() {
        let directory = tempfile::tempdir().unwrap();
        for name in ["main", "sidecar", "data", "live"] {
            fs::create_dir(directory.path().join(name)).unwrap();
        }
        let tasks = vec!["main".into(), "sidecar".into()];
        let plan = StoragePlan {
            version: 1,
            activation_id: "activation-1".into(),
            fidelity: Fidelity::Memory,
            resources: vec![
                declaration(
                    "main",
                    StorageKind::Rootfs,
                    StoragePolicy::Private,
                    &["main"],
                ),
                declaration(
                    "sidecar",
                    StorageKind::Rootfs,
                    StoragePolicy::Private,
                    &["sidecar"],
                ),
                declaration(
                    "data",
                    StorageKind::Volume,
                    StoragePolicy::Private,
                    &["main", "sidecar"],
                ),
                declaration(
                    "live",
                    StorageKind::Volume,
                    StoragePolicy::ExternalLive,
                    &["main"],
                ),
            ],
        };
        let bound = BoundStoragePlan::resolve(
            &plan,
            &tasks,
            vec![
                (
                    "main".into(),
                    vec![
                        binding("main", "/", &directory.path().join("main")),
                        binding("data", "/data", &directory.path().join("data")),
                        binding("live", "/data/live", &directory.path().join("live")),
                    ],
                ),
                (
                    "sidecar".into(),
                    vec![
                        binding("sidecar", "/", &directory.path().join("sidecar")),
                        binding("data", "/state", &directory.path().join("data")),
                    ],
                ),
            ],
        )
        .unwrap();
        assert!(bound.validate_capture(Fidelity::Memory).is_err());
    }
    #[test]
    #[ignore = "requires an isolated mount namespace and CAP_SYS_ADMIN"]
    fn checkpoint_storage_capture_reports_enospc_before_sealing() {
        use nix::mount::{mount, umount, MsFlags};
        let directory = tempfile::tempdir().unwrap();
        for name in ["root", "data", "output"] {
            fs::create_dir(directory.path().join(name)).unwrap();
        }
        let target = directory.path().join("output");
        mount(
            Some("tmpfs"),
            &target,
            Some("tmpfs"),
            MsFlags::MS_NODEV | MsFlags::MS_NOSUID,
            Some("size=64k,mode=0700"),
        )
        .unwrap();
        struct Mounted(PathBuf);
        impl Drop for Mounted {
            fn drop(&mut self) {
                umount(&self.0).unwrap();
            }
        }
        let _mount = Mounted(target.clone());
        for name in ["root", "data"] {
            fs::write(
                directory.path().join(name).join("bytes"),
                vec![0xa5; 512 * 1024],
            )
            .unwrap();
        }
        let plan = StoragePlan {
            version: 1,
            activation_id: "activation".into(),
            fidelity: Fidelity::Memory,
            resources: vec![
                declaration(
                    "root",
                    StorageKind::Rootfs,
                    StoragePolicy::Private,
                    &["main"],
                ),
                declaration(
                    "data",
                    StorageKind::Volume,
                    StoragePolicy::Private,
                    &["main"],
                ),
            ],
        };
        let bound = BoundStoragePlan::resolve(
            &plan,
            &["main".into()],
            vec![(
                "main".into(),
                vec![
                    binding("root", "/", &directory.path().join("root")),
                    binding("data", "/data", &directory.path().join("data")),
                ],
            )],
        )
        .unwrap();
        let output = SnapshotSource::open(&target, false).unwrap();
        let error = bound
            .capture(
                &output,
                Fidelity::Memory,
                Instant::now() + Duration::from_secs(20),
            )
            .unwrap_err();
        assert!(format!("{error:#}").contains(&format!("os error {}", libc::ENOSPC)));
        assert!(!target.join("storage.json").exists());
        assert!(!target.join("volumes.json").exists());
        drop(output);
        // The non-lazy unmount also requires every failed writer to have
        // released its output descriptors before capture returned.
        drop(_mount);
    }
}
