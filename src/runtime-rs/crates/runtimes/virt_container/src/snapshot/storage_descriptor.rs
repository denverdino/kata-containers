// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{HashMap, HashSet},
    ffi::{CString, OsStr},
    fs::{File, Metadata, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawFd, FromRawFd},
    },
    path::PathBuf,
    time::Instant,
};

use anyhow::{ensure, Context, Result};
use common::snapshot::operation::{Fidelity, StorageKind, StoragePlan, StoragePolicy};
use resource::{
    rootfs::RootfsRestore,
    snapshot::{archive, SnapshotMountTable, SnapshotSource},
};
use serde::{Deserialize, Serialize};

use super::capture_storage::ArchivedResource;

const MAX_DESCRIPTOR: u64 = 2 * 1024 * 1024;

/// Storage provenance, independent of native VM state. These records do not
/// certify a SHA-256 check; persistence/transfer admission supplies that trust.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StorageDescriptor {
    pub version: u32,
    pub plan: StoragePlan,
    pub archives: Vec<ArchivedResource>,
}

pub(crate) struct LoadedStorage {
    root: SnapshotSource,
    pub(super) descriptor: StorageDescriptor,
    document: AdmittedFile,
    files: HashMap<String, AdmittedFile>,
}

struct AdmittedFile {
    file: File,
    metadata: Metadata,
}

impl AdmittedFile {
    fn verify_current(&self, directory: &File, name: &str) -> Result<()> {
        let path = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
        let current = std::fs::symlink_metadata(path).context("stat admitted storage file")?;
        ensure!(
            current.is_file()
                && current.uid() == unsafe { libc::geteuid() }
                && current.mode() & 0o022 == 0
                && current.nlink() == 1,
            "admitted storage file is not privately controlled: {name}"
        );
        let admitted = &self.metadata;
        ensure!(
            current.dev() == admitted.dev()
                && current.ino() == admitted.ino()
                && current.len() == admitted.len()
                && current.mode() == admitted.mode()
                && current.mtime() == admitted.mtime()
                && current.mtime_nsec() == admitted.mtime_nsec()
                && current.ctime() == admitted.ctime()
                && current.ctime_nsec() == admitted.ctime_nsec(),
            "admitted storage file changed: {name}"
        );
        Ok(())
    }
}

fn descriptor_name(fidelity: Fidelity) -> &'static str {
    if fidelity == Fidelity::Volumes {
        "volumes.json"
    } else {
        "storage.json"
    }
}

fn budget(deadline: Instant) -> Result<()> {
    ensure!(Instant::now() < deadline, "storage descriptor deadline");
    Ok(())
}

fn archive_path(kind: StorageKind, id: &str) -> Result<String> {
    ensure!(id.len() <= 128, "storage identity exceeds limit");
    kata_sys_util::validate::verify_id(id)?;
    let directory = if kind == StorageKind::Rootfs {
        "rootfs"
    } else {
        "fs"
    };
    Ok(format!("{directory}/{id}.tar"))
}

pub(super) fn open_child(parent: &File, name: &str, directory: bool) -> Result<File> {
    // All callers supply one validated component, never a caller-chosen path.
    ensure!(
        !name.is_empty() && name != "." && name != ".." && !name.contains('/'),
        "invalid artifact component"
    );
    let name = CString::new(name)?;
    let flags = libc::O_RDONLY
        | libc::O_NOFOLLOW
        | libc::O_CLOEXEC
        | libc::O_NONBLOCK
        | if directory { libc::O_DIRECTORY } else { 0 };
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("open storage artifact");
    }
    // Safe: a successful openat returns a new owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    ensure!(
        metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o022 == 0,
        "storage artifact is not privately controlled"
    );
    ensure!(
        if directory {
            metadata.is_dir()
        } else {
            metadata.is_file() && metadata.nlink() == 1
        },
        "storage artifact has an invalid type or hardlink"
    );
    Ok(file)
}

pub(super) fn verify_root(root: &SnapshotSource) -> Result<()> {
    root.verify_current()?;
    let metadata = root.handle.metadata()?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "storage artifact root is not owned and private"
    );
    Ok(())
}

impl StorageDescriptor {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == 1 && self.plan.version == 1,
            "unsupported storage descriptor version"
        );
        ensure!(
            !self.plan.resources.is_empty()
                && self.plan.resources.len() <= 256
                && self.archives.len() <= 256,
            "invalid storage descriptor size"
        );
        let mut expected = HashMap::new();
        let mut ids = HashSet::new();
        for resource in &self.plan.resources {
            archive_path(resource.kind, &resource.id)?;
            ensure!(ids.insert(&resource.id), "duplicate storage resource");
            if resource.policy == StoragePolicy::Private
                && (resource.kind == StorageKind::Volume || self.plan.fidelity != Fidelity::Volumes)
            {
                expected.insert(&resource.id, resource.kind);
            }
        }
        ensure!(
            expected.len() == self.archives.len(),
            "storage archive inventory differs from plan"
        );
        let mut seen = HashSet::new();
        for record in &self.archives {
            ensure!(
                seen.insert(&record.resource_id)
                    && expected.get(&record.resource_id) == Some(&record.kind),
                "storage archive identity differs from plan"
            );
            ensure!(
                record.path == archive_path(record.kind, &record.resource_id)?
                    && record.logical_bytes > 0
                    && record.logical_bytes % 512 == 0
                    && (0..1_000_000_000).contains(&record.modified_nanoseconds),
                "invalid storage archive record"
            );
        }
        Ok(())
    }

    fn open_archives(
        &self,
        root: &SnapshotSource,
        check_capture_shape: bool,
        deadline: Instant,
    ) -> Result<HashMap<String, AdmittedFile>> {
        self.validate()?;
        verify_root(root)?;
        let mut files = HashMap::new();
        for record in &self.archives {
            budget(deadline)?;
            let (directory, name) = record.path.split_once('/').unwrap();
            let directory = open_child(&root.handle, directory, true)?;
            let file = open_child(&directory, name, false)?;
            let metadata = file.metadata()?;
            ensure!(
                metadata.len() == record.logical_bytes,
                "storage archive size changed"
            );
            if check_capture_shape {
                ensure!(
                    metadata.mtime() == record.modified_seconds
                        && metadata.mtime_nsec() == record.modified_nanoseconds,
                    "storage archive changed before sealing"
                );
            }
            files.insert(record.resource_id.clone(), AdmittedFile { file, metadata });
        }
        root.verify_current()?;
        Ok(files)
    }

    /// Seal only after all archive writers joined and their final syncs passed.
    /// VM capture has its own manifest; neither descriptor is an operation journal.
    pub fn seal(&self, root: &SnapshotSource, deadline: Instant) -> Result<()> {
        budget(deadline)?;
        self.open_archives(root, true, deadline)?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() as u64 <= MAX_DESCRIPTOR,
            "storage descriptor exceeds limit"
        );
        seal_document(root, descriptor_name(self.plan.fidelity), &bytes, deadline)
    }

    pub fn volumes(&self) -> Self {
        let mut plan = self.plan.clone();
        plan.fidelity = Fidelity::Volumes;
        Self {
            version: self.version,
            plan,
            archives: self
                .archives
                .iter()
                .filter(|record| record.kind == StorageKind::Volume)
                .cloned()
                .collect(),
        }
    }
}

pub(super) fn seal_document(
    root: &SnapshotSource,
    name: &str,
    bytes: &[u8],
    deadline: Instant,
) -> Result<()> {
    verify_root(root)?;
    ensure!(
        bytes.len() as u64 <= MAX_DESCRIPTOR,
        "snapshot document exceeds limit"
    );
    match open_child(&root.handle, name, false) {
        Ok(_) => anyhow::bail!("storage descriptor already sealed"),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) => {}
        Err(error) => return Err(error),
    }
    let temporary = format!(".snapshot-storage-{}", uuid::Uuid::new_v4());
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(
            PathBuf::from(format!("/proc/self/fd/{}", root.handle.as_raw_fd())).join(&temporary),
        )?;
    file.write_all(&bytes)?;
    file.sync_all().context("sync storage descriptor")?;
    budget(deadline)?;
    common::snapshot::operation::rename_noreplace(
        root.handle.as_ref(),
        OsStr::new(&temporary),
        OsStr::new(name),
    )?;
    // The final name alone is not a completion receipt. A directory-sync
    // failure must fence this candidate until the operation reconciles it.
    root.handle
        .sync_all()
        .context("sync storage descriptor directory")?;
    root.verify_current()?;
    budget(deadline)
}

impl LoadedStorage {
    /// The caller admits a verified transfer or trusted local capture before
    /// calling this loader. The activation may change and fidelity may decrease;
    /// task/resource identities and policies remain bound to the sealed plan.
    /// Pin every payload descriptor before creating trees.
    pub fn load(root: SnapshotSource, expected: &StoragePlan, deadline: Instant) -> Result<Self> {
        budget(deadline)?;
        verify_root(&root)?;
        let file = open_child(&root.handle, descriptor_name(expected.fidelity), false)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.len() <= MAX_DESCRIPTOR,
            "storage descriptor exceeds limit"
        );
        let mut bytes = Vec::new();
        (&file).take(MAX_DESCRIPTOR + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= MAX_DESCRIPTOR,
            "storage descriptor grew beyond limit"
        );
        let mut descriptor: StorageDescriptor = serde_json::from_slice(&bytes)?;
        ensure!(
            matches!(
                (descriptor.plan.fidelity, expected.fidelity),
                (Fidelity::Memory, _)
                    | (Fidelity::Rootfs, Fidelity::Rootfs | Fidelity::Volumes)
                    | (Fidelity::Volumes, Fidelity::Volumes)
            ),
            "requested snapshot fidelity exceeds captured fidelity"
        );
        // Validate the original archive inventory before selecting a lower
        // restore mode. A lower request cannot excuse an incomplete capture.
        descriptor.validate()?;
        let mut admitted = expected.clone();
        admitted.activation_id = descriptor.plan.activation_id.clone();
        admitted.fidelity = descriptor.plan.fidelity;
        ensure!(
            descriptor.plan == admitted,
            "storage descriptor differs from admitted plan"
        );
        descriptor.plan.fidelity = expected.fidelity;
        // Portable manifests check logical size. The per-operation metadata
        // describes the admitted local files, including reconstructed archives.
        let files = descriptor.open_archives(&root, false, deadline)?;
        budget(deadline)?;
        Ok(Self {
            root,
            descriptor,
            document: AdmittedFile { file, metadata },
            files,
        })
    }

    /// Check the paths still name the objects pinned at admission. Use the
    /// admitted descriptor and archives for the rest of this Prepare call.
    pub(super) fn verify_current(&self, deadline: Instant) -> Result<()> {
        budget(deadline)?;
        verify_root(&self.root)?;
        self.document.verify_current(
            &self.root.handle,
            descriptor_name(self.descriptor.plan.fidelity),
        )?;
        for record in &self.descriptor.archives {
            budget(deadline)?;
            let (directory, name) = record.path.split_once('/').unwrap();
            let directory = open_child(&self.root.handle, directory, true)?;
            self.files[&record.resource_id].verify_current(&directory, name)?;
        }
        self.root.verify_current()?;
        budget(deadline)
    }

    pub fn rootfs(&self, task: &str, deadline: Instant) -> Result<Option<RootfsRestore>> {
        budget(deadline)?;
        if self.descriptor.plan.fidelity == Fidelity::Volumes {
            return Ok(None);
        }
        let roots: Vec<_> = self
            .descriptor
            .plan
            .resources
            .iter()
            .filter(|resource| {
                resource.kind == StorageKind::Rootfs
                    && resource.tasks.iter().any(|consumer| consumer == task)
            })
            .collect();
        ensure!(
            roots.len() == 1,
            "restore task has no unique rootfs archive"
        );
        let file = self
            .files
            .get(&roots[0].id)
            .context("missing task rootfs archive")?;
        Ok(Some(RootfsRestore {
            // Reopen the held object, not its mutable pathname. try_clone()
            // shares a seek cursor and cannot serve concurrent rootfs consumers.
            archive: OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(format!("/proc/self/fd/{}", file.file.as_raw_fd()))?,
            deadline,
        }))
    }

    /// Restore only captured private volumes; caller-owned directory metadata
    /// stays intact. Live and regenerated resources are supplied by the caller.
    pub fn restore_volumes(
        &mut self,
        destinations: &HashMap<String, SnapshotSource>,
        deadline: Instant,
    ) -> Result<()> {
        budget(deadline)?;
        let records: Vec<_> = self
            .descriptor
            .archives
            .iter()
            .filter(|record| record.kind == StorageKind::Volume)
            .collect();
        ensure!(
            destinations.len() == records.len(),
            "private volume destination inventory differs"
        );
        let mounts = SnapshotMountTable::read()?;
        let artifact = mounts.location(&self.root)?;
        let mut locations = Vec::new();
        for record in &records {
            let target = destinations
                .get(&record.resource_id)
                .context("missing private volume destination")?;
            target.verify_current()?;
            ensure!(
                !target.readonly && target.handle.metadata()?.is_dir(),
                "private volume destination is not writable"
            );
            mounts.reject_nested_mounts(target)?;
            let location = mounts.location(target)?;
            ensure!(
                !location.overlaps(&artifact)
                    && locations.iter().all(|other| !location.overlaps(other)),
                "private volume destination overlaps another resource or artifact"
            );
            ensure!(
                std::fs::read_dir(format!("/proc/self/fd/{}", target.handle.as_raw_fd()))?
                    .next()
                    .is_none(),
                "private volume destination is not empty"
            );
            locations.push(location);
        }
        for record in records {
            budget(deadline)?;
            let target = &destinations[&record.resource_id];
            archive::extract(
                &mut self.files.get_mut(&record.resource_id).unwrap().file,
                target,
                false,
                deadline,
            )?;
            target.handle.sync_all()?;
            target.verify_current()?;
        }
        budget(deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::super::storage::BoundStoragePlan;
    use super::*;
    use common::snapshot::operation::StorageResource;
    use resource::snapshot::{SnapshotMount, SnapshotResourceBinding};
    use std::path::Path;
    use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

    fn fixture(root: &Path) -> (StoragePlan, SnapshotSource, Instant) {
        let deadline = Instant::now() + Duration::from_secs(20);
        for name in ["root", "data", "live", "output", "destination"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        fs::write(root.join("root/root-byte"), b"root state").unwrap();
        fs::write(root.join("data/volume-byte"), b"volume state").unwrap();
        fs::write(root.join("live/current"), b"never archived").unwrap();
        let definitions = [
            ("root", "/", StorageKind::Rootfs, StoragePolicy::Private),
            ("data", "/data", StorageKind::Volume, StoragePolicy::Private),
            (
                "live",
                "/live",
                StorageKind::Volume,
                StoragePolicy::ExternalLive,
            ),
        ];
        let plan = StoragePlan {
            version: 1,
            activation_id: "activation".into(),
            fidelity: Fidelity::Memory,
            resources: definitions
                .iter()
                .map(|(id, _, kind, policy)| StorageResource {
                    id: id.to_string(),
                    kind: *kind,
                    policy: *policy,
                    tasks: vec!["main".into()],
                })
                .collect(),
        };
        let bindings = definitions
            .iter()
            .map(|(id, destination, _, _)| SnapshotResourceBinding {
                id: id.to_string(),
                mount: SnapshotMount {
                    destination: (*destination).into(),
                    source: SnapshotSource::open(&root.join(id), false).unwrap(),
                },
            })
            .collect();
        let bound =
            BoundStoragePlan::resolve(&plan, &["main".into()], vec![("main".into(), bindings)])
                .unwrap();
        fs::set_permissions(root.join("output"), fs::Permissions::from_mode(0o700)).unwrap();
        let output = SnapshotSource::open(&root.join("output"), false).unwrap();
        let archives = bound.capture(&output, Fidelity::Memory, deadline).unwrap();
        let descriptor = StorageDescriptor {
            version: 1,
            plan: plan.clone(),
            archives,
        };
        descriptor.seal(&output, deadline).unwrap();
        descriptor.volumes().seal(&output, deadline).unwrap();
        (plan, output, deadline)
    }

    #[test]
    fn checkpoint_storage_restore_rebinds_activation_but_rejects_policy_and_task_changes() {
        let temporary = tempfile::tempdir().unwrap();
        let (plan, output, deadline) = fixture(temporary.path());
        let mut current = plan.clone();
        current.activation_id = "new-worker-activation".into();
        assert!(LoadedStorage::load(output.clone(), &current, deadline).is_ok());
        current.resources[0].policy = StoragePolicy::ExternalLive;
        assert!(LoadedStorage::load(output.clone(), &current, deadline).is_err());
        current = plan.clone();
        current.resources[0].tasks = vec!["unexpected-task".into()];
        assert!(LoadedStorage::load(output.clone(), &current, deadline).is_err());
        // Even a volume descriptor placed under the full descriptor name
        // cannot authorize MEMORY/ROOTFS restoration.
        fs::copy(
            output.path.join("volumes.json"),
            output.path.join("storage.json"),
        )
        .unwrap();
        assert!(LoadedStorage::load(output.clone(), &plan, deadline).is_err());
        current = plan;
        current.fidelity = Fidelity::Rootfs;
        assert!(LoadedStorage::load(output, &current, deadline).is_err());
    }

    #[test]
    fn checkpoint_storage_restore_allows_only_declared_fidelity_downgrades() {
        for captured in [Fidelity::Memory, Fidelity::Rootfs, Fidelity::Volumes] {
            let temporary = tempfile::tempdir().unwrap();
            let (plan, output, deadline) = fixture(temporary.path());
            let path = output.path.join("storage.json");
            let mut descriptor: StorageDescriptor =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            descriptor.plan.fidelity = captured;
            if captured == Fidelity::Volumes {
                descriptor
                    .archives
                    .retain(|record| record.kind == StorageKind::Volume);
            }
            // Keep the same full descriptor path even for VOLUMES to prove
            // escalation rejection depends on its sealed capability, not ENOENT.
            fs::write(&path, serde_json::to_vec(&descriptor).unwrap()).unwrap();
            fs::write(
                output.path.join("volumes.json"),
                serde_json::to_vec(&descriptor.volumes()).unwrap(),
            )
            .unwrap();
            for requested in [Fidelity::Memory, Fidelity::Rootfs, Fidelity::Volumes] {
                let allowed = captured == Fidelity::Memory
                    || requested == Fidelity::Volumes
                    || captured == requested;
                let mut current = plan.clone();
                current.activation_id = "destination-activation".into();
                current.fidelity = requested;
                let loaded = LoadedStorage::load(output.clone(), &current, deadline);
                assert_eq!(
                    loaded.is_ok(),
                    allowed,
                    "captured {:?}, requested {:?}",
                    captured,
                    requested
                );
                if let Ok(loaded) = loaded {
                    assert_eq!(loaded.descriptor.plan.fidelity, requested);
                    assert_eq!(
                        loaded.rootfs("main", deadline).unwrap().is_some(),
                        requested != Fidelity::Volumes
                    );
                }
            }
        }
    }

    #[test]
    fn checkpoint_storage_descriptor_restores_fresh_trees_and_independent_volumes() {
        let temporary = tempfile::tempdir().unwrap();
        let (plan, output, deadline) = fixture(temporary.path());
        let original = fs::read(output.path.join("storage.json")).unwrap();
        let descriptor: StorageDescriptor = serde_json::from_slice(&original).unwrap();
        let before = fs::read_dir(&output.path).unwrap().count();
        assert!(descriptor.seal(&output, deadline).is_err());
        assert_eq!(fs::read_dir(&output.path).unwrap().count(), before);
        assert_eq!(
            fs::read(output.path.join("storage.json")).unwrap(),
            original
        );
        let mut loaded = LoadedStorage::load(output.clone(), &plan, deadline).unwrap();
        assert!(loaded.rootfs("unknown", deadline).is_err());
        let mut rootfs = loaded.rootfs("main", deadline).unwrap().unwrap();
        let root = temporary.path().join("fresh-root");
        fs::create_dir(&root).unwrap();
        archive::extract(
            &mut rootfs.archive,
            &SnapshotSource::open(&root, false).unwrap(),
            true,
            deadline,
        )
        .unwrap();
        use std::io::Seek;
        let mut second_loan = loaded.rootfs("main", deadline).unwrap().unwrap();
        assert_eq!(second_loan.archive.stream_position().unwrap(), 0);
        assert!(rootfs.archive.stream_position().unwrap() > 0);
        assert_eq!(fs::read(root.join("root-byte")).unwrap(), b"root state");
        assert!(!root.join("live/current").exists());
        let destination = temporary.path().join("destination");
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o710)).unwrap();
        let before = fs::metadata(&destination).unwrap();
        let targets = HashMap::from([(
            "data".into(),
            SnapshotSource::open(&destination, false).unwrap(),
        )]);
        loaded.restore_volumes(&targets, deadline).unwrap();
        assert_eq!(
            fs::read(destination.join("volume-byte")).unwrap(),
            b"volume state"
        );
        let after = fs::metadata(&destination).unwrap();
        assert_eq!(
            (before.uid(), before.gid(), before.mode()),
            (after.uid(), after.gid(), after.mode())
        );
        let mut volumes = plan.clone();
        volumes.fidelity = Fidelity::Volumes;
        // The independently transferable subset has no full artifact inventory,
        // native metadata, full descriptor or rootfs archive.
        assert!(!output.path.join("artifact.json").exists());
        fs::remove_file(output.path.join("storage.json")).unwrap();
        fs::remove_dir_all(output.path.join("rootfs")).unwrap();
        let mut loaded = LoadedStorage::load(output, &volumes, deadline).unwrap();
        assert!(loaded.rootfs("main", deadline).unwrap().is_none());
        let fresh = temporary.path().join("volumes-only");
        fs::create_dir(&fresh).unwrap();
        loaded
            .restore_volumes(
                &HashMap::from([("data".into(), SnapshotSource::open(&fresh, false).unwrap())]),
                deadline,
            )
            .unwrap();
        assert_eq!(
            fs::read(fresh.join("volume-byte")).unwrap(),
            b"volume state"
        );
    }

    #[test]
    fn checkpoint_storage_descriptor_rejects_inventory_paths_links_and_size_changes() {
        for mutation in [
            "path",
            "missing",
            "duplicate",
            "plan",
            "size",
            "symlink",
            "hardlink",
            "root-permissions",
        ] {
            let temporary = tempfile::tempdir().unwrap();
            let (plan, output, deadline) = fixture(temporary.path());
            let path = output.path.join("storage.json");
            let mut descriptor: StorageDescriptor =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            let record = &descriptor.archives[0];
            let archive = output.path.join(&record.path);
            match mutation {
                "root-permissions" => {
                    fs::set_permissions(&output.path, fs::Permissions::from_mode(0o770)).unwrap()
                }
                "path" => descriptor.archives[0].path = "../escape.tar".into(),
                "missing" => {
                    descriptor.archives.pop();
                }
                "duplicate" => descriptor.archives.push(descriptor.archives[0].clone()),
                "plan" => descriptor.plan.resources[0].tasks = vec!["unexpected-task".into()],
                "size" => {
                    OpenOptions::new()
                        .write(true)
                        .open(&archive)
                        .unwrap()
                        .set_len(1)
                        .unwrap();
                }
                "symlink" => {
                    fs::rename(&archive, output.path.join("real.tar")).unwrap();
                    std::os::unix::fs::symlink("../real.tar", &archive).unwrap();
                }
                "hardlink" => {
                    fs::hard_link(&archive, output.path.join("alias.tar")).unwrap();
                }
                _ => unreachable!(),
            }
            fs::write(path, serde_json::to_vec(&descriptor).unwrap()).unwrap();
            assert!(
                LoadedStorage::load(output, &plan, deadline).is_err(),
                "accepted {} mutation",
                mutation
            );
        }
    }

    #[test]
    fn checkpoint_storage_rejects_changes_between_admission_and_prepare() {
        for (path, mutation) in [
            ("storage.json", "replace"),
            ("fs/data.tar", "replace"),
            ("fs/data.tar", "truncate"),
            ("fs/data.tar", "permissions"),
            ("fs/data.tar", "hardlink"),
        ] {
            let temporary = tempfile::tempdir().unwrap();
            let (plan, output, deadline) = fixture(temporary.path());
            let loaded = LoadedStorage::load(output.clone(), &plan, deadline).unwrap();
            loaded.verify_current(deadline).unwrap();
            let path = output.path.join(path);
            match mutation {
                "replace" => {
                    let contents = fs::read(&path).unwrap();
                    fs::rename(&path, output.path.join("original")).unwrap();
                    fs::write(&path, contents).unwrap();
                }
                "truncate" => OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_len(512)
                    .unwrap(),
                "permissions" => {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap()
                }
                "hardlink" => fs::hard_link(&path, output.path.join("alias")).unwrap(),
                _ => unreachable!(),
            }
            assert!(
                loaded.verify_current(deadline).is_err(),
                "accepted {mutation} of {path:?}"
            );
        }
    }

    #[test]
    fn checkpoint_storage_descriptor_preflights_all_destinations_before_writes() {
        let temporary = tempfile::tempdir().unwrap();
        let (plan, output, deadline) = fixture(temporary.path());
        let mut loaded = LoadedStorage::load(output.clone(), &plan, deadline).unwrap();
        let destination = temporary.path().join("destination");
        fs::write(destination.join("existing"), b"retain").unwrap();
        let targets = HashMap::from([(
            "data".into(),
            SnapshotSource::open(&destination, false).unwrap(),
        )]);
        assert!(loaded.restore_volumes(&targets, deadline).is_err());
        assert!(!destination.join("volume-byte").exists());
        assert_eq!(fs::read(destination.join("existing")).unwrap(), b"retain");
        fs::remove_file(destination.join("existing")).unwrap();
        assert!(loaded.restore_volumes(&targets, Instant::now()).is_err());
        assert!(fs::read_dir(&destination).unwrap().next().is_none());
        assert!(loaded
            .restore_volumes(&HashMap::from([("data".into(), output)]), deadline)
            .is_err());
        assert!(loaded.restore_volumes(&HashMap::new(), deadline).is_err());
    }
}
