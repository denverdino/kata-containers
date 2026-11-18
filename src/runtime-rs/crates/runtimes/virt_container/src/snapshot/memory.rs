// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap,
    fs::{self, File},
    io::Read,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{ensure, Context, Result};
use async_trait::async_trait;
use common::{
    snapshot::{
        operation::{Fidelity, StorageKind, StoragePlan, StoragePolicy},
        RestoreOptions, SourceDisposition,
    },
    types::{
        CheckpointSandboxRequest, RestoreSandboxInfo, RestoreSandboxRequest, RestoredSandboxTask,
        SandboxRestoreTask,
    },
    CheckpointContext, SandboxCheckpointRestore,
};
use oci_spec::runtime::Spec;
use resource::snapshot::{
    immutable_rootfs_digest, SnapshotMountTable, SnapshotSource, TaskResourceDeclarations,
    RESOURCES_ANNOTATION,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{sync::Mutex, time::Instant};

use super::{
    storage::BoundStoragePlan,
    storage_descriptor::{
        open_child, seal_document, verify_root, LoadedStorage, StorageDescriptor,
    },
};
use crate::{container_manager::VirtContainerManager, sandbox::VirtSandbox};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SavedTask {
    pub checkpoint_key: String,
    pub task_id: String,
    pub bundle: String,
    pub spec: Spec,
    pub lower_path: PathBuf,
    pub lower_device: u64,
    pub lower_inode: u64,
    pub guest_rootfs: String,
    pub guest_mounts: Vec<oci_spec::runtime::Mount>,
    pub immutable_mounts: Vec<SavedImmutableMount>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SavedImmutableMount {
    pub destination: PathBuf,
    pub path: PathBuf,
    pub device: u64,
    pub inode: u64,
}

impl SavedTask {
    pub(crate) fn validate_request(&self, task: &SandboxRestoreTask, spec: &Spec) -> Result<()> {
        ensure!(
            task.task_id == self.task_id
                && task.checkpoint_key == self.checkpoint_key
                && task.bundle == self.bundle
                && !task.terminal,
            "restore task binding changed"
        );
        let saved = TaskResourceDeclarations::parse(self.spec.annotations().as_ref())?
            .context("missing saved resources")?;
        let current = TaskResourceDeclarations::parse(spec.annotations().as_ref())?
            .context("missing restore resources")?;
        ensure!(
            saved.resources.len() == current.resources.len()
                && saved
                    .resources
                    .iter()
                    .zip(&current.resources)
                    .all(|(a, b)| a == b),
            "restore resource bindings changed"
        );
        let mut current_spec = spec.clone();
        let mut annotations = current_spec.annotations().clone().unwrap_or_default();
        annotations.insert(
            RESOURCES_ANNOTATION.into(),
            self.spec.annotations().as_ref().unwrap()[RESOURCES_ANNOTATION].clone(),
        );
        current_spec.set_annotations(Some(annotations));
        ensure!(
            current_spec == self.spec,
            "restore OCI specification changed"
        );
        let root = spec.root().as_ref().context("missing restore root")?;
        let lower = if root.path().is_absolute() {
            root.path().clone()
        } else {
            Path::new(&task.bundle).join(root.path())
        };
        let lower = SnapshotSource::open(&lower, true)?;
        let metadata = lower.handle.metadata()?;
        let content_bound = immutable_rootfs_digest(self.spec.annotations().as_ref())?.is_some();
        ensure!(
            lower.path == self.lower_path
                && (content_bound
                    || (metadata.dev() == self.lower_device && metadata.ino() == self.lower_inode)),
            "same-Worker immutable lower rootfs changed"
        );
        lower.verify_current()?;
        ensure!(
            self.immutable_mounts.len()
                == current
                    .resources
                    .iter()
                    .filter(|resource| resource.destination != "/"
                        && resource.policy == resource::snapshot::ResourcePolicy::Immutable)
                    .count()
                && self
                    .immutable_mounts
                    .iter()
                    .map(|mount| &mount.destination)
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    == self.immutable_mounts.len(),
            "immutable volume identity inventory changed"
        );
        for saved_mount in &self.immutable_mounts {
            let declaration = current
                .resources
                .iter()
                .find(|resource| Path::new(&resource.destination) == saved_mount.destination)
                .context("immutable volume declaration disappeared")?;
            let mount = spec
                .mounts()
                .as_ref()
                .into_iter()
                .flatten()
                .find(|mount| mount.destination() == &saved_mount.destination)
                .context("immutable volume mount disappeared")?;
            let source = SnapshotSource::open(
                mount
                    .source()
                    .as_ref()
                    .context("immutable volume source missing")?,
                true,
            )?;
            let metadata = source.handle.metadata()?;
            ensure!(
                source.path == saved_mount.path
                    && (declaration.content_digest.is_some()
                        || (metadata.dev() == saved_mount.device
                            && metadata.ino() == saved_mount.inode)),
                "same-Worker immutable volume backing changed"
            );
            source.verify_current()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Shape {
    device: u64,
    inode: u64,
    bytes: u64,
    seconds: i64,
    nanoseconds: i64,
}

impl Shape {
    fn of(file: &File) -> Result<Self> {
        let m = file.metadata()?;
        ensure!(m.is_file(), "snapshot payload is not a file");
        Ok(Self {
            device: m.dev(),
            inode: m.ino(),
            bytes: m.len(),
            seconds: m.mtime(),
            nanoseconds: m.mtime_nsec(),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    path: PathBuf,
    shape: Shape,
    sha256: String,
}

impl Asset {
    fn admit(path: &Path, digest: &str) -> Result<Self> {
        let asset = Self {
            path: path.into(),
            shape: Shape::of(&File::open(path)?)?,
            sha256: digest.into(),
        };
        asset.verify_local()?;
        Ok(asset)
    }
    fn capture(path: &Path, deadline: Instant) -> Result<Self> {
        let mut file = File::open(path)?;
        let shape = Shape::of(&file)?;
        let mut hash = Sha256::new();
        let mut buffer = [0; 64 * 1024];
        loop {
            ensure!(Instant::now() < deadline, "asset digest deadline");
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        ensure!(Shape::of(&file)? == shape, "asset changed while hashing");
        Ok(Self {
            path: path.into(),
            shape,
            sha256: hash
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        })
    }
    fn verify_local(&self) -> Result<()> {
        ensure!(
            self.sha256.len() == 64 && self.sha256.bytes().all(|v| v.is_ascii_hexdigit()),
            "invalid asset digest"
        );
        ensure!(
            Shape::of(&File::open(&self.path)?)? == self.shape,
            "verified local asset changed"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    sandbox_id: String,
    backend: String,
    generation: u64,
    cache_boot_id: Option<String>,
    config: serde_json::Value,
    plan: StoragePlan,
    tasks: Vec<SavedTask>,
    device_ids: Vec<String>,
    assets: Vec<Asset>,
    native_files: std::collections::BTreeMap<String, Shape>,
}

fn require_profile(plan: &StoragePlan, tasks: usize) -> Result<()> {
    ensure!(
        tasks > 0 && tasks <= 128 && !plan.resources.is_empty() && plan.resources.len() <= 256,
        "snapshot task or resource inventory exceeds the supported bound"
    );
    ensure!(
        plan.resources
            .iter()
            .filter(|resource| resource.kind == StorageKind::Rootfs)
            .count()
            == tasks
            && plan
                .resources
                .iter()
                .filter(|resource| resource.kind == StorageKind::Rootfs)
                .all(|resource| resource.policy == StoragePolicy::Private
                    && resource.tasks.len() == 1),
        "each task requires a private managed rootfs"
    );
    Ok(())
}

fn asset_paths(
    config: &kata_types::config::hypervisor::Hypervisor,
    backend: &str,
    digests: Option<&HashMap<String, String>>,
) -> Result<Vec<PathBuf>> {
    let mut paths = vec![
        PathBuf::from("/proc/self/exe"),
        PathBuf::from(&config.boot_info.kernel),
        PathBuf::from(&config.boot_info.image),
    ];
    match backend {
        "dragonball" => {}
        "clh" => paths.extend([
            PathBuf::from(&config.path),
            PathBuf::from(&config.shared_fs.virtio_fs_daemon),
        ]),
        _ => anyhow::bail!("MEMORY asset profile is unsupported"),
    }
    ensure!(
        paths.iter().all(|path| path.is_absolute())
            && paths.iter().collect::<std::collections::HashSet<_>>().len() == paths.len(),
        "MEMORY asset paths must be distinct absolute paths"
    );
    if let Some(digests) = digests {
        ensure!(
            digests.len() == paths.len()
                && paths
                    .iter()
                    .all(|path| digests.contains_key(path.to_string_lossy().as_ref())),
            "verified asset digest inventory differs from backend"
        );
    }
    Ok(paths)
}

impl Manifest {
    fn load(root: &SnapshotSource) -> Result<Self> {
        Self::load_admitted(root, false, None)
    }

    fn load_admitted(
        root: &SnapshotSource,
        transferred_snapshot: bool,
        verified_assets: Option<&HashMap<String, String>>,
    ) -> Result<Self> {
        verify_root(root)?;
        let file = open_child(&root.handle, "memory.json", false)?;
        ensure!(
            file.metadata()?.len() <= 2 * 1024 * 1024,
            "MEMORY manifest exceeds limit"
        );
        let mut data = Vec::new();
        file.take(2 * 1024 * 1024 + 1).read_to_end(&mut data)?;
        ensure!(
            data.len() <= 2 * 1024 * 1024,
            "MEMORY manifest grew beyond limit"
        );
        let mut manifest: Self = serde_json::from_slice(&data)?;
        ensure!(
            manifest.version == 3 && manifest.generation > 0,
            "invalid MEMORY version or generation"
        );
        if !transferred_snapshot {
            if let Some(boot) = &manifest.cache_boot_id {
                ensure!(
                    *boot == hypervisor::snapshot::host_boot_id()?,
                    "local MEMORY cache belongs to another host boot"
                );
            }
        }
        require_profile(&manifest.plan, manifest.tasks.len())?;
        let native = open_child(&root.handle, "native", true)?;
        let names = super::artifact::directory_files(&native, true)?;
        ensure!(
            names == manifest.native_files.keys().cloned().collect::<Vec<_>>(),
            "MEMORY native inventory changed"
        );
        for (name, expected) in &mut manifest.native_files {
            let shape = Shape::of(&hypervisor::snapshot::open_native_file(&native, name)?)?;
            ensure!(
                if transferred_snapshot {
                    expected.bytes == shape.bytes
                } else {
                    *expected == shape
                },
                "local MEMORY payload changed"
            );
            *expected = shape;
        }
        let config: kata_types::config::hypervisor::Hypervisor =
            serde_json::from_value(manifest.config.clone())?;
        ensure!(
            manifest
                .assets
                .iter()
                .map(|asset| asset.path.clone())
                .collect::<Vec<_>>()
                == asset_paths(&config, &manifest.backend, verified_assets)?,
            "MEMORY asset inventory differs"
        );
        for asset in &mut manifest.assets {
            if let Some(digests) = verified_assets {
                ensure!(
                    digests.get(&asset.path.to_string_lossy().into_owned()) == Some(&asset.sha256),
                    "verified restore asset digest differs"
                );
                let shape = Shape::of(&File::open(&asset.path)?)?;
                ensure!(
                    shape.bytes == asset.shape.bytes,
                    "verified restore asset size differs"
                );
                asset.shape = shape;
            }
            asset.verify_local()?;
        }
        Ok(manifest)
    }
}

struct Capture {
    operation_id: String,
    bound: Arc<BoundStoragePlan>,
    manifest: Manifest,
    output: PathBuf,
    root: Option<SnapshotSource>,
    held: bool,
    hold_unknown: bool,
    sealed: bool,
    resumed: bool,
    released: bool,
}

struct Restore {
    operation_id: String,
    root: SnapshotSource,
    manifest: Manifest,
    storage: Option<LoadedStorage>,
    prepared: Option<RestoreSandboxInfo>,
    started: bool,
    released: bool,
}

pub(crate) struct KataSnapshot {
    sandbox: Arc<VirtSandbox>,
    containers: Arc<VirtContainerManager>,
    capture: Mutex<Option<Capture>>,
    restore: Mutex<Option<Restore>>,
    assets: tokio::sync::OnceCell<Vec<Asset>>,
}

impl KataSnapshot {
    async fn publish_filesystem_policy(
        &self,
        context: &CheckpointContext,
        phase: &str,
        bound: &BoundStoragePlan,
    ) -> Result<()> {
        if context.operation.plan.fidelity != Fidelity::Memory {
            return Ok(());
        }
        use resource::share_fs::snapshot_policy::{SnapshotFsPolicy, SnapshotFsResource};
        use std::convert::TryFrom;
        use std::time::{SystemTime, UNIX_EPOCH};
        let mut plan = context.operation.plan.clone();
        plan.activation_id.clear();
        let plan_identity: String = Sha256::digest(serde_json::to_vec(&plan)?)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let mut resources = Vec::new();
        for resource in &bound.resources {
            let policy = match resource.declaration.policy {
                StoragePolicy::ExternalLive => "external_live",
                StoragePolicy::Regenerated => "regenerated",
                _ => continue,
            };
            resource.source.verify_current()?;
            let metadata = resource.source.handle.metadata()?;
            resources.push(SnapshotFsResource {
                id: resource.declaration.id.clone(),
                policy: policy.into(),
                device: metadata.dev(),
                inode: metadata.ino(),
            });
        }
        resources.sort_by(|left, right| left.id.cmp(&right.id));
        let remaining = context.deadline.saturating_duration_since(Instant::now());
        let deadline_unix_ms =
            u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?
                .checked_add(u64::try_from(remaining.as_millis())?)
                .context("filesystem policy deadline overflow")?;
        self.sandbox
            .publish_filesystem_policy(
                &SnapshotFsPolicy {
                    version: 1,
                    phase: phase.into(),
                    operation_id: context.operation.identity.operation_id.clone(),
                    activation_id: context.operation.plan.activation_id.clone(),
                    plan_identity,
                    deadline_unix_ms,
                    resources,
                },
                context.deadline,
            )
            .await
    }

    pub(crate) fn new(sandbox: Arc<VirtSandbox>, containers: Arc<VirtContainerManager>) -> Self {
        Self {
            sandbox,
            containers,
            capture: Mutex::new(None),
            restore: Mutex::new(None),
            assets: tokio::sync::OnceCell::new(),
        }
    }
    async fn capture_assets(
        &self,
        deadline: Instant,
        digests: Option<&HashMap<String, String>>,
    ) -> Result<Vec<Asset>> {
        let config = self.sandbox.snapshot_config().await;
        let paths = asset_paths(&config, &self.sandbox.snapshot_backend().await, digests)?;
        let assets = self
            .assets
            .get_or_try_init(|| async {
                let mut assets = Vec::new();
                for path in paths {
                    assets.push(if let Some(digests) = digests {
                        Asset::admit(
                            &path,
                            digests
                                .get(&path.to_string_lossy().into_owned())
                                .context("verified asset path is missing")?,
                        )?
                    } else {
                        Asset::capture(&path, deadline)?
                    });
                }
                Ok::<_, anyhow::Error>(assets)
            })
            .await?;
        for asset in assets {
            asset.verify_local()?;
            if let Some(digests) = digests {
                ensure!(
                    digests.get(&asset.path.to_string_lossy().into_owned()) == Some(&asset.sha256),
                    "verified capture asset digest differs"
                );
            }
        }
        Ok(assets.clone())
    }
}

#[async_trait]
impl SandboxCheckpointRestore for KataSnapshot {
    async fn validate_checkpoint_sandbox(
        &self,
        req: &CheckpointSandboxRequest,
        context: &CheckpointContext,
    ) -> Result<()> {
        let options = common::snapshot::SnapshotOptions::parse(&req.options)?;
        ensure!(
            options.cache_boot_id.is_none() || context.operation.plan.fidelity == Fidelity::Memory,
            "node-cache persistence requires MEMORY capture"
        );
        require_profile(&context.operation.plan, req.tasks.len())?;
        self.sandbox
            .validate_snapshot_resource_policies(&context.operation.plan, context.deadline)
            .await?;
        let mut owner = tokio::time::timeout_at(context.deadline, self.capture.lock()).await?;
        ensure!(
            owner.is_none()
                || owner.as_ref().is_some_and(|s| s.operation_id
                    == context.operation.identity.operation_id
                    || s.resumed),
            "another native capture is owned"
        );
        let bound = self.containers.resolve_checkpoint_storage(context).await?;
        bound.validate_capture(context.operation.plan.fidelity)?;
        bound.validate_output(Path::new(&req.output_path))?;
        let tasks = self
            .containers
            .save_memory_tasks(&req.tasks, context)
            .await?;
        // Cleanup removes whole bundle/runtime trees. Exclude aliases too.
        let output = Path::new(&req.output_path);
        let parent =
            SnapshotSource::open(output.parent().context("missing output parent")?, false)?;
        let mounts = SnapshotMountTable::read()?;
        let mut location = mounts.location(&parent)?;
        location
            .path
            .push(output.file_name().context("missing output name")?);
        for path in tasks.iter().map(|task| PathBuf::from(&task.bundle)).chain([
            PathBuf::from(format!("/run/kata/{}", req.sandbox_id)),
            PathBuf::from(format!(
                "/run/kata-containers/shared/sandboxes/{}",
                req.sandbox_id
            )),
        ]) {
            if path.exists() {
                ensure!(
                    !location.overlaps(&mounts.location(&SnapshotSource::open(&path, false)?)?),
                    "snapshot output overlaps sandbox cleanup"
                );
            }
        }
        if context.operation.plan.fidelity == Fidelity::Memory {
            self.sandbox
                .snapshot_hypervisor()?
                .validate_snapshot(context.operation.sequence, context.deadline.into_std())
                .await?;
        }
        let manifest = Manifest {
            version: 3,
            cache_boot_id: options.cache_boot_id,
            sandbox_id: req.sandbox_id.clone(),
            backend: self.sandbox.snapshot_backend().await,
            generation: context.operation.sequence,
            config: serde_json::to_value(self.sandbox.snapshot_config().await)?,
            plan: context.operation.plan.clone(),
            tasks,
            device_ids: if context.operation.plan.fidelity == Fidelity::Memory {
                self.sandbox.snapshot_device_ids().await?
            } else {
                vec![]
            },
            assets: if context.operation.plan.fidelity == Fidelity::Memory {
                self.capture_assets(
                    context.deadline,
                    common::snapshot::SnapshotOptions::parse(&req.options)?
                        .asset_digests
                        .as_ref(),
                )
                .await?
            } else {
                vec![]
            },
            native_files: Default::default(),
        };
        *owner = Some(Capture {
            operation_id: context.operation.identity.operation_id.clone(),
            bound: Arc::new(bound),
            manifest,
            output: req.output_path.clone().into(),
            root: None,
            held: false,
            hold_unknown: false,
            sealed: false,
            resumed: false,
            released: false,
        });
        Ok(())
    }

    async fn checkpoint_sandbox(
        &self,
        _: &CheckpointSandboxRequest,
        context: &CheckpointContext,
    ) -> Result<()> {
        let mut owner = self.capture.lock().await;
        let session = owner.as_mut().context("capture ownership was lost")?;
        ensure!(
            session.operation_id == context.operation.identity.operation_id,
            "capture owner differs"
        );
        if session.sealed {
            return Ok(());
        }
        if let Some(root) = &session.root {
            // A retry may prove an existing sealed payload, never export again.
            super::artifact::verify(root, session.manifest.plan.fidelity)?;
            if session.manifest.plan.fidelity == Fidelity::Memory {
                let sealed = Manifest::load(root)?;
                ensure!(
                    sealed.generation == session.manifest.generation,
                    "capture generation changed"
                );
            }
            root.handle.sync_all()?;
            session.sealed = true;
            return Ok(());
        }
        ensure!(
            Instant::now() < context.deadline && !context.operation.uncertain,
            "capture budget expired or outcome unknown"
        );
        self.sandbox.snapshot_quiesce(context.deadline).await?;
        self.publish_filesystem_policy(context, "capture", &session.bound)
            .await?;
        let native_control = self.sandbox.snapshot_hypervisor()?;
        session.hold_unknown = true;
        native_control
            .hold_snapshot(session.manifest.generation, context.deadline.into_std())
            .await?;
        session.hold_unknown = false;
        session.held = true;
        fs::DirBuilder::new().mode(0o700).create(&session.output)?;
        let root = SnapshotSource::open(&session.output, false)?;
        session.root = Some(root.clone());
        verify_root(&root)?;
        session.bound.validate_output_source(&root)?;
        let fidelity = session.manifest.plan.fidelity;
        let native_directory = if fidelity == Fidelity::Memory {
            let proc_path = PathBuf::from(format!("/proc/self/fd/{}", root.handle.as_raw_fd()));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(proc_path.join("native"))?;
            Some(Arc::new(open_child(&root.handle, "native", true)?))
        } else {
            None
        };
        let bound = session.bound.clone();
        let output = root.clone();
        let deadline = context.deadline.into_std();
        let capture_started = std::time::Instant::now();
        let operation_id = context.operation.identity.operation_id.clone();
        let sandbox_id = context.operation.identity.sandbox_id.clone();
        let generation = session.manifest.generation;
        let persistence = if session.manifest.cache_boot_id.is_some() {
            hypervisor::snapshot::SnapshotPersistence::NodeCache
        } else {
            hypervisor::snapshot::SnapshotPersistence::Durable
        };
        let storage_job = tokio::task::spawn_blocking(move || {
            let started = std::time::Instant::now();
            let captured = bound.capture(&output, fidelity, deadline);
            info!(sl!(), "sandbox snapshot phase";
                "operation_id" => operation_id.as_str(),
                "sandbox_id" => sandbox_id.as_str(),
                "generation" => generation,
                "phase" => "capture-storage",
                "start_offset_ms" => started.duration_since(capture_started).as_secs_f64() * 1000.0,
                "duration_ms" => started.elapsed().as_secs_f64() * 1000.0,
                "success" => captured.is_ok());
            captured
        });
        let archives = if let Some(native_directory) = native_directory {
            // Join every writer on failure, retaining the VM hold throughout.
            let native_job = async {
                let started = std::time::Instant::now();
                let captured = native_control
                    .save_snapshot(generation, deadline, native_directory.clone(), persistence)
                    .await;
                info!(sl!(), "sandbox snapshot phase";
                    "operation_id" => context.operation.identity.operation_id.as_str(),
                    "sandbox_id" => context.operation.identity.sandbox_id.as_str(),
                    "generation" => generation,
                    "phase" => "capture-native",
                    "start_offset_ms" => started.duration_since(capture_started).as_secs_f64() * 1000.0,
                    "duration_ms" => started.elapsed().as_secs_f64() * 1000.0,
                    "success" => captured.is_ok());
                captured
            };
            let (native, archives) = tokio::join!(native_job, storage_job);
            native?;
            let archives = archives.context("storage capture supervisor failed")??;
            session.manifest.native_files =
                super::artifact::directory_files(&native_directory, true)?
                    .into_iter()
                    .map(|name| {
                        let shape = Shape::of(&hypervisor::snapshot::open_native_file(
                            &native_directory,
                            &name,
                        )?)?;
                        Ok((name, shape))
                    })
                    .collect::<Result<_>>()?;
            archives
        } else {
            storage_job
                .await
                .context("storage capture supervisor failed")??
        };
        let started = std::time::Instant::now();
        let storage = StorageDescriptor {
            version: 1,
            plan: session.manifest.plan.clone(),
            archives,
        };
        storage.seal(&root, deadline)?;
        if fidelity != Fidelity::Volumes {
            storage.volumes().seal(&root, deadline)?;
        }
        if fidelity == Fidelity::Memory {
            seal_document(
                &root,
                "memory.json",
                &serde_json::to_vec(&session.manifest)?,
                deadline,
            )?;
        }
        let config = self.sandbox.snapshot_config().await;
        super::artifact::seal(
            &root,
            fidelity,
            super::artifact::ArtifactIdentity {
                operation_id: context.operation.identity.operation_id.clone(),
                sandbox_id: context.operation.identity.sandbox_id.clone(),
                activation_id: context.operation.plan.activation_id.clone(),
                cache_boot_id: session.manifest.cache_boot_id.clone(),
                shape: (fidelity == Fidelity::Memory).then_some(super::artifact::ArtifactShape {
                    vcpus: config.cpu_info.default_vcpus as u32,
                    memory_mib: config.memory_info.default_memory,
                }),
            },
            deadline,
        )?;
        info!(sl!(), "sandbox snapshot phase";
            "operation_id" => context.operation.identity.operation_id.as_str(),
            "sandbox_id" => context.operation.identity.sandbox_id.as_str(),
            "generation" => generation,
            "phase" => "capture-seal",
            "duration_ms" => started.elapsed().as_secs_f64() * 1000.0);
        session.sealed = true;
        Ok(())
    }

    async fn finish_checkpoint_sandbox(
        &self,
        _: &CheckpointSandboxRequest,
        context: &CheckpointContext,
        disposition: SourceDisposition,
    ) -> Result<()> {
        let mut owner = self.capture.lock().await;
        let session = owner.as_mut().context("capture ownership was lost")?;
        ensure!(
            session.operation_id == context.operation.identity.operation_id && session.sealed,
            "unsealed capture cannot finish"
        );
        match disposition {
            SourceDisposition::Resume if !session.resumed => {
                self.start_cache_writeback(context, &session.manifest)
                    .await?;
                self.sandbox
                    .snapshot_hypervisor()?
                    .resume_snapshot(session.manifest.generation, context.deadline.into_std())
                    .await?;
                self.sandbox.snapshot_monitor().await?;
                session.resumed = true;
            }
            SourceDisposition::Release if !session.released => {
                self.sandbox.snapshot_retire();
                self.containers.retire_checkpoint_tasks(context).await?;
                self.start_cache_writeback(context, &session.manifest)
                    .await?;
                self.sandbox.snapshot_release(context).await?;
                session.released = true;
            }
            _ => {}
        }
        Ok(())
    }

    async fn cleanup_sandbox_checkpoint(
        &self,
        _: &CheckpointSandboxRequest,
        context: &CheckpointContext,
    ) -> Result<()> {
        let mut owner = self.capture.lock().await;
        if let Some(session) = owner.as_mut() {
            ensure!(
                session.operation_id == context.operation.identity.operation_id,
                "cleanup owner differs"
            );
            ensure!(!session.sealed, "sealed capture cannot be rolled back");
            ensure!(
                !session.hold_unknown,
                "native hold outcome requires supervised teardown"
            );
            if let Some(root) = &session.root {
                let commit = if session.manifest.plan.fidelity == Fidelity::Memory {
                    "memory.json"
                } else if session.manifest.plan.fidelity == Fidelity::Volumes {
                    "volumes.json"
                } else {
                    "storage.json"
                };
                match open_child(&root.handle, commit, false) {
                    Ok(_) => anyhow::bail!("visible MEMORY manifest requires reconciliation"),
                    Err(e)
                        if e.downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) => {}
                    Err(e) => return Err(e),
                }
            }
            if session.held && !session.resumed {
                self.sandbox
                    .snapshot_hypervisor()?
                    .resume_snapshot(session.manifest.generation, context.deadline.into_std())
                    .await?;
            }
            self.sandbox.snapshot_monitor().await?;
            session.resumed = true;
        }
        Ok(())
    }

    async fn validate_restore_sandbox(
        &self,
        req: &RestoreSandboxRequest,
        context: &CheckpointContext,
    ) -> Result<()> {
        require_profile(&context.operation.plan, req.tasks.len())?;
        self.sandbox
            .validate_snapshot_resource_policies(&context.operation.plan, context.deadline)
            .await?;
        self.sandbox
            .validate_memory_restore_target(context.deadline)
            .await?;
        let mut owner = self.restore.lock().await;
        ensure!(owner.is_none(), "restore already has a native owner");
        let root = SnapshotSource::open(Path::new(&req.checkpoint_path), false)?;
        let options = RestoreOptions::parse(&req.options)?;
        let (manifest, storage) = if context.operation.plan.fidelity == Fidelity::Memory {
            let manifest = Manifest::load_admitted(
                &root,
                options.transferred_snapshot,
                options.asset_digests.as_ref(),
            )?;
            ensure!(
                manifest.sandbox_id == req.sandbox_config.sandbox_id
                    && manifest.backend == self.sandbox.snapshot_backend().await
                    && manifest.config
                        == serde_json::to_value(self.sandbox.snapshot_config().await)?,
                "MEMORY backend configuration changed"
            );
            let mut plan = context.operation.plan.clone();
            plan.activation_id = manifest.plan.activation_id.clone();
            ensure!(
                plan == manifest.plan && manifest.tasks.len() == req.tasks.len(),
                "restore storage or task inventory changed"
            );
            for task in &req.tasks {
                let saved = manifest
                    .tasks
                    .iter()
                    .find(|saved| saved.task_id == task.task_id)
                    .context("restore task was not captured")?;
                let spec = serde_json::from_reader(File::open(
                    Path::new(&task.bundle).join("config.json"),
                )?)?;
                saved.validate_request(task, &spec)?;
            }
            let storage =
                LoadedStorage::load(root.clone(), &manifest.plan, context.deadline.into_std())?;
            ensure!(
                self.assets.set(manifest.assets.clone()).is_ok(),
                "restore asset receipt is already owned"
            );
            (manifest, storage)
        } else {
            // Data-only restore is independent of VM state and supports a new
            // destination activation using its declared current resources.
            let storage = LoadedStorage::load(
                root.clone(),
                &context.operation.plan,
                context.deadline.into_std(),
            )?;
            let manifest = Manifest {
                version: 1,
                cache_boot_id: None,
                sandbox_id: req.sandbox_config.sandbox_id.clone(),
                backend: self.sandbox.snapshot_backend().await,
                generation: context.operation.sequence,
                config: serde_json::Value::Null,
                plan: storage.descriptor.plan.clone(),
                tasks: vec![],
                device_ids: vec![],
                assets: vec![],
                native_files: Default::default(),
            };
            (manifest, storage)
        };
        *owner = Some(Restore {
            operation_id: context.operation.identity.operation_id.clone(),
            root,
            manifest,
            storage: Some(storage),
            prepared: None,
            started: false,
            released: false,
        });
        Ok(())
    }

    async fn prepare_restore_sandbox(
        &self,
        req: &RestoreSandboxRequest,
        context: &CheckpointContext,
    ) -> Result<RestoreSandboxInfo> {
        let mut owner = self.restore.lock().await;
        let session = owner.as_mut().context("restore ownership was lost")?;
        ensure!(
            session.operation_id == context.operation.identity.operation_id && !session.released,
            "restore owner differs"
        );
        if let Some(info) = &session.prepared {
            if session.manifest.plan.fidelity == Fidelity::Memory {
                self.sandbox.verify_memory_hold(context).await?;
            } else {
                self.sandbox.verify_cold_guest(context.deadline).await?;
                self.containers
                    .verify_cold_tasks(&req.tasks, context.deadline)
                    .await?;
            }
            return Ok(info.clone());
        }
        ensure!(
            !session.started,
            "partial restore requires supervised cleanup"
        );
        session.started = true;
        let mut storage = session.storage.take().context("admitted storage was lost")?;
        storage.verify_current(context.deadline.into_std())?;
        if session.manifest.plan.fidelity == Fidelity::Memory {
            self.sandbox
                .prepare_memory_host(session.manifest.device_ids.clone())
                .await?;
            self.containers
                .prepare_memory_tasks(&req.tasks, &session.manifest.tasks, &mut storage, context)
                .await?;
            let bound = self.containers.resolve_checkpoint_storage(context).await?;
            self.publish_filesystem_policy(context, "restore", &bound)
                .await?;
            let directory = Arc::new(open_child(&session.root.handle, "native", true)?);
            let image_path = self.sandbox.snapshot_config().await.boot_info.image;
            let asset = session
                .manifest
                .assets
                .iter()
                .find(|asset| asset.path == Path::new(&image_path))
                .context("verified PMEM boot image is missing")?;
            let image = Arc::new(File::open(&asset.path)?);
            ensure!(
                Shape::of(&image)? == asset.shape,
                "verified PMEM boot image changed"
            );
            // Native generations are transient to this activation. A captured
            // generation must not outrun the fresh manager's operation sequence.
            let started = std::time::Instant::now();
            let loaded = self
                .sandbox
                .snapshot_hypervisor()?
                .load_snapshot(
                    context.operation.sequence,
                    context.deadline.into_std(),
                    directory,
                    image,
                )
                .await;
            info!(sl!(), "sandbox snapshot phase";
                "operation_id" => context.operation.identity.operation_id.as_str(),
                "sandbox_id" => context.operation.identity.sandbox_id.as_str(),
                "generation" => context.operation.sequence,
                "phase" => "restore-held-load",
                "duration_ms" => started.elapsed().as_secs_f64() * 1000.0,
                "success" => loaded.is_ok());
            loaded?;
            self.sandbox.prepare_memory_guest().await?;
            self.sandbox.verify_memory_hold(context).await?;
        } else {
            self.sandbox.prepare_cold_guest(context.deadline).await?;
            self.containers
                .prepare_cold_tasks(&req.tasks, &mut storage, context)
                .await?;
        }
        let info = self
            .sandbox
            .memory_info(
                req.tasks
                    .iter()
                    .map(|task| RestoredSandboxTask {
                        checkpoint_key: task.checkpoint_key.clone(),
                        task_id: task.task_id.clone(),
                        rootfs_device_id: String::new(),
                    })
                    .collect(),
            )
            .await?;
        self.sandbox
            .watch_memory_tasks(self.containers.clone(), &info)?;
        session.prepared = Some(info.clone());
        Ok(info)
    }

    async fn complete_restore_sandbox(
        &self,
        _: &RestoreSandboxRequest,
        context: &CheckpointContext,
    ) -> Result<RestoreSandboxInfo> {
        let owner = self.restore.lock().await;
        let session = owner.as_ref().context("restore ownership was lost")?;
        ensure!(
            session.operation_id == context.operation.identity.operation_id && !session.released,
            "restore owner differs"
        );
        let info = session
            .prepared
            .clone()
            .context("restore is not prepared")?;
        if session.manifest.plan.fidelity == Fidelity::Memory {
            // Every host resource and task record is ready while native CPUs
            // remain held. Complete is the first permission to run the guest.
            self.sandbox.verify_memory_hold(context).await?;
            let started = std::time::Instant::now();
            let activated = async {
                self.sandbox.connect_memory_guest(context).await?;
                self.sandbox.activate_memory_guest(context.deadline).await
            }
            .await;
            info!(sl!(), "sandbox snapshot phase";
                "operation_id" => context.operation.identity.operation_id.as_str(),
                "sandbox_id" => context.operation.identity.sandbox_id.as_str(),
                "generation" => context.operation.sequence,
                "phase" => "restore-guest-refresh",
                "duration_ms" => started.elapsed().as_secs_f64() * 1000.0,
                "success" => activated.is_ok());
            activated?;
        } else {
            self.sandbox.snapshot_monitor().await?;
        }
        Ok(info)
    }

    async fn cleanup_restore_sandbox(&self, context: &CheckpointContext) -> Result<()> {
        let mut owner = self.restore.lock().await;
        let session = owner
            .as_mut()
            .context("restore cleanup ownership was lost")?;
        ensure!(
            session.operation_id == context.operation.identity.operation_id,
            "restore cleanup owner differs"
        );
        if session.released {
            return Ok(());
        }
        session.storage.take();
        self.sandbox.snapshot_retire();
        self.containers.abort_memory_tasks(context.deadline).await?;
        if session.manifest.plan.fidelity == Fidelity::Memory {
            self.sandbox.snapshot_release(context).await?;
        } else {
            self.sandbox.release_cold_guest(context.deadline).await?;
        }
        session.released = true;
        Ok(())
    }
}

impl KataSnapshot {
    async fn start_cache_writeback(
        &self,
        context: &CheckpointContext,
        manifest: &Manifest,
    ) -> Result<()> {
        if manifest.cache_boot_id.is_none() {
            return Ok(());
        }
        let started = std::time::Instant::now();
        let result = self
            .sandbox
            .snapshot_hypervisor()?
            .start_snapshot_writeback(manifest.generation, context.deadline.into_std())
            .await;
        info!(sl!(), "sandbox snapshot phase";
            "operation_id" => context.operation.identity.operation_id.as_str(),
            "sandbox_id" => context.operation.identity.sandbox_id.as_str(),
            "generation" => manifest.generation,
            "phase" => "capture-writeback",
            "duration_ms" => started.elapsed().as_secs_f64() * 1000.0,
            "success" => result.is_ok());
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::snapshot::operation::StorageResource;

    #[test]
    fn snapshot_profile_admits_multiple_private_rootfs_and_shared_volumes() {
        let mut plan = StoragePlan {
            version: 1,
            activation_id: "activation".into(),
            fidelity: Fidelity::Memory,
            resources: ["main", "sidecar"]
                .iter()
                .map(|task| StorageResource {
                    id: format!("rootfs-{task}"),
                    kind: StorageKind::Rootfs,
                    policy: StoragePolicy::Private,
                    tasks: vec![task.to_string()],
                })
                .collect(),
        };
        plan.resources.push(StorageResource {
            id: "shared".into(),
            kind: StorageKind::Volume,
            policy: StoragePolicy::Private,
            tasks: vec!["main".into(), "sidecar".into()],
        });
        for fidelity in [Fidelity::Memory, Fidelity::Rootfs, Fidelity::Volumes] {
            plan.fidelity = fidelity;
            assert!(require_profile(&plan, 2).is_ok());
        }
        assert!(require_profile(&plan, 1).is_err());
        assert!(require_profile(&plan, 0).is_err());
        plan.resources[0].tasks.push("sidecar".into());
        assert!(require_profile(&plan, 2).is_err());
    }

    #[test]
    fn memory_assets_bind_backend_executables() {
        let mut config = kata_types::config::hypervisor::Hypervisor::default();
        config.boot_info.kernel = "/kernel".into();
        config.boot_info.image = "/image".into();
        assert_eq!(asset_paths(&config, "dragonball", None).unwrap().len(), 3);
        assert!(asset_paths(&config, "clh", None).is_err());
        config.path = "/cloud-hypervisor".into();
        config.shared_fs.virtio_fs_daemon = "/virtiofsd".into();
        assert_eq!(
            asset_paths(&config, "clh", None).unwrap(),
            [
                "/proc/self/exe",
                "/kernel",
                "/image",
                "/cloud-hypervisor",
                "/virtiofsd"
            ]
            .iter()
            .map(PathBuf::from)
            .collect::<Vec<_>>()
        );
        for (backend, paths) in [
            ("dragonball", vec!["/proc/self/exe", "/kernel", "/image"]),
            (
                "clh",
                vec![
                    "/proc/self/exe",
                    "/kernel",
                    "/image",
                    "/cloud-hypervisor",
                    "/virtiofsd",
                ],
            ),
        ] {
            let digests = paths
                .iter()
                .map(|path| ((*path).to_string(), "a".repeat(64)))
                .collect::<HashMap<_, _>>();
            assert!(asset_paths(&config, backend, Some(&digests)).is_ok());
            let other = if backend == "dragonball" {
                "clh"
            } else {
                "dragonball"
            };
            assert!(asset_paths(&config, other, Some(&digests)).is_err());
            let mut missing = digests.clone();
            missing.remove("/image");
            assert!(asset_paths(&config, backend, Some(&missing)).is_err());
            missing.insert("/unrelated".into(), "a".repeat(64));
            assert!(asset_paths(&config, backend, Some(&missing)).is_err());
            let mut extra = digests;
            extra.insert("/unrelated".into(), "a".repeat(64));
            assert!(asset_paths(&config, backend, Some(&extra)).is_err());
        }
        config.shared_fs.virtio_fs_daemon = "/cloud-hypervisor".into();
        assert!(asset_paths(&config, "clh", None).is_err());
    }

    #[test]
    fn memory_immutable_volume_reconstruction_requires_captured_content_binding() {
        for content_bound in [false, true] {
            let temporary = tempfile::tempdir().unwrap();
            let lower = temporary.path().join("lower");
            let volume = temporary.path().join("image-volume");
            fs::create_dir(&lower).unwrap();
            fs::create_dir(&volume).unwrap();
            let lower_metadata = fs::metadata(&lower).unwrap();
            let volume_metadata = fs::metadata(&volume).unwrap();
            let mut spec = Spec::default();
            let mut root = oci_spec::runtime::Root::default();
            root.set_path(lower.clone());
            spec.set_root(Some(root));
            let mut mount = oci_spec::runtime::Mount::default();
            mount.set_destination("/image".into());
            mount.set_source(Some(volume.clone()));
            mount.set_typ(Some("bind".into()));
            mount.set_options(Some(vec!["ro".into()]));
            spec.set_mounts(Some(vec![mount]));
            let mut declaration =
                serde_json::json!({"id":"image", "destination":"/image", "policy":"immutable"});
            if content_bound {
                declaration["content_digest"] = format!("sha256:{}", "a".repeat(64)).into();
            }
            let resources = serde_json::json!({"activation_id":"activation", "resources":[
                {"id":"rootfs", "destination":"/", "policy":"private"}, declaration]});
            spec.set_annotations(Some(HashMap::from([(
                RESOURCES_ANNOTATION.into(),
                resources.to_string(),
            )])));
            let saved = SavedTask {
                checkpoint_key: "main".into(),
                task_id: "main".into(),
                bundle: temporary.path().to_string_lossy().into_owned(),
                spec: spec.clone(),
                lower_path: lower,
                lower_device: lower_metadata.dev(),
                lower_inode: lower_metadata.ino(),
                guest_rootfs: "/guest/rootfs".into(),
                guest_mounts: vec![],
                immutable_mounts: vec![SavedImmutableMount {
                    destination: "/image".into(),
                    path: volume.clone(),
                    device: volume_metadata.dev(),
                    inode: volume_metadata.ino(),
                }],
            };
            let task = SandboxRestoreTask {
                checkpoint_key: "main".into(),
                task_id: "main".into(),
                bundle: saved.bundle.clone(),
                terminal: false,
                stdin: None,
                stdout: None,
                stderr: None,
                options_type_url: String::new(),
                options: vec![],
            };
            assert!(saved.validate_request(&task, &spec).is_ok());
            fs::rename(&volume, temporary.path().join("old-image-volume")).unwrap();
            fs::create_dir(&volume).unwrap();
            assert_eq!(saved.validate_request(&task, &spec).is_ok(), content_bound);
            if content_bound {
                let mut changed = spec.annotations().clone().unwrap();
                changed
                    .get_mut(RESOURCES_ANNOTATION)
                    .unwrap()
                    .replace_range(
                        ..,
                        &resources
                            .to_string()
                            .replace(&"a".repeat(64), &"b".repeat(64)),
                    );
                spec.set_annotations(Some(changed));
                assert!(saved.validate_request(&task, &spec).is_err());
            }
        }
    }
}

#[cfg(test)]
mod cache_boot_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn checkpoint_cache_boot_precedes_resource_admission() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let manifest = Manifest {
            version: 3,
            sandbox_id: "actor".into(),
            backend: "dragonball".into(),
            generation: 1,
            cache_boot_id: Some("another-boot".into()),
            config: serde_json::Value::Null,
            plan: StoragePlan {
                version: 1,
                activation_id: "activation".into(),
                fidelity: Fidelity::Memory,
                resources: vec![],
            },
            tasks: vec![],
            device_ids: vec![],
            assets: vec![],
            native_files: Default::default(),
        };
        fs::write(
            directory.path().join("memory.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let root = SnapshotSource::open(directory.path(), false).unwrap();
        let error = Manifest::load(&root).unwrap_err();
        assert!(
            error.to_string().contains("another host boot"),
            "{:#}",
            error
        );
        // Complete transfer establishes independent local admission. Continue
        // to resource validation rather than rejecting the capture's old boot.
        assert!(Manifest::load_admitted(&root, true, None)
            .unwrap_err()
            .to_string()
            .contains("snapshot task or resource inventory"));
    }
}
