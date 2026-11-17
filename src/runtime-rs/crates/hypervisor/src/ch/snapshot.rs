// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    convert::TryFrom,
    fs::{self, File, OpenOptions},
    io::{BufReader, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use anyhow::{bail, ensure, Context, Result};
use ch_config::{FsConfig, NetConfig, State, VmInfo};
use kata_sys_util::netns::NetnsGuard;
use serde_json::{json, Value};

use super::{
    inner::CloudHypervisorInner,
    inner_device::ShareFsSettings,
    utils::{get_api_socket_path, get_vsock_path},
    CloudHypervisor,
};
use crate::{device::DeviceType, snapshot::SnapshotHypervisor, SnapshotOutcomeUnknown, VmmState};

const MAX_METADATA_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Running,
    Held,
    Saved,
    Loaded,
    Released,
    Unknown,
}

#[derive(Debug, Default)]
pub(super) struct SnapshotState {
    generation: u64,
    phase: Phase,
    // The restore view refers to these descriptors through the shim's procfs.
    // Unknown outcomes retain all inputs until the VMM has been reaped.
    files: Vec<Arc<File>>,
    // Cache output stays pinned until post-seal writeback is submitted.
    pending_output: Option<Arc<File>>,
}

enum Operation {
    Validate(u64),
    Hold(u64),
    VerifyHeld(u64),
    Save(u64, Arc<File>, crate::snapshot::SnapshotPersistence),
    Writeback(u64),
    Load(u64, Arc<File>, Arc<File>),
    Resume(u64),
    Release,
    Finalize,
}

#[async_trait::async_trait]
impl SnapshotHypervisor for CloudHypervisor {
    async fn validate_snapshot(&self, generation: u64, deadline: Instant) -> Result<()> {
        self.native_operation(Operation::Validate(generation), deadline)
            .await
            .map(|_| ())
    }
    async fn hold_snapshot(&self, generation: u64, deadline: Instant) -> Result<()> {
        self.native_operation(Operation::Hold(generation), deadline)
            .await
            .map(|_| ())
    }
    async fn verify_snapshot_held(&self, generation: u64, deadline: Instant) -> Result<()> {
        self.native_operation(Operation::VerifyHeld(generation), deadline)
            .await
            .map(|_| ())
    }
    async fn save_snapshot(
        &self,
        generation: u64,
        deadline: Instant,
        directory: Arc<File>,
        persistence: crate::snapshot::SnapshotPersistence,
    ) -> Result<()> {
        self.native_operation(
            Operation::Save(generation, directory, persistence),
            deadline,
        )
        .await
        .map(|_| ())
    }
    async fn start_snapshot_writeback(&self, generation: u64, deadline: Instant) -> Result<()> {
        self.native_operation(Operation::Writeback(generation), deadline)
            .await
            .map(|_| ())
    }
    async fn load_snapshot(
        &self,
        generation: u64,
        deadline: Instant,
        directory: Arc<File>,
        image: Arc<File>,
    ) -> Result<()> {
        self.native_operation(Operation::Load(generation, directory, image), deadline)
            .await
            .map(|_| ())
    }
    async fn resume_snapshot(&self, generation: u64, deadline: Instant) -> Result<()> {
        self.native_operation(Operation::Resume(generation), deadline)
            .await
            .map(|_| ())
    }
    async fn release_snapshot(&self, deadline: Instant) -> Result<()> {
        self.native_operation(Operation::Release, deadline)
            .await
            .map(|_| ())
    }
    async fn finalize_snapshot_restore(&self, deadline: Instant) -> Result<bool> {
        self.native_operation(Operation::Finalize, deadline).await
    }
}

impl CloudHypervisor {
    async fn native_operation(&self, operation: Operation, deadline: Instant) -> Result<bool> {
        let end = tokio::time::Instant::from_std(deadline);
        let mut inner = tokio::time::timeout_at(end, self.inner.clone().write_owned())
            .await
            .context("waiting for Cloud Hypervisor snapshot ownership")?;
        // The supervisor owns the runtime guard and every backing file after a
        // caller timeout. Another transaction cannot race an unfinished request.
        let job = tokio::spawn(async move { inner.native_operation(operation, deadline).await });
        tokio::time::timeout_at(end, job)
            .await
            .map_err(|_| {
                SnapshotOutcomeUnknown("waiting for Cloud Hypervisor snapshot result".into())
            })?
            .map_err(|error| {
                SnapshotOutcomeUnknown(format!(
                    "Cloud Hypervisor snapshot supervisor failed: {error}"
                ))
            })?
    }
}

impl CloudHypervisorInner {
    async fn snapshot_request(
        &self,
        endpoint: &'static str,
        body: Option<Value>,
        files: Vec<Arc<File>>,
        deadline: Instant,
    ) -> Result<Option<String>> {
        let method = if endpoint == "vm.info" || endpoint == "vmm.ping" {
            "GET"
        } else {
            "PUT"
        };
        ch_config::snapshot_api::request(
            Path::new(&get_api_socket_path(&self.id)?),
            method,
            endpoint,
            body.map(|value| serde_json::to_string(&value))
                .transpose()?,
            files,
            deadline,
        )
        .await
        .map_err(|error| {
            if method == "PUT" {
                SnapshotOutcomeUnknown(format!("{endpoint}: {error:#}")).into()
            } else {
                error
            }
        })
    }

    async fn snapshot_info(&self, deadline: Instant) -> Result<VmInfo> {
        serde_json::from_str(
            &self
                .snapshot_request("vm.info", None, vec![], deadline)
                .await?
                .context("Cloud Hypervisor vm.info returned no state")?,
        )
        .context("decode Cloud Hypervisor vm.info")
    }

    fn snapshot_profile(&self) -> Result<()> {
        ensure!(
            !self.config.vm_template.boot_from_template
                && !self.config.vm_template.boot_to_be_template,
            "Sandbox MEMORY cannot use a VM template"
        );
        ensure!(
            !self.config.boot_info.image.is_empty(),
            "MEMORY requires a read-only boot image"
        );
        ensure!(
            self.config
                .shared_fs
                .virtio_fs_extra_args
                .iter()
                .any(|arg| arg == "--thread-pool-size=0"),
            "MEMORY requires synchronous virtiofsd queue processing"
        );
        ensure!(
            self.snapshot.phase != Phase::Unknown,
            "Cloud Hypervisor snapshot outcome requires teardown"
        );
        Ok(())
    }

    async fn native_operation(&mut self, operation: Operation, deadline: Instant) -> Result<bool> {
        ensure!(
            Instant::now() < deadline,
            "Cloud Hypervisor snapshot deadline expired"
        );
        match operation {
            Operation::Validate(generation) => {
                self.snapshot_profile()?;
                ensure!(
                    generation > self.snapshot.generation && self.snapshot.phase == Phase::Running,
                    "Cloud Hypervisor snapshot generation is stale or held"
                );
                ensure!(
                    self.state == VmmState::VmRunning && self.pid.is_some(),
                    "Cloud Hypervisor is not running"
                );
                let info = self.snapshot_info(deadline).await?;
                ensure!(
                    matches!(info.state, State::Running),
                    "Cloud Hypervisor is not running"
                );
                validate_topology(&serde_json::to_value(&info.config)?)?;
            }
            Operation::Hold(generation) => {
                self.snapshot_profile()?;
                ensure!(
                    generation > self.snapshot.generation && self.snapshot.phase == Phase::Running,
                    "Cloud Hypervisor snapshot generation is stale or held"
                );
                self.snapshot.generation = generation;
                self.snapshot.phase = Phase::Unknown;
                self.snapshot_request("vm.pause", None, vec![], deadline)
                    .await?;
                ensure!(
                    matches!(self.snapshot_info(deadline).await?.state, State::Paused),
                    "Cloud Hypervisor did not pause"
                );
                self.snapshot.phase = Phase::Held;
            }
            Operation::VerifyHeld(generation) => {
                self.require_generation(generation)?;
                ensure!(
                    matches!(
                        self.snapshot.phase,
                        Phase::Held | Phase::Saved | Phase::Loaded
                    ) && matches!(self.snapshot_info(deadline).await?.state, State::Paused),
                    "Cloud Hypervisor snapshot is not held"
                );
            }
            Operation::Save(generation, directory, persistence) => {
                self.require_generation(generation)?;
                ensure!(
                    self.snapshot.phase == Phase::Held,
                    "Cloud Hypervisor is not held for capture"
                );
                let path = directory_path(&directory)?;
                ensure!(
                    fs::read_dir(&path)?.next().is_none(),
                    "native snapshot output directory is not empty"
                );
                self.snapshot.pending_output = Some(directory.clone());
                self.snapshot.phase = Phase::Unknown;
                self.snapshot_request(
                    "vm.snapshot",
                    Some(json!({"destination_url": format!("file://{}", path.display())})),
                    vec![],
                    deadline,
                )
                .await?;
                self.snapshot.phase = Phase::Saved;
                open_child(&directory, "memory-ranges")?;
                let config = read_json(&open_child(&directory, "config.json")?)?;
                validate_topology(&config)?;
                let state = read_json(&open_child(&directory, "state.json")?)?;
                validate_fs_state(&state, &config)?;
                for entry in fs::read_dir(&path)? {
                    let name = entry?
                        .file_name()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("non-UTF8 native artifact"))?;
                    let file = open_child(&directory, &name)?;
                    file.set_permissions(fs::Permissions::from_mode(0o600))?;
                    if name == "memory-ranges" {
                        persistence.sync_payload(&file)?;
                    } else {
                        file.sync_all()?;
                    }
                }
                directory.sync_all()?;
                ensure!(
                    matches!(self.snapshot_info(deadline).await?.state, State::Paused),
                    "Cloud Hypervisor left paused capture state"
                );
                if persistence == crate::snapshot::SnapshotPersistence::Durable {
                    self.snapshot.pending_output = None;
                }
            }
            Operation::Writeback(generation) => {
                // Replay after source exit has no native output owner. Submission
                // is a cache optimization; source release retains its own checks.
                if let Some(directory) = self.snapshot.pending_output.as_ref() {
                    self.require_generation(generation)?;
                    ensure!(
                        self.snapshot.phase == Phase::Saved,
                        "snapshot output is not saved"
                    );
                    start_memory_writeback(&open_child(directory, "memory-ranges")?)?;
                    self.snapshot.pending_output = None;
                }
            }
            Operation::Load(generation, directory, image) => {
                self.snapshot_profile()?;
                ensure!(
                    generation > 0
                        && self.state == VmmState::NotReady
                        && self.pid.is_none()
                        && self.tasks.is_none(),
                    "restore requires a fresh Cloud Hypervisor"
                );
                ensure!(
                    self.snapshot.generation == 0,
                    "Cloud Hypervisor restore already attempted"
                );
                let config_file = Arc::new(open_child(&directory, "config.json")?);
                let state_file = Arc::new(open_child(&directory, "state.json")?);
                let mut config = read_json(&config_file)?;
                validate_topology(&config)?;
                validate_fs_state(&read_json(&state_file)?, &config)?;
                open_child(&directory, "memory-ranges")?;
                let (net_fds, tap_files) = self.rebind_snapshot(&mut config, &image).await?;
                self.snapshot.files.extend([
                    directory.clone(),
                    config_file,
                    state_file,
                    image.clone(),
                ]);
                self.snapshot.files.extend(tap_files.iter().cloned());
                let view = Path::new(&self.vm_path).join("memory-restore");
                fs::create_dir(&view).context("create private Cloud Hypervisor restore view")?;
                fs::set_permissions(&view, fs::Permissions::from_mode(0o700))?;
                write_json(&view.join("config.json"), &config)?;
                for entry in fs::read_dir(directory_path(&directory)?)? {
                    let name = entry?
                        .file_name()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("non-UTF8 native artifact"))?;
                    if name == "config.json" {
                        continue;
                    }
                    let file = Arc::new(open_child(&directory, &name)?);
                    std::os::unix::fs::symlink(descriptor_path(&file), view.join(&name))?;
                    self.snapshot.files.push(file);
                }
                self.snapshot.generation = generation;
                self.snapshot.phase = Phase::Unknown;
                self.cloud_hypervisor_launch(self.timeout_secs).await?;
                // A launch owns its Child monitor before any readiness request.
                // Connection readiness is bounded and retries only ENOENT/refused.
                let stream = wait_api(Path::new(&get_api_socket_path(&self.id)?), deadline).await?;
                *self.api_socket.lock().await = Some(stream);
                self.snapshot_request("vmm.ping", None, vec![], deadline)
                    .await?;
                self.snapshot_request(
                    "vm.restore",
                    Some(json!({
                        "source_url": format!("file://{}", view.display()),
                        "resume": false,
                        "memory_restore_mode": "Copy",
                        "net_fds": net_fds,
                    })),
                    tap_files,
                    deadline,
                )
                .await?;
                ensure!(
                    matches!(self.snapshot_info(deadline).await?.state, State::Paused),
                    "Cloud Hypervisor restore did not remain paused"
                );
                self.pending_devices.clear();
                self.state = VmmState::VmRunning;
                self.snapshot.phase = Phase::Loaded;
                // Copy mode has consumed the native input. The immutable
                // boot image stays pinned because its path is in vm.config.
                fs::remove_dir_all(&view)
                    .context("remove consumed Cloud Hypervisor restore view")?;
                self.snapshot.files = vec![image];
            }
            Operation::Resume(generation) => {
                self.require_generation(generation)?;
                ensure!(
                    matches!(
                        self.snapshot.phase,
                        Phase::Held | Phase::Saved | Phase::Loaded
                    ),
                    "Cloud Hypervisor cannot resume this snapshot phase"
                );
                self.snapshot.phase = Phase::Unknown;
                self.snapshot_request("vm.resume", None, vec![], deadline)
                    .await?;
                ensure!(
                    matches!(self.snapshot_info(deadline).await?.state, State::Running),
                    "Cloud Hypervisor did not resume"
                );
                self.snapshot.phase = Phase::Running;
                self.snapshot.pending_output = None;
            }
            Operation::Release => {
                if self.snapshot.phase == Phase::Released {
                    return Ok(true);
                }
                if self.pid.is_none() && self.tasks.is_none() && self.state == VmmState::NotReady {
                    self.snapshot.files.clear();
                    self.snapshot.pending_output = None;
                    self.snapshot.phase = Phase::Released;
                    return Ok(true);
                }
                // The monitor owns Child and reaps it before finishing. Keep its
                // handles in the runtime until a successful join, so a timeout
                // cannot turn a shutdown request into an unconfirmed release.
                self.snapshot.phase = Phase::Unknown;
                self.shutdown_tx
                    .as_ref()
                    .context("missing Cloud Hypervisor shutdown channel")?
                    .send_replace(true);
                let tasks = self
                    .tasks
                    .as_mut()
                    .context("missing Cloud Hypervisor process monitor")?;
                while !tasks.is_empty() {
                    let result = tokio::time::timeout_at(
                        tokio::time::Instant::from_std(deadline),
                        &mut tasks[0],
                    )
                    .await
                    .map_err(|_| {
                        SnapshotOutcomeUnknown("waiting for Cloud Hypervisor process exit".into())
                    })?;
                    tasks.remove(0);
                    result??;
                }
                self.tasks = None;
                self.pid = None;
                self.state = VmmState::NotReady;
                self.snapshot.files.clear();
                self.snapshot.pending_output = None;
                self.snapshot.phase = Phase::Released;
            }
            Operation::Finalize => {
                ensure!(
                    self.snapshot.phase == Phase::Running,
                    "Cloud Hypervisor restore has not resumed"
                );
                ensure!(
                    matches!(self.snapshot_info(deadline).await?.state, State::Running),
                    "Cloud Hypervisor restore is not running"
                );
                // CH resets the restored vsock transport before vm.restore
                // returns. Agent reconnection is verified by the Sandbox.
            }
        }
        Ok(true)
    }

    fn require_generation(&self, generation: u64) -> Result<()> {
        ensure!(
            generation > 0 && generation == self.snapshot.generation,
            "Cloud Hypervisor snapshot generation differs"
        );
        Ok(())
    }

    async fn rebind_snapshot(
        &self,
        config: &mut Value,
        image: &Arc<File>,
    ) -> Result<(Vec<Value>, Vec<Arc<File>>)> {
        ensure!(
            config.pointer("/cpus/boot_vcpus").and_then(Value::as_u64)
                == Some(self.config.cpu_info.default_vcpus.ceil() as u64)
                && config.pointer("/cpus/max_vcpus").and_then(Value::as_u64)
                    == Some(self.config.cpu_info.default_maxvcpus as u64),
            "snapshot CPU allocation differs"
        );
        ensure!(
            config.pointer("/memory/size").and_then(Value::as_u64)
                == Some(self.config.memory_info.default_memory as u64 * 1024 * 1024),
            "snapshot memory allocation differs"
        );
        let driver = boot_image_driver(config)?;
        let requested_pmem = self.config.boot_info.vm_rootfs_driver == crate::VM_ROOTFS_DRIVER_PMEM;
        ensure!(
            (driver == crate::VM_ROOTFS_DRIVER_PMEM) == requested_pmem,
            "snapshot boot image driver differs"
        );
        let metadata = image.metadata()?;
        ensure!(metadata.is_file(), "boot image is not a regular file");
        // The descriptor was admitted by the Sandbox asset receipt. Never
        // reopen the saved host path, which can name a different cache inode.
        // SAFETY: image owns this descriptor for the duration of the query.
        let flags = unsafe { libc::fcntl(image.as_raw_fd(), libc::F_GETFL) };
        ensure!(
            flags >= 0 && flags & libc::O_ACCMODE == libc::O_RDONLY,
            "boot image descriptor is not read-only"
        );
        if requested_pmem {
            let size = metadata.len();
            ensure!(
                size > 0 && size % (2 * 1024 * 1024) == 0,
                "PMEM boot image must be whole and 2 MiB aligned"
            );
            let pmem = &mut config["pmem"][0];
            ensure!(
                pmem.get("size")
                    .is_none_or(|value| value.is_null() || value.as_u64() == Some(size)),
                "PMEM boot image capacity differs"
            );
            pmem["file"] = json!(descriptor_path(image));
        } else {
            config["disks"][0]["path"] = json!(descriptor_path(image));
        }
        config
            .get_mut("vsock")
            .and_then(Value::as_object_mut)
            .context("snapshot vsock is missing")?
            .insert("socket".into(), json!(get_vsock_path(&self.id)?));
        let mut fs_configs = Vec::new();
        let mut net_configs = Vec::new();
        let mut files = Vec::new();
        for device in &self.pending_devices {
            match device {
                DeviceType::ShareFs(device) => {
                    let mut current = FsConfig::try_from(ShareFsSettings::new(
                        device.config.clone(),
                        self.vm_path.clone(),
                    ))?;
                    if kata_types::rootless::is_rootless() {
                        current.socket =
                            crate::utils::link_rootless_vmm_socket(&self.id, &current.socket)?;
                    }
                    fs_configs.push(current);
                }
                DeviceType::Network(device) => {
                    let current = NetConfig::try_from(device.config.clone())?;
                    let _netns = NetnsGuard::new(self.netns.as_deref().unwrap_or_default())?;
                    let taps = crate::utils::open_named_tuntap(
                        &device.config.host_dev_name,
                        device.config.queue_num as u32,
                    )?;
                    net_configs.push((current, taps.len()));
                    files.extend(taps.into_iter().map(Arc::new));
                }
                DeviceType::BlockModern(device) => {
                    let device = device.lock().await;
                    ensure!(
                        device.config.path_on_host == self.config.boot_info.image,
                        "restore does not support another block backing"
                    );
                }
                _ => bail!("restore has an unsupported pending device"),
            }
        }
        let saved_fs = config
            .get_mut("fs")
            .and_then(Value::as_array_mut)
            .context("snapshot filesystem devices are missing")?;
        ensure!(
            saved_fs.len() == fs_configs.len(),
            "snapshot filesystem topology differs"
        );
        for saved in saved_fs {
            let current = fs_configs
                .iter()
                .find(|current| {
                    saved.get("tag").and_then(Value::as_str) == Some(current.tag.as_str())
                })
                .context("snapshot filesystem tag differs")?;
            ensure!(
                saved.get("num_queues").and_then(Value::as_u64) == Some(current.num_queues as u64)
                    && saved.get("queue_size").and_then(Value::as_u64)
                        == Some(current.queue_size as u64),
                "snapshot filesystem queues differ"
            );
            saved["socket"] = json!(current.socket);
        }
        let saved_net = config
            .get_mut("net")
            .and_then(Value::as_array_mut)
            .context("snapshot network devices are missing")?;
        ensure!(
            saved_net.len() == net_configs.len(),
            "snapshot network topology differs"
        );
        let mut net_fds = Vec::new();
        // SCM_RIGHTS order must follow net_fds order, including multiqueue NICs.
        for (current, count) in net_configs {
            let id = current
                .id
                .as_deref()
                .filter(|id| !id.is_empty())
                .context("network ID is missing")?;
            let saved = saved_net
                .iter_mut()
                .find(|saved| saved.get("id").and_then(Value::as_str) == Some(id))
                .context("snapshot network ID differs")?;
            ensure!(
                saved.get("mac") == Some(&json!(current.mac))
                    && saved.get("num_queues").and_then(Value::as_u64)
                        == Some(current.num_queues as u64)
                    && saved.get("queue_size").and_then(Value::as_u64)
                        == Some(current.queue_size as u64),
                "snapshot network configuration differs"
            );
            saved["fds"] = json!(vec![-1; count]);
            saved
                .as_object_mut()
                .context("invalid snapshot NIC")?
                .remove("tap");
            net_fds.push(json!({"id": id, "num_fds": count}));
        }
        Ok((net_fds, files))
    }
}

fn descriptor_path(file: &File) -> PathBuf {
    PathBuf::from(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        file.as_raw_fd()
    ))
}

fn directory_path(directory: &File) -> Result<PathBuf> {
    let metadata = directory.metadata()?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "native snapshot directory must be owned and private"
    );
    Ok(descriptor_path(directory))
}

fn open_child(directory: &File, name: &str) -> Result<File> {
    ensure!(
        !name.is_empty() && !name.contains('/') && name != "." && name != "..",
        "invalid native artifact name"
    );
    directory_path(directory)?;
    let name = std::ffi::CString::new(name)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("open Cloud Hypervisor native artifact");
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o022 == 0,
        "native snapshot artifact is not privately controlled"
    );
    Ok(file)
}

fn read_json(file: &File) -> Result<Value> {
    ensure!(
        file.metadata()?.len() <= MAX_METADATA_BYTES,
        "Cloud Hypervisor native metadata exceeds limit"
    );
    serde_json::from_reader(BufReader::new(file.take(MAX_METADATA_BYTES + 1)))
        .context("decode Cloud Hypervisor native metadata")
}

fn write_json(path: &Path, value: &Value) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&serde_json::to_vec(value)?)?;
    file.sync_all()?;
    Ok(())
}

fn boot_image_driver(config: &Value) -> Result<&'static str> {
    fn devices<'a>(config: &'a Value, key: &str) -> Result<&'a [Value]> {
        match config.get(key) {
            None | Some(Value::Null) => Ok(&[]),
            Some(Value::Array(devices)) => Ok(devices),
            _ => bail!("snapshot {key} device list is invalid"),
        }
    }
    match (devices(config, "disks")?, devices(config, "pmem")?) {
        ([disk], []) if disk.get("readonly") == Some(&Value::Bool(true)) => {
            Ok(crate::VM_ROOTFS_DRIVER_BLK)
        }
        ([], [pmem]) if pmem.get("discard_writes") == Some(&Value::Bool(true)) => {
            ensure!(
                pmem.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| !id.is_empty()),
                "snapshot PMEM device ID is missing"
            );
            Ok(crate::VM_ROOTFS_DRIVER_PMEM)
        }
        _ => bail!("snapshot requires one read-only block or discard-write PMEM boot image"),
    }
}

fn validate_topology(config: &Value) -> Result<()> {
    boot_image_driver(config)?;
    ensure!(
        config.get("vsock").is_some_and(Value::is_object),
        "snapshot vsock is missing"
    );
    for key in ["devices", "user_devices", "vdpa", "sgx_epc"] {
        ensure!(
            config
                .get(key)
                .is_none_or(|value| value.is_null() || value.as_array().is_some_and(Vec::is_empty)),
            "unsupported snapshot device type: {key}"
        );
    }
    if let Some(nics) = config.get("net").and_then(Value::as_array) {
        ensure!(
            nics.iter()
                .all(|nic| nic.get("vhost_user") != Some(&Value::Bool(true))),
            "vhost-user network restore is unsupported"
        );
        let mut ids = std::collections::HashSet::new();
        for nic in nics {
            let id = nic
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .context("snapshot network ID is missing")?;
            ensure!(ids.insert(id), "snapshot network IDs are duplicated");
        }
    }
    Ok(())
}

fn validate_fs_state(state: &Value, config: &Value) -> Result<()> {
    fn collect(state: &Value, tags: &mut Vec<Vec<u8>>) -> Result<()> {
        if let Some(encoded) = state
            .pointer("/snapshot_data/state")
            .and_then(Value::as_str)
        {
            let data: Value =
                serde_json::from_str(encoded).context("decode native device state")?;
            if data.get("vu_num_queues").is_some() {
                if let Some(tag) = data.pointer("/config/tag").and_then(Value::as_array) {
                    ensure!(
                        data.get("backend_state").is_some_and(Value::is_array)
                            && data.get("vring_bases").is_some_and(Value::is_array),
                        "virtiofsd does not provide DEVICE_STATE snapshot support"
                    );
                    let tag: Vec<u8> = tag
                        .iter()
                        .map(|value| {
                            value
                                .as_u64()
                                .and_then(|byte| u8::try_from(byte).ok())
                                .context("invalid filesystem tag byte")
                        })
                        .collect::<Result<_>>()?;
                    tags.push(tag.into_iter().take_while(|byte| *byte != 0).collect());
                }
            }
        }
        if let Some(children) = state.get("snapshots").and_then(Value::as_object) {
            for child in children.values() {
                collect(child, tags)?;
            }
        }
        Ok(())
    }
    let mut tags = Vec::new();
    collect(state, &mut tags)?;
    let fs = config
        .get("fs")
        .and_then(Value::as_array)
        .context("native filesystem config is missing")?;
    ensure!(
        tags.len() == fs.len(),
        "native filesystem state inventory differs"
    );
    for filesystem in fs {
        let tag = filesystem
            .get("tag")
            .and_then(Value::as_str)
            .context("native filesystem tag is missing")?;
        ensure!(
            tags.iter()
                .filter(|saved| saved.as_slice() == tag.as_bytes())
                .count()
                == 1,
            "native filesystem state tag differs"
        );
    }
    Ok(())
}

async fn wait_api(path: &Path, deadline: Instant) -> Result<std::os::unix::net::UnixStream> {
    let mut retry = tokio::time::interval(std::time::Duration::from_millis(10));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), retry.tick())
            .await
            .context("waiting for Cloud Hypervisor API retry")?;
        let attempt = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            tokio::net::UnixStream::connect(path),
        )
        .await
        .context("waiting for Cloud Hypervisor API socket")?;
        match attempt {
            Ok(stream) => {
                let stream = stream.into_std()?;
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) => {}
            Err(error) => return Err(error).context("connect Cloud Hypervisor API socket"),
        }
    }
}

// Start RAM writeback before native release and host cleanup can wait for it.
fn start_memory_writeback(file: &File) -> Result<()> {
    if unsafe { libc::sync_file_range(file.as_raw_fd(), 0, 0, libc::SYNC_FILE_RANGE_WRITE) } != 0 {
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP) => {}
            _ => return Err(error).context("start snapshot RAM writeback"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boot_config(driver: &str) -> Value {
        let mut config = json!({
            "cpus": {"boot_vcpus": 1, "max_vcpus": 1},
            "memory": {"size": 128 * 1024 * 1024},
            "vsock": {"cid": 3, "socket": "old-vsock"}, "fs": [], "net": []
        });
        if driver == crate::VM_ROOTFS_DRIVER_PMEM {
            config["pmem"] = json!([{"id": "_pmem0", "file": "old-image", "discard_writes": true}]);
        } else {
            config["disks"] = json!([{"id": "_disk0", "path": "old-image", "readonly": true}]);
        }
        config
    }

    #[test]
    fn snapshot_ch_pmem_topology_is_one_discard_write_boot_image() {
        let valid = boot_config(crate::VM_ROOTFS_DRIVER_PMEM);
        assert!(validate_topology(&valid).is_ok());
        for field in ["discard_writes", "id"] {
            let mut invalid = valid.clone();
            invalid["pmem"][0].as_object_mut().unwrap().remove(field);
            assert!(
                validate_topology(&invalid).is_err(),
                "accepted missing {field}"
            );
        }
        let mut writable = valid.clone();
        writable["pmem"][0]["discard_writes"] = json!(false);
        assert!(validate_topology(&writable).is_err());
        let mut ambiguous = valid.clone();
        ambiguous["disks"] = boot_config(crate::VM_ROOTFS_DRIVER_BLK)["disks"].clone();
        assert!(validate_topology(&ambiguous).is_err());
        let mut multiple = valid.clone();
        multiple["pmem"]
            .as_array_mut()
            .unwrap()
            .push(valid["pmem"][0].clone());
        assert!(validate_topology(&multiple).is_err());
        for device in ["devices", "user_devices", "vdpa", "sgx_epc"] {
            let mut unsupported = valid.clone();
            unsupported[device] = json!([{}]);
            assert!(
                validate_topology(&unsupported).is_err(),
                "accepted {device}"
            );
        }
        let mut vhost_net = valid;
        vhost_net["net"] = json!([{"id": "net0", "vhost_user": true}]);
        assert!(validate_topology(&vhost_net).is_err());
    }

    #[actix_rt::test]
    async fn snapshot_ch_pmem_rebind_uses_whole_pinned_readonly_image() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("image");
        File::create(&path)
            .unwrap()
            .set_len(2 * 1024 * 1024)
            .unwrap();
        let image = Arc::new(File::open(&path).unwrap());
        let mut ch = CloudHypervisorInner::default();
        ch.id = "pmem-restore".into();
        ch.config.cpu_info.default_vcpus = 1.0;
        ch.config.cpu_info.default_maxvcpus = 1;
        ch.config.memory_info.default_memory = 128;
        ch.config.boot_info.vm_rootfs_driver = crate::VM_ROOTFS_DRIVER_PMEM.into();
        // A restored cache path must not replace the verified request-owned FD.
        fs::rename(&path, root.path().join("old-image")).unwrap();
        fs::write(&path, b"replacement").unwrap();
        let mut config = boot_config(crate::VM_ROOTFS_DRIVER_PMEM);
        ch.rebind_snapshot(&mut config, &image).await.unwrap();
        assert_eq!(config["pmem"][0]["file"], json!(descriptor_path(&image)));
        assert_eq!(
            fs::metadata(descriptor_path(&image)).unwrap().len(),
            2 * 1024 * 1024
        );
        for size in [json!(1), json!(4 * 1024 * 1024), json!("invalid")] {
            let mut config = boot_config(crate::VM_ROOTFS_DRIVER_PMEM);
            config["pmem"][0]["size"] = size;
            assert!(ch.rebind_snapshot(&mut config, &image).await.is_err());
        }
        let mut block = boot_config(crate::VM_ROOTFS_DRIVER_BLK);
        assert!(ch.rebind_snapshot(&mut block, &image).await.is_err());
        ch.config.boot_info.vm_rootfs_driver = crate::VM_ROOTFS_DRIVER_BLK.into();
        let mut pmem = boot_config(crate::VM_ROOTFS_DRIVER_PMEM);
        assert!(ch.rebind_snapshot(&mut pmem, &image).await.is_err());
        ch.config.boot_info.vm_rootfs_driver = crate::VM_ROOTFS_DRIVER_PMEM.into();
        let unaligned = Arc::new(File::open(&path).unwrap());
        let mut pmem = boot_config(crate::VM_ROOTFS_DRIVER_PMEM);
        assert!(ch.rebind_snapshot(&mut pmem, &unaligned).await.is_err());
        let writable = Arc::new(
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(root.path().join("old-image"))
                .unwrap(),
        );
        let mut pmem = boot_config(crate::VM_ROOTFS_DRIVER_PMEM);
        assert!(ch.rebind_snapshot(&mut pmem, &writable).await.is_err());
    }

    #[test]
    fn snapshot_ch_requires_serial_filesystem_workers() {
        let mut ch = CloudHypervisorInner::default();
        ch.config.boot_info.image = "/image".into();
        for (args, supported) in [
            (vec![], false),
            (vec!["--thread-pool-size=4".into()], false),
            (vec!["--thread-pool-size=0".into()], true),
        ] {
            ch.config.shared_fs.virtio_fs_extra_args = args;
            assert_eq!(ch.snapshot_profile().is_ok(), supported);
        }
    }

    #[test]
    fn snapshot_fs_state_requires_backend_and_queue_state() {
        let config = json!({"fs": [{"tag":"kataShared"}]});
        let device = |backend: Value, bases: Value| {
            json!({"snapshot_data": {"state": json!({
            "vu_num_queues": 2, "config": {"tag": b"kataShared".to_vec()}, "backend_state": backend, "vring_bases": bases
        }).to_string()}})
        };
        for (backend, bases, accepted) in [
            (json!([]), json!([0, 0]), true),
            (Value::Null, json!([0, 0]), false),
            (json!([]), Value::Null, false),
        ] {
            assert_eq!(
                validate_fs_state(&device(backend, bases), &config).is_ok(),
                accepted
            );
        }
    }

    #[tokio::test]
    async fn snapshot_cache_writeback_retries_and_releases_failed_output() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let file = directory.path().join("memory-ranges");
        fs::write(&file, b"complete RAM").unwrap();
        let mut inner = CloudHypervisorInner::default();
        inner.snapshot.generation = 1;
        inner.snapshot.phase = Phase::Saved;
        inner.snapshot.pending_output = Some(Arc::new(File::open(directory.path()).unwrap()));
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        assert!(inner
            .native_operation(Operation::Writeback(2), deadline)
            .await
            .is_err());
        assert!(inner.snapshot.pending_output.is_some());
        inner
            .native_operation(Operation::Writeback(1), deadline)
            .await
            .unwrap();
        assert!(inner.snapshot.pending_output.is_none());
        assert_eq!(inner.snapshot.phase, Phase::Saved);

        // Native release may succeed before the outer host cleanup fails.
        inner.snapshot.phase = Phase::Released;
        inner
            .native_operation(Operation::Writeback(1), deadline)
            .await
            .unwrap();
        assert_eq!(inner.snapshot.phase, Phase::Released);

        fs::remove_file(file).unwrap();
        inner.snapshot.phase = Phase::Saved;
        inner.snapshot.pending_output = Some(Arc::new(File::open(directory.path()).unwrap()));
        assert!(inner
            .native_operation(Operation::Writeback(1), deadline)
            .await
            .is_err());
        assert!(inner.snapshot.pending_output.is_some());
        // No VMM was started in this fixture; release must still clear the owner.
        inner
            .native_operation(Operation::Release, deadline)
            .await
            .unwrap();
        assert_eq!(inner.snapshot.phase, Phase::Released);
        assert!(inner.snapshot.pending_output.is_none());
        inner
            .native_operation(Operation::Writeback(1), deadline)
            .await
            .unwrap();
    }

    #[test]
    fn snapshot_native_files_reject_symlinks_and_escape() {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let directory = File::open(root.path()).unwrap();
        fs::write(root.path().join("state.json"), b"{}").unwrap();
        fs::set_permissions(
            root.path().join("state.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        std::os::unix::fs::symlink("state.json", root.path().join("link")).unwrap();
        assert!(open_child(&directory, "state.json").is_ok());
        assert!(open_child(&directory, "link").is_err());
        assert!(open_child(&directory, "../state.json").is_err());
    }
}
