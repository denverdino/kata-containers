// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::time::Duration;
use std::{collections::HashMap, path::Path, process::Stdio, sync::Arc};
use std::{
    fs::File,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};

use anyhow::{anyhow, ensure, Context, Result};
use async_trait::async_trait;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::{Child, Command},
    sync::{
        mpsc::{channel, Receiver, Sender},
        watch, Mutex, RwLock,
    },
    task::JoinHandle,
    time::timeout,
};

use agent::Storage;
use hypervisor::{
    device::device_manager::DeviceManager, selinux, utils::chown_to_parent, Hypervisor,
};
use kata_types::{config::hypervisor::SharedFsInfo, rootless::is_rootless};

use super::{
    share_virtio_fs::generate_sock_path, utils::ensure_dir_exist, utils::get_host_ro_shared_path,
    virtio_fs_share_mount::VirtiofsShareMount, MountedInfo, ShareFs, ShareFsMount,
};
use crate::share_fs::{
    kata_guest_share_dir,
    share_virtio_fs::{
        prepare_virtiofs, FS_TYPE_VIRTIO_FS, KATA_VIRTIO_FS_DEV_TYPE, MOUNT_GUEST_TAG,
    },
    VIRTIO_FS,
};

const VIRTIOFSD_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const SCOPED_SNAPSHOT_CAPABILITY: &str = "snapshot-scoped-identity-v2";

#[derive(Debug, Clone)]
pub struct ShareVirtioFsStandaloneConfig {
    id: String,

    // virtio_fs_daemon is the virtio-fs vhost-user daemon path
    pub virtio_fs_daemon: String,
    // virtio_fs_cache cache mode for fs version cache
    pub virtio_fs_cache: String,
    // virtio_fs_extra_args passes options to virtiofsd daemon
    pub virtio_fs_extra_args: Vec<String>,
}

#[derive(Default, Debug)]
struct ShareVirtioFsStandaloneInner {
    stop_tx: Option<watch::Sender<bool>>,
    watcher: Option<JoinHandle<Result<()>>>,
    executable: Option<Arc<File>>,
    executable_shape: Option<(u64, u64, u64, i64, i64, i64, i64)>,
    scoped_snapshot: Option<bool>,
}

pub(crate) struct ShareVirtioFsStandalone {
    inner: Arc<RwLock<ShareVirtioFsStandaloneInner>>,
    config: ShareVirtioFsStandaloneConfig,
    share_fs_mount: Arc<dyn ShareFsMount>,
    mounted_info_set: Arc<Mutex<HashMap<String, MountedInfo>>>,
    snapshot_control: std::sync::Mutex<Option<Arc<super::snapshot_policy::SnapshotFsControl>>>,
}

impl ShareVirtioFsStandalone {
    pub(crate) fn new(id: &str, config: &SharedFsInfo) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(RwLock::new(ShareVirtioFsStandaloneInner::default())),
            config: ShareVirtioFsStandaloneConfig {
                id: id.to_string(),
                virtio_fs_daemon: config.virtio_fs_daemon.clone(),
                virtio_fs_cache: config.virtio_fs_cache.clone(),
                virtio_fs_extra_args: config.virtio_fs_extra_args.clone(),
            },
            share_fs_mount: Arc::new(VirtiofsShareMount::new(id)),
            mounted_info_set: Arc::new(Mutex::new(HashMap::new())),
            snapshot_control: std::sync::Mutex::new(None),
        })
    }

    async fn probe_scoped_snapshot(&self, deadline: tokio::time::Instant) -> Result<bool> {
        ensure!(
            tokio::time::Instant::now() < deadline,
            "virtiofsd capability deadline expired"
        );
        {
            let inner = self.inner.read().await;
            if let Some(supported) = inner.scoped_snapshot {
                let original = inner
                    .executable_shape
                    .context("virtiofsd executable shape missing")?;
                let pinned = inner
                    .executable
                    .as_ref()
                    .context("virtiofsd executable missing")?;
                ensure!(
                    executable_shape(&pinned.metadata()?) == original
                        && executable_shape(&std::fs::metadata(&self.config.virtio_fs_daemon)?)
                            == original,
                    "virtiofsd executable changed since capability admission"
                );
                return Ok(supported);
            }
            ensure!(
                inner.watcher.is_none(),
                "virtiofsd capability probe still has an owner"
            );
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "virtiofsd capability deadline expired"
        );
        let executable = Arc::new(File::open(&self.config.virtio_fs_daemon)?);
        let metadata = executable.metadata()?;
        ensure!(
            metadata.is_file(),
            "virtiofsd executable is not a regular file"
        );
        let shape = executable_shape(&metadata);
        let path = format!("/proc/{}/fd/{}", std::process::id(), executable.as_raw_fd());
        let mut command = Command::new(path);
        command
            .arg("--print-capabilities")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut inner = self.inner.write().await;
        ensure!(
            inner.watcher.is_none(),
            "virtiofsd capability probe already has an owner"
        );
        let mut child = command
            .spawn()
            .context("start virtiofsd capability probe")?;
        let stdout = child
            .stdout
            .take()
            .context("capture virtiofsd capabilities")?;
        let (tx, _rx) = channel(100);
        let (stop_tx, stop_rx) = watch::channel(false);
        inner.executable_shape = Some(shape);
        inner.executable = Some(executable);
        inner.stop_tx = Some(stop_tx);
        inner.watcher = Some(tokio::spawn(run_virtiofsd(child, tx, stop_rx)));
        drop(inner);
        let result = tokio::time::timeout_at(deadline, async {
            let mut bytes = Vec::new();
            stdout.take(64 * 1024 + 1).read_to_end(&mut bytes).await?;
            ensure!(
                bytes.len() <= 64 * 1024,
                "virtiofsd capabilities exceed limit"
            );
            let mut inner = self.inner.write().await;
            let joined = inner
                .watcher
                .as_mut()
                .context("virtiofsd capability ownership lost")?
                .await;
            inner.watcher = None;
            inner.stop_tx = None;
            joined??;
            let supported = scoped_capability(&bytes)?;
            if supported {
                let parent = super::utils::get_host_shared_path(&self.config.id);
                ensure_dir_exist(&parent)?;
                let control = super::snapshot_policy::SnapshotFsControl::create(&parent)?;
                *self.snapshot_control.lock().unwrap() = Some(Arc::new(control));
            }
            inner.scoped_snapshot = Some(supported);
            Ok::<_, anyhow::Error>(supported)
        })
        .await;
        match result {
            Ok(Ok(supported)) => Ok(supported),
            result => {
                // The watcher retains Child on cancellation, so the resource
                // manager can stop and join the probe through its usual cleanup.
                self.shutdown_virtiofsd().await?;
                match result {
                    Ok(Err(error)) => Err(error),
                    Err(error) => Err(error).context("virtiofsd capability deadline"),
                    _ => unreachable!(),
                }
            }
        }
    }

    fn virtiofsd_args(&self, sock_path: &str, disable_guest_selinux: bool) -> Result<Vec<String>> {
        let source_path = get_host_ro_shared_path(&self.config.id);
        ensure_dir_exist(&source_path)?;
        let shared_dir = source_path
            .to_str()
            .ok_or_else(|| anyhow!("convert source path {:?} to str failed", source_path))?;

        let mut args: Vec<String> = vec![
            String::from("--socket-path"),
            String::from(sock_path),
            String::from("--shared-dir"),
            String::from(shared_dir),
            String::from("--cache"),
            self.config.virtio_fs_cache.clone(),
        ];

        if !self.config.virtio_fs_extra_args.is_empty() {
            let mut extra_args: Vec<String> = self.config.virtio_fs_extra_args.clone();
            args.append(&mut extra_args);
        }

        if !disable_guest_selinux {
            args.push(String::from("--xattr"));
        }

        Ok(args)
    }

    async fn setup_virtiofsd(&self, h: &dyn Hypervisor) -> Result<()> {
        self.probe_scoped_snapshot(tokio::time::Instant::now() + VIRTIOFSD_STOP_TIMEOUT)
            .await?;
        let sock_path = generate_sock_path(&h.get_jailer_root().await?);
        let hypervisor_config = h.hypervisor_config().await;
        let disable_guest_selinux = hypervisor_config.disable_guest_selinux;

        let socket_path = if is_rootless() {
            // In rootless mode, we use relative socket paths instead of absolute paths
            // because the absolute path with rootless prefix can exceed the unix socket path length limit (typically 108 bytes)
            // By using a relative path and changing the working directory, we can keep the socket path short
            let sock_file = Path::new(sock_path.as_str())
                .file_name()
                .ok_or_else(|| anyhow!("failed to get file name of {:?}", sock_path))?;
            sock_file.to_string_lossy().to_string()
        } else {
            sock_path.clone()
        };

        let mut args = self
            .virtiofsd_args(&socket_path, disable_guest_selinux)
            .context("virtiofsd args")?;

        let control = self.snapshot_control.lock().unwrap().clone();
        if control.is_some() {
            ensure!(
                !args
                    .iter()
                    .any(|arg| arg.starts_with("--snapshot-policy-dir-fd")),
                "snapshot control argument is managed by ResourceManager"
            );
            args.push("--snapshot-policy-dir-fd=3".into());
        }
        let executable = self
            .inner
            .read()
            .await
            .executable
            .clone()
            .context("virtiofsd executable was not admitted")?;
        let mut cmd = Command::new(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            executable.as_raw_fd()
        ));
        if let Some(control) = control {
            unsafe {
                cmd.pre_exec(move || {
                    if libc::dup2(control.directory.as_raw_fd(), 3) < 0
                        || libc::fcntl(3, libc::F_SETFD, 0) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let child_cmd = cmd.args(&args).stderr(Stdio::piped());

        selinux::apply_exec_label(
            child_cmd,
            hypervisor_config.effective_selinux_label(),
            "virtiofsd",
        )?;

        if is_rootless() {
            // Change working directory to socket's parent directory
            // This allows virtiofsd to create the socket file using the short relative path
            // avoiding the unix socket path length limitation
            let work_dir = Path::new(&sock_path)
                .parent()
                .ok_or_else(|| anyhow!("failed to get parent dir of {:?}", sock_path))?;
            child_cmd.current_dir(work_dir);
        }

        let mut inner = self.inner.write().await;
        if inner.watcher.is_some() {
            return Err(anyhow!("virtiofsd already initialized"));
        }
        let child = child_cmd.spawn().context("spawn virtiofsd")?;

        let (tx, mut rx): (Sender<Result<()>>, Receiver<Result<()>>) = channel(100);
        let (stop_tx, stop_rx) = watch::channel(false);
        let watcher = tokio::spawn(run_virtiofsd(child, tx, stop_rx));
        inner.stop_tx = Some(stop_tx);
        inner.watcher = Some(watcher);
        drop(inner);

        if is_rootless() {
            // wait for the socket to be created
            for _ in 0..10 {
                if Path::new(&sock_path).exists() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            if let Err(err) = chown_to_parent(&sock_path) {
                if let Err(stop_err) = self.shutdown_virtiofsd().await {
                    warn!(
                        sl!(),
                        "failed to stop virtiofsd after socket error: {stop_err:#}"
                    );
                }
                return Err(err).context("chown virtiofsd socket");
            }
        }

        // TODO: support timeout
        match rx.recv().await {
            Some(Ok(_)) => {
                info!(sl!(), "start virtiofsd successfully");
                Ok(())
            }
            result => {
                error!(sl!(), "failed to start virtiofsd: {:?}", result);
                self.shutdown_virtiofsd()
                    .await
                    .context("shutdown_virtiofsd")?;
                Err(anyhow!("failed to start virtiofsd"))
            }
        }
    }

    async fn shutdown_virtiofsd(&self) -> Result<()> {
        let mut inner = self.inner.write().await;

        if let Some(stop_tx) = inner.stop_tx.as_ref() {
            let _ = stop_tx.send(true);
        }
        if let Some(watcher) = inner.watcher.as_mut() {
            let joined = timeout(VIRTIOFSD_STOP_TIMEOUT, watcher)
                .await
                .context("timed out waiting for virtiofsd to exit")?;
            // A completed JoinHandle must be removed even when the child failed.
            // A timed-out/cancelled wait leaves it owned for the next cleanup.
            inner.stop_tx = None;
            inner.watcher = None;
            joined.context("virtiofsd watcher failed")??;
        }
        inner.stop_tx = None;
        inner.watcher = None;

        Ok(())
    }
}

fn executable_shape(metadata: &std::fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

fn scoped_capability(bytes: &[u8]) -> Result<bool> {
    ensure!(
        bytes.len() <= 64 * 1024,
        "virtiofsd capabilities exceed limit"
    );
    let document: serde_json::Value = serde_json::from_slice(bytes)?;
    ensure!(
        document.get("type").and_then(|v| v.as_str()) == Some("fs"),
        "unexpected virtiofsd capability type"
    );
    let features = document
        .get("features")
        .and_then(|v| v.as_array())
        .context("missing virtiofsd feature list")?;
    ensure!(
        features.len() <= 4096
            && features
                .iter()
                .all(|v| v.as_str().is_some_and(|s| s.len() <= 128)),
        "invalid virtiofsd feature list"
    );
    Ok(features
        .iter()
        .any(|feature| feature.as_str() == Some(SCOPED_SNAPSHOT_CAPABILITY)))
}

async fn run_virtiofsd(
    mut child: Child,
    tx: Sender<Result<()>>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<()> {
    let stderr = child.stderr.take().context("capture virtiofsd stderr")?;
    let reader = tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        while let Some(buffer) = lines.next_line().await.context("read next line")? {
            let trim_buffer = buffer.trim_end();
            if !trim_buffer.is_empty() {
                info!(sl!(), "source: virtiofsd {}", trim_buffer);
            }
            if buffer.contains("Waiting for vhost-user socket connection") {
                let _ = tx.send(Ok(())).await;
            }
        }
        Ok::<(), anyhow::Error>(())
    });

    let status = tokio::select! {
        status = child.wait() => status.context("wait for virtiofsd").and_then(|status| {
            ensure!(status.success(), "virtiofsd exited with {status}");
            Ok(())
        }),
        _ = async {
            while !*stop_rx.borrow_and_update() {
                if stop_rx.changed().await.is_err() {
                    break;
                }
            }
        } => child.kill().await.context("kill virtiofsd"),
    };
    reader.abort();
    match reader.await {
        Ok(result) => result?,
        Err(error) if error.is_cancelled() => {}
        Err(error) => return Err(error).context("virtiofsd stderr reader failed"),
    }
    status
}

#[async_trait]
impl ShareFs for ShareVirtioFsStandalone {
    async fn preflight_scoped_snapshot(&self, deadline: tokio::time::Instant) -> Result<bool> {
        self.probe_scoped_snapshot(deadline).await
    }

    fn publish_snapshot_policy(
        &self,
        policy: &super::snapshot_policy::SnapshotFsPolicy,
        deadline: std::time::Instant,
    ) -> Result<()> {
        let control = self
            .snapshot_control
            .lock()
            .unwrap()
            .clone()
            .context("virtiofsd lacks scoped snapshot identity")?;
        control.publish(policy, deadline)
    }
    fn get_share_fs_mount(&self) -> Arc<dyn ShareFsMount> {
        self.share_fs_mount.clone()
    }

    async fn setup_device_before_start_vm(
        &self,
        h: &dyn Hypervisor,
        d: &RwLock<DeviceManager>,
    ) -> Result<()> {
        prepare_virtiofs(d, VIRTIO_FS, &self.config.id, &h.get_jailer_root().await?)
            .await
            .context("prepare virtiofs")?;
        self.setup_virtiofsd(h).await.context("setup virtiofsd")?;

        Ok(())
    }

    async fn setup_device_after_start_vm(
        &self,
        _h: &dyn Hypervisor,
        _d: &RwLock<DeviceManager>,
    ) -> Result<()> {
        Ok(())
    }

    async fn get_storages(&self) -> Result<Vec<Storage>> {
        let mut storages: Vec<Storage> = Vec::new();

        let shared_volume: Storage = Storage {
            driver: String::from(KATA_VIRTIO_FS_DEV_TYPE),
            driver_options: Vec::new(),
            source: String::from(MOUNT_GUEST_TAG),
            fs_type: String::from(FS_TYPE_VIRTIO_FS),
            fs_group: None,
            options: vec![String::from("nodev")],
            mount_point: kata_guest_share_dir(),
            shared: false,
        };

        storages.push(shared_volume);
        Ok(storages)
    }

    fn mounted_info_set(&self) -> Arc<Mutex<HashMap<String, MountedInfo>>> {
        self.mounted_info_set.clone()
    }

    async fn stop(&self) -> Result<()> {
        self.shutdown_virtiofsd()
            .await
            .context("failed to stop virtiofsd daemon")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn shutdown_waits_for_virtiofsd_and_can_repeat() {
        let share = ShareVirtioFsStandalone::new("test", &SharedFsInfo::default()).unwrap();
        let child = Command::new("sleep")
            .arg("30")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, _rx) = channel(1);
        let (stop_tx, stop_rx) = watch::channel(false);
        let watcher = tokio::spawn(run_virtiofsd(child, tx, stop_rx));
        {
            let mut inner = share.inner.write().await;
            inner.stop_tx = Some(stop_tx);
            inner.watcher = Some(watcher);
        }

        share.shutdown_virtiofsd().await.unwrap();
        let inner = share.inner.read().await;
        assert!(inner.stop_tx.is_none());
        assert!(inner.watcher.is_none());
        drop(inner);
        share.shutdown_virtiofsd().await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_keeps_watcher_after_cancellation() {
        let share = ShareVirtioFsStandalone::new("test", &SharedFsInfo::default()).unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        share.inner.write().await.watcher = Some(tokio::spawn(async move {
            rx.await.context("wait for test release")?;
            Ok(())
        }));

        assert!(
            timeout(Duration::from_millis(10), share.shutdown_virtiofsd())
                .await
                .is_err()
        );
        assert!(share.inner.read().await.watcher.is_some());
        tx.send(()).unwrap();
        share.shutdown_virtiofsd().await.unwrap();
        assert!(share.inner.read().await.watcher.is_none());
    }

    #[test]
    fn scoped_snapshot_capability_requires_exact_standard_profile() {
        for (document, expected) in [
            (r#"{"type":"fs","features":[]}"#, Some(false)),
            (
                r#"{"type":"fs","features":["snapshot-scoped-identity-v1"]}"#,
                Some(false),
            ),
            (
                r#"{"type":"fs","features":["snapshot-scoped-identity-v2"]}"#,
                Some(true),
            ),
            (
                r#"{"type":"fs","features":["snapshot-scoped-identity-v2-extra"]}"#,
                Some(false),
            ),
            (
                r#"{"type":"net","features":["snapshot-scoped-identity-v2"]}"#,
                None,
            ),
            (
                r#"{"type":"fs","features":["snapshot-scoped-identity-v2",0]}"#,
                None,
            ),
            (r#"{"type":"fs"}"#, None),
        ] {
            assert_eq!(scoped_capability(document.as_bytes()).ok(), expected);
        }
        assert!(scoped_capability(&vec![b' '; 64 * 1024 + 1]).is_err());
    }

    #[tokio::test]
    async fn scoped_snapshot_capability_expired_and_malformed_probe_leave_no_owner() {
        let config = SharedFsInfo {
            virtio_fs_daemon: "/bin/true".into(),
            ..Default::default()
        };
        let share = ShareVirtioFsStandalone::new("probe", &config).unwrap();
        assert!(share
            .probe_scoped_snapshot(tokio::time::Instant::now())
            .await
            .is_err());
        assert!(share.inner.read().await.executable.is_none());
        assert!(share
            .probe_scoped_snapshot(tokio::time::Instant::now() + Duration::from_secs(30))
            .await
            .is_err());
        assert!(share.inner.read().await.watcher.is_none());
        share.shutdown_virtiofsd().await.unwrap();
    }

    #[tokio::test]
    async fn scoped_snapshot_capability_cancellation_retains_and_reaps_child() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let script = root.path().join("probe");
        std::fs::write(&script, include_bytes!("tests/blocked-capabilities.sh")).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["ready", "gate"] {
            let path =
                std::ffi::CString::new(root.path().join(name).as_os_str().as_encoded_bytes())
                    .unwrap();
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        }
        let ready = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.path().join("ready"))
            .await
            .unwrap();
        let _gate = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.path().join("gate"))
            .unwrap();
        let config = SharedFsInfo {
            virtio_fs_daemon: script.to_str().unwrap().into(),
            ..Default::default()
        };
        let share = Arc::new(ShareVirtioFsStandalone::new("probe", &config).unwrap());
        let owner = share.clone();
        let probe = tokio::spawn(async move {
            owner
                .probe_scoped_snapshot(tokio::time::Instant::now() + Duration::from_secs(30))
                .await
        });
        let mut ready = BufReader::new(ready);
        let mut pid = String::new();
        ready.read_line(&mut pid).await.unwrap();
        let pid: i32 = pid.trim().parse().unwrap();
        probe.abort();
        assert!(probe.await.unwrap_err().is_cancelled());
        assert!(share.inner.read().await.watcher.is_some());
        share.shutdown_virtiofsd().await.unwrap();
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
        assert!(share.inner.read().await.watcher.is_none());
    }

    #[tokio::test]
    async fn scoped_snapshot_capability_cache_is_bound_to_pinned_asset() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("daemon");
        std::fs::write(&path, b"first").unwrap();
        let executable = Arc::new(File::open(&path).unwrap());
        let config = SharedFsInfo {
            virtio_fs_daemon: path.to_str().unwrap().into(),
            ..Default::default()
        };
        let share = ShareVirtioFsStandalone::new("probe", &config).unwrap();
        {
            let mut inner = share.inner.write().await;
            inner.executable_shape = Some(executable_shape(&executable.metadata().unwrap()));
            inner.executable = Some(executable);
            inner.scoped_snapshot = Some(false);
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        assert!(!share.probe_scoped_snapshot(deadline).await.unwrap());
        std::fs::rename(&path, root.path().join("old")).unwrap();
        std::fs::write(path, b"first").unwrap();
        assert!(share.probe_scoped_snapshot(deadline).await.is_err());
    }
}
