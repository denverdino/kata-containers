// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    os::unix::io::IntoRawFd,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, RwLock, TryLockError,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Context, Result};
use crossbeam_channel::{unbounded, Receiver, Sender};
use dragonball::{
    api::v1::{
        BlockDeviceConfigInfo, BootSourceConfig, FsDeviceConfigInfo, FsMountConfigInfo,
        InstanceInfo, InstanceState, NetworkInterfaceConfig, VcpuResizeInfo, VmmAction,
        VmmActionError, VmmData, VmmRequest, VmmResponse, VmmService, VsockDeviceConfigInfo,
    },
    device_manager::{
        balloon_dev_mgr::BalloonDeviceConfigInfo, mem_dev_mgr::MemDeviceConfigInfo,
        pmem_dev_mgr::PmemDeviceConfigInfo, rng_dev_mgr::RngDeviceConfigInfo,
        vfio_dev_mgr::HostDeviceConfig,
    },
    vm::VmConfigInfo,
    Vmm,
};
use nix::sched::{setns, CloneFlags};
use seccompiler::BpfProgram;
use tokio::sync::mpsc;
use vmm_sys_util::eventfd::EventFd;

use crate::ShareFsMountOperation;

pub enum Request {
    Sync(VmmAction),
}

const DRAGONBALL_VERSION: &str = env!("CARGO_PKG_VERSION");
const REQUEST_RETRY: u32 = 500;
const KVM_DEVICE: &str = "/dev/kvm";

#[derive(Debug)]
pub struct VmmInstance {
    /// VMM instance info directly accessible from runtime
    vmm_shared_info: Arc<RwLock<InstanceInfo>>,
    to_vmm: Option<Sender<VmmRequest>>,
    from_vmm: Option<Receiver<VmmResponse>>,
    to_vmm_fd: EventFd,
    seccomps: HashMap<String, BpfProgram>,
    vmm_thread: Option<thread::JoinHandle<Result<i32>>>,
    exit_notify: Option<mpsc::Sender<i32>>,
    response_lock: Mutex<()>,
    request_uncertain: AtomicBool,
    release_error: Option<String>,
    request_budget: Arc<Mutex<Option<Instant>>>,
}

pub(super) struct RequestBudget(Arc<Mutex<Option<Instant>>>);

impl Drop for RequestBudget {
    fn drop(&mut self) {
        if let Ok(mut deadline) = self.0.lock() {
            *deadline = None;
        }
    }
}

impl VmmInstance {
    pub fn new(id: &str, exit_notify: mpsc::Sender<i32>) -> Self {
        let vmm_shared_info = Arc::new(RwLock::new(InstanceInfo::new(
            String::from(id),
            DRAGONBALL_VERSION.to_string(),
            None,
        )));

        let to_vmm_fd = EventFd::new(libc::EFD_NONBLOCK)
            .unwrap_or_else(|_| panic!("Failed to create eventfd for vmm {}", id));

        VmmInstance {
            vmm_shared_info,
            to_vmm: None,
            from_vmm: None,
            to_vmm_fd,
            seccomps: HashMap::new(),
            vmm_thread: None,
            exit_notify: Some(exit_notify),
            response_lock: Mutex::new(()),
            request_uncertain: AtomicBool::new(false),
            release_error: None,
            request_budget: Arc::new(Mutex::new(None)),
        }
    }

    pub fn get_shared_info(&self) -> Arc<RwLock<InstanceInfo>> {
        self.vmm_shared_info.clone()
    }

    fn set_instance_id(&mut self, id: &str) {
        let share_info_lock = self.vmm_shared_info.clone();
        share_info_lock.write().unwrap().id = String::from(id);
    }

    pub fn get_vmm_master_tid(&self) -> u32 {
        let info = self.vmm_shared_info.clone();
        let result = info.read().unwrap().master_tid;
        result
    }

    pub fn get_ns_path(&self) -> String {
        let info_binding = self.vmm_shared_info.clone();
        let info = info_binding.read().unwrap();
        let result = format!("/proc/{}/task/{}/ns", info.pid, info.master_tid);
        result
    }

    pub fn get_vcpu_tids(&self) -> Vec<(u8, u32)> {
        let info = self.vmm_shared_info.clone();
        let result = info.read().unwrap().tids.clone();
        result
    }

    pub fn set_seccomp(&mut self, seccomp: HashMap<String, BpfProgram>) {
        self.seccomps = seccomp;
    }

    pub fn run_vmm_server(&mut self, id: &str, netns: Option<String>) -> Result<()> {
        self.ensure_unstarted()?;
        let kvm = OpenOptions::new().read(true).write(true).open(KVM_DEVICE)?;

        let (to_vmm, from_runtime) = unbounded();
        let (to_runtime, from_vmm) = unbounded();

        self.set_instance_id(id);

        let vmm_service = VmmService::new(from_runtime, to_runtime);

        self.to_vmm = Some(to_vmm);
        self.from_vmm = Some(from_vmm);

        let api_event_fd2 = self.to_vmm_fd.try_clone().expect("Failed to dup eventfd");
        let vmm = Vmm::new(
            self.vmm_shared_info.clone(),
            api_event_fd2,
            self.seccomps.clone(),
            Some(kvm.into_raw_fd()),
        )
        .expect("Failed to start vmm");
        let vmm_shared_info = self.get_shared_info();
        let exit_notify = self.exit_notify.take().unwrap();

        self.vmm_thread = Some(
            thread::Builder::new()
                .name("vmm_master".to_owned())
                .spawn(move || {
                    || -> Result<i32> {
                        debug!(sl!(), "run vmm thread start");
                        let cur_tid = nix::unistd::gettid().as_raw() as u32;
                        vmm_shared_info.write().unwrap().master_tid = cur_tid;

                        if let Some(netns_path) = netns {
                            info!(sl!(), "set netns for vmm master {}", &netns_path);
                            let netns_fd = File::open(&netns_path)
                                .with_context(|| format!("open netns path {}", netns_path))?;
                            setns(&netns_fd, CloneFlags::CLONE_NEWNET).context("set netns ")?;
                        }
                        let exit_code =
                            Vmm::run_vmm_event_loop(Arc::new(Mutex::new(vmm)), vmm_service);
                        exit_notify
                            .try_send(exit_code)
                            .map_err(|e| {
                                error!(sl!(), "vmm-master thread fail to send. {:?}", e);
                            })
                            .ok();
                        debug!(sl!(), "run vmm thread exited: {}", exit_code);
                        Ok(exit_code)
                    }()
                    .map_err(|e| {
                        error!(sl!(), "run vmm thread err. {:?}", e);
                        e
                    })
                })
                .expect("Failed to start vmm event loop"),
        );

        Ok(())
    }

    pub(super) fn ensure_unstarted(&self) -> Result<()> {
        anyhow::ensure!(
            self.exit_notify.is_some()
                && self.vmm_thread.is_none()
                && self.to_vmm.is_none()
                && self.from_vmm.is_none()
                && self.release_error.is_none()
                && !self.request_uncertain.load(Ordering::Acquire),
            "VMM instance was already started; restore requires a fresh instance"
        );
        Ok(())
    }

    pub fn put_boot_source(&self, boot_source_cfg: BootSourceConfig) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::ConfigureBootSource(
            boot_source_cfg,
        )))
        .context("Failed to configure boot source")?;
        Ok(())
    }

    pub fn instance_start(&self) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::StartMicroVm))
            .context("Failed to start MicroVm")?;
        Ok(())
    }

    pub fn instance_start_for_template(&self) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::StartMicroVmForTemplate))
            .context("Failed to start template MicroVm")?;
        Ok(())
    }

    /// Start the microVM by restoring it from a snapshot (VM template)
    /// instead of cold booting.
    #[cfg(target_arch = "x86_64")]
    pub fn instance_start_from_snapshot(&self, state_path: String, mem_path: String) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::StartMicroVmFromSnapshot {
            state_path,
            mem_path,
            reset_vsock_pending: false,
        }))
        .context("Failed to start MicroVm from snapshot")?;
        Ok(())
    }

    pub fn is_uninitialized(&self) -> bool {
        let share_info = self
            .vmm_shared_info
            .read()
            .expect("Failed to read share_info due to poisoned lock");
        matches!(share_info.state, InstanceState::Uninitialized)
    }

    pub fn is_running(&self) -> Result<()> {
        let share_info_lock = self.vmm_shared_info.clone();
        let share_info = share_info_lock
            .read()
            .expect("Failed to read share_info due to poisoned lock");
        if let InstanceState::Running = share_info.state {
            return Ok(());
        }
        Err(anyhow!("vmm is not running"))
    }

    pub fn get_machine_info(&self) -> Result<Box<VmConfigInfo>> {
        if let Ok(VmmData::MachineConfiguration(vm_config)) =
            self.handle_request(Request::Sync(VmmAction::GetVmConfiguration))
        {
            return Ok(vm_config);
        }
        Err(anyhow!("Failed to get machine info"))
    }

    pub fn insert_host_device(&self, device_cfg: HostDeviceConfig) -> Result<Option<u8>> {
        if let VmmData::VfioDeviceData(guest_dev_id) = self.handle_request_with_retry(
            Request::Sync(VmmAction::InsertHostDevice(device_cfg.clone())),
        )? {
            Ok(guest_dev_id)
        } else {
            Err(anyhow!(format!(
                "Failed to insert host device {:?}",
                device_cfg
            )))
        }
    }

    pub fn prepare_remove_host_device(&self, id: &str) -> Result<()> {
        info!(sl!(), "prepare to remove host device {}", id);
        self.handle_request(Request::Sync(VmmAction::PrepareRemoveHostDevice(
            id.to_string(),
        )))
        .with_context(|| format!("Prepare to remove host device {id:?} failed"))?;
        Ok(())
    }

    pub fn remove_host_device(&self, id: &str) -> Result<()> {
        info!(sl!(), "remove host device {}", id);
        self.handle_request(Request::Sync(VmmAction::RemoveHostDevice(id.to_string())))
            .with_context(|| format!("Failed to remove host device {id:?}"))?;
        Ok(())
    }

    pub fn insert_block_device(
        &self,
        device_cfg: BlockDeviceConfigInfo,
        timeout: Duration,
    ) -> Result<Option<i32>> {
        let vmmdata = self
            .handle_request_with_retry(Request::Sync(VmmAction::InsertBlockDevice(
                device_cfg.clone(),
            )))
            .with_context(|| format!("Failed to insert block device {device_cfg:?}"))?;

        if let VmmData::SyncHotplug((_, receiver)) = vmmdata {
            let guest_dev_id = receiver.recv_timeout(timeout)?;
            return Ok(guest_dev_id);
        }
        Ok(None)
    }

    pub fn remove_block_device(&self, id: &str, timeout: Duration) -> Result<()> {
        info!(sl!(), "remove block device {}", id);

        let vmmdata = self
            .handle_request(Request::Sync(VmmAction::PrepareRemoveBlockDevice(
                id.to_string(),
            )))
            .with_context(|| format!("Failed to prepare remove block device {id:?}"))?;

        if let VmmData::SyncHotplug((_, receiver)) = vmmdata {
            let _ = receiver.recv_timeout(timeout)?;
        }

        self.handle_request(Request::Sync(VmmAction::RemoveBlockDevice(id.to_string())))
            .with_context(|| format!("Failed to remove block device {id:?}"))?;
        Ok(())
    }

    pub fn set_vm_configuration(&self, vm_config: VmConfigInfo) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::SetVmConfiguration(
            vm_config.clone(),
        )))
        .with_context(|| format!("Failed to set vm configuration {vm_config:?}"))?;
        Ok(())
    }

    pub fn insert_network_device(&self, net_cfg: NetworkInterfaceConfig) -> Result<()> {
        self.handle_request_with_retry(Request::Sync(VmmAction::InsertNetworkDevice(
            net_cfg.clone(),
        )))
        .with_context(|| format!("Failed to insert network device {net_cfg:?}"))?;
        Ok(())
    }

    pub fn insert_vsock(&self, vsock_cfg: VsockDeviceConfigInfo) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::InsertVsockDevice(
            vsock_cfg.clone(),
        )))
        .with_context(|| format!("Failed to insert vsock device {vsock_cfg:?}"))?;
        Ok(())
    }

    pub fn insert_fs(&self, fs_cfg: &FsDeviceConfigInfo) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::InsertFsDevice(fs_cfg.clone())))
            .with_context(|| format!("Failed to insert {} fs device {:?}", fs_cfg.mode, fs_cfg))?;
        Ok(())
    }

    pub fn patch_fs(&self, cfg: &FsMountConfigInfo, op: ShareFsMountOperation) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::ManipulateFsBackendFs(cfg.clone())))
            .with_context(|| {
                format!(
                    "Failed to {:?} backend {:?} at {} mount config {:?}",
                    op, cfg.fstype, cfg.mountpoint, cfg
                )
            })?;
        Ok(())
    }

    pub fn resize_vcpu(&self, cfg: &VcpuResizeInfo, timeout: Option<Duration>) -> Result<()> {
        let vmmdata = self
            .handle_request(Request::Sync(VmmAction::ResizeVcpu(cfg.clone())))
            .with_context(|| format!("Failed to resize_vm(hotplug vcpu), cfg: {cfg:?}"))?;

        if let Some(timeout) = timeout {
            if let VmmData::SyncHotplug((_, receiver)) = vmmdata {
                let _ = receiver.recv_timeout(timeout)?;
            }
        }

        Ok(())
    }

    pub fn insert_mem_device(&self, cfg: MemDeviceConfigInfo) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::InsertMemDevice(cfg.clone())))
            .with_context(|| format!("Failed to insert memory device : {cfg:?}"))?;
        Ok(())
    }

    pub fn insert_balloon_device(&self, cfg: BalloonDeviceConfigInfo) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::InsertBalloonDevice(cfg.clone())))
            .with_context(|| format!("Failed to insert balloon device: {cfg:?}"))?;
        Ok(())
    }

    pub fn insert_rng_device(&self, cfg: RngDeviceConfigInfo) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::InsertRngDevice(cfg.clone())))
            .with_context(|| format!("Failed to insert rng device: {cfg:?}"))?;
        Ok(())
    }

    pub fn insert_pmem_device(&self, cfg: PmemDeviceConfigInfo) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::InsertPmemDevice(cfg)))
            .context("Failed to insert pmem device")?;
        Ok(())
    }

    pub fn pause(&self) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::PauseMicroVm))
            .context("Failed to pause MicroVm")?;
        Ok(())
    }

    pub fn resume(&self) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::ResumeMicroVm))
            .context("Failed to resume MicroVm")?;
        Ok(())
    }

    /// Save the microVM state into a snapshot: a state file (vCPU/device
    /// metadata, JSON) plus a guest memory contents file. Preserves whether
    /// the VM was running or already paused.
    #[cfg(target_arch = "x86_64")]
    pub fn save_microvm(&self, state_path: String, mem_path: String) -> Result<()> {
        self.handle_request(Request::Sync(VmmAction::SaveMicrovm {
            state_path,
            mem_path,
            reset_vsock_transport: false,
        }))
        .context("Failed to save microvm")?;
        Ok(())
    }

    pub fn pid(&self) -> u32 {
        std::process::id()
    }

    pub fn get_hypervisor_metrics(&self) -> Result<String> {
        if let Ok(VmmData::HypervisorMetrics(metrics)) =
            self.handle_request(Request::Sync(VmmAction::GetHypervisorMetrics))
        {
            return Ok(metrics);
        }
        Err(anyhow!("Failed to get hypervisor metrics"))
    }

    pub fn stop(&mut self) -> Result<()> {
        self.stop_until(Instant::now() + Duration::from_secs(20))
    }

    /// Confirm thread exit without discarding an in-flight request or detaching
    /// the VMM on timeout. The Worker must terminate this shim if it cannot join.
    pub fn stop_until(&mut self, deadline: Instant) -> Result<()> {
        if let Some(error) = &self.release_error {
            anyhow::bail!("VMM release was not confirmed: {error}; shim teardown required");
        }
        if self.vmm_thread.is_none() {
            return Ok(());
        }
        if self.request_uncertain.load(Ordering::Acquire) {
            // A late reply cannot be correlated with another request. Queue
            // shutdown behind the existing effect and rely only on thread exit.
            if let Some(sender) = &self.to_vmm {
                sender.send(Box::new(VmmAction::ShutdownMicroVm))?;
                self.to_vmm_fd.write(1)?;
            }
        } else if let Err(error) = self.request_until(VmmAction::ShutdownMicroVm, deadline) {
            warn!(sl!(), "shutdown reply was not confirmed: {error:#}");
        }
        while !self.vmm_thread.as_ref().unwrap().is_finished() {
            anyhow::ensure!(
                Instant::now() < deadline,
                "VMM thread exit deadline exceeded; shim teardown required"
            );
            thread::park_timeout(Duration::from_millis(1));
        }
        let result = self
            .vmm_thread
            .take()
            .unwrap()
            .join()
            .map_err(|_| anyhow!("VMM thread panicked during release"))
            .and_then(|result| result)
            .and_then(|code| {
                anyhow::ensure!(
                    code == 0,
                    "VMM exited with code {code}; resource release requires shim teardown"
                );
                Ok(code)
            });
        if let Err(error) = result {
            let error = format!("{error:#}");
            self.release_error = Some(error.clone());
            anyhow::bail!("VMM release was not confirmed: {error}; shim teardown required");
        }
        Ok(())
    }

    fn request_until(&self, action: VmmAction, deadline: Instant) -> Result<VmmData> {
        let _guard = loop {
            // An expired new call cannot turn an already unknown transport
            // into a safe pre-submission rejection.
            if self.request_uncertain.load(Ordering::Acquire) || self.response_lock.is_poisoned() {
                self.request_uncertain.store(true, Ordering::Release);
                return Err(crate::SnapshotOutcomeUnknown(
                    "prior VMM request was not confirmed".into(),
                )
                .into());
            }
            anyhow::ensure!(
                Instant::now() < deadline,
                "VMM request deadline expired before submission"
            );
            match self.response_lock.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::Poisoned(_)) => {
                    self.request_uncertain.store(true, Ordering::Release);
                    return Err(crate::SnapshotOutcomeUnknown(
                        "VMM response lock is poisoned".into(),
                    )
                    .into());
                }
                Err(TryLockError::WouldBlock) => thread::yield_now(),
            }
        };
        if self.request_uncertain.load(Ordering::Acquire) {
            return Err(crate::SnapshotOutcomeUnknown(
                "prior VMM request was not confirmed".into(),
            )
            .into());
        }
        let sender = self.to_vmm.as_ref().ok_or_else(|| {
            crate::SnapshotOutcomeUnknown("VMM request channel is unavailable".into())
        })?;
        let receiver = self.from_vmm.as_ref().ok_or_else(|| {
            crate::SnapshotOutcomeUnknown("VMM response channel is unavailable".into())
        })?;
        if let Err(error) = sender.send(Box::new(action)) {
            self.request_uncertain.store(true, Ordering::Release);
            return Err(crate::SnapshotOutcomeUnknown(error.to_string()).into());
        }
        if let Err(error) = self.to_vmm_fd.write(1) {
            self.request_uncertain.store(true, Ordering::Release);
            return Err(crate::SnapshotOutcomeUnknown(error.to_string()).into());
        }
        match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(response) => (*response).map_err(anyhow::Error::new),
            Err(error) => {
                self.request_uncertain.store(true, Ordering::Release);
                Err(
                    crate::SnapshotOutcomeUnknown(format!("VMM reply not confirmed: {error}"))
                        .into(),
                )
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn preflight_capture(&self, generation: u64, deadline: Instant) -> Result<()> {
        match self.request_until(
            VmmAction::PreflightCapture {
                generation,
                deadline,
            },
            deadline,
        )? {
            VmmData::Empty => Ok(()),
            _ => {
                self.request_uncertain.store(true, Ordering::Release);
                Err(crate::SnapshotOutcomeUnknown(
                    "VMM returned an invalid capture preflight response".into(),
                )
                .into())
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn begin_capture(
        &self,
        generation: u64,
        deadline: Instant,
    ) -> Result<dragonball::snapshot::capture::CaptureReport> {
        match self.request_until(
            VmmAction::BeginCapture {
                generation,
                deadline,
            },
            deadline,
        )? {
            VmmData::CaptureReport(report) => Ok(report),
            _ => anyhow::bail!("VMM returned an invalid capture proof"),
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn verify_capture(&self, generation: u64, deadline: Instant) -> Result<()> {
        match self.request_until(
            VmmAction::VerifyCapture {
                generation,
                deadline,
            },
            deadline,
        )? {
            VmmData::Empty => Ok(()),
            _ => anyhow::bail!("VMM returned an invalid held-state response"),
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn export_held_snapshot(
        &self,
        generation: u64,
        deadline: Instant,
        files: dragonball::snapshot::capture::SnapshotFiles,
    ) -> Result<()> {
        match self.request_until(
            VmmAction::ExportHeldSnapshot {
                generation,
                deadline,
                files,
            },
            deadline,
        )? {
            VmmData::Empty => Ok(()),
            _ => anyhow::bail!("VMM returned an invalid snapshot result"),
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn load_snapshot_held(
        &self,
        generation: u64,
        deadline: Instant,
        files: dragonball::snapshot::capture::SnapshotFiles,
    ) -> Result<dragonball::snapshot::capture::CaptureReport> {
        match self.request_until(
            VmmAction::LoadSnapshotHeld {
                generation,
                deadline,
                files,
            },
            deadline,
        )? {
            VmmData::CaptureReport(report) => Ok(report),
            _ => anyhow::bail!("VMM returned an invalid restore proof"),
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn end_capture(&self, generation: u64, deadline: Instant, resume: bool) -> Result<()> {
        match self.request_until(
            VmmAction::EndCapture {
                generation,
                deadline,
                resume,
            },
            deadline,
        )? {
            VmmData::Empty => Ok(()),
            _ => anyhow::bail!("VMM returned an invalid capture release"),
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn finalize_restore(&self, deadline: Instant) -> Result<bool> {
        match self.request_until(VmmAction::FinalizeVsockRestore, deadline)? {
            VmmData::VsockRestoreReady(ready) => Ok(ready),
            _ => anyhow::bail!("VMM returned an invalid vsock restore result"),
        }
    }

    fn send_request(&self, vmm_action: VmmAction) -> Result<VmmResponse> {
        let deadline = *self
            .request_budget
            .lock()
            .map_err(|_| anyhow!("VMM request budget is poisoned"))?;
        if let Some(deadline) = deadline {
            return match self.request_until(vmm_action, deadline) {
                Ok(data) => Ok(Box::new(Ok(data))),
                Err(error) => match error.downcast::<VmmActionError>() {
                    Ok(error) => Ok(Box::new(Err(error))),
                    Err(error) => Err(error),
                },
            };
        }
        let _guard = self
            .response_lock
            .lock()
            .map_err(|_| anyhow!("VMM response lock is poisoned"))?;
        anyhow::ensure!(
            !self.request_uncertain.load(Ordering::Acquire),
            "VMM request outcome is unknown; shim teardown required"
        );
        if let Some(ref to_vmm) = self.to_vmm {
            to_vmm
                .send(Box::new(vmm_action.clone()))
                .with_context(|| format!("Failed to send  {vmm_action:?} via channel "))?;
        } else {
            return Err(anyhow!("to_vmm is None"));
        }

        //notify vmm action
        if let Err(e) = self.to_vmm_fd.write(1) {
            return Err(anyhow!("failed to notify vmm: {}", e));
        }

        if let Some(from_vmm) = self.from_vmm.as_ref() {
            match from_vmm.recv() {
                Err(e) => Err(anyhow!("vmm recv err: {}", e)),
                Ok(vmm_outcome) => Ok(vmm_outcome),
            }
        } else {
            Err(anyhow!("from_vmm is None"))
        }
    }

    /// Scope legacy configuration helpers to the restore transaction's budget.
    /// The owning DragonballInner guard prevents another configuration job.
    pub(super) fn request_budget(&self, deadline: Instant) -> Result<RequestBudget> {
        anyhow::ensure!(
            Instant::now() < deadline,
            "VMM configuration deadline expired"
        );
        let mut active = self
            .request_budget
            .lock()
            .map_err(|_| anyhow!("VMM request budget is poisoned"))?;
        anyhow::ensure!(
            active.is_none(),
            "VMM configuration budget is already active"
        );
        *active = Some(deadline);
        Ok(RequestBudget(self.request_budget.clone()))
    }

    fn handle_request(&self, req: Request) -> Result<VmmData> {
        let Request::Sync(vmm_action) = req;
        match self.send_request(vmm_action) {
            Ok(vmm_outcome) => match *vmm_outcome {
                Ok(vmm_data) => Ok(vmm_data),
                Err(vmm_action_error) => Err(anyhow!("vmm action error: {:?}", vmm_action_error)),
            },
            Err(e) => Err(e),
        }
    }

    fn handle_request_with_retry(&self, req: Request) -> Result<VmmData> {
        let Request::Sync(vmm_action) = req;
        for count in 0..REQUEST_RETRY {
            match self.send_request(vmm_action.clone()) {
                Ok(vmm_outcome) => match *vmm_outcome {
                    Ok(vmm_data) => {
                        info!(
                            sl!(),
                            "success to send {:?} after retry {}", &vmm_action, count
                        );
                        return Ok(vmm_data);
                    }
                    Err(vmm_action_error) => {
                        if let VmmActionError::UpcallServerNotReady = vmm_action_error {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                            continue;
                        } else {
                            return Err(vmm_action_error.into());
                        }
                    }
                },
                Err(err) => {
                    return Err(err);
                }
            }
        }
        Err(anyhow::anyhow!(
            "After {} attempts, it still doesn't work.",
            REQUEST_RETRY
        ))
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod snapshot_tests {
    use super::*;
    use dragonball::snapshot::capture::{CaptureReport, MemoryLayout};

    fn connected() -> (VmmInstance, Receiver<VmmRequest>, Sender<VmmResponse>) {
        let (notify, _exit) = mpsc::channel(1);
        let mut instance = VmmInstance::new("snapshot-forwarding", notify);
        let (sender, requests) = unbounded();
        let (responses, receiver) = unbounded();
        instance.to_vmm = Some(sender);
        instance.from_vmm = Some(receiver);
        (instance, requests, responses)
    }

    #[test]
    fn snapshot_forwarding_keeps_generation_and_owned_outputs() {
        let (instance, requests, responses) = connected();
        let files = dragonball::snapshot::capture::SnapshotFiles::new(
            File::open("/dev/null").unwrap(),
            File::open("/dev/null").unwrap(),
        );
        let expected_files = files.clone();
        let worker = thread::spawn(move || {
            let request = requests.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(matches!(*request, VmmAction::SetVmConfiguration(_)));
            responses.send(Box::new(Ok(VmmData::Empty))).unwrap();
            let request = requests.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(matches!(
                *request,
                VmmAction::PreflightCapture { generation: 7, .. }
            ));
            responses.send(Box::new(Ok(VmmData::Empty))).unwrap();
            let request = requests.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(matches!(
                *request,
                VmmAction::BeginCapture { generation: 7, .. }
            ));
            responses
                .send(Box::new(Ok(VmmData::CaptureReport(CaptureReport {
                    generation: 7,
                    vcpu_acks: vec![],
                    device_acks: vec![],
                    memory_layout: MemoryLayout {
                        regions: vec![],
                        total_bytes: 0,
                    },
                }))))
                .unwrap();
            let request = requests.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(
                matches!(*request, VmmAction::ExportHeldSnapshot { generation: 7, files, .. } if files == expected_files)
            );
            responses.send(Box::new(Ok(VmmData::Empty))).unwrap();
            let request = requests.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(matches!(
                *request,
                VmmAction::EndCapture {
                    generation: 7,
                    resume: false,
                    ..
                }
            ));
            responses.send(Box::new(Ok(VmmData::Empty))).unwrap();
            for ready in [false, true] {
                let request = requests.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(matches!(*request, VmmAction::FinalizeVsockRestore));
                responses
                    .send(Box::new(Ok(VmmData::VsockRestoreReady(ready))))
                    .unwrap();
            }
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let budget = instance.request_budget(deadline).unwrap();
        instance
            .set_vm_configuration(VmConfigInfo::default())
            .unwrap();
        drop(budget);
        assert!(instance.request_budget.lock().unwrap().is_none());
        instance.preflight_capture(7, deadline).unwrap();
        assert_eq!(instance.begin_capture(7, deadline).unwrap().generation, 7);
        instance.export_held_snapshot(7, deadline, files).unwrap();
        instance.end_capture(7, deadline, false).unwrap();
        assert!(!instance.finalize_restore(deadline).unwrap());
        assert!(instance.finalize_restore(deadline).unwrap());
        worker.join().unwrap();
    }

    #[test]
    fn snapshot_forwarding_rejects_expired_and_uncertain_channels_before_submission() {
        let (mut instance, requests, _responses) = connected();
        let original = instance.to_vmm.as_ref().unwrap().clone();
        assert!(instance
            .run_vmm_server("cannot-restart", None)
            .unwrap_err()
            .to_string()
            .contains("fresh instance"));
        assert!(original.same_channel(instance.to_vmm.as_ref().unwrap()));
        assert!(instance.request_budget(Instant::now()).is_err());
        assert!(instance.begin_capture(1, Instant::now()).is_err());
        assert!(requests.is_empty());
        instance.request_uncertain.store(true, Ordering::Release);
        assert!(instance
            .preflight_capture(1, Instant::now())
            .unwrap_err()
            .is::<crate::SnapshotOutcomeUnknown>());
        assert!(instance
            .begin_capture(1, Instant::now() + Duration::from_secs(5))
            .is_err());
        assert!(instance
            .send_request(VmmAction::GetVmConfiguration)
            .is_err());
        assert!(requests.is_empty());
        let (poisoned, pending, _responses) = connected();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = poisoned.response_lock.lock().unwrap();
            panic!("poison response ownership");
        }));
        assert!(poisoned
            .preflight_capture(1, Instant::now())
            .unwrap_err()
            .is::<crate::SnapshotOutcomeUnknown>());
        assert!(pending.is_empty());
    }

    #[test]
    fn snapshot_forwarding_disconnect_cannot_consume_a_later_reply() {
        let (instance, requests, responses) = connected();
        drop(responses);
        assert!(instance
            .begin_capture(1, Instant::now() + Duration::from_secs(5))
            .is_err());
        assert!(instance.request_uncertain.load(Ordering::Acquire));
        assert!(matches!(
            *requests.try_recv().unwrap(),
            VmmAction::BeginCapture { generation: 1, .. }
        ));
        assert!(instance
            .end_capture(1, Instant::now() + Duration::from_secs(5), true)
            .is_err());
        assert!(requests.is_empty());
    }

    #[test]
    fn snapshot_release_failure_is_sticky_after_join_handle_is_consumed() {
        let (notify, _exit) = mpsc::channel(1);
        let mut instance = VmmInstance::new("failed-release", notify);
        instance.vmm_thread = Some(thread::spawn(|| anyhow::bail!("device teardown failed")));
        while !instance.vmm_thread.as_ref().unwrap().is_finished() {
            thread::yield_now();
        }
        for _ in 0..2 {
            let error = instance
                .stop_until(Instant::now() + Duration::from_secs(5))
                .unwrap_err();
            assert!(error.to_string().contains("device teardown failed"));
        }
        assert!(instance.release_error.is_some());
        assert!(instance.ensure_unstarted().is_err());
    }
}
