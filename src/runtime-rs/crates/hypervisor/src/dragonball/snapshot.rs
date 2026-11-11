// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

use std::{os::unix::fs::MetadataExt, time::Instant};

use anyhow::{Context, Result};

use super::{CaptureReport, Dragonball, DragonballInner, SnapshotFiles};

fn native_files(directory: &std::fs::File, output: bool) -> Result<SnapshotFiles> {
    use std::os::unix::{
        fs::MetadataExt,
        io::{AsRawFd, FromRawFd},
    };
    let metadata = directory.metadata()?;
    anyhow::ensure!(
        metadata.is_dir()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "native artifact directory must be owned and private"
    );
    let open = |name: &str| -> Result<std::fs::File> {
        let name = std::ffi::CString::new(name)?;
        let flags = libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if output {
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL
            } else {
                libc::O_RDONLY
            };
        let descriptor =
            unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags, 0o600) };
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error()).context("open native snapshot file");
        }
        let file = unsafe { std::fs::File::from_raw_fd(descriptor) };
        let metadata = file.metadata()?;
        anyhow::ensure!(
            metadata.is_file()
                && (metadata.nlink() == 1
                    || (!output
                        && name.to_bytes() == b"memory.bin"
                        && metadata.mode() & 0o222 == 0))
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o022 == 0,
            "native snapshot file is not privately controlled"
        );
        Ok(file)
    };
    Ok(SnapshotFiles::new(open("state.json")?, open("memory.bin")?))
}

#[async_trait::async_trait]
impl crate::snapshot::SnapshotHypervisor for Dragonball {
    async fn validate_snapshot(&self, generation: u64, deadline: Instant) -> Result<()> {
        self.preflight_capture(generation, deadline).await
    }
    async fn hold_snapshot(&self, generation: u64, deadline: Instant) -> Result<()> {
        self.begin_capture(generation, deadline).await.map(|_| ())
    }
    async fn verify_snapshot_held(&self, generation: u64, deadline: Instant) -> Result<()> {
        self.snapshot_operation(deadline, move |inner| {
            inner.vmm_instance.verify_capture(generation, deadline)
        })
        .await
    }
    async fn save_snapshot(
        &self,
        generation: u64,
        deadline: Instant,
        directory: std::sync::Arc<std::fs::File>,
        persistence: crate::snapshot::SnapshotPersistence,
    ) -> Result<()> {
        self.snapshot_operation(deadline, move |inner| {
            let parent = inner.snapshot_parent.clone();
            let mut files = native_files(&directory, true)?;
            files.sync_memory = persistence == crate::snapshot::SnapshotPersistence::Durable;
            if parent.as_ref().is_some_and(|parent| parent.can_extend()) {
                files.memory_mode = dragonball::snapshot::capture::MemorySnapshotMode::Delta;
            }
            inner
                .vmm_instance
                .export_held_snapshot(generation, deadline, files.clone())?;
            let mut state = super::memory::state(&files.state)?;
            if state.memory_delta.is_some()
                && super::memory::exceeds_index_budget(&state, parent.as_deref())?
            {
                files.memory_mode = dragonball::snapshot::capture::MemorySnapshotMode::Complete;
                inner
                    .vmm_instance
                    .export_held_snapshot(generation, deadline, files.clone())?;
                state = super::memory::state(&files.state)?;
            }
            super::memory::seal(&directory, &state, parent.as_deref(), deadline, persistence)?;
            directory
                .sync_all()
                .context("sync native snapshot directory")
        })
        .await
    }
    async fn load_snapshot(
        &self,
        generation: u64,
        deadline: Instant,
        directory: std::sync::Arc<std::fs::File>,
        image: std::sync::Arc<std::fs::File>,
    ) -> Result<()> {
        let runtime = tokio::runtime::Handle::current();
        self.snapshot_operation(deadline, move |inner| {
            let mut files = native_files(&directory, false)?;
            let state = super::memory::state(&files.state)?;
            let budget = u64::from(inner.config.memory_info.default_memory) * 1024 * 1024;
            let parent = std::sync::Arc::new(super::memory::MemoryParent::load(
                directory, &state, budget,
            )?);
            parent.restore_files(&mut files);
            let devices = state
                .device_states
                .pmem
                .context("snapshot has no PMEM boot image")?
                .devices;
            anyhow::ensure!(
                devices.len() == 1
                    && devices[0].config.read_only
                    && devices[0].config.file_range.is_none(),
                "snapshot PMEM boot image topology differs"
            );
            let metadata = image.metadata()?;
            files.pmem_bindings.push(
                dragonball::device_manager::pmem_dev_mgr::RestorePmemBinding {
                    id: devices[0].config.id.clone(),
                    saved_backing: devices[0].device_info.backing,
                    current_backing: (metadata.dev(), metadata.ino(), metadata.len()),
                },
            );
            files.asset_files.push(image);
            Self::restore_snapshot_inner(inner, generation, deadline, files, Some(parent), runtime)
                .map(|_| ())
        })
        .await
    }

    async fn resume_snapshot(&self, generation: u64, deadline: Instant) -> Result<()> {
        self.end_capture(generation, deadline, true).await
    }
    async fn release_snapshot(&self, deadline: Instant) -> Result<()> {
        self.stop_held(deadline).await
    }
    async fn finalize_snapshot_restore(&self, deadline: Instant) -> Result<bool> {
        self.finalize_restore(deadline).await
    }
}

impl Dragonball {
    /// Construct fresh configured devices and load RAM while every native
    /// writer remains held. Filesystem trees and external mounts must already
    /// exist; SnapshotFiles carries request-owned read-only PMEM bindings.
    pub async fn restore_held_snapshot(
        &self,
        generation: u64,
        deadline: Instant,
        files: SnapshotFiles,
    ) -> Result<CaptureReport> {
        self.restore_held_with_parent(generation, deadline, files, None)
            .await
    }

    async fn restore_held_with_parent(
        &self,
        generation: u64,
        deadline: Instant,
        files: SnapshotFiles,
        parent: Option<std::sync::Arc<super::memory::MemoryParent>>,
    ) -> Result<CaptureReport> {
        let runtime = tokio::runtime::Handle::current();
        self.snapshot_operation(deadline, move |inner| {
            Self::restore_snapshot_inner(inner, generation, deadline, files, parent, runtime)
        })
        .await
    }

    fn restore_snapshot_inner(
        inner: &mut DragonballInner,
        generation: u64,
        deadline: Instant,
        files: SnapshotFiles,
        parent: Option<std::sync::Arc<super::memory::MemoryParent>>,
        runtime: tokio::runtime::Handle,
    ) -> Result<CaptureReport> {
        kata_sys_util::validate::verify_id(&inner.id)
            .context("restore requires a prepared sandbox ID")?;
        anyhow::ensure!(
            inner.state == crate::VmmState::NotReady,
            "restore requires a fresh VMM"
        );
        inner.vmm_instance.ensure_unstarted()?;
        anyhow::ensure!(
            !inner.config.vm_template.boot_from_template
                && !inner.config.vm_template.boot_to_be_template,
            "held restore cannot use the VM template path"
        );
        let _budget = inner.vmm_instance.request_budget(deadline)?;
        inner
            .run_vmm_server()
            .context("start held-restore VMM server")?;
        inner.set_vm_base_config()?;
        runtime.block_on(inner.configure_devices())?;
        let report = inner
            .vmm_instance
            .load_snapshot_held(generation, deadline, files)?;
        inner.state = crate::VmmState::VmRunning;
        inner.snapshot_parent = parent;
        Ok(report)
    }

    async fn snapshot_operation<T: Send + 'static>(
        &self,
        deadline: Instant,
        action: impl FnOnce(&mut DragonballInner) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let end = tokio::time::Instant::from_std(deadline);
        let mut inner = tokio::time::timeout_at(end, self.inner.clone().write_owned())
            .await
            .context("waiting for Dragonball snapshot ownership")?;
        // The owned runtime guard remains with the native job after a timed-out
        // caller. Native request deadlines keep stale replies from being reused.
        let job = tokio::task::spawn_blocking(move || action(&mut inner));
        tokio::time::timeout_at(end, job)
            .await
            .map_err(|_| {
                crate::SnapshotOutcomeUnknown("waiting for Dragonball snapshot result".into())
            })?
            .map_err(|error| {
                crate::SnapshotOutcomeUnknown(format!(
                    "Dragonball snapshot supervisor failed: {error}"
                ))
            })?
    }

    pub async fn preflight_capture(&self, generation: u64, deadline: Instant) -> Result<()> {
        self.snapshot_operation(deadline, move |inner| {
            inner.vmm_instance.preflight_capture(generation, deadline)
        })
        .await
    }

    pub async fn begin_capture(&self, generation: u64, deadline: Instant) -> Result<CaptureReport> {
        self.snapshot_operation(deadline, move |inner| {
            inner.vmm_instance.begin_capture(generation, deadline)
        })
        .await
    }

    pub async fn export_held_snapshot(
        &self,
        generation: u64,
        deadline: Instant,
        files: SnapshotFiles,
    ) -> Result<()> {
        self.snapshot_operation(deadline, move |inner| {
            inner
                .vmm_instance
                .export_held_snapshot(generation, deadline, files)
        })
        .await
    }

    pub async fn end_capture(
        &self,
        generation: u64,
        deadline: Instant,
        resume: bool,
    ) -> Result<()> {
        self.snapshot_operation(deadline, move |inner| {
            inner.vmm_instance.end_capture(generation, deadline, resume)
        })
        .await
    }

    pub async fn stop_held(&self, deadline: Instant) -> Result<()> {
        self.snapshot_operation(deadline, move |inner| {
            inner.vmm_instance.stop_until(deadline)?;
            inner.state = crate::VmmState::NotReady;
            inner.snapshot_parent = None;
            Ok(())
        })
        .await
    }

    /// Poll after native execution resumes. The guest must run to acknowledge
    /// the transport reset; application tasks run during this handshake too.
    pub async fn finalize_restore(&self, deadline: Instant) -> Result<bool> {
        self.snapshot_operation(deadline, move |inner| {
            inner.vmm_instance.finalize_restore(deadline)
        })
        .await
    }
}
