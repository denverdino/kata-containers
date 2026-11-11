// Copyright (C) 2026 Ant Group. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Transient capture proof and owned file handles; not a persisted snapshot ABI.

use dbs_virtio_devices::capture::WorkerAck;
use serde_derive::{Deserialize, Serialize};
use std::fs::File;
use std::sync::Arc;
use std::time::Instant;

/// Maximum metadata size for held snapshots, independent of guest RAM size.
pub const MAX_STATE_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) fn check_deadline(deadline: Instant) -> std::io::Result<()> {
    if Instant::now() >= deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "snapshot operation deadline expired",
        ));
    }
    Ok(())
}

/// Owned state output handle, compared by ownership identity like SnapshotFiles.
#[derive(Clone, Debug)]
pub struct SnapshotStateFile(
    /// Descriptor retained until the request completes.
    pub Arc<File>,
);

impl PartialEq for SnapshotStateFile {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// M1 conservatively requires the same KVM-supported CPU/MSR contract.
#[derive(Deserialize, Serialize)]
pub struct CpuRequirements {
    /// Host-supported CPUID leaves at capture time.
    pub cpuid: kvm_bindings::CpuId,
    /// Serializable MSR index set at capture time.
    pub msr_indices: Vec<u32>,
}

/// Memory encoding contract for native export and held restore.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MemorySnapshotMode {
    /// A complete independently readable packed RAM image.
    #[default]
    Complete,
    /// Compact changes relative to the activation's immutable restored base.
    Delta,
    /// An immutable full base and ordered deltas applied to private guest RAM.
    Layered,
}

/// One immutable DATA file and its checked overrides of the preceding memory.
#[derive(Clone, Debug)]
pub struct MemoryLayer {
    /// Descriptor retained across asynchronous restore.
    pub file: Arc<File>,
    /// Packed DATA and ZERO ranges; never guest physical addresses.
    pub delta: super::memory::MemoryDelta,
}

/// Open files remain owned across asynchronous VMM requests. No pathname is reopened.
#[derive(Clone, Debug)]
pub struct SnapshotFiles {
    /// Snapshot JSON file. The caller must not mutate it during an operation.
    pub state: Arc<File>,
    /// Packed RAM file. The caller must not mutate it during an operation.
    pub memory: Arc<File>,
    /// Explicit memory export/restore contract, independent of file names.
    pub memory_mode: MemorySnapshotMode,
    /// Persist memory output before returning; cache callers enforce boot scope.
    pub sync_memory: bool,
    /// Ordered overrides of `memory`, used only for layered restore.
    pub memory_layers: Vec<MemoryLayer>,
    /// Checked replacements for explicitly reserved slots; never serialized into VM state.
    pub block_bindings: Vec<crate::device_manager::blk_dev_mgr::RestoreBlockBinding>,
    /// Authenticated, read-only PMEM replacements; never serialized into VM state.
    #[cfg(feature = "virtio-pmem")]
    pub pmem_bindings: Vec<crate::device_manager::pmem_dev_mgr::RestorePmemBinding>,
    /// Keep admitted read-only asset objects alive through supervised native work.
    /// These ownership handles are not part of the serialized VM state.
    #[cfg(feature = "virtio-pmem")]
    pub asset_files: Vec<Arc<File>>,
}

impl SnapshotFiles {
    /// Transfer ownership of already-open files into the request.
    pub fn new(state: File, memory: File) -> Self {
        Self {
            state: Arc::new(state),
            memory: Arc::new(memory),
            memory_mode: MemorySnapshotMode::Complete,
            sync_memory: true,
            memory_layers: Vec::new(),
            block_bindings: Vec::new(),
            #[cfg(feature = "virtio-pmem")]
            pmem_bindings: Vec::new(),
            #[cfg(feature = "virtio-pmem")]
            asset_files: Vec::new(),
        }
    }
}

impl PartialEq for SnapshotFiles {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(feature = "virtio-pmem")]
        if self.pmem_bindings != other.pmem_bindings {
            return false;
        }
        Arc::ptr_eq(&self.state, &other.state)
            && Arc::ptr_eq(&self.memory, &other.memory)
            && self.sync_memory == other.sync_memory
            && self.memory_mode == other.memory_mode
            && self.memory_layers.len() == other.memory_layers.len()
            && self
                .memory_layers
                .iter()
                .zip(&other.memory_layers)
                .all(|(a, b)| Arc::ptr_eq(&a.file, &b.file) && a.delta == b.delta)
            && self.block_bindings == other.block_bindings
    }
}

/// Actual host mapping for one packed RAM region. Host addresses are never serialized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryRegion {
    /// Guest physical base.
    pub guest_addr: u64,
    /// Region size in bytes.
    pub size: u64,
    /// Packed file offset (not a GPA).
    pub file_offset: u64,
    /// Host mapping base.
    pub host_addr: u64,
    /// Registered KVM slot.
    pub kvm_slot: u32,
}

/// Complete RAM layout observed while the VM is held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryLayout {
    /// Guest-address ordered mappings.
    pub regions: Vec<MemoryRegion>,
    /// Sum of RAM bytes, excluding GPA holes.
    pub total_bytes: u64,
}

/// Confirmation from a specific vCPU after leaving KVM_RUN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VcpuAck {
    /// CPU index.
    pub vcpu_id: u8,
    /// Capture generation.
    pub generation: u64,
}

/// Proof for the current transient capture session.
#[derive(Clone, Debug)]
pub struct CaptureReport {
    /// Nonzero session generation.
    pub generation: u64,
    /// Complete CPU acknowledgement set.
    pub vcpu_acks: Vec<VcpuAck>,
    /// Complete activated device-worker acknowledgement set.
    pub device_acks: Vec<WorkerAck>,
    /// Actual host and packed-file mappings.
    pub memory_layout: MemoryLayout,
}

/// A rejected request has not changed a running VM; terminal failures require teardown.
#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    /// Invalid request or unsupported configuration before any hold.
    #[error("capture rejected: {0}")]
    Rejected(String),
    /// A CPU/device transition could not be completely confirmed.
    #[error("capture requires VM teardown: {0}")]
    Terminal(String),
    /// Export failed; the current confirmed session remains held.
    #[error("held snapshot export failed: {0}")]
    Export(#[source] super::SnapshotError),
}
