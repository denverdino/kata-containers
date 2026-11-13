// Copyright (C) 2019-2022 Alibaba Cloud. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Address space abstraction to manage virtual machine's physical address space.
//!
//! The AddressSpace abstraction is introduced to manage virtual machine's physical address space.
//! The regions in virtual machine's physical address space may be used to:
//! 1) map guest virtual memory
//! 2) map MMIO ranges for emulated virtual devices, such as virtio-fs DAX window.
//! 3) map MMIO ranges for pass-through devices, such as PCI device BARs.
//! 4) map MMIO ranges for to vCPU, such as local APIC.
//! 5) not used/available
//!
//! A related abstraction, vm_memory::GuestMemory, is used to access guest virtual memory only.
//! In other words, AddressSpace is the resource owner, and GuestMemory is an accessor for guest
//! virtual memory.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use dbs_address_space::{
    AddressSpace, AddressSpaceError, AddressSpaceLayout, AddressSpaceRegion,
    AddressSpaceRegionType, NumaNode, NumaNodeInfo, MPOL_MF_MOVE, MPOL_PREFERRED,
};
use dbs_allocator::Constraint;
#[cfg(target_arch = "x86_64")]
use dbs_boot::layout::{BIOS_MEM_SIZE, BIOS_MEM_START};
use kvm_bindings::{
    kvm_create_guest_memfd, kvm_userspace_memory_region, kvm_userspace_memory_region2,
    KVM_MEM_GUEST_MEMFD,
};
#[cfg(target_arch = "x86_64")]
use kvm_bindings::{kvm_memory_attributes, KVM_MEMORY_ATTRIBUTE_PRIVATE};
use kvm_ioctls::VmFd;
use log::{debug, error, info, warn};
use nix::sys::mman;
use nix::unistd::dup;
use serde_derive::{Deserialize, Serialize};
use vm_memory::bitmap::AtomicBitmap;
#[cfg(all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net"))]
use vm_memory::bitmap::Bitmap;
#[cfg(feature = "atomic-guest-memory")]
use vm_memory::GuestMemoryAtomic;
use vm_memory::{
    address::Address, Bytes, FileOffset, GuestAddress, GuestAddressSpace, GuestMemory,
    GuestMemoryRegion, GuestUsize, MemoryRegionAddress,
};

type GuestMemoryMmap = vm_memory::GuestMemoryMmap<AtomicBitmap>;
type GuestRegionMmap = vm_memory::GuestRegionMmap<AtomicBitmap>;
type MmapRegion = vm_memory::MmapRegion<AtomicBitmap>;

use crate::resource_manager::ResourceManager;
use crate::vm::NumaRegionInfo;

#[cfg(not(feature = "atomic-guest-memory"))]
/// Concrete GuestAddressSpace type used by the VMM.
pub type GuestAddressSpaceImpl = Arc<GuestMemoryMmap>;

#[cfg(feature = "atomic-guest-memory")]
/// Concrete GuestAddressSpace type used by the VMM.
pub type GuestAddressSpaceImpl = GuestMemoryAtomic<GuestMemoryMmap>;

/// Concrete GuestMemory type used by the VMM.
pub type GuestMemoryImpl = <Arc<GuestMemoryMmap> as GuestAddressSpace>::M;
/// Concrete GuestRegion type used by the VMM.
pub type GuestRegionImpl = GuestRegionMmap;

/// Owns RAM references and records anonymous overrides of the original backing.
/// The region FileOffset describes the ancestor, not these overridden pages.
#[cfg(feature = "virtio-balloon")]
pub struct PrivateMemoryReclaimer {
    memory: GuestMemoryImpl,
    ram_ranges: Vec<(u64, u64)>,
    anonymous_ranges: Mutex<Vec<(u64, u64)>>,
    reported_zero: Mutex<crate::memory_tracking::MemoryTracker>,
}

#[cfg(feature = "virtio-balloon")]
impl dbs_virtio_devices::balloon::BalloonReclaimer for PrivateMemoryReclaimer {
    fn reclaim_private_range(&self, guest_addr: u64, length: u64) -> std::io::Result<()> {
        PrivateMemoryReclaimer::reclaim_private_range(self, guest_addr, length)
    }
}

#[cfg(feature = "virtio-balloon")]
impl PrivateMemoryReclaimer {
    /// Retain the real mapping owners for every device reclamation callback.
    fn new(memory: GuestAddressSpaceImpl, address_space: AddressSpace) -> Self {
        let memory = (*memory.memory()).clone();
        let ram_ranges: Vec<_> = memory
            .iter()
            .filter(|region| !address_space.is_dax_region(region.start_addr()))
            .map(|region| (region.start_addr().0, region.len()))
            .collect();
        Self {
            memory,
            reported_zero: Mutex::new(crate::memory_tracking::MemoryTracker::new(
                ram_ranges.iter().map(|(_, length)| length).sum(),
                true,
            )),
            ram_ranges,
            anonymous_ranges: Mutex::new(Vec::new()),
        }
    }

    /// Replace guest-returned full pages without touching the shared ancestor.
    pub fn reclaim_private_range(&self, guest_addr: u64, length: u64) -> std::io::Result<()> {
        use std::convert::TryFrom;
        let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidInput);
        let end = guest_addr.checked_add(length).ok_or_else(invalid)?;
        let length_usize = usize::try_from(length).map_err(|_| invalid())?;
        let memory = &self.memory;
        if length == 0
            || !guest_addr.is_multiple_of(4096)
            || !length.is_multiple_of(4096)
            || unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != 4096
            || !memory.check_range(GuestAddress(guest_addr), length_usize)
        {
            return Err(invalid());
        }
        if !memory
            .iter()
            .filter(|region| {
                guest_addr < region.start_addr().0 + region.len() && end > region.start_addr().0
            })
            .all(|region| {
                self.ram_ranges
                    .contains(&(region.start_addr().0, region.len()))
            })
        {
            return Err(invalid());
        }
        // Validate every segment before replacing any mapping, including a GPA hole.
        let mut segments = Vec::new();
        for region in memory.iter() {
            let start = guest_addr.max(region.start_addr().0);
            let stop = end.min(
                region
                    .start_addr()
                    .0
                    .checked_add(region.len())
                    .ok_or_else(invalid)?,
            );
            if start >= stop {
                continue;
            }
            let offset = start - region.start_addr().0;
            let host = region
                .get_host_address(MemoryRegionAddress(offset))
                .map_err(|_| invalid())?;
            if !(host as usize).is_multiple_of(4096) || !(stop - start).is_multiple_of(4096) {
                return Err(invalid());
            }
            segments.push((region, start, stop, offset, host));
        }
        let mut ranges = self
            .anonymous_ranges
            .lock()
            .map_err(|_| std::io::Error::other("RAM owner poisoned"))?;
        let mut reported = self
            .reported_zero
            .lock()
            .map_err(|_| std::io::Error::other("reported RAM owner poisoned"))?;
        for (region, start, stop, offset, host) in segments {
            if region.flags() & libc::MAP_SHARED != 0 {
                let backing = region.file_offset().ok_or_else(invalid)?;
                let file_offset = backing.start().checked_add(offset).ok_or_else(invalid)?;
                let file_offset = libc::off_t::try_from(file_offset).map_err(|_| invalid())?;
                let bytes = libc::off_t::try_from(stop - start).map_err(|_| invalid())?;
                // Cold RAM has a per-VM shmem backing, so release its pages too.
                // Restored mappings are private and must preserve the lower image.
                if unsafe {
                    libc::fallocate(
                        backing.file().as_raw_fd(),
                        libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                        file_offset,
                        bytes,
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                self.record_reported_zero(&mut reported, start, stop);
                continue;
            }

            // SAFETY: the retained region owns this complete, validated page range.
            // Keep its HVA (and KVM slot) fixed. MAP_FIXED replaces only these pages;
            // the region still unmaps the entire owned span when its last Arc drops.
            // KVM's MMU notifier invalidates translations to the previous pages.
            unsafe {
                replace_private_zero(host, (stop - start) as usize)?;
            }
            self.record_reported_zero(&mut reported, start, stop);
            // Record successful segments even if a later mmap fails. These ranges
            // describe anonymous backing, not content: later writes need not be zero.
            let (mut left, mut right) = (start, stop);
            ranges.retain(|&(a, b)| {
                if b < left || a > right {
                    true
                } else {
                    left = left.min(a);
                    right = right.max(b);
                    false
                }
            });
            ranges.push((left, right));
            ranges.sort_unstable();
        }
        Ok(())
    }

    fn record_reported_zero(
        &self,
        reported: &mut crate::memory_tracking::MemoryTracker,
        start: u64,
        end: u64,
    ) {
        let mut image_offset = 0;
        for &(guest_base, length) in &self.ram_ranges {
            let left = start.max(guest_base);
            let right = end.min(guest_base + length);
            for guest in (left..right).step_by(4096) {
                reported.mark_page(image_offset + guest - guest_base);
            }
            image_offset += length;
        }
    }
}

// Caller retains the mapping owner and validates a complete aligned page range.
// The unchanged HVA keeps existing KVM slots valid; anonymous pages cannot reveal
// the file ancestor after a ZERO override or balloon report.
#[cfg(any(
    feature = "virtio-balloon",
    all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net")
))]
unsafe fn replace_private_zero(host: *mut u8, length: usize) -> std::io::Result<()> {
    let mapping = unsafe {
        libc::mmap(
            host.cast(),
            length,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_FIXED | libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    if mapping == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

// Maximum number of working threads for memory pre-allocation.
const MAX_PRE_ALLOC_THREAD: u64 = 16;

// Control the actual number of pre-allocating threads. After several performance tests, we decide to use one thread to do pre-allocating for every 4G memory.
const PRE_ALLOC_GRANULARITY: u64 = 32;

// We don't have plan to support mainframe computer and only focus on PC servers.
// 64 as max nodes should be enough for now.
const MAX_NODE: u32 = 64;

// We will split the memory region if it conflicts with the MMIO hole.
// But if the space below the MMIO hole is smaller than the MINIMAL_SPLIT_SPACE, we won't split the memory region in order to enhance performance.
const MINIMAL_SPLIT_SPACE: u64 = 128 << 20;

/// Errors associated with virtual machine address space management.
#[derive(Debug, thiserror::Error)]
pub enum AddressManagerError {
    /// Invalid address space operation.
    #[error("invalid address space operation")]
    InvalidOperation,

    /// Invalid address range.
    #[error("invalid address space region (0x{0:x}, 0x{1:x})")]
    InvalidAddressRange(u64, GuestUsize),

    /// No available mem address.
    #[error("no available mem address")]
    NoAvailableMemAddress,

    /// No available kvm slotse.
    #[error("no available kvm slots")]
    NoAvailableKvmSlot,

    /// Address manager failed to create memfd to map anonymous memory.
    #[error("address manager failed to create memfd to map anonymous memory")]
    CreateMemFd(#[source] nix::Error),

    /// Address manager failed to open memory file.
    #[error("address manager failed to open memory file")]
    OpenFile(#[source] std::io::Error),

    /// Memory file provided is invalid due to empty file path, non-existent file path and other possible mistakes.
    #[error("memory file provided to address manager {0} is invalid")]
    FileInvalid(String),

    /// Memory file provided is invalid due to empty memory type
    #[error("memory type provided to address manager {0} is invalid")]
    TypeInvalid(String),

    /// Failed to set size for memory file.
    #[error("address manager failed to set size for memory file")]
    SetFileSize(#[source] std::io::Error),

    /// Failed to unlink memory file.
    #[error("address manager failed to unlink memory file")]
    UnlinkFile(#[source] nix::Error),

    /// Failed to duplicate fd of memory file.
    #[error("address manager failed to duplicate memory file descriptor")]
    DupFd(#[source] nix::Error),

    /// Failure in accessing the memory located at some address.
    #[error("address manager failed to access guest memory located at 0x{0:x}")]
    AccessGuestMemory(u64, #[source] vm_memory::GuestMemoryError),

    /// Failed to create GuestMemory
    #[error("address manager failed to create guest memory object")]
    CreateGuestMemory(#[source] vm_memory::GuestMemoryError),

    /// Failed to insert/manage guest memory region collection
    #[error("address manager failed to manage guest memory region collection")]
    GuestRegionCollection(#[source] vm_memory::GuestRegionCollectionError),

    /// Failure in initializing guest memory.
    #[error("address manager failed to initialize guest memory")]
    GuestMemoryNotInitialized,

    /// Failed to mmap() guest memory
    #[error("address manager failed to mmap() guest memory into current process")]
    MmapGuestMemory(#[source] vm_memory::mmap::MmapRegionError),

    /// Failed to set KVM memory slot.
    #[error("address manager failed to configure KVM memory slot")]
    KvmSetMemorySlot(#[source] kvm_ioctls::Error),

    /// Failed to set madvise on AddressSpaceRegion
    #[error("address manager failed to set madvice() on guest memory region")]
    Madvise(#[source] nix::Error),

    /// join threads fail
    #[error("address manager failed to join threads")]
    JoinFail,

    /// Failed to create Address Space Region
    #[error("address manager failed to create Address Space Region {0}")]
    CreateAddressSpaceRegion(#[source] AddressSpaceError),

    /// Failure in accessing the memory snapshot file.
    #[error("address manager failed to access the memory snapshot file")]
    SnapshotFile(#[source] std::io::Error),

    /// The memory snapshot layout doesn't match the current address space.
    #[error("memory snapshot layout mismatch for guest address 0x{0:x}")]
    SnapshotLayoutMismatch(u64),

    /// The memory snapshot has a different number of regions than the current address space.
    #[error("memory snapshot region count mismatch: expected {expected}, found {actual}")]
    SnapshotRegionCountMismatch {
        /// Number of regions in the current guest address space.
        expected: usize,
        /// Number of regions recorded in the snapshot state.
        actual: usize,
    },

    /// The memory snapshot file is smaller than the mapped regions require.
    #[error(
        "memory snapshot file too small: region at guest address 0x{guest_addr:x} \
         needs {needed} bytes but the file is only {file_len}"
    )]
    SnapshotFileTooSmall {
        /// Guest address of the region that runs past the end of the file.
        guest_addr: u64,
        /// Byte offset the region requires the file to reach.
        needed: u64,
        /// Actual length of the snapshot file.
        file_len: u64,
    },

    /// Failed to create VM-bound memfd
    #[error("address manager failed to create VM-bound memfd: {0}")]
    CreateVmboundMemfd(#[source] kvm_ioctls::Error),

    /// Failed to set KVM memory slot with VM-bound memfd
    #[error("address manager failed to configure KVM memory slot with VM-bound memfd: {0}")]
    KvmSetMemorySlotWithMemfd(#[source] kvm_ioctls::Error),

    #[cfg(target_arch = "x86_64")]
    /// Failed to configure KVM memory attributes
    #[error("address manager failed to configure KVM memory attributes: {0}")]
    KvmSetMemoryAttributes(#[source] kvm_ioctls::Error),
}

type Result<T> = std::result::Result<T, AddressManagerError>;

/// Supported sources of a restored RAM image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryBackingKind {
    /// An ordinary file, whose length is its capacity.
    RegularFile,
    /// A block device, whose capacity is reported by BLKGETSIZE64.
    BlockDevice,
}

/// Validated backing type and byte capacity, obtained from an open descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryBackingInfo {
    /// Source type.
    pub kind: MemoryBackingKind,
    /// Available bytes.
    pub capacity: u64,
}

nix::ioctl_read!(
    /// Query the byte capacity of an open Linux block device.
    ///
    /// # Safety
    /// The output pointer must reference a writable u64.
    memory_blkgetsize64, 0x12, 114, u64
);

/// Inspect the already opened backing; never infer block capacity from st_size.
pub fn inspect_memory_backing(file: &File) -> Result<MemoryBackingInfo> {
    let metadata = file.metadata().map_err(AddressManagerError::SnapshotFile)?;
    if metadata.is_file() {
        return Ok(MemoryBackingInfo {
            kind: MemoryBackingKind::RegularFile,
            capacity: metadata.len(),
        });
    }
    if !metadata.file_type().is_block_device() {
        return Err(AddressManagerError::InvalidOperation);
    }
    let mut capacity = 0u64;
    // SAFETY: the descriptor remains open and the ioctl writes exactly one u64.
    unsafe { memory_blkgetsize64(file.as_raw_fd(), &mut capacity) }.map_err(|error| {
        AddressManagerError::SnapshotFile(std::io::Error::from_raw_os_error(error as i32))
    })?;
    Ok(MemoryBackingInfo {
        kind: MemoryBackingKind::BlockDevice,
        capacity,
    })
}

// Return page-aligned offsets relative to the mapping, without reading its holes.
#[cfg(all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net"))]
fn backing_data_ranges(
    file: &File,
    start: u64,
    end: u64,
) -> std::io::Result<Option<Vec<std::ops::Range<u64>>>> {
    if end > i64::MAX as u64 || !start.is_multiple_of(4096) || !end.is_multiple_of(4096) {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    let seek = |offset: u64, kind| {
        // SAFETY: the descriptor is borrowed and the checked offset fits off_t.
        let result = unsafe { libc::lseek(file.as_raw_fd(), offset as libc::off_t, kind) };
        if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(result as u64)
        }
    };
    let mut ranges = Vec::new();
    let mut cursor = start;
    while cursor < end {
        let data = match seek(cursor, libc::SEEK_DATA) {
            Ok(data) => data,
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => break,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                ) =>
            {
                return Ok(None)
            }
            Err(error) => return Err(error),
        };
        if data < cursor {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        if data >= end {
            break;
        }
        let hole = match seek(data, libc::SEEK_HOLE) {
            Ok(hole) => hole,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                ) =>
            {
                return Ok(None)
            }
            Err(error) => return Err(error),
        };
        if hole <= data {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        ranges.push((data - start) / 4096 * 4096..(hole.min(end) - start).div_ceil(4096) * 4096);
        cursor = hole;
    }
    Ok(Some(ranges))
}

/// Parameters to configure address space creation operations.
pub struct AddressSpaceMgrBuilder<'a> {
    mem_type: &'a str,
    mem_file: &'a str,
    mem_index: u32,
    mem_suffix: bool,
    mem_prealloc: bool,
    dirty_page_logging: bool,
    vmfd: Option<Arc<VmFd>>,
    use_firmware: bool,
    snapshot: Option<(&'a GuestMemoryState, &'a File)>,
    #[cfg(target_arch = "x86_64")]
    kvm_mem_attr_private: bool,
}

impl<'a> AddressSpaceMgrBuilder<'a> {
    /// Create a new [`AddressSpaceMgrBuilder`] object.
    pub fn new(mem_type: &'a str, mem_file: &'a str) -> Result<Self> {
        if mem_type.is_empty() {
            return Err(AddressManagerError::TypeInvalid(mem_type.to_string()));
        }
        Ok(AddressSpaceMgrBuilder {
            mem_type,
            mem_file,
            mem_index: 0,
            mem_suffix: true,
            mem_prealloc: false,
            dirty_page_logging: false,
            vmfd: None,
            use_firmware: false,
            snapshot: None,
            #[cfg(target_arch = "x86_64")]
            kvm_mem_attr_private: false,
        })
    }

    /// Enable/disable adding numbered suffix to memory file path.
    /// This feature could be useful to generate hugetlbfs files with number suffix. (e.g. shmem0, shmem1)
    pub fn toggle_file_suffix(&mut self, enabled: bool) {
        self.mem_suffix = enabled;
    }

    /// Enable/disable memory pre-allocation.
    /// Enable this feature could improve performance stability at the start of workload by avoiding page fault.
    /// Disable this feature may influence performance stability but the cpu resource consumption and start-up time will decrease.
    pub fn toggle_prealloc(&mut self, prealloc: bool) {
        self.mem_prealloc = prealloc;
    }

    /// Enable/disable KVM dirty page logging.
    pub fn toggle_dirty_page_logging(&mut self, logging: bool) {
        self.dirty_page_logging = logging;
    }

    /// Enable/disable firmware memory region.
    pub fn toggle_use_firmware(&mut self, firmware: bool) {
        self.use_firmware = firmware;
    }

    #[cfg(target_arch = "x86_64")]
    /// Set KVM memory attribute to private/shared.
    pub fn toggle_kvm_mem_attr_private(&mut self, private: bool) {
        self.kvm_mem_attr_private = private;
    }

    /// Set KVM [`VmFd`] handle to configure memory slots.
    pub fn set_kvm_vm_fd(&mut self, vmfd: Arc<VmFd>) -> Option<Arc<VmFd>> {
        let mut existing_vmfd = None;
        if self.vmfd.is_some() {
            existing_vmfd = self.vmfd.clone();
        }
        self.vmfd = Some(vmfd);
        existing_vmfd
    }

    /// Build a ['AddressSpaceMgr'] using the configured parameters.
    pub fn build(
        self,
        res_mgr: &ResourceManager,
        numa_region_infos: &[NumaRegionInfo],
    ) -> Result<AddressSpaceMgr> {
        let mut mgr = AddressSpaceMgr::default();
        mgr.create_address_space(res_mgr, numa_region_infos, self)?;
        Ok(mgr)
    }

    /// Build a restored address space before passing it to vCPUs or devices.
    pub fn build_from_snapshot(
        mut self,
        res_mgr: &ResourceManager,
        numa_region_infos: &[NumaRegionInfo],
        state: &'a GuestMemoryState,
        file: &'a File,
    ) -> Result<AddressSpaceMgr> {
        self.snapshot = Some((state, file));
        self.build(res_mgr, numa_region_infos)
    }

    fn get_next_mem_file(&mut self) -> String {
        if self.mem_suffix {
            let path = format!("{}{}", self.mem_file, self.mem_index);
            self.mem_index += 1;
            path
        } else {
            self.mem_file.to_string()
        }
    }
}

/// Struct to manage virtual machine's physical address space.
pub struct AddressSpaceMgr {
    memory_tracker: crate::memory_tracking::MemoryTracker,
    #[cfg(feature = "virtio-balloon")]
    kvm_dirty: crate::memory_tracking::MemoryTracker,
    #[cfg(feature = "virtio-balloon")]
    memory_reclaimer: Option<Arc<PrivateMemoryReclaimer>>,
    dirty_logging: bool,
    memory_file_offsets_valid: bool,
    // Private writes inherited from loaded layers, excluded from new dirty history.
    restore_overrides: Vec<crate::memory_tracking::MemoryRange>,
    address_space: Option<AddressSpace>,
    vm_as: Option<GuestAddressSpaceImpl>,
    base_to_slot: Arc<Mutex<HashMap<u64, u32>>>,
    prealloc_handlers: Vec<thread::JoinHandle<()>>,
    prealloc_exit: Arc<AtomicBool>,
    numa_nodes: BTreeMap<u32, NumaNode>,
}

impl AddressSpaceMgr {
    /// Query address space manager is initialized or not
    pub fn is_initialized(&self) -> bool {
        self.address_space.is_some()
    }

    /// Gets address space.
    pub fn address_space(&self) -> Option<&AddressSpace> {
        self.address_space.as_ref()
    }

    /// Get the guest memory.
    pub fn vm_memory(&self) -> Option<<GuestAddressSpaceImpl as GuestAddressSpace>::T> {
        self.get_vm_as().map(|m| m.memory())
    }

    /// Apply admitted layers to fresh private RAM before devices or vCPUs start.
    #[cfg(all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net"))]
    pub(crate) fn apply_memory_layers(
        &mut self,
        state: &GuestMemoryState,
        layers: &[crate::snapshot::capture::MemoryLayer],
        deadline: std::time::Instant,
    ) -> Result<()> {
        use crate::memory_tracking::MemoryRange;
        use crate::snapshot::capture::check_deadline;
        use std::ops::Deref;
        use std::os::unix::fs::FileExt;
        if layers.is_empty() {
            return Ok(());
        }
        check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
        let memory = self
            .vm_memory()
            .ok_or(AddressManagerError::GuestMemoryNotInitialized)?;
        let mut length = 0u64;
        if memory.num_regions() != state.regions.len()
            || !self.restore_overrides.is_empty()
            || unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != 4096
        {
            return Err(AddressManagerError::InvalidOperation);
        }
        for (region, saved) in memory.iter().zip(&state.regions) {
            if saved.file_offset != length
                || saved.size != region.len()
                || saved.guest_addr != region.start_addr().raw_value()
                || region.flags() & libc::MAP_PRIVATE == 0
            {
                return Err(AddressManagerError::InvalidOperation);
            }
            length = length
                .checked_add(saved.size)
                .ok_or(AddressManagerError::InvalidOperation)?;
        }
        // Validate every layer before changing the private destination.
        for layer in layers {
            check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
            layer
                .delta
                .validate(
                    length,
                    layer
                        .file
                        .metadata()
                        .map_err(AddressManagerError::SnapshotFile)?
                        .len(),
                )
                .map_err(AddressManagerError::SnapshotFile)?;
        }
        let mut overrides: Vec<MemoryRange> = Vec::new();
        let mut buffer = vec![0u8; 1024 * 1024];
        // Each remap may split a file VMA twice. Bound fragmentation across
        // the whole chain; remaining ZERO ranges use bounded private writes.
        let mut zero_remaps = 1024usize;
        for layer in layers {
            let data = layer
                .delta
                .data_ranges
                .iter()
                .map(|r| (r.image_offset, r.length, Some(r.file_offset)));
            let zero = layer
                .delta
                .zero_ranges
                .iter()
                .map(|r| (r.image_offset, r.length, None));
            for (start, size, source) in data.chain(zero) {
                if source.is_some() {
                    overrides.push(MemoryRange {
                        image_offset: start,
                        length: size,
                    });
                }
                let mut copied = 0;
                while copied < size {
                    check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
                    let offset = start + copied;
                    let region = state
                        .regions
                        .iter()
                        .find(|r| r.file_offset <= offset && offset < r.file_offset + r.size)
                        .ok_or(AddressManagerError::InvalidOperation)?;
                    let mut count =
                        (size - copied).min(region.file_offset + region.size - offset) as usize;
                    let guest = region.guest_addr + offset - region.file_offset;
                    if let Some(source) = source {
                        count = count.min(buffer.len());
                        layer
                            .file
                            .read_exact_at(&mut buffer[..count], source + copied)
                            .map_err(AddressManagerError::SnapshotFile)?;
                        memory
                            .write_slice(&buffer[..count], GuestAddress(guest))
                            .map_err(|e| AddressManagerError::AccessGuestMemory(guest, e))?;
                    } else if zero_remaps == 0 {
                        count = count.min(buffer.len());
                        buffer[..count].fill(0);
                        memory
                            .write_slice(&buffer[..count], GuestAddress(guest))
                            .map_err(|e| AddressManagerError::AccessGuestMemory(guest, e))?;
                    } else {
                        zero_remaps -= 1;
                        let host = memory
                            .get_host_address(GuestAddress(guest))
                            .map_err(|e| AddressManagerError::AccessGuestMemory(guest, e))?;
                        // SAFETY: validated private RAM owns this whole page-aligned
                        // segment. No device or vCPU writer has started.
                        unsafe { replace_private_zero(host, count) }
                            .map_err(AddressManagerError::SnapshotFile)?;
                    }
                    copied += count as u64;
                }
            }
            // Only DATA still inherited after this layer needs to extend full
            // export's base extents. ZERO over an existing hole stays sparse.
            overrides.sort_unstable_by_key(|r| r.image_offset);
            let mut merged: Vec<MemoryRange> = Vec::new();
            for range in overrides.drain(..) {
                if let Some(last) = merged.last_mut() {
                    let end = last.image_offset + last.length;
                    if range.image_offset <= end {
                        last.length =
                            end.max(range.image_offset + range.length) - last.image_offset;
                        continue;
                    }
                }
                merged.push(range);
            }
            let mut zeros = layer.delta.zero_ranges.iter().peekable();
            for range in merged {
                check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
                let mut start = range.image_offset;
                let end = start + range.length;
                while let Some(zero) = zeros.peek() {
                    let stop = zero.image_offset + zero.length;
                    if stop <= start {
                        zeros.next();
                        continue;
                    }
                    if zero.image_offset >= end {
                        break;
                    }
                    if zero.image_offset > start {
                        overrides.push(MemoryRange {
                            image_offset: start,
                            length: zero.image_offset - start,
                        });
                    }
                    start = stop.min(end);
                    if stop > end {
                        break;
                    }
                    zeros.next();
                }
                if start < end {
                    overrides.push(MemoryRange {
                        image_offset: start,
                        length: end - start,
                    });
                }
            }
        }
        check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
        self.restore_overrides = overrides;
        // Layer writes establish the activation's base. Devices have not started,
        // so clearing these software marks cannot lose a runtime write.
        for region in memory.iter() {
            region.deref().bitmap().reset();
        }
        Ok(())
    }

    /// Create the address space for a virtual machine.
    ///
    /// This method is designed to be called when starting up a virtual machine instead of at
    /// runtime, so it's expected the virtual machine will be tore down and no strict error recover.
    pub fn create_address_space(
        &mut self,
        res_mgr: &ResourceManager,
        numa_region_infos: &[NumaRegionInfo],
        mut param: AddressSpaceMgrBuilder,
    ) -> Result<()> {
        if param.snapshot.is_some() {
            if param.mem_prealloc
                || param.mem_type != "shmem"
                || param.use_firmware
                || unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != 4096
            {
                return Err(AddressManagerError::InvalidOperation);
            }
            #[cfg(target_arch = "x86_64")]
            if param.kvm_mem_attr_private {
                return Err(AddressManagerError::InvalidOperation);
            }
        }
        let mut regions = Vec::new();
        let mut start_addr = dbs_boot::layout::GUEST_MEM_START;

        // Create address space regions.
        for info in numa_region_infos.iter() {
            info!("numa_region_info {info:?}");
            // convert size_in_mib to bytes
            let size = info
                .size
                .checked_shl(20)
                .ok_or(AddressManagerError::InvalidOperation)?;

            // Guest memory does not intersect with the MMIO hole.
            // TODO: make it work for ARM (issue #4307)
            if start_addr > dbs_boot::layout::MMIO_LOW_END
                || start_addr + size <= dbs_boot::layout::MMIO_LOW_START
            {
                let region = self.create_region(start_addr, size, info, &mut param)?;
                regions.push(region);
                start_addr = start_addr
                    .checked_add(size)
                    .ok_or(AddressManagerError::InvalidOperation)?;
            } else {
                // Add guest memory below the MMIO hole, avoid splitting the memory region
                // if the available address region is small than MINIMAL_SPLIT_SPACE MiB.
                let mut below_size = dbs_boot::layout::MMIO_LOW_START
                    .checked_sub(start_addr)
                    .ok_or(AddressManagerError::InvalidOperation)?;
                if below_size < (MINIMAL_SPLIT_SPACE) {
                    below_size = 0;
                } else {
                    let region = self.create_region(start_addr, below_size, info, &mut param)?;
                    regions.push(region);
                }

                // Add guest memory above the MMIO hole
                let above_start = dbs_boot::layout::MMIO_LOW_END + 1;
                let above_size = size
                    .checked_sub(below_size)
                    .ok_or(AddressManagerError::InvalidOperation)?;
                let region = self.create_region(above_start, above_size, info, &mut param)?;
                regions.push(region);
                start_addr = above_start
                    .checked_add(above_size)
                    .ok_or(AddressManagerError::InvalidOperation)?;
            }
        }

        #[cfg(target_arch = "x86_64")]
        if param.use_firmware {
            let region = Arc::new(
                AddressSpaceRegion::create_firmware_region(
                    GuestAddress(BIOS_MEM_START),
                    BIOS_MEM_SIZE,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
                .map_err(AddressManagerError::CreateAddressSpaceRegion)?,
            );
            regions.push(region);
        }

        // Validate every region before any mapping, KVM slot or worker exists.
        if let Some((state, file)) = param.snapshot {
            if state.regions.len() != regions.len() {
                return Err(AddressManagerError::SnapshotRegionCountMismatch {
                    expected: regions.len(),
                    actual: state.regions.len(),
                });
            }
            let capacity = inspect_memory_backing(file)?.capacity;
            let mut offset = 0u64;
            for (region, saved) in regions.iter_mut().zip(&state.regions) {
                if saved.guest_addr != region.start_addr().raw_value()
                    || saved.size != region.len()
                    || saved.file_offset != offset
                    || saved.size == 0
                    || saved.size % 4096 != 0
                    || saved.guest_addr % 4096 != 0
                    || saved.guest_addr.checked_add(saved.size).is_none()
                {
                    return Err(AddressManagerError::SnapshotLayoutMismatch(
                        saved.guest_addr,
                    ));
                }
                offset = offset.checked_add(saved.size).ok_or(
                    AddressManagerError::SnapshotLayoutMismatch(saved.guest_addr),
                )?;
                if offset > capacity {
                    return Err(AddressManagerError::SnapshotFileTooSmall {
                        guest_addr: saved.guest_addr,
                        needed: offset,
                        file_len: capacity,
                    });
                }
                Arc::make_mut(region).set_file_offset(Some(FileOffset::new(
                    file.try_clone()
                        .map_err(AddressManagerError::SnapshotFile)?,
                    saved.file_offset,
                )));
            }
        }

        // Create GuestMemory object
        let mut vm_memory = GuestMemoryMmap::new();
        for reg in regions.iter() {
            if reg.region_type() != AddressSpaceRegionType::FirmwareMemory {
                // Allocate used guest memory addresses.
                // These addresses are statically allocated, resource allocation/update should not fail.
                let constraint = Constraint::new(reg.len())
                    .min(reg.start_addr().raw_value())
                    .max(reg.last_addr().raw_value());
                let _key = res_mgr
                    .allocate_mem_address(&constraint)
                    .ok_or(AddressManagerError::NoAvailableMemAddress)?;
            }
            let mmap_reg = self.create_mmap_region(reg.clone())?;

            vm_memory = vm_memory
                .insert_region(mmap_reg.clone())
                .map_err(AddressManagerError::GuestRegionCollection)?;
            self.map_to_kvm(res_mgr, &param, reg, mmap_reg)?;
        }

        #[cfg(feature = "atomic-guest-memory")]
        {
            self.vm_as = Some(GuestMemoryAtomic::new(vm_memory));
        }
        #[cfg(not(feature = "atomic-guest-memory"))]
        {
            self.vm_as = Some(Arc::new(vm_memory));
        }

        let layout = AddressSpaceLayout::new(
            *dbs_boot::layout::GUEST_PHYS_END,
            dbs_boot::layout::GUEST_MEM_START,
            *dbs_boot::layout::GUEST_MEM_END,
        );
        self.address_space = Some(AddressSpace::from_regions(regions, layout));

        let total = self
            .vm_memory()
            .unwrap()
            .iter()
            .map(|region| region.len())
            .sum();
        self.memory_tracker =
            crate::memory_tracking::MemoryTracker::new(total, param.snapshot.is_some());
        #[cfg(feature = "virtio-balloon")]
        {
            self.kvm_dirty = crate::memory_tracking::MemoryTracker::new(total, true);
            self.memory_reclaimer = Some(Arc::new(PrivateMemoryReclaimer::new(
                self.vm_as.clone().unwrap(),
                self.address_space.clone().unwrap(),
            )));
        }
        self.dirty_logging = param.dirty_page_logging;

        Ok(())
    }

    // size unit: Byte
    fn create_region(
        &mut self,
        start_addr: u64,
        size_bytes: u64,
        info: &NumaRegionInfo,
        param: &mut AddressSpaceMgrBuilder,
    ) -> Result<Arc<AddressSpaceRegion>> {
        let region = if param.snapshot.is_some() {
            AddressSpaceRegion::build(
                AddressSpaceRegionType::DefaultMemory,
                GuestAddress(start_addr),
                size_bytes,
                info.host_numa_node_id,
                None,
                libc::MAP_PRIVATE | libc::MAP_NORESERVE,
                libc::PROT_READ | libc::PROT_WRITE,
                false,
            )
        } else {
            let mem_file_path = param.get_next_mem_file();
            AddressSpaceRegion::create_default_memory_region(
                GuestAddress(start_addr),
                size_bytes,
                info.host_numa_node_id,
                param.mem_type,
                &mem_file_path,
                param.mem_prealloc,
                false,
            )
            .map_err(AddressManagerError::CreateAddressSpaceRegion)?
        };
        let region = Arc::new(region);

        self.insert_into_numa_nodes(
            &region,
            info.guest_numa_node_id.unwrap_or(0),
            &info.vcpu_ids,
        );
        info!(
            "create new region: guest addr 0x{:x}-0x{:x} size {}",
            start_addr,
            start_addr + size_bytes,
            size_bytes
        );

        Ok(region)
    }

    fn map_to_kvm(
        &mut self,
        res_mgr: &ResourceManager,
        param: &AddressSpaceMgrBuilder,
        reg: &Arc<AddressSpaceRegion>,
        mmap_reg: Arc<GuestRegionImpl>,
    ) -> Result<()> {
        // Build mapping between GPA <-> HVA, by adding kvm memory slot.
        let slot = res_mgr
            .allocate_kvm_mem_slot(1, None)
            .ok_or(AddressManagerError::NoAvailableKvmSlot)?;

        if let Some(vmfd) = param.vmfd.as_ref() {
            let host_addr = mmap_reg
                .get_host_address(MemoryRegionAddress(0))
                .map_err(|_e| AddressManagerError::InvalidOperation)?;
            let mut flags = if param.dirty_page_logging {
                kvm_bindings::KVM_MEM_LOG_DIRTY_PAGES
            } else {
                0
            };

            #[cfg(not(target_arch = "x86_64"))]
            let kvm_guest_memfd = false;
            #[cfg(target_arch = "x86_64")]
            let kvm_guest_memfd = param.kvm_mem_attr_private;

            if !kvm_guest_memfd {
                let mem_region = kvm_userspace_memory_region {
                    slot,
                    guest_phys_addr: reg.start_addr().raw_value(),
                    memory_size: reg.len(),
                    userspace_addr: host_addr as u64,
                    flags,
                };

                info!(
                    "VM: guest memory region {:x} starts at {:x?}",
                    reg.start_addr().raw_value(),
                    host_addr
                );
                // Safe because the guest regions are guaranteed not to overlap.
                unsafe { vmfd.set_user_memory_region(mem_region) }
                    .map_err(AddressManagerError::KvmSetMemorySlot)?;
            } else {
                let memfd = vmfd
                    .create_guest_memfd(kvm_create_guest_memfd {
                        size: reg.len(),
                        flags: 0,
                        ..Default::default()
                    })
                    .map_err(AddressManagerError::CreateVmboundMemfd)?;
                flags |= KVM_MEM_GUEST_MEMFD;
                let guest_phys_addr = reg.start_addr().raw_value();
                let memory_size = reg.len();
                unsafe {
                    vmfd.set_user_memory_region2(kvm_userspace_memory_region2 {
                        slot,
                        flags,
                        guest_phys_addr,
                        memory_size,
                        userspace_addr: host_addr as u64,
                        guest_memfd_offset: 0,
                        guest_memfd: memfd as u32,
                        ..Default::default()
                    })
                    .map_err(AddressManagerError::KvmSetMemorySlotWithMemfd)?;
                }

                #[cfg(target_arch = "x86_64")]
                if param.kvm_mem_attr_private {
                    let attributes = KVM_MEMORY_ATTRIBUTE_PRIVATE as u64;
                    vmfd.set_memory_attributes(kvm_memory_attributes {
                        address: guest_phys_addr,
                        size: memory_size,
                        attributes,
                        flags: 0,
                    })
                    .map_err(AddressManagerError::KvmSetMemoryAttributes)?;
                }
            }
        }

        self.base_to_slot
            .lock()
            .unwrap()
            .insert(reg.start_addr().raw_value(), slot);

        Ok(())
    }

    /// Mmap the address space region into current process.
    pub fn create_mmap_region(
        &mut self,
        region: Arc<AddressSpaceRegion>,
    ) -> Result<Arc<GuestRegionImpl>> {
        // Special check for 32bit host with 64bit virtual machines.
        if region.len() > usize::MAX as u64 {
            return Err(AddressManagerError::InvalidAddressRange(
                region.start_addr().raw_value(),
                region.len(),
            ));
        }
        // The device MMIO regions may not be backed by memory files, so refuse to mmap them.
        if region.region_type() == AddressSpaceRegionType::DeviceMemory {
            return Err(AddressManagerError::InvalidOperation);
        }

        // The GuestRegionMmap/MmapRegion will take ownership of the FileOffset object,
        // so we have to duplicate the fd here. It's really a dirty design.
        let file_offset = match region.file_offset().as_ref() {
            Some(fo) => {
                let fd = dup(fo.file()).map_err(AddressManagerError::DupFd)?;
                // Safe because we have just duplicated the raw fd.
                let file = unsafe { File::from_raw_fd(fd.into_raw_fd()) };
                let file_offset = FileOffset::new(file, fo.start());
                Some(file_offset)
            }
            None => None,
        };
        let perm_flags = if (region.perm_flags() & libc::MAP_POPULATE) != 0 && region.is_hugepage()
        {
            // mmap(MAP_POPULATE) conflicts with madive(MADV_HUGEPAGE) because mmap(MAP_POPULATE)
            // will pre-fault in all memory with normal pages before madive(MADV_HUGEPAGE) gets
            // called. So remove the MAP_POPULATE flag and memory will be faulted in by working
            // threads.
            region.perm_flags() & (!libc::MAP_POPULATE)
        } else {
            region.perm_flags()
        };
        let mmap_reg = MmapRegion::build(
            file_offset,
            region.len() as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            perm_flags,
        )
        .map_err(AddressManagerError::MmapGuestMemory)?;

        if region.is_anonpage() {
            self.configure_anon_mem(&mmap_reg)?;
        }
        if let Some(node_id) = region.host_numa_node_id() {
            self.configure_numa(&mmap_reg, node_id)?;
        }
        if region.is_hugepage() {
            self.configure_thp_and_prealloc(&region, &mmap_reg)?;
        }

        let reg = GuestRegionImpl::new(mmap_reg, region.start_addr()).ok_or(
            AddressManagerError::GuestRegionCollection(
                vm_memory::GuestRegionCollectionError::NoMemoryRegion,
            ),
        )?;
        Ok(Arc::new(reg))
    }

    fn configure_anon_mem(&self, mmap_reg: &MmapRegion) -> Result<()> {
        unsafe {
            mman::madvise(
                std::ptr::NonNull::new(mmap_reg.as_ptr() as *mut libc::c_void).unwrap(),
                mmap_reg.size(),
                mman::MmapAdvise::MADV_DONTFORK,
            )
        }
        .map_err(AddressManagerError::Madvise)
    }

    fn configure_numa(&self, mmap_reg: &MmapRegion, node_id: u32) -> Result<()> {
        let nodemask = 1_u64
            .checked_shl(node_id)
            .ok_or(AddressManagerError::InvalidOperation)?;
        let res = unsafe {
            libc::syscall(
                libc::SYS_mbind,
                mmap_reg.as_ptr() as *mut libc::c_void,
                mmap_reg.size(),
                MPOL_PREFERRED,
                &nodemask as *const u64,
                MAX_NODE,
                MPOL_MF_MOVE,
            )
        };
        if res < 0 {
            warn!(
                "failed to mbind memory to host_numa_node_id {node_id}: this may affect performance"
            );
        }
        Ok(())
    }

    // We set Transparent Huge Page (THP) through mmap to increase performance.
    // In order to reduce the impact of page fault on performance, we start several threads (up to MAX_PRE_ALLOC_THREAD) to touch every 4k page of the memory region to manually do memory pre-allocation.
    // The reason why we don't use mmap to enable THP and pre-alloction is that THP setting won't take effect in this operation (tested in kernel 4.9)
    fn configure_thp_and_prealloc(
        &mut self,
        region: &Arc<AddressSpaceRegion>,
        mmap_reg: &MmapRegion,
    ) -> Result<()> {
        debug!(
            "Setting MADV_HUGEPAGE on AddressSpaceRegion addr {:x?} len {:x?}",
            mmap_reg.as_ptr(),
            mmap_reg.size()
        );

        // Safe because we just create the MmapRegion
        unsafe {
            mman::madvise(
                std::ptr::NonNull::new(mmap_reg.as_ptr() as *mut libc::c_void).unwrap(),
                mmap_reg.size(),
                mman::MmapAdvise::MADV_HUGEPAGE,
            )
        }
        .map_err(AddressManagerError::Madvise)?;

        if region.perm_flags() & libc::MAP_POPULATE > 0 {
            // Touch every 4k page to trigger allocation. The step is 4K instead of 2M to ensure
            // pre-allocation when running out of huge pages.
            const PAGE_SIZE: u64 = 4096;
            const PAGE_SHIFT: u32 = 12;
            let addr = mmap_reg.as_ptr() as u64;
            // Here we use >> PAGE_SHIFT to calculate how many 4K pages in the memory region.
            let npage = (mmap_reg.size() as u64) >> PAGE_SHIFT;

            let mut touch_thread = ((mmap_reg.size() as u64) >> PRE_ALLOC_GRANULARITY) + 1;
            if touch_thread > MAX_PRE_ALLOC_THREAD {
                touch_thread = MAX_PRE_ALLOC_THREAD;
            }

            let per_npage = npage / touch_thread;
            for n in 0..touch_thread {
                let start_npage = per_npage * n;
                let end_npage = if n == (touch_thread - 1) {
                    npage
                } else {
                    per_npage * (n + 1)
                };
                let mut per_addr = addr + (start_npage * PAGE_SIZE);
                let should_stop = self.prealloc_exit.clone();

                let handler = thread::Builder::new()
                    .name("PreallocThread".to_string())
                    .spawn(move || {
                        info!("PreallocThread start start_npage: {start_npage:?}, end_npage: {end_npage:?}, per_addr: {per_addr:?}, thread_number: {touch_thread:?}" );
                        for _ in start_npage..end_npage {
                            if should_stop.load(Ordering::Acquire) {
                                info!("PreallocThread stop start_npage: {start_npage:?}, end_npage: {end_npage:?}, per_addr: {per_addr:?}, thread_number: {touch_thread:?}");
                                break;
                            }

                            // Reading from a THP page may be served by the zero page, so only
                            // write operation could ensure THP memory allocation. So use
                            // the compare_exchange(old_val, old_val) trick to trigger allocation.
                            let addr_ptr = per_addr as *mut u8;
                            let read_byte = unsafe { std::ptr::read_volatile(addr_ptr) };
                            let atomic_u8 : &AtomicU8 = unsafe {&*(addr_ptr as *mut AtomicU8)};
                            let _ = atomic_u8.compare_exchange(read_byte, read_byte, Ordering::SeqCst, Ordering::SeqCst);
                            per_addr += PAGE_SIZE;
                        }

                        info!("PreallocThread done start_npage: {start_npage:?}, end_npage: {end_npage:?}, per_addr: {per_addr:?}, thread_number: {touch_thread:?}" );
                    });

                match handler {
                    Err(e) => error!(
                        "Failed to create working thread for async pre-allocation, {e:?}. This may affect performance stability at the start of the workload."
                    ),
                    Ok(hdl) => self.prealloc_handlers.push(hdl),
                }
            }
        }

        Ok(())
    }

    /// Get the address space object
    pub fn get_address_space(&self) -> Option<&AddressSpace> {
        self.address_space.as_ref()
    }

    /// Get the default guest memory object, which will be used to access virtual machine's default
    /// guest memory.
    pub fn get_vm_as(&self) -> Option<&GuestAddressSpaceImpl> {
        self.vm_as.as_ref()
    }

    /// Get the base to slot map
    pub fn get_base_to_slot_map(&self) -> Arc<Mutex<HashMap<u64, u32>>> {
        self.base_to_slot.clone()
    }

    #[cfg(feature = "virtio-balloon")]
    pub(crate) fn memory_reclaimer(&self) -> Option<Arc<PrivateMemoryReclaimer>> {
        self.memory_reclaimer.clone()
    }

    /// Describe actual RAM mappings with packed offsets, excluding GPA holes.
    #[cfg(all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net"))]
    pub fn capture_layout(&self) -> Result<crate::snapshot::capture::MemoryLayout> {
        use crate::snapshot::capture::{MemoryLayout, MemoryRegion};
        let vm_as = self
            .get_vm_as()
            .ok_or(AddressManagerError::GuestMemoryNotInitialized)?;
        let memory = vm_as.memory();
        let slots = self
            .base_to_slot
            .lock()
            .map_err(|_| AddressManagerError::InvalidOperation)?;
        let mut total_bytes = 0u64;
        let mut regions = Vec::new();
        for region in memory.iter() {
            let guest_addr = region.start_addr().raw_value();
            if self
                .address_space
                .as_ref()
                .is_some_and(|space| space.is_dax_region(region.start_addr()))
            {
                continue;
            }
            let kvm_slot = *slots
                .get(&guest_addr)
                .ok_or(AddressManagerError::InvalidOperation)?;
            regions.push(MemoryRegion {
                guest_addr,
                size: region.len(),
                file_offset: total_bytes,
                host_addr: region
                    .get_host_address(MemoryRegionAddress(0))
                    .map_err(|e| AddressManagerError::AccessGuestMemory(guest_addr, e))?
                    as u64,
                kvm_slot,
            });
            total_bytes = total_bytes
                .checked_add(region.len())
                .ok_or(AddressManagerError::InvalidOperation)?;
        }
        Ok(MemoryLayout {
            regions,
            total_bytes,
        })
    }

    /// Merge KVM pages into the fixed-base history, optionally classifying zero pages.
    #[cfg(all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net"))]
    pub(crate) fn frozen_memory_map(
        &mut self,
        vmfd: &VmFd,
        generation: u64,
        classify_zeros: bool,
        deadline: std::time::Instant,
    ) -> Result<crate::memory_tracking::FrozenMemoryMap> {
        use crate::memory_tracking::{push_page, FrozenMemoryMap, FrozenMemoryRegion};
        use crate::snapshot::capture::check_deadline;
        use vm_memory::Bytes;
        check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
        if !self.dirty_logging || unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != 4096 {
            return Err(AddressManagerError::InvalidOperation);
        }
        let layout = self.capture_layout()?;
        for region in &layout.regions {
            check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
            let bitmap = vmfd
                .get_dirty_log(region.kvm_slot, region.size as usize)
                .map_err(|e| {
                    AddressManagerError::SnapshotFile(std::io::Error::from_raw_os_error(e.errno()))
                })?;
            // KVM may clear bits as it returns them: persist each slot immediately,
            // even if a later slot, page read or output operation fails.
            self.memory_tracker
                .merge(region.file_offset, region.size, &bitmap);
            #[cfg(feature = "virtio-balloon")]
            self.kvm_dirty
                .merge(region.file_offset, region.size, &bitmap);
            check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
        }
        let memory = self
            .vm_memory()
            .ok_or(AddressManagerError::GuestMemoryNotInitialized)?;
        let mut map = FrozenMemoryMap {
            generation,
            page_size: 4096,
            regions: Vec::new(),
            changed_ranges: Vec::new(),
            zero_ranges: Vec::new(),
        };
        let mut page = [0u8; 4096];
        #[cfg(feature = "virtio-balloon")]
        let mut reported = self
            .memory_reclaimer
            .as_ref()
            .map(|owner| owner.reported_zero.lock())
            .transpose()
            .map_err(|_| AddressManagerError::InvalidOperation)?;
        for region in &layout.regions {
            map.regions.push(FrozenMemoryRegion {
                guest_base: region.guest_addr,
                host_base: region.host_addr,
                image_offset: region.file_offset,
                length: region.size,
            });
            let software = memory
                .find_region(GuestAddress(region.guest_addr))
                .ok_or(AddressManagerError::InvalidOperation)?
                .bitmap();
            for offset in (0..region.size).step_by(4096) {
                if offset % (4 << 20) == 0 {
                    check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
                }
                let image_offset = region.file_offset + offset;
                let software_dirty = software.dirty_at(offset as usize);
                #[cfg(feature = "virtio-balloon")]
                if let Some(reported) = &mut reported {
                    // Reclamation changes RAM even without a Guest/device write.
                    // Save that change before revoking any stale content proof.
                    if reported.dirty(image_offset) {
                        self.memory_tracker.mark_page(image_offset);
                    }
                    if software_dirty || self.kvm_dirty.dirty(image_offset) {
                        reported.clear_page(image_offset);
                    }
                }
                if software_dirty {
                    self.memory_tracker.mark_page(image_offset);
                }
                if self.memory_tracker.dirty(image_offset) {
                    push_page(&mut map.changed_ranges, image_offset);
                    if classify_zeros {
                        memory
                            .read_slice(&mut page, GuestAddress(region.guest_addr + offset))
                            .map_err(|e| {
                                AddressManagerError::AccessGuestMemory(
                                    region.guest_addr + offset,
                                    e,
                                )
                            })?;
                        if page == [0u8; 4096] {
                            push_page(&mut map.zero_ranges, image_offset);
                        }
                    }
                }
            }
        }
        Ok(map)
    }

    /// Save held RAM using backing extents and private dirty pages.
    #[cfg(all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net"))]
    pub(crate) fn save_held_memory(
        &mut self,
        vmfd: &VmFd,
        generation: u64,
        file: &File,
        writeback: bool,
        deadline: std::time::Instant,
    ) -> Result<GuestMemoryState> {
        const ZERO_PAGE: [u8; 4096] = [0; 4096];

        use crate::snapshot::capture::check_deadline;
        use std::convert::TryFrom;
        use std::os::unix::fs::{FileExt, MetadataExt};
        use std::time::{Duration, Instant};
        check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;

        // Legacy MAP_FIXED restore cannot prove the live backing for alias checks.
        if !self.memory_file_offsets_valid {
            return Err(AddressManagerError::InvalidOperation);
        }
        // This internal read does not acquire or release a caller's read-map pin.
        let started = Instant::now();
        let map = self.frozen_memory_map(vmfd, generation, false, deadline)?;
        let bitmap_time = started.elapsed();
        let mut ranges_time = Duration::ZERO;
        let mut copy_time = Duration::ZERO;
        let mut zero_time = Duration::ZERO;
        let mut write_time = Duration::ZERO;
        let mut writeback_time = Duration::ZERO;
        let mut writeback_from = 0u64;
        let mut writeback_bytes = 0u64;
        let mut writeback_calls = 0u64;
        let mut writeback_supported = true;
        let mut copied_bytes = 0u64;
        let mut written_bytes = 0u64;
        let mut write_calls = 0u64;
        let mut zero_pages = 0u64;
        let memory = self
            .vm_memory()
            .ok_or(AddressManagerError::GuestMemoryNotInitialized)?;
        check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
        // On ext4, even an empty truncate can cause writeback on close.
        let output = file.metadata().map_err(AddressManagerError::SnapshotFile)?;
        if output.len() != 0 || output.blocks() != 0 {
            file.set_len(0).map_err(AddressManagerError::SnapshotFile)?;
        }
        let mut regions = Vec::new();
        let mut image_offset = 0;
        let mut buffer = vec![0u8; 1024 * 1024];
        for region in memory.iter() {
            if !map
                .regions
                .iter()
                .any(|saved| saved.guest_base == region.start_addr().raw_value())
            {
                continue;
            }

            let range_started = Instant::now();
            let size = region.len();
            let mut ranges = match region.file_offset() {
                Some(backing) => {
                    let end = backing
                        .start()
                        .checked_add(size)
                        .ok_or(AddressManagerError::InvalidOperation)?;
                    let capacity = inspect_memory_backing(backing.file())?.capacity;
                    if end > capacity {
                        return Err(AddressManagerError::SnapshotFileTooSmall {
                            guest_addr: region.start_addr().raw_value(),
                            needed: end,
                            file_len: capacity,
                        });
                    }
                    backing_data_ranges(backing.file(), backing.start(), end)
                        .map_err(AddressManagerError::SnapshotFile)?
                        .unwrap_or_else(|| std::iter::once(0..size).collect())
                }
                None => std::iter::once(0..size).collect(),
            };
            if region.flags() & libc::MAP_PRIVATE != 0 {
                // The ancestor cannot describe private CPU or device writes.
                for changed in map.changed_ranges.iter().chain(&self.restore_overrides) {
                    let start = changed.image_offset.max(image_offset);
                    let end = (changed.image_offset + changed.length).min(image_offset + size);
                    if start < end {
                        ranges.push(start - image_offset..end - image_offset);
                    }
                }
            } else {
                // Software marks also cover anonymous balloon replacements.
                let mut software_ranges = Vec::new();
                for offset in (0..size).step_by(4096) {
                    if offset % (4 << 20) == 0 {
                        check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
                    }
                    if region.bitmap().dirty_at(offset as usize) {
                        crate::memory_tracking::push_page(
                            &mut software_ranges,
                            image_offset + offset,
                        );
                    }
                }
                ranges.extend(software_ranges.into_iter().map(|range| {
                    let start = range.image_offset - image_offset;
                    start..start + range.length
                }));
            }
            check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
            ranges.sort_unstable_by_key(|range| range.start);
            ranges_time += range_started.elapsed();
            let mut cursor = 0;
            for range in ranges {
                let mut start = range.start.max(cursor);
                while start < range.end {
                    check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
                    let length = (range.end - start).min(buffer.len() as u64) as usize;
                    let bytes = &mut buffer[..length];
                    let copy_started = Instant::now();
                    region
                        .read_slice(bytes, MemoryRegionAddress(start))
                        .map_err(|error| {
                            AddressManagerError::AccessGuestMemory(
                                region.start_addr().raw_value() + start,
                                error,
                            )
                        })?;
                    copy_time += copy_started.elapsed();
                    copied_bytes += length as u64;
                    // Coalesce nonzero pages into writes, leaving zero pages as holes.
                    let zero_started = Instant::now();
                    let prior_write_time = write_time;
                    let mut run = None;
                    for (index, page) in bytes.chunks(4096).enumerate() {
                        if page != &ZERO_PAGE[..page.len()] {
                            run.get_or_insert(index * 4096);
                        } else {
                            zero_pages += 1;
                            if let Some(first) = run.take() {
                                let write_started = Instant::now();
                                file.write_all_at(
                                    &bytes[first..index * 4096],
                                    image_offset + start + first as u64,
                                )
                                .map_err(AddressManagerError::SnapshotFile)?;
                                write_time += write_started.elapsed();
                                written_bytes += (index * 4096 - first) as u64;
                                write_calls += 1;
                            }
                        }
                    }
                    if let Some(first) = run {
                        let write_started = Instant::now();
                        file.write_all_at(&bytes[first..], image_offset + start + first as u64)
                            .map_err(AddressManagerError::SnapshotFile)?;
                        write_time += write_started.elapsed();
                        written_bytes += (bytes.len() - first) as u64;
                        write_calls += 1;
                    }
                    zero_time += zero_started
                        .elapsed()
                        .saturating_sub(write_time - prior_write_time);
                    if writeback
                        && writeback_supported
                        && written_bytes - writeback_bytes >= 4 * 1024 * 1024
                    {
                        let writeback_started = Instant::now();
                        let end = image_offset + start + length as u64;
                        let offset = i64::try_from(writeback_from)
                            .map_err(|_| AddressManagerError::InvalidOperation)?;
                        let length = i64::try_from(end - writeback_from)
                            .map_err(|_| AddressManagerError::InvalidOperation)?;
                        // Durable captures queue writeback while later ranges are copied.
                        // Node-cache captures leave scheduling to the kernel.
                        // SAFETY: file is an owned regular output and the range
                        // covers only its packed snapshot offsets. The caller
                        // applies the capture persistence policy.
                        let result = unsafe {
                            libc::sync_file_range(
                                file.as_raw_fd(),
                                offset,
                                length,
                                libc::SYNC_FILE_RANGE_WRITE,
                            )
                        };
                        if result != 0 {
                            let error = std::io::Error::last_os_error();
                            match error.raw_os_error() {
                                Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL) => {
                                    warn!("Snapshot writeback is unavailable: {error}");
                                    writeback_supported = false;
                                }
                                _ => return Err(AddressManagerError::SnapshotFile(error)),
                            }
                        } else {
                            writeback_calls += 1;
                        }
                        writeback_from = end;
                        writeback_bytes = written_bytes;
                        writeback_time += writeback_started.elapsed();
                    }
                    start += length as u64;
                }
                cursor = cursor.max(range.end);
            }
            regions.push(GuestMemoryRegionState {
                guest_addr: region.start_addr().raw_value(),
                size,
                file_offset: image_offset,
            });
            image_offset += size;
        }
        check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
        file.set_len(image_offset)
            .map_err(AddressManagerError::SnapshotFile)?;
        info!(
            "Held RAM export phases: generation={} bitmap_us={} ranges_us={} copy_us={} zero_us={} write_us={} writeback_us={} total_us={} copied_bytes={} written_bytes={} write_calls={} zero_pages={} writeback_calls={} writeback_enabled={} writeback_supported={}",
            generation, bitmap_time.as_micros(), ranges_time.as_micros(), copy_time.as_micros(),
            zero_time.as_micros(), write_time.as_micros(), writeback_time.as_micros(), started.elapsed().as_micros(),
            copied_bytes, written_bytes, write_calls, zero_pages, writeback_calls, writeback, writeback_supported
        );
        Ok(GuestMemoryState { regions })
    }

    /// Export cumulative dirty pages against the immutable loaded base.
    #[cfg(all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net"))]
    pub(crate) fn save_held_memory_delta(
        &mut self,
        vmfd: &VmFd,
        generation: u64,
        file: &File,
        writeback: bool,
        deadline: std::time::Instant,
    ) -> Result<(GuestMemoryState, crate::snapshot::memory::MemoryDelta)> {
        use crate::snapshot::capture::check_deadline;
        use crate::snapshot::memory::{MemoryDataRange, MemoryDelta};
        use std::os::unix::fs::{FileExt, MetadataExt};
        if !self.memory_file_offsets_valid {
            return Err(AddressManagerError::InvalidOperation);
        }
        let started = std::time::Instant::now();
        // Merge KVM and software history before modifying output. Neither an
        // export nor its failure clears the activation's cumulative dirty map.
        let map = self.frozen_memory_map(vmfd, generation, false, deadline)?;
        let memory = self
            .vm_memory()
            .ok_or(AddressManagerError::GuestMemoryNotInitialized)?;
        let mut delta = MemoryDelta::default();
        let mut regions = Vec::new();
        let mut buffer = vec![0u8; 1024 * 1024];
        let mut writeback_from = 0u64;
        let mut writeback_supported = true;
        let mut writeback_calls = 0u64;
        let mut copied_bytes = 0u64;
        #[cfg(feature = "virtio-balloon")]
        let mut proven_zero_bytes = 0u64;
        #[cfg(not(feature = "virtio-balloon"))]
        let proven_zero_bytes = 0u64;
        #[cfg(feature = "virtio-balloon")]
        let reported = self
            .memory_reclaimer
            .as_ref()
            .map(|owner| owner.reported_zero.lock())
            .transpose()
            .map_err(|_| AddressManagerError::InvalidOperation)?;
        check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
        // On ext4, even an empty truncate can cause writeback on close.
        let output = file.metadata().map_err(AddressManagerError::SnapshotFile)?;
        if output.len() != 0 || output.blocks() != 0 {
            file.set_len(0).map_err(AddressManagerError::SnapshotFile)?;
        }
        for region in &map.regions {
            regions.push(GuestMemoryRegionState {
                guest_addr: region.guest_base,
                size: region.length,
                file_offset: region.image_offset,
            });
            for changed in &map.changed_ranges {
                let mut offset = changed.image_offset.max(region.image_offset);
                let end = (changed.image_offset + changed.length)
                    .min(region.image_offset + region.length);
                while offset < end {
                    check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
                    let limit = (end - offset).min(buffer.len() as u64) as usize;
                    #[cfg(feature = "virtio-balloon")]
                    let length = if let Some(reported) = &reported {
                        if reported.dirty(offset) {
                            crate::memory_tracking::push_page(&mut delta.zero_ranges, offset);
                            proven_zero_bytes += 4096;
                            offset += 4096;
                            continue;
                        }
                        let mut length = 4096;
                        while length < limit && !reported.dirty(offset + length as u64) {
                            length += 4096;
                        }
                        length
                    } else {
                        limit
                    };
                    #[cfg(not(feature = "virtio-balloon"))]
                    let length = limit;
                    let bytes = &mut buffer[..length];
                    memory
                        .read_slice(
                            bytes,
                            GuestAddress(region.guest_base + offset - region.image_offset),
                        )
                        .map_err(|error| {
                            AddressManagerError::AccessGuestMemory(region.guest_base, error)
                        })?;
                    copied_bytes += length as u64;
                    let mut run = None;
                    for (index, page) in bytes.chunks_exact(4096).enumerate() {
                        if page.iter().any(|byte| *byte != 0) {
                            run.get_or_insert(index * 4096);
                        } else {
                            if let Some(first) = run.take() {
                                let data = &bytes[first..index * 4096];
                                file.write_all_at(data, delta.data_bytes)
                                    .map_err(AddressManagerError::SnapshotFile)?;
                                delta.push_data(MemoryDataRange {
                                    image_offset: offset + first as u64,
                                    file_offset: delta.data_bytes,
                                    length: data.len() as u64,
                                });
                            }
                            crate::memory_tracking::push_page(
                                &mut delta.zero_ranges,
                                offset + (index * 4096) as u64,
                            );
                        }
                    }
                    if let Some(first) = run {
                        let data = &bytes[first..];
                        file.write_all_at(data, delta.data_bytes)
                            .map_err(AddressManagerError::SnapshotFile)?;
                        delta.push_data(MemoryDataRange {
                            image_offset: offset + first as u64,
                            file_offset: delta.data_bytes,
                            length: data.len() as u64,
                        });
                    }
                    if writeback
                        && writeback_supported
                        && delta.data_bytes - writeback_from >= 4 * 1024 * 1024
                    {
                        // Durable captures queue compact DATA while later pages are read.
                        let result = unsafe {
                            libc::sync_file_range(
                                file.as_raw_fd(),
                                writeback_from as i64,
                                (delta.data_bytes - writeback_from) as i64,
                                libc::SYNC_FILE_RANGE_WRITE,
                            )
                        };
                        if result != 0 {
                            let error = std::io::Error::last_os_error();
                            match error.raw_os_error() {
                                Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL) => {
                                    writeback_supported = false
                                }
                                _ => return Err(AddressManagerError::SnapshotFile(error)),
                            }
                        }
                        if result == 0 {
                            writeback_calls += 1;
                        }
                        writeback_from = delta.data_bytes;
                    }
                    offset += length as u64;
                }
            }
        }
        check_deadline(deadline).map_err(AddressManagerError::SnapshotFile)?;
        info!(
            "Held RAM delta: generation={} data_bytes={} data_ranges={} zero_ranges={} total_us={} copied_bytes={} proven_zero_bytes={} writeback_calls={} writeback_enabled={}",
            generation,
            delta.data_bytes,
            delta.data_ranges.len(),
            delta.zero_ranges.len(),
            started.elapsed().as_micros(),
            copied_bytes,
            proven_zero_bytes,
            writeback_calls,
            writeback
        );
        Ok((GuestMemoryState { regions }, delta))
    }

    /// Get NUMA node information from the address space manager.
    pub fn get_numa_nodes(&self) -> &BTreeMap<u32, NumaNode> {
        &self.numa_nodes
    }

    /// add cpu and memory numa informations to BtreeMap
    fn insert_into_numa_nodes(
        &mut self,
        region: &Arc<AddressSpaceRegion>,
        guest_numa_node_id: u32,
        vcpu_ids: &[u32],
    ) {
        let node = self.numa_nodes.entry(guest_numa_node_id).or_default();
        node.add_info(&NumaNodeInfo {
            base: region.start_addr(),
            size: region.len(),
        });
        node.add_vcpu_ids(vcpu_ids);
    }

    /// get address space layout from address space manager.
    pub fn get_layout(&self) -> Result<AddressSpaceLayout> {
        self.address_space
            .as_ref()
            .map(|v| v.layout())
            .ok_or(AddressManagerError::GuestMemoryNotInitialized)
    }

    /// Wait for the pre-allocation working threads to finish work.
    ///
    /// Force all working threads to exit if `stop` is true.
    pub fn wait_prealloc(&mut self, stop: bool) -> Result<()> {
        if stop {
            self.prealloc_exit.store(true, Ordering::Release);
        }
        while let Some(handlers) = self.prealloc_handlers.pop() {
            if let Err(e) = handlers.join() {
                error!("wait_prealloc join fail {e:?}");
                return Err(AddressManagerError::JoinFail);
            }
        }
        Ok(())
    }
}

/// Location of one guest memory region's contents within the snapshot
/// memory file.
///
/// Compatibility policy (see `crate::snapshot`): only append new fields, with
/// `#[serde(default)]`; never remove or repurpose existing ones.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GuestMemoryRegionState {
    /// Guest physical address of the region.
    pub guest_addr: u64,
    /// Size of the region in bytes.
    pub size: u64,
    /// Offset of the region's contents in the memory file.
    pub file_offset: u64,
}

/// State of the guest RAM contents in the snapshot memory file.
///
/// The guest memory *layout* is not restored from this state: it is
/// re-created from the VM configuration (which the snapshot also carries),
/// producing an identical layout. This state maps that layout onto the
/// memory file and is validated against it on restore.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct GuestMemoryState {
    /// Per-region contents location, in guest address order.
    pub regions: Vec<GuestMemoryRegionState>,
}

impl<'a> dbs_snapshot::Persist<'a> for AddressSpaceMgr {
    type State = GuestMemoryState;
    type SaveArgs = &'a mut File;
    type RestoreArgs = &'a mut File;
    type Error = AddressManagerError;

    /// Dump the guest RAM contents to the snapshot memory file.
    ///
    /// The virtual machine must be paused when this is called. Regions are
    /// written sequentially to `file` starting at its current beginning.
    fn save_state(&mut self, file: &'a mut File) -> Result<GuestMemoryState> {
        let vm_as = self
            .get_vm_as()
            .ok_or(AddressManagerError::GuestMemoryNotInitialized)?;
        let guard = vm_as.memory();

        // Make the recorded offsets match the bytes we actually write: rewind
        // to the start and drop any pre-existing contents, so save_state is
        // correct regardless of the file's incoming cursor/length.
        file.seek(SeekFrom::Start(0))
            .map_err(AddressManagerError::SnapshotFile)?;
        file.set_len(0).map_err(AddressManagerError::SnapshotFile)?;

        let mut regions = Vec::new();
        let mut file_offset = 0u64;
        for region in guard.iter() {
            let size = region.len();
            region
                .write_all_volatile_to(MemoryRegionAddress(0), file, size as usize)
                .map_err(|e| {
                    AddressManagerError::AccessGuestMemory(region.start_addr().raw_value(), e)
                })?;
            regions.push(GuestMemoryRegionState {
                guest_addr: region.start_addr().raw_value(),
                size,
                file_offset,
            });
            file_offset += size;
        }

        Ok(GuestMemoryState { regions })
    }

    /// Load the guest RAM contents back from the snapshot memory file.
    ///
    /// The address space must already have been re-created from the same VM
    /// configuration the snapshot was taken with; `state` is validated
    /// against the resulting layout and a mismatch is refused.
    fn restore_state(&mut self, state: &GuestMemoryState, file: &'a mut File) -> Result<()> {
        let vm_as = self
            .get_vm_as()
            .ok_or(AddressManagerError::GuestMemoryNotInitialized)?;
        let guard = vm_as.memory();

        let expected_region_count = guard.num_regions();
        if state.regions.len() != expected_region_count {
            return Err(AddressManagerError::SnapshotRegionCountMismatch {
                expected: expected_region_count,
                actual: state.regions.len(),
            });
        }

        // Validate the complete layout *before* installing any mapping. The
        // fresh address space describes every region expected from the current
        // VM configuration; walking both lists in guest-address order catches
        // omitted, extra, reordered and malformed snapshot regions.
        let file_len = inspect_memory_backing(file)?.capacity;
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page_size <= 0 {
            return Err(AddressManagerError::InvalidOperation);
        }
        let page_size = page_size as u64;
        let mut expected_file_offset = 0u64;
        for (region, region_state) in guard.iter().zip(&state.regions) {
            let guest_addr = region.start_addr().raw_value();
            if region_state.guest_addr != guest_addr
                || region_state.size != region.len()
                || region_state.file_offset != expected_file_offset
                || region_state.file_offset % page_size != 0
            {
                return Err(AddressManagerError::SnapshotLayoutMismatch(
                    region_state.guest_addr,
                ));
            }

            expected_file_offset = expected_file_offset.checked_add(region.len()).ok_or(
                AddressManagerError::SnapshotLayoutMismatch(region_state.guest_addr),
            )?;
            if expected_file_offset > file_len {
                return Err(AddressManagerError::SnapshotFileTooSmall {
                    guest_addr: region_state.guest_addr,
                    needed: expected_file_offset,
                    file_len,
                });
            }
        }

        // MAP_FIXED leaves the region's FileOffset describing its old mapping.
        // Held exports must reject this mapping before mutating output files.
        self.memory_file_offsets_valid = false;
        for (region, region_state) in guard.iter().zip(&state.regions) {
            // Back this region with a copy-on-write mapping of the template
            // file instead of copying it in: pages fault in lazily from the
            // template, guest writes stay private (MAP_PRIVATE), and the
            // template file is left pristine for reuse. The KVM memory slot
            // already points at this region's host address, so replacing the
            // mapping in place with MAP_FIXED needs no slot update.
            let host_addr = region
                .get_host_address(MemoryRegionAddress(0))
                .map_err(|e| AddressManagerError::AccessGuestMemory(region_state.guest_addr, e))?;
            // SAFETY: `host_addr .. host_addr + size` is exactly this region's
            // own existing mapping; we atomically replace it with a private,
            // file-backed mapping of the same length and protection. The
            // region retains ownership of the address range and unmaps it on
            // drop. `file` outlives this call; a MAP_PRIVATE mapping keeps its
            // own reference to the backing file regardless.
            let ret = unsafe {
                libc::mmap(
                    host_addr as *mut libc::c_void,
                    region_state.size as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_FIXED | libc::MAP_PRIVATE,
                    file.as_raw_fd(),
                    region_state.file_offset as libc::off_t,
                )
            };
            if ret == libc::MAP_FAILED {
                return Err(AddressManagerError::SnapshotFile(
                    std::io::Error::last_os_error(),
                ));
            }
        }

        Ok(())
    }
}

impl Default for AddressSpaceMgr {
    /// Create a new empty AddressSpaceMgr
    fn default() -> Self {
        AddressSpaceMgr {
            memory_tracker: Default::default(),
            #[cfg(feature = "virtio-balloon")]
            kvm_dirty: Default::default(),
            #[cfg(feature = "virtio-balloon")]
            memory_reclaimer: None,
            dirty_logging: false,
            memory_file_offsets_valid: true,
            restore_overrides: Vec::new(),
            address_space: None,
            vm_as: None,
            base_to_slot: Arc::new(Mutex::new(HashMap::new())),
            prealloc_handlers: Vec::new(),
            prealloc_exit: Arc::new(AtomicBool::new(false)),
            numa_nodes: BTreeMap::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use dbs_boot::layout::GUEST_MEM_START;
    use std::ops::Deref;
    use std::os::fd::AsRawFd;

    use vm_memory::{Bytes, GuestAddressSpace, GuestMemory, GuestMemoryRegion};
    use vmm_sys_util::tempfile::TempFile;

    use super::*;

    // A restore must replace both the mapping and its metadata. Otherwise
    // balloon/device consumers incorrectly treat file-backed pages as anonymous.
    #[test]
    fn m2_private_mapping_metadata_and_cow() {
        use std::os::unix::fs::FileExt;
        let create = |state: &GuestMemoryState, file: &File| {
            AddressSpaceMgrBuilder::new("shmem", "")
                .unwrap()
                .build_from_snapshot(
                    &ResourceManager::new(None),
                    &[NumaRegionInfo {
                        size: 1,
                        host_numa_node_id: None,
                        guest_numa_node_id: Some(0),
                        vcpu_ids: vec![0],
                    }],
                    state,
                    file,
                )
                .unwrap()
        };
        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(1 << 20).unwrap();
        backing.as_file().write_all_at(&[0x51; 4096], 0).unwrap();
        let file = File::open(backing.as_path()).unwrap();
        let state = GuestMemoryState {
            regions: vec![GuestMemoryRegionState {
                guest_addr: GUEST_MEM_START,
                size: 1 << 20,
                file_offset: 0,
            }],
        };
        let first = create(&state, &file);
        let second = create(&state, &file);
        let first_mem = first.vm_memory().unwrap();
        let second_mem = second.vm_memory().unwrap();
        let region = first_mem.iter().next().unwrap();
        assert!(
            region.file_offset().is_some(),
            "restored region must own its actual backing"
        );
        assert_eq!(region.flags() & libc::MAP_SHARED, 0);
        assert_ne!(region.flags() & libc::MAP_PRIVATE, 0);
        first_mem
            .write_obj(0x72u8, GuestAddress(GUEST_MEM_START))
            .unwrap();
        assert_eq!(
            second_mem
                .read_obj::<u8>(GuestAddress(GUEST_MEM_START))
                .unwrap(),
            0x51
        );
        let mut lower = vec![0; 1 << 20];
        file.read_exact_at(&mut lower, 0).unwrap();
        assert_eq!(&lower[..4096], &[0x51; 4096]);
        assert!(lower[4096..].iter().all(|byte| *byte == 0));
    }

    #[cfg(all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net"))]
    #[test]
    fn m2_layered_memory_zero_is_lazy_and_sources_are_immutable() {
        use crate::memory_tracking::MemoryRange;
        use crate::snapshot::{
            capture::MemoryLayer,
            memory::{MemoryDataRange, MemoryDelta},
        };
        use std::os::unix::fs::FileExt;
        use std::time::{Duration, Instant};
        let backing = TempFile::new().unwrap();
        backing
            .as_file()
            .write_all_at(&vec![0x51; 1 << 20], 0)
            .unwrap();
        let file = File::open(backing.as_path()).unwrap();
        let state = GuestMemoryState {
            regions: vec![GuestMemoryRegionState {
                guest_addr: GUEST_MEM_START,
                size: 1 << 20,
                file_offset: 0,
            }],
        };
        let mut manager = AddressSpaceMgrBuilder::new("shmem", "")
            .unwrap()
            .build_from_snapshot(
                &ResourceManager::new(None),
                &[NumaRegionInfo {
                    size: 1,
                    host_numa_node_id: None,
                    guest_numa_node_id: Some(0),
                    vcpu_ids: vec![0],
                }],
                &state,
                &file,
            )
            .unwrap();
        let data = TempFile::new().unwrap();
        data.as_file().write_all_at(&[0x62; 4096], 0).unwrap();
        let data = Arc::new(File::open(data.as_path()).unwrap());
        let first = MemoryLayer {
            file: data.clone(),
            delta: MemoryDelta {
                data_bytes: 4096,
                data_ranges: vec![MemoryDataRange {
                    image_offset: 0,
                    file_offset: 0,
                    length: 4096,
                }],
                zero_ranges: vec![MemoryRange {
                    image_offset: 4096,
                    length: (1 << 20) - 4096,
                }],
            },
        };
        let second = MemoryLayer {
            file: data.clone(),
            delta: MemoryDelta {
                data_bytes: 4096,
                data_ranges: vec![MemoryDataRange {
                    image_offset: 4096,
                    file_offset: 0,
                    length: 4096,
                }],
                zero_ranges: vec![MemoryRange {
                    image_offset: 0,
                    length: 4096,
                }],
            },
        };
        let mut invalid = second.clone();
        invalid.delta.zero_ranges[0].image_offset = 4096;
        let limit = || Instant::now() + Duration::from_secs(5);
        assert!(manager
            .apply_memory_layers(&state, &[first.clone(), invalid], limit())
            .is_err());
        let memory = manager.vm_memory().unwrap();
        assert_eq!(
            memory
                .read_obj::<u8>(GuestAddress(GUEST_MEM_START))
                .unwrap(),
            0x51
        );
        assert!(manager
            .apply_memory_layers(&state, &[first.clone()], Instant::now())
            .is_err());
        manager
            .apply_memory_layers(&state, &[first, second], limit())
            .unwrap();
        let host = memory
            .get_host_address(GuestAddress(GUEST_MEM_START))
            .unwrap();
        let mut resident = [0u8; 256];
        assert_eq!(
            unsafe { libc::mincore(host.cast(), 1 << 20, resident.as_mut_ptr()) },
            0
        );
        assert_eq!(
            resident.iter().filter(|v| **v & 1 != 0).count(),
            1,
            "ZERO layers must not allocate private pages eagerly"
        );
        assert_eq!(
            memory
                .read_obj::<u8>(GuestAddress(GUEST_MEM_START))
                .unwrap(),
            0
        );
        assert_eq!(
            memory
                .read_obj::<u8>(GuestAddress(GUEST_MEM_START + 4096))
                .unwrap(),
            0x62
        );
        assert_eq!(
            memory
                .read_obj::<u8>(GuestAddress(GUEST_MEM_START + 8192))
                .unwrap(),
            0
        );
        assert!(memory.iter().all(|r| (0..r.len())
            .step_by(4096)
            .all(|p| !r.bitmap().dirty_at(p as usize))));
        let mut page = [0; 4096];
        file.read_exact_at(&mut page, 0).unwrap();
        assert_eq!(page, [0x51; 4096]);
        data.read_exact_at(&mut page, 0).unwrap();
        assert_eq!(page, [0x62; 4096]);
        assert_eq!(
            manager.restore_overrides,
            vec![MemoryRange {
                image_offset: 4096,
                length: 4096
            }]
        );
    }

    #[cfg(all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net"))]
    #[test]
    fn m2_layered_memory_splits_packed_ranges_at_guest_holes() {
        use crate::snapshot::{
            capture::MemoryLayer,
            memory::{MemoryDataRange, MemoryDelta},
        };
        use std::os::unix::fs::FileExt;
        use std::time::{Duration, Instant};
        let memory =
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 4096), (GuestAddress(0x10000), 4096)])
                .unwrap();
        let mut manager = AddressSpaceMgr::default();
        #[cfg(feature = "atomic-guest-memory")]
        {
            manager.vm_as = Some(GuestMemoryAtomic::new(memory));
        }
        #[cfg(not(feature = "atomic-guest-memory"))]
        {
            manager.vm_as = Some(Arc::new(memory));
        }
        let state = GuestMemoryState {
            regions: vec![
                GuestMemoryRegionState {
                    guest_addr: 0,
                    size: 4096,
                    file_offset: 0,
                },
                GuestMemoryRegionState {
                    guest_addr: 0x10000,
                    size: 4096,
                    file_offset: 4096,
                },
            ],
        };
        let data = TempFile::new().unwrap();
        data.as_file().write_all_at(&[0x27; 8192], 0).unwrap();
        let layer = MemoryLayer {
            file: Arc::new(File::open(data.as_path()).unwrap()),
            delta: MemoryDelta {
                data_bytes: 8192,
                data_ranges: vec![MemoryDataRange {
                    image_offset: 0,
                    file_offset: 0,
                    length: 8192,
                }],
                zero_ranges: vec![],
            },
        };
        manager
            .apply_memory_layers(&state, &[layer], Instant::now() + Duration::from_secs(5))
            .unwrap();
        let memory = manager.vm_memory().unwrap();
        assert_eq!(memory.read_obj::<u8>(GuestAddress(0x10000)).unwrap(), 0x27);
        assert_eq!(memory.read_obj::<u8>(GuestAddress(4095)).unwrap(), 0x27);
        assert!(!memory.address_in_range(GuestAddress(4096)));
    }

    #[cfg(all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net"))]
    #[test]
    fn m2_layered_fragmented_zero_bounds_mapping_count() {
        use crate::memory_tracking::MemoryRange;
        use crate::snapshot::{capture::MemoryLayer, memory::MemoryDelta};
        use std::os::unix::fs::FileExt;
        use std::time::{Duration, Instant};
        let backing = TempFile::new().unwrap();
        backing
            .as_file()
            .write_all_at(&vec![0x51; 16 << 20], 0)
            .unwrap();
        let file = File::open(backing.as_path()).unwrap();
        let state = GuestMemoryState {
            regions: vec![GuestMemoryRegionState {
                guest_addr: GUEST_MEM_START,
                size: 16 << 20,
                file_offset: 0,
            }],
        };
        let mut manager = AddressSpaceMgrBuilder::new("shmem", "")
            .unwrap()
            .build_from_snapshot(
                &ResourceManager::new(None),
                &[NumaRegionInfo {
                    size: 16,
                    host_numa_node_id: None,
                    guest_numa_node_id: Some(0),
                    vcpu_ids: vec![0],
                }],
                &state,
                &file,
            )
            .unwrap();
        let data = TempFile::new().unwrap();
        let layer = MemoryLayer {
            file: Arc::new(File::open(data.as_path()).unwrap()),
            delta: MemoryDelta {
                data_bytes: 0,
                data_ranges: vec![],
                zero_ranges: (0..2048)
                    .map(|i| MemoryRange {
                        image_offset: i * 8192,
                        length: 4096,
                    })
                    .collect(),
            },
        };
        let memory = manager.vm_memory().unwrap();
        let host = memory
            .get_host_address(GuestAddress(GUEST_MEM_START))
            .unwrap() as usize;
        let mappings = || {
            std::fs::read_to_string("/proc/self/maps")
                .unwrap()
                .lines()
                .filter(|line| {
                    let (start, rest) = line.split_once('-').unwrap();
                    let end = rest.split_whitespace().next().unwrap();
                    let start = usize::from_str_radix(start, 16).unwrap();
                    let end = usize::from_str_radix(end, 16).unwrap();
                    start < host + (16 << 20) && end > host
                })
                .count()
        };
        manager
            .apply_memory_layers(&state, &[layer], Instant::now() + Duration::from_secs(5))
            .unwrap();
        assert!(
            mappings() <= 2049,
            "ZERO restore must bound VMA fragmentation"
        );
        for i in 0..2048 {
            assert_eq!(
                memory
                    .read_obj::<u8>(GuestAddress(GUEST_MEM_START + i * 8192))
                    .unwrap(),
                0
            );
            assert_eq!(
                memory
                    .read_obj::<u8>(GuestAddress(GUEST_MEM_START + i * 8192 + 4096))
                    .unwrap(),
                0x51
            );
        }
        assert!(manager.restore_overrides.is_empty());
        let mut page = [0; 4096];
        file.read_exact_at(&mut page, 0).unwrap();
        assert_eq!(page, [0x51; 4096]);
    }

    #[cfg(feature = "virtio-balloon")]
    #[test]
    fn m2_balloon_reclaim_zero_rewrite_keeps_lower() {
        use std::os::unix::fs::FileExt;
        let backing = TempFile::new().unwrap();
        let original = vec![0x51; 1 << 20];
        backing.as_file().write_all_at(&original, 0).unwrap();
        let file = File::open(backing.as_path()).unwrap();
        let state = GuestMemoryState {
            regions: vec![GuestMemoryRegionState {
                guest_addr: GUEST_MEM_START,
                size: 1 << 20,
                file_offset: 0,
            }],
        };
        let create = || {
            AddressSpaceMgrBuilder::new("shmem", "")
                .unwrap()
                .build_from_snapshot(
                    &ResourceManager::new(None),
                    &[NumaRegionInfo {
                        size: 1,
                        host_numa_node_id: None,
                        guest_numa_node_id: Some(0),
                        vcpu_ids: vec![0],
                    }],
                    &state,
                    &file,
                )
                .unwrap()
        };
        let first = create();
        let sibling = create();
        let memory = first.vm_memory().unwrap();
        let address = GuestAddress(GUEST_MEM_START);
        let host = memory.get_host_address(address).unwrap();
        memory.write_slice(&vec![0x72; 1 << 20], address).unwrap();
        for region in memory.iter() {
            region.deref().bitmap().reset();
        }
        let owner = first.memory_reclaimer().unwrap();
        // mincore proves private resident pages are actually released, before any read faults.
        let resident = || {
            let mut pages = vec![0u8; 256];
            assert_eq!(
                unsafe { libc::mincore(host.cast(), 1 << 20, pages.as_mut_ptr()) },
                0
            );
            pages.iter().filter(|value| **value & 1 != 0).count()
        };
        assert_eq!(resident(), 256);
        owner
            .reclaim_private_range(GUEST_MEM_START, 1 << 20)
            .unwrap();
        assert_eq!(resident(), 0, "reclaim must release resident COW pages");
        assert_eq!(memory.get_host_address(address).unwrap(), host);
        let mut result = vec![0xff; 1 << 20];
        memory.read_slice(&mut result, address).unwrap();
        assert!(result.iter().all(|byte| *byte == 0));
        assert_eq!(
            *owner.anonymous_ranges.lock().unwrap(),
            vec![(GUEST_MEM_START, GUEST_MEM_START + (1 << 20))]
        );
        assert!(owner.reported_zero.lock().unwrap().dirty(0));
        assert!(!memory.iter().next().unwrap().bitmap().dirty_at(0));
        memory.write_obj(0x93u8, address).unwrap();
        assert!(memory.iter().next().unwrap().bitmap().dirty_at(0));
        assert_eq!(memory.read_obj::<u8>(address).unwrap(), 0x93);
        for other in [sibling, create()] {
            other
                .vm_memory()
                .unwrap()
                .read_slice(&mut result, address)
                .unwrap();
            assert_eq!(result, original);
        }
        file.read_exact_at(&mut result, 0).unwrap();
        assert_eq!(result, original);
        for (addr, len) in [
            (GUEST_MEM_START + 1, 4096),
            (GUEST_MEM_START, 1),
            (GUEST_MEM_START, (1 << 20) + 4096),
            (u64::MAX - 4095, 4096),
        ] {
            assert!(owner.reclaim_private_range(addr, len).is_err());
        }
        assert_eq!(memory.read_obj::<u8>(address).unwrap(), 0x93);
    }

    #[test]
    fn m2_restore_rejects_prealloc_before_mapping() {
        let file = TempFile::new().unwrap().into_file();
        file.set_len(1 << 20).unwrap();
        let state = GuestMemoryState {
            regions: vec![GuestMemoryRegionState {
                guest_addr: GUEST_MEM_START,
                size: 1 << 20,
                file_offset: 0,
            }],
        };
        let mut builder = AddressSpaceMgrBuilder::new("shmem", "").unwrap();
        builder.toggle_prealloc(true);
        let result = builder.build_from_snapshot(
            &ResourceManager::new(None),
            &[NumaRegionInfo {
                size: 1,
                host_numa_node_id: None,
                guest_numa_node_id: Some(0),
                vcpu_ids: vec![0],
            }],
            &state,
            &file,
        );
        assert!(
            result.is_err(),
            "lazy private restore must reject preallocation"
        );
    }

    #[test]
    #[ignore = "requires dedicated read-only ublk fixture in AENV_M2_MEMORY_DEVICE"]
    fn m2_block_capacity_uses_blkgetsize64() {
        use std::os::unix::fs::FileTypeExt;
        let path = std::env::var("AENV_M2_MEMORY_DEVICE").expect("explicit ublk fixture required");
        assert!(path.starts_with("/dev/ublkb"));
        let file = File::open(&path).unwrap();
        assert!(file.metadata().unwrap().file_type().is_block_device());
        assert_eq!(file.metadata().unwrap().len(), 0);
        let name = std::path::Path::new(&path)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(format!("/sys/class/block/{name}/ro"))
                .unwrap()
                .trim(),
            "1"
        );
        let state = GuestMemoryState {
            regions: vec![GuestMemoryRegionState {
                guest_addr: GUEST_MEM_START,
                size: 1 << 20,
                file_offset: 0,
            }],
        };
        let restored = AddressSpaceMgrBuilder::new("shmem", "")
            .unwrap()
            .build_from_snapshot(
                &ResourceManager::new(None),
                &[NumaRegionInfo {
                    size: 1,
                    host_numa_node_id: None,
                    guest_numa_node_id: Some(0),
                    vcpu_ids: vec![0],
                }],
                &state,
                &file,
            )
            .expect("block capacity is not st_size");
        let memory = restored.vm_memory().unwrap();
        let old = memory
            .read_obj::<u8>(GuestAddress(GUEST_MEM_START))
            .unwrap();
        memory
            .write_obj(old ^ 0xff, GuestAddress(GUEST_MEM_START))
            .unwrap();
        use std::os::unix::fs::FileExt;
        let mut byte = [0];
        file.read_exact_at(&mut byte, 0).unwrap();
        assert_eq!(byte[0], old, "private write changed shared block backing");
    }

    #[test]
    fn m2_backing_rejects_short_or_wrong_kind() {
        let infos = [NumaRegionInfo {
            size: 1,
            host_numa_node_id: None,
            guest_numa_node_id: Some(0),
            vcpu_ids: vec![0],
        }];
        let state = GuestMemoryState {
            regions: vec![GuestMemoryRegionState {
                guest_addr: GUEST_MEM_START,
                size: 1 << 20,
                file_offset: 0,
            }],
        };
        let short = TempFile::new().unwrap().into_file();
        short.set_len((1 << 20) - 1).unwrap();
        assert!(matches!(
            AddressSpaceMgrBuilder::new("shmem", "")
                .unwrap()
                .build_from_snapshot(&ResourceManager::new(None), &infos, &state, &short),
            Err(AddressManagerError::SnapshotFileTooSmall { .. })
        ));
        let wrong = File::open("/dev/zero").unwrap();
        assert!(
            matches!(
                AddressSpaceMgrBuilder::new("shmem", "")
                    .unwrap()
                    .build_from_snapshot(&ResourceManager::new(None), &infos, &state, &wrong),
                Err(AddressManagerError::InvalidOperation)
            ),
            "character devices are not RAM backing"
        );
    }

    #[test]
    fn m2_layout_validation_precedes_allocation() {
        let infos = [
            NumaRegionInfo {
                size: 1,
                host_numa_node_id: None,
                guest_numa_node_id: Some(0),
                vcpu_ids: vec![0],
            },
            NumaRegionInfo {
                size: 1,
                host_numa_node_id: None,
                guest_numa_node_id: Some(1),
                vcpu_ids: vec![1],
            },
        ];
        let file = TempFile::new().unwrap().into_file();
        file.set_len(2 << 20).unwrap();
        let state = GuestMemoryState {
            regions: vec![
                GuestMemoryRegionState {
                    guest_addr: GUEST_MEM_START,
                    size: 1 << 20,
                    file_offset: 0,
                },
                GuestMemoryRegionState {
                    guest_addr: GUEST_MEM_START + (1 << 20),
                    size: 1 << 20,
                    file_offset: 1 << 20,
                },
            ],
        };
        for case in 0..7 {
            let mut bad = state.clone();
            match case {
                0 => bad.regions[1].file_offset = 0,
                1 => bad.regions[1].file_offset = u64::MAX,
                2 => bad.regions[1].size = u64::MAX,
                3 => bad.regions[1].guest_addr = u64::MAX,
                4 => bad.regions.swap(0, 1),
                5 => {
                    bad.regions.pop();
                }
                _ => bad.regions[1].size -= 1,
            }
            let resources = ResourceManager::new(None);
            assert!(AddressSpaceMgrBuilder::new("shmem", "")
                .unwrap()
                .build_from_snapshot(&resources, &infos, &bad, &file)
                .is_err());
            assert!(
                resources
                    .allocate_mem_address(
                        &Constraint::new(1u64 << 20)
                            .min(GUEST_MEM_START)
                            .max(GUEST_MEM_START + (1 << 20) - 1)
                    )
                    .is_some(),
                "invalid region {} must not allocate the first region",
                case
            );
        }
        let huge = AddressSpaceMgrBuilder::new("hugetlbfs", "/nonexistent")
            .unwrap()
            .build_from_snapshot(&ResourceManager::new(None), &infos, &state, &file);
        assert!(matches!(huge, Err(AddressManagerError::InvalidOperation)));
    }

    #[test]
    fn m2_rejects_machine_size_overflow() {
        let file = TempFile::new().unwrap().into_file();
        let state = GuestMemoryState { regions: vec![] };
        let infos = [NumaRegionInfo {
            size: u64::MAX,
            host_numa_node_id: None,
            guest_numa_node_id: Some(0),
            vcpu_ids: vec![0],
        }];
        assert!(matches!(
            AddressSpaceMgrBuilder::new("shmem", "")
                .unwrap()
                .build_from_snapshot(&ResourceManager::new(None), &infos, &state, &file),
            Err(AddressManagerError::InvalidOperation)
        ));
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn m2_private_mapping_packs_eight_gib_across_gpa_hole() {
        use std::os::unix::fs::FileExt;
        let file = TempFile::new().unwrap().into_file();
        file.set_len(8u64 << 30).unwrap();
        file.write_all_at(&[0x34], 3u64 << 30).unwrap();
        file.write_all_at(&[0x89], (8u64 << 30) - 1).unwrap();
        let state = GuestMemoryState {
            regions: vec![
                GuestMemoryRegionState {
                    guest_addr: 0,
                    size: 3u64 << 30,
                    file_offset: 0,
                },
                GuestMemoryRegionState {
                    guest_addr: 4u64 << 30,
                    size: 5u64 << 30,
                    file_offset: 3u64 << 30,
                },
            ],
        };
        let mgr = AddressSpaceMgrBuilder::new("shmem", "")
            .unwrap()
            .build_from_snapshot(
                &ResourceManager::new(None),
                &[NumaRegionInfo {
                    size: 8192,
                    host_numa_node_id: None,
                    guest_numa_node_id: Some(0),
                    vcpu_ids: vec![0],
                }],
                &state,
                &file,
            )
            .unwrap();
        let ram = mgr.vm_memory().unwrap();
        assert_eq!(ram.num_regions(), 2);
        assert!(ram.find_region(GuestAddress(3u64 << 30)).is_none());
        assert_eq!(ram.read_obj::<u8>(GuestAddress(4u64 << 30)).unwrap(), 0x34);
        assert_eq!(
            ram.read_obj::<u8>(GuestAddress((9u64 << 30) - 1)).unwrap(),
            0x89
        );
        let high = ram.iter().nth(1).unwrap();
        assert_eq!(high.file_offset().unwrap().start(), 3u64 << 30);
        assert_eq!(high.flags() & libc::MAP_SHARED, 0);
    }

    #[test]
    #[cfg(all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net"))]
    fn m2_real_kvm_dirty_crosses_gpa_hole_and_reclassifies_zero() {
        use std::os::unix::fs::FileExt;
        let file = TempFile::new().unwrap().into_file();
        file.set_len(8u64 << 30).unwrap();
        // Long-mode identity mappings for low RAM and RAM above the PCI hole.
        for (offset, entry) in [
            (0x9000, 0xa003u64),
            (0xa000, 0xb003),
            (0xa020, 0xc003),
            (0xb000, 0x83),
            (0xc000, (4u64 << 30) | 0x83),
        ] {
            file.write_all_at(&entry.to_le_bytes(), offset).unwrap();
        }
        let mut code = vec![0x48, 0xb8]; // movabs rax, high page; mov byte [rax], 0x5a
        code.extend_from_slice(&((4u64 << 30) + 0x2000).to_le_bytes());
        code.extend_from_slice(&[0xc6, 0x00, 0x5a, 0x48, 0xb8]);
        code.extend_from_slice(&0x2000u64.to_le_bytes());
        code.extend_from_slice(&[0xc6, 0x00, 0x6b, 0xf4]);
        file.write_all_at(&code, 0x1000).unwrap();
        let state = GuestMemoryState {
            regions: vec![
                GuestMemoryRegionState {
                    guest_addr: 0,
                    size: 3u64 << 30,
                    file_offset: 0,
                },
                GuestMemoryRegionState {
                    guest_addr: 4u64 << 30,
                    size: 5u64 << 30,
                    file_offset: 3u64 << 30,
                },
            ],
        };
        let kvm = kvm_ioctls::Kvm::new().unwrap();
        let vm = Arc::new(kvm.create_vm().unwrap());
        let mut builder = AddressSpaceMgrBuilder::new("shmem", "").unwrap();
        builder.set_kvm_vm_fd(vm.clone());
        builder.toggle_dirty_page_logging(true);
        let mut memory = builder
            .build_from_snapshot(
                &ResourceManager::new(None),
                &[NumaRegionInfo {
                    size: 8192,
                    host_numa_node_id: None,
                    guest_numa_node_id: Some(0),
                    vcpu_ids: vec![0],
                }],
                &state,
                &file,
            )
            .unwrap();
        assert!(memory
            .frozen_memory_map(
                &vm,
                1,
                true,
                std::time::Instant::now() + std::time::Duration::from_secs(3)
            )
            .unwrap()
            .changed_ranges
            .is_empty());
        let mut cpu = vm.create_vcpu(0).unwrap();
        cpu.set_cpuid2(
            &kvm.get_supported_cpuid(kvm_bindings::KVM_MAX_CPUID_ENTRIES)
                .unwrap(),
        )
        .unwrap();
        let mut regs = cpu.get_sregs().unwrap();
        regs.cr3 = 0x9000;
        regs.cr4 = 0x20;
        regs.cr0 |= 0x80000001;
        regs.efer = 0x500;
        regs.cs = kvm_bindings::kvm_segment {
            base: 0,
            limit: u32::MAX,
            selector: 8,
            type_: 11,
            present: 1,
            s: 1,
            l: 1,
            g: 1,
            ..Default::default()
        };
        regs.ds = kvm_bindings::kvm_segment {
            base: 0,
            limit: u32::MAX,
            selector: 16,
            type_: 3,
            present: 1,
            s: 1,
            db: 1,
            g: 1,
            ..Default::default()
        };
        regs.es = regs.ds;
        regs.ss = regs.ds;
        cpu.set_sregs(&regs).unwrap();
        cpu.set_regs(&kvm_bindings::kvm_regs {
            rip: 0x1000,
            rflags: 2,
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(cpu.run().unwrap(), kvm_ioctls::VcpuExit::Hlt));
        let ram = memory.vm_memory().unwrap();
        assert_eq!(ram.read_obj::<u8>(GuestAddress(0x2000)).unwrap(), 0x6b);
        assert_eq!(
            ram.read_obj::<u8>(GuestAddress((4u64 << 30) + 0x2000))
                .unwrap(),
            0x5a
        );
        let high_slot = memory
            .base_to_slot
            .lock()
            .unwrap()
            .insert(4u64 << 30, u32::MAX)
            .unwrap();
        assert!(
            memory
                .frozen_memory_map(
                    &vm,
                    2,
                    true,
                    std::time::Instant::now() + std::time::Duration::from_secs(3)
                )
                .is_err(),
            "later slot failure must not discard the already-read low bitmap"
        );
        memory
            .base_to_slot
            .lock()
            .unwrap()
            .insert(4u64 << 30, high_slot);
        let first = memory
            .frozen_memory_map(
                &vm,
                2,
                true,
                std::time::Instant::now() + std::time::Duration::from_secs(3),
            )
            .unwrap();
        let contains = |ranges: &[crate::memory_tracking::MemoryRange], offset| {
            ranges.iter().any(|range| {
                range.image_offset <= offset && range.image_offset + range.length > offset
            })
        };
        assert!(contains(&first.changed_ranges, 0x2000));
        assert!(contains(&first.changed_ranges, (3u64 << 30) + 0x2000));
        assert!(
            first
                .changed_ranges
                .iter()
                .map(|range| range.length)
                .sum::<u64>()
                < 64 << 10
        );
        ram.write_obj(0u8, GuestAddress((4u64 << 30) + 0x2000))
            .unwrap();
        let unclassified = memory
            .frozen_memory_map(
                &vm,
                3,
                false,
                std::time::Instant::now() + std::time::Duration::from_secs(3),
            )
            .unwrap();
        assert_eq!(unclassified.changed_ranges, first.changed_ranges);
        assert!(unclassified.zero_ranges.is_empty());
        let zero = memory
            .frozen_memory_map(
                &vm,
                3,
                true,
                std::time::Instant::now() + std::time::Duration::from_secs(3),
            )
            .unwrap();
        assert_eq!(zero.changed_ranges, first.changed_ranges);
        assert!(contains(&zero.zero_ranges, (3u64 << 30) + 0x2000));
        ram.write_obj(0x91u8, GuestAddress((4u64 << 30) + 0x2000))
            .unwrap();
        let rewritten = memory
            .frozen_memory_map(
                &vm,
                4,
                true,
                std::time::Instant::now() + std::time::Duration::from_secs(3),
            )
            .unwrap();
        assert!(!contains(&rewritten.zero_ranges, (3u64 << 30) + 0x2000));
        let mut lower = [0];
        file.read_exact_at(&mut lower, (3u64 << 30) + 0x2000)
            .unwrap();
        assert_eq!(lower, [0]);
    }

    #[test]
    #[ignore = "8 GiB cold-map deadline qualification; requires KVM"]
    #[cfg(all(target_arch = "x86_64", feature = "virtio-blk", feature = "virtio-net"))]
    fn m2_cold_eight_gib_map_fits_capture_deadline() {
        use crate::memory_tracking::MemoryRange;
        let kvm = kvm_ioctls::Kvm::new().unwrap();
        let vm = Arc::new(kvm.create_vm().unwrap());
        let mut builder = AddressSpaceMgrBuilder::new("shmem", "").unwrap();
        builder.set_kvm_vm_fd(vm.clone());
        builder.toggle_dirty_page_logging(true);
        let mut memory = builder
            .build(
                &ResourceManager::new(None),
                &[NumaRegionInfo {
                    size: 8192,
                    host_numa_node_id: None,
                    guest_numa_node_id: Some(0),
                    vcpu_ids: vec![0],
                }],
            )
            .unwrap();
        let ram = memory.vm_memory().unwrap();
        // Check every byte, including the last byte of low/high-GPA pages.
        ram.write_obj(1u8, GuestAddress(4095)).unwrap();
        ram.write_obj(1u8, GuestAddress((9u64 << 30) - 1)).unwrap();
        let started = std::time::Instant::now();
        let map = memory
            .frozen_memory_map(
                &vm,
                1,
                true,
                std::time::Instant::now() + std::time::Duration::from_secs(3),
            )
            .unwrap();
        let elapsed = started.elapsed();
        eprintln!("8 GiB cold memory-map export: {elapsed:?}");
        assert_eq!(map.regions.len(), 2);
        assert_eq!(map.regions[1].guest_base, 4u64 << 30);
        assert_eq!(map.regions[1].image_offset, 3u64 << 30);
        assert_eq!(
            map.changed_ranges,
            vec![MemoryRange {
                image_offset: 0,
                length: 8u64 << 30
            }]
        );
        assert_eq!(
            map.zero_ranges,
            vec![MemoryRange {
                image_offset: 4096,
                length: (8u64 << 30) - 8192
            }]
        );
        assert!(
            elapsed < std::time::Duration::from_secs(30),
            "cold map exceeds the node's 30-second capture RPC deadline: {:?}",
            elapsed
        );
    }

    #[test]
    fn test_memory_save_restore_roundtrip() {
        let numa_region_infos = vec![
            NumaRegionInfo {
                size: 8,
                host_numa_node_id: None,
                guest_numa_node_id: Some(0),
                vcpu_ids: vec![0],
            },
            NumaRegionInfo {
                size: 8,
                host_numa_node_id: None,
                guest_numa_node_id: Some(1),
                vcpu_ids: vec![1],
            },
        ];
        let create_mgr = || {
            let res_mgr = ResourceManager::new(None);
            AddressSpaceMgrBuilder::new("shmem", "")
                .unwrap()
                .build(&res_mgr, &numa_region_infos)
                .unwrap()
        };

        // Plant recognizable values in the source guest memory.
        let mut src_mgr = create_mgr();
        {
            let vm_as = src_mgr.get_vm_as().unwrap();
            let guard = vm_as.memory();
            guard
                .write_obj(0xdbdbdbdbu32, GuestAddress(GUEST_MEM_START))
                .unwrap();
            guard
                .write_obj(0xa5u8, GuestAddress(GUEST_MEM_START + (8 << 20)))
                .unwrap();
        }

        let mut file = TempFile::new().unwrap().into_file();
        let state = dbs_snapshot::Persist::save_state(&mut src_mgr, &mut file).unwrap();
        assert_eq!(state.regions.len(), 2);
        assert_eq!(state.regions[0].guest_addr, GUEST_MEM_START);
        assert_eq!(state.regions[0].size, 8 << 20);
        assert_eq!(state.regions[0].file_offset, 0);
        assert_eq!(state.regions[1].guest_addr, GUEST_MEM_START + (8 << 20));
        assert_eq!(state.regions[1].size, 8 << 20);
        assert_eq!(state.regions[1].file_offset, 8 << 20);

        // The state must survive a JSON round-trip.
        let json = serde_json::to_string(&state).unwrap();
        let state: GuestMemoryState = serde_json::from_str(&json).unwrap();

        // Restore into a fresh address space with the same layout.
        let mut dst_mgr = create_mgr();
        dbs_snapshot::Persist::restore_state(&mut dst_mgr, &state, &mut file).unwrap();
        let vm_as = dst_mgr.get_vm_as().unwrap();
        let guard = vm_as.memory();
        let val: u32 = guard.read_obj(GuestAddress(GUEST_MEM_START)).unwrap();
        assert_eq!(val, 0xdbdbdbdb);
        let val: u8 = guard
            .read_obj(GuestAddress(GUEST_MEM_START + (8 << 20)))
            .unwrap();
        assert_eq!(val, 0xa5);

        // Missing or additional regions must be rejected even when every
        // region listed in the snapshot individually matches the fresh guest
        // address space.
        let mut incomplete_state = state.clone();
        incomplete_state.regions.pop();
        let mut incomplete_mgr = create_mgr();
        assert!(matches!(
            dbs_snapshot::Persist::restore_state(&mut incomplete_mgr, &incomplete_state, &mut file),
            Err(AddressManagerError::SnapshotRegionCountMismatch {
                expected: 2,
                actual: 1
            })
        ));

        let mut extra_state = state.clone();
        extra_state.regions.push(state.regions[1].clone());
        let mut extra_mgr = create_mgr();
        assert!(matches!(
            dbs_snapshot::Persist::restore_state(&mut extra_mgr, &extra_state, &mut file),
            Err(AddressManagerError::SnapshotRegionCountMismatch {
                expected: 2,
                actual: 3
            })
        ));

        // Validate the whole layout before replacing any anonymous mappings.
        // A mismatch in the second region must leave the first one untouched.
        let mut malformed_state = state.clone();
        malformed_state.regions[1].file_offset = 0;
        let mut untouched_mgr = create_mgr();
        {
            let vm_as = untouched_mgr.get_vm_as().unwrap();
            vm_as
                .memory()
                .write_obj(0x11223344u32, GuestAddress(GUEST_MEM_START))
                .unwrap();
        }
        assert!(matches!(
            dbs_snapshot::Persist::restore_state(&mut untouched_mgr, &malformed_state, &mut file),
            Err(AddressManagerError::SnapshotLayoutMismatch(_))
        ));
        let vm_as = untouched_mgr.get_vm_as().unwrap();
        assert_eq!(
            vm_as
                .memory()
                .read_obj::<u32>(GuestAddress(GUEST_MEM_START))
                .unwrap(),
            0x11223344
        );

        // A layout mismatch must be refused.
        let small_infos = vec![
            NumaRegionInfo {
                size: 4,
                host_numa_node_id: None,
                guest_numa_node_id: Some(0),
                vcpu_ids: vec![0],
            },
            NumaRegionInfo {
                size: 4,
                host_numa_node_id: None,
                guest_numa_node_id: Some(1),
                vcpu_ids: vec![1],
            },
        ];
        let res_mgr = ResourceManager::new(None);
        let mut small_mgr = AddressSpaceMgrBuilder::new("shmem", "")
            .unwrap()
            .build(&res_mgr, &small_infos)
            .unwrap();
        assert!(matches!(
            dbs_snapshot::Persist::restore_state(&mut small_mgr, &state, &mut file),
            Err(AddressManagerError::SnapshotLayoutMismatch(_))
        ));
    }

    #[test]
    fn test_create_address_space() {
        let res_mgr = ResourceManager::new(None);
        let mem_size = 128 << 20;
        let numa_region_infos = vec![NumaRegionInfo {
            size: mem_size >> 20,
            host_numa_node_id: None,
            guest_numa_node_id: Some(0),
            vcpu_ids: vec![1, 2],
        }];
        let builder = AddressSpaceMgrBuilder::new("shmem", "").unwrap();
        let as_mgr = builder.build(&res_mgr, &numa_region_infos).unwrap();
        let vm_as = as_mgr.get_vm_as().unwrap();
        let guard = vm_as.memory();
        let gmem = guard.deref();
        assert_eq!(gmem.num_regions(), 1);

        let reg = gmem
            .find_region(GuestAddress(GUEST_MEM_START + mem_size - 1))
            .unwrap();
        assert_eq!(reg.start_addr(), GuestAddress(GUEST_MEM_START));
        assert_eq!(reg.len(), mem_size);
        assert!(gmem
            .find_region(GuestAddress(GUEST_MEM_START + mem_size))
            .is_none());
        assert!(reg.file_offset().is_some());

        let buf = [0x1u8, 0x2u8, 0x3u8, 0x4u8, 0x5u8];
        gmem.write_slice(&buf, GuestAddress(GUEST_MEM_START))
            .unwrap();

        // Update middle of mapped memory region
        let mut val = 0xa5u8;
        gmem.write_obj(val, GuestAddress(GUEST_MEM_START + 0x1))
            .unwrap();
        val = gmem.read_obj(GuestAddress(GUEST_MEM_START + 0x1)).unwrap();
        assert_eq!(val, 0xa5);
        val = gmem.read_obj(GuestAddress(GUEST_MEM_START)).unwrap();
        assert_eq!(val, 1);
        val = gmem.read_obj(GuestAddress(GUEST_MEM_START + 0x2)).unwrap();
        assert_eq!(val, 3);
        val = gmem.read_obj(GuestAddress(GUEST_MEM_START + 0x5)).unwrap();
        assert_eq!(val, 0);

        // Read ahead of mapped memory region
        assert!(gmem
            .read_obj::<u8>(GuestAddress(GUEST_MEM_START + mem_size))
            .is_err());

        let res_mgr = ResourceManager::new(None);
        let mem_size = dbs_boot::layout::MMIO_LOW_START + (1 << 30);
        let numa_region_infos = vec![NumaRegionInfo {
            size: mem_size >> 20,
            host_numa_node_id: None,
            guest_numa_node_id: Some(0),
            vcpu_ids: vec![1, 2],
        }];
        let builder = AddressSpaceMgrBuilder::new("shmem", "").unwrap();
        let as_mgr = builder.build(&res_mgr, &numa_region_infos).unwrap();
        let vm_as = as_mgr.get_vm_as().unwrap();
        let guard = vm_as.memory();
        let gmem = guard.deref();
        #[cfg(target_arch = "x86_64")]
        assert_eq!(gmem.num_regions(), 2);
        #[cfg(target_arch = "aarch64")]
        assert_eq!(gmem.num_regions(), 1);

        // Test dropping GuestMemoryMmap object releases all resources.
        for _ in 0..10000 {
            let res_mgr = ResourceManager::new(None);
            let mem_size = 1 << 20;
            let numa_region_infos = vec![NumaRegionInfo {
                size: mem_size >> 20,
                host_numa_node_id: None,
                guest_numa_node_id: Some(0),
                vcpu_ids: vec![1, 2],
            }];
            let builder = AddressSpaceMgrBuilder::new("shmem", "").unwrap();
            let _as_mgr = builder.build(&res_mgr, &numa_region_infos).unwrap();
        }
        let file = TempFile::new().unwrap().into_file();
        let fd = file.as_raw_fd();
        // fd should be small enough if there's no leaking of fds.
        assert!(fd < 1000);
    }

    #[test]
    fn test_address_space_mgr_get_boundary() {
        let layout = AddressSpaceLayout::new(
            *dbs_boot::layout::GUEST_PHYS_END,
            dbs_boot::layout::GUEST_MEM_START,
            *dbs_boot::layout::GUEST_MEM_END,
        );
        let res_mgr = ResourceManager::new(None);
        let mem_size = 128 << 20;
        let numa_region_infos = vec![NumaRegionInfo {
            size: mem_size >> 20,
            host_numa_node_id: None,
            guest_numa_node_id: Some(0),
            vcpu_ids: vec![1, 2],
        }];
        let builder = AddressSpaceMgrBuilder::new("shmem", "").unwrap();
        let as_mgr = builder.build(&res_mgr, &numa_region_infos).unwrap();
        assert_eq!(as_mgr.get_layout().unwrap(), layout);
    }

    #[test]
    fn test_address_space_mgr_get_numa_nodes() {
        let res_mgr = ResourceManager::new(None);
        let mem_size = 128 << 20;
        let cpu_vec = vec![1, 2];
        let numa_region_infos = vec![NumaRegionInfo {
            size: mem_size >> 20,
            host_numa_node_id: None,
            guest_numa_node_id: Some(0),
            vcpu_ids: cpu_vec.clone(),
        }];
        let builder = AddressSpaceMgrBuilder::new("shmem", "").unwrap();
        let as_mgr = builder.build(&res_mgr, &numa_region_infos).unwrap();
        let mut numa_node = NumaNode::new();
        numa_node.add_info(&NumaNodeInfo {
            base: GuestAddress(GUEST_MEM_START),
            size: mem_size,
        });
        numa_node.add_vcpu_ids(&cpu_vec);

        assert_eq!(*as_mgr.get_numa_nodes().get(&0).unwrap(), numa_node);
    }

    #[test]
    fn test_address_space_mgr_async_prealloc() {
        let res_mgr = ResourceManager::new(None);
        let mem_size = 2 << 20;
        let cpu_vec = vec![1, 2];
        let numa_region_infos = vec![NumaRegionInfo {
            size: mem_size >> 20,
            host_numa_node_id: None,
            guest_numa_node_id: Some(0),
            vcpu_ids: cpu_vec,
        }];
        let mut builder = AddressSpaceMgrBuilder::new("hugeshmem", "").unwrap();
        builder.toggle_prealloc(true);
        let mut as_mgr = builder.build(&res_mgr, &numa_region_infos).unwrap();
        as_mgr.wait_prealloc(false).unwrap();
    }

    #[test]
    fn test_address_space_mgr_builder() {
        let mut builder = AddressSpaceMgrBuilder::new("shmem", "/tmp/shmem").unwrap();

        assert_eq!(builder.mem_type, "shmem");
        assert_eq!(builder.mem_file, "/tmp/shmem");
        assert_eq!(builder.mem_index, 0);
        assert!(builder.mem_suffix);
        assert!(!builder.mem_prealloc);
        assert!(!builder.dirty_page_logging);
        assert!(builder.vmfd.is_none());

        assert_eq!(&builder.get_next_mem_file(), "/tmp/shmem0");
        assert_eq!(&builder.get_next_mem_file(), "/tmp/shmem1");
        assert_eq!(&builder.get_next_mem_file(), "/tmp/shmem2");
        assert_eq!(builder.mem_index, 3);

        builder.toggle_file_suffix(false);
        assert_eq!(&builder.get_next_mem_file(), "/tmp/shmem");
        assert_eq!(&builder.get_next_mem_file(), "/tmp/shmem");
        assert_eq!(builder.mem_index, 3);

        builder.toggle_prealloc(true);
        builder.toggle_dirty_page_logging(true);
        assert!(builder.mem_prealloc);
        assert!(builder.dirty_page_logging);
    }

    #[test]
    fn test_configure_invalid_numa() {
        let res_mgr = ResourceManager::new(None);
        let mem_size = 128 << 20;
        let numa_region_infos = vec![NumaRegionInfo {
            size: mem_size >> 20,
            host_numa_node_id: None,
            guest_numa_node_id: Some(0),
            vcpu_ids: vec![1, 2],
        }];
        let builder = AddressSpaceMgrBuilder::new("shmem", "").unwrap();
        let as_mgr = builder.build(&res_mgr, &numa_region_infos).unwrap();
        let mmap_reg = MmapRegion::new(8).unwrap();

        assert!(as_mgr.configure_numa(&mmap_reg, u32::MAX).is_err());
    }

    #[test]
    #[ignore = "256 MiB reporting-balloon export diagnostic; requires KVM"]
    #[cfg(all(
        target_arch = "x86_64",
        feature = "virtio-balloon",
        feature = "virtio-blk",
        feature = "virtio-net"
    ))]
    fn m2_balloon_delta_export_faults_and_cpu_rewrite() {
        use std::os::unix::fs::FileExt;
        use std::time::{Duration, Instant};

        const MEMORY_BYTES: u64 = 512 << 20;
        const RETURNED_START: u64 = 2 << 20;
        const RETURNED_BYTES: u64 = 256 << 20;
        const REWRITES: [(u64, u8); 2] = [(4 << 20, 0x93), (250 << 20, 0xa4)];

        fn usage() -> libc::rusage {
            let mut usage = std::mem::MaybeUninit::uninit();
            assert_eq!(
                unsafe { libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr()) },
                0
            );
            unsafe { usage.assume_init() }
        }

        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(MEMORY_BYTES).unwrap();
        for (offset, entry) in [(0x9000, 0xa003u64), (0xa000, 0xb003)] {
            backing
                .as_file()
                .write_all_at(&entry.to_le_bytes(), offset)
                .unwrap();
        }
        for page in 0..MEMORY_BYTES / (2 << 20) {
            backing
                .as_file()
                .write_all_at(
                    &((page * (2 << 20)) | 0x83).to_le_bytes(),
                    0xb000 + page * 8,
                )
                .unwrap();
        }
        let mut code = Vec::new();
        for (address, byte) in REWRITES {
            code.extend_from_slice(&[0x48, 0xb8]);
            code.extend_from_slice(&address.to_le_bytes());
            code.extend_from_slice(&[0xc6, 0x00, byte]);
        }
        code.push(0xf4);
        backing.as_file().write_all_at(&code, 0x1000).unwrap();
        // Loaded, nonzero ancestor pages do not dirty this activation's
        // software bitmap. Returning them must still replace their contents.
        let old_bytes = vec![0x55; 1 << 20];
        for offset in (0..RETURNED_BYTES).step_by(old_bytes.len()) {
            backing
                .as_file()
                .write_all_at(&old_bytes, RETURNED_START + offset)
                .unwrap();
        }
        let base = File::open(backing.as_path()).unwrap();
        let state = GuestMemoryState {
            regions: vec![GuestMemoryRegionState {
                guest_addr: 0,
                size: MEMORY_BYTES,
                file_offset: 0,
            }],
        };
        let infos = [NumaRegionInfo {
            size: MEMORY_BYTES >> 20,
            host_numa_node_id: None,
            guest_numa_node_id: Some(0),
            vcpu_ids: vec![0],
        }];

        for reclaimed in [false, true] {
            let kvm = kvm_ioctls::Kvm::new().unwrap();
            let vm = Arc::new(kvm.create_vm().unwrap());
            let mut builder = AddressSpaceMgrBuilder::new("shmem", "").unwrap();
            builder.set_kvm_vm_fd(vm.clone());
            builder.toggle_dirty_page_logging(true);
            let mut memory = builder
                .build_from_snapshot(&ResourceManager::new(None), &infos, &state, &base)
                .unwrap();
            let ram = memory.vm_memory().unwrap();
            let mut bytes = vec![0; 1 << 20];
            for offset in (0..RETURNED_BYTES).step_by(bytes.len()) {
                if reclaimed {
                    ram.read_slice(&mut bytes, GuestAddress(RETURNED_START + offset))
                        .unwrap();
                    assert!(bytes == old_bytes);
                } else {
                    ram.write_slice(&bytes, GuestAddress(RETURNED_START + offset))
                        .unwrap();
                }
            }
            if reclaimed {
                memory
                    .memory_reclaimer()
                    .unwrap()
                    .reclaim_private_range(RETURNED_START, RETURNED_BYTES)
                    .unwrap();
            }
            let host = ram.get_host_address(GuestAddress(RETURNED_START)).unwrap();
            let mut residency = vec![0u8; (RETURNED_BYTES / 4096) as usize];
            assert_eq!(
                unsafe {
                    libc::mincore(host.cast(), RETURNED_BYTES as usize, residency.as_mut_ptr())
                },
                0
            );
            let resident_before = residency.iter().filter(|page| **page & 1 != 0).count();
            assert_eq!(resident_before, if reclaimed { 0 } else { residency.len() });

            // These writes must be discovered through KVM even though the pages
            // were previously reported free. A cached ZERO label cannot win.
            let mut cpu = vm.create_vcpu(0).unwrap();
            cpu.set_cpuid2(
                &kvm.get_supported_cpuid(kvm_bindings::KVM_MAX_CPUID_ENTRIES)
                    .unwrap(),
            )
            .unwrap();
            let mut registers = cpu.get_sregs().unwrap();
            registers.cr3 = 0x9000;
            registers.cr4 = 0x20;
            registers.cr0 |= 0x80000001;
            registers.efer = 0x500;
            registers.cs = kvm_bindings::kvm_segment {
                base: 0,
                limit: u32::MAX,
                selector: 8,
                type_: 11,
                present: 1,
                s: 1,
                l: 1,
                g: 1,
                ..Default::default()
            };
            registers.ds = kvm_bindings::kvm_segment {
                base: 0,
                limit: u32::MAX,
                selector: 16,
                type_: 3,
                present: 1,
                s: 1,
                db: 1,
                g: 1,
                ..Default::default()
            };
            registers.es = registers.ds;
            registers.ss = registers.ds;
            cpu.set_sregs(&registers).unwrap();
            cpu.set_regs(&kvm_bindings::kvm_regs {
                rip: 0x1000,
                rflags: 2,
                ..Default::default()
            })
            .unwrap();
            assert!(matches!(cpu.run().unwrap(), kvm_ioctls::VcpuExit::Hlt));

            assert_eq!(
                unsafe {
                    libc::mincore(host.cast(), RETURNED_BYTES as usize, residency.as_mut_ptr())
                },
                0
            );
            let resident_before_export = residency.iter().filter(|page| **page & 1 != 0).count();

            let data = TempFile::new().unwrap().into_file();
            let before = usage();
            let started = Instant::now();
            let (saved, delta) = memory
                .save_held_memory_delta(&vm, 1, &data, true, started + Duration::from_secs(30))
                .unwrap();
            let elapsed = started.elapsed();
            let after = usage();
            assert_eq!(
                unsafe {
                    libc::mincore(host.cast(), RETURNED_BYTES as usize, residency.as_mut_ptr())
                },
                0
            );
            let resident_after_export = residency.iter().filter(|page| **page & 1 != 0).count();
            if reclaimed {
                assert_eq!(
                    resident_after_export, resident_before_export,
                    "delta export must preserve nonresident reported ZERO pages"
                );
            }
            delta
                .validate(MEMORY_BYTES, data.metadata().unwrap().len())
                .unwrap();
            assert_eq!(
                delta
                    .zero_ranges
                    .iter()
                    .map(|range| range.length)
                    .sum::<u64>(),
                RETURNED_BYTES - 2 * 4096
            );
            eprintln!(
                    "balloon delta export diagnostic: reclaimed={} returned_bytes={} resident_before={} resident_before_export={} resident_after_export={} minor_faults={} major_faults={} total_us={} data_bytes={} zero_bytes={}",
                    reclaimed, RETURNED_BYTES, resident_before, resident_before_export, resident_after_export, after.ru_minflt - before.ru_minflt,
                    after.ru_majflt - before.ru_majflt, elapsed.as_micros(), delta.data_bytes,
                    delta.zero_ranges.iter().map(|range| range.length).sum::<u64>()
                );

            let restored_file = TempFile::new().unwrap();
            std::fs::copy(backing.as_path(), restored_file.as_path()).unwrap();
            delta
                .apply(
                    &data,
                    restored_file.as_file(),
                    Instant::now() + Duration::from_secs(30),
                )
                .unwrap();
            let restored = AddressSpaceMgrBuilder::new("shmem", "")
                .unwrap()
                .build_from_snapshot(
                    &ResourceManager::new(None),
                    &infos,
                    &saved,
                    restored_file.as_file(),
                )
                .unwrap();
            let restored_ram = restored.vm_memory().unwrap();
            let mut actual = vec![0u8; 1 << 20];
            for offset in (0..RETURNED_BYTES).step_by(actual.len()) {
                let address = RETURNED_START + offset;
                let mut expected = vec![0u8; actual.len()];
                for (rewritten, byte) in REWRITES {
                    if (address..address + actual.len() as u64).contains(&rewritten) {
                        expected[(rewritten - address) as usize] = byte;
                    }
                }
                restored_ram
                    .read_slice(&mut actual, GuestAddress(address))
                    .unwrap();
                assert!(
                    actual == expected,
                    "reclaimed={}, image_offset={}",
                    reclaimed,
                    address
                );
            }
            let mut lower = [0u8; 4096];
            base.read_exact_at(&mut lower, RETURNED_START).unwrap();
            assert_eq!(lower, [0x55; 4096]);
            for (address, _) in REWRITES {
                base.read_exact_at(&mut lower, address).unwrap();
                assert_eq!(lower, [0x55; 4096]);
            }
        }
    }
}
