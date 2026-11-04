// Copyright (c) 2026 The Kata Containers Authors
// SPDX-License-Identifier: Apache-2.0

//! Self-contained immutable memory layers and a private sparse restore view.

use anyhow::{ensure, Context, Result};
use dragonball::{
    address_space_manager::GuestMemoryState,
    snapshot::{memory::MemoryDelta, MicrovmState},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom, Write},
    os::unix::{
        fs::{FileExt, MetadataExt, PermissionsExt},
        io::{AsRawFd, FromRawFd},
    },
    sync::Arc,
    time::Instant,
};

fn check_deadline(deadline: Instant) -> Result<()> {
    ensure!(
        Instant::now() < deadline,
        "memory operation deadline expired"
    );
    Ok(())
}

const COPY_BATCH: usize = 1024 * 1024;
const MAX_LAYERS: usize = 8;
const MAX_INDEX: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Layer {
    name: String,
    delta: Option<MemoryDelta>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    version: u32,
    layout: GuestMemoryState,
    layers: Vec<Layer>,
}

#[derive(Debug)]
pub(super) struct MemoryParent {
    directory: Arc<File>,
    index: Index,
    files: Vec<Arc<File>>,
}

fn open(directory: &File, name: &str) -> Result<File> {
    crate::snapshot::open_native_file(directory, name)
}

pub(super) fn state(file: &File) -> Result<MicrovmState> {
    let limit = dragonball::snapshot::capture::MAX_STATE_BYTES;
    ensure!(
        file.metadata()?.len() <= limit,
        "native state exceeds limit"
    );
    let mut file = file.try_clone()?;
    file.seek(SeekFrom::Start(0))?;
    let state: MicrovmState = serde_json::from_reader(BufReader::new(file.take(limit + 1)))?;
    ensure!(
        state.header.format_epoch == dragonball::snapshot::FORMAT_EPOCH,
        "native memory epoch differs"
    );
    Ok(state)
}

fn bytes(layout: &GuestMemoryState) -> Result<u64> {
    ensure!(!layout.regions.is_empty(), "missing native RAM layout");
    let mut total = 0u64;
    let mut guest_end = 0;
    for region in &layout.regions {
        ensure!(
            region.size > 0
                && region.size % 4096 == 0
                && region.guest_addr % 4096 == 0
                && region.file_offset == total
                && region.guest_addr >= guest_end,
            "invalid native RAM layout"
        );
        total = total
            .checked_add(region.size)
            .context("RAM size overflow")?;
        guest_end = region
            .guest_addr
            .checked_add(region.size)
            .context("GPA overflow")?;
    }
    ensure!(total <= i64::MAX as u64, "RAM exceeds file offsets");
    Ok(total)
}

impl MemoryParent {
    pub(super) fn can_extend(&self) -> bool {
        self.index.layers.len() < MAX_LAYERS
    }

    pub(super) fn load(
        directory: Arc<File>,
        state: &MicrovmState,
        memory_budget: u64,
    ) -> Result<Self> {
        let file = open(&directory, "memory-index.json")?;
        ensure!(
            file.metadata()?.len() <= MAX_INDEX,
            "memory index exceeds limit"
        );
        let index: Index = serde_json::from_reader(BufReader::new(file.take(MAX_INDEX + 1)))?;
        ensure!(
            index.version == 1 && !index.layers.is_empty() && index.layers.len() <= MAX_LAYERS,
            "invalid memory layer count"
        );
        let layout = state.memory_state.as_ref().context("missing RAM layout")?;
        ensure!(
            serde_json::to_value(layout)? == serde_json::to_value(&index.layout)?,
            "memory index layout differs"
        );
        let memory_bytes = bytes(layout)?;
        ensure!(
            memory_bytes <= memory_budget,
            "snapshot RAM exceeds configured memory"
        );
        let mut files = Vec::new();
        for (number, layer) in index.layers.iter().enumerate() {
            let latest = number + 1 == index.layers.len();
            let expected = if latest {
                "memory.bin".into()
            } else {
                format!("memory-parent-{number}.bin")
            };
            ensure!(
                layer.name == expected && (number == 0) == layer.delta.is_none(),
                "invalid memory layer ordering"
            );
            let file = open(&directory, &layer.name)?;
            if let Some(delta) = &layer.delta {
                delta.validate(memory_bytes, file.metadata()?.len())?;
            } else {
                ensure!(
                    file.metadata()?.len() == memory_bytes,
                    "complete RAM length differs"
                );
            }
            files.push(Arc::new(file));
        }
        ensure!(
            index.layers.last().unwrap().delta == state.memory_delta,
            "latest memory delta differs from native state"
        );
        Ok(Self {
            directory,
            index,
            files,
        })
    }

    pub(super) fn materialize(&self, deadline: Instant) -> Result<File> {
        let started = Instant::now();
        check_deadline(deadline)?;
        // No named file is added to the admitted input directory. The VMM owns
        // the resulting descriptor and cannot modify any ancestor mapping.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                b".\0".as_ptr().cast(),
                libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("create private sparse RAM view");
        }
        let output = unsafe { File::from_raw_fd(fd) };
        let base = &self.files[0];
        let length = bytes(&self.index.layout)?;
        let copy_started = Instant::now();
        let copy = sparse_copy(base, &output, length, deadline)?;
        info!(sl!(), "memory restore phase";
            "phase" => "base-copy", "duration_us" => copy_started.elapsed().as_micros() as u64,
            "logical_bytes" => length, "source_allocated_bytes" => base.metadata()?.blocks() * 512,
            "output_allocated_bytes" => output.metadata()?.blocks() * 512,
            "method" => copy.method(), "kernel_bytes" => copy.kernel_bytes,
            "userspace_read_bytes" => copy.read_bytes, "userspace_write_bytes" => copy.write_bytes);
        let apply_started = Instant::now();
        let mut data_bytes = 0;
        let mut zero_bytes = 0;
        for (layer, file) in self.index.layers.iter().zip(&self.files).skip(1) {
            let delta = layer.delta.as_ref().unwrap();
            delta.apply(file, &output, deadline)?;
            data_bytes += delta.data_bytes;
            zero_bytes += delta
                .zero_ranges
                .iter()
                .map(|range| range.length)
                .sum::<u64>();
        }
        info!(sl!(), "memory restore phase";
            "phase" => "apply", "duration_us" => apply_started.elapsed().as_micros() as u64,
            "layers" => (self.index.layers.len() - 1) as u64,
            "data_bytes" => data_bytes, "zero_bytes" => zero_bytes);
        check_deadline(deadline)?;
        // Reopen read-only so the asynchronous VMM has no writable source handle.
        output.set_permissions(std::fs::Permissions::from_mode(0o400))?;
        let readonly = File::open(format!("/proc/self/fd/{}", output.as_raw_fd()))?;
        info!(sl!(), "memory restore phase";
            "phase" => "materialize", "duration_us" => started.elapsed().as_micros() as u64,
            "output_allocated_bytes" => output.metadata()?.blocks() * 512,
            "logical_bytes" => length, "layers" => self.index.layers.len() as u64);
        Ok(readonly)
    }
}

fn index(state: &MicrovmState, parent: Option<&MemoryParent>) -> Result<Index> {
    let layout = state
        .memory_state
        .clone()
        .context("missing captured RAM layout")?;
    bytes(&layout)?;
    let mut layers = Vec::new();
    if state.memory_delta.is_some() {
        let parent = parent.context("delta has no loaded base")?;
        ensure!(parent.can_extend(), "memory layer depth exceeded");
        ensure!(
            serde_json::to_value(&parent.index.layout)? == serde_json::to_value(&layout)?,
            "incremental RAM layout changed"
        );
        layers.extend(
            parent
                .index
                .layers
                .iter()
                .enumerate()
                .map(|(number, layer)| Layer {
                    name: format!("memory-parent-{number}.bin"),
                    delta: layer.delta.clone(),
                }),
        );
    }
    layers.push(Layer {
        name: "memory.bin".into(),
        delta: state.memory_delta.clone(),
    });
    Ok(Index {
        version: 1,
        layout,
        layers,
    })
}

pub(super) fn exceeds_index_budget(
    state: &MicrovmState,
    parent: Option<&MemoryParent>,
) -> Result<bool> {
    Ok(serde_json::to_vec(&index(state, parent)?)?.len() as u64 > MAX_INDEX)
}

pub(super) fn seal(
    directory: &File,
    state: &MicrovmState,
    parent: Option<&MemoryParent>,
    deadline: Instant,
) -> Result<()> {
    check_deadline(deadline)?;
    let index = index(state, parent)?;
    let encoded = serde_json::to_vec(&index)?;
    // Validate metadata size before linking ancestors or changing output modes.
    ensure!(
        encoded.len() as u64 <= MAX_INDEX,
        "memory index exceeds limit"
    );
    if state.memory_delta.is_some() {
        let parent = parent.unwrap();
        for (number, source) in parent.files.iter().enumerate() {
            check_deadline(deadline)?;
            let name = &index.layers[number].name;
            let source_name =
                std::ffi::CString::new(format!("/proc/self/fd/{}", source.as_raw_fd()))?;
            let destination_name = std::ffi::CString::new(name.as_str())?;
            let immutable = source.metadata()?.permissions().mode() & 0o222 == 0;
            let result = if immutable {
                unsafe {
                    libc::linkat(
                        libc::AT_FDCWD,
                        source_name.as_ptr(),
                        directory.as_raw_fd(),
                        destination_name.as_ptr(),
                        libc::AT_SYMLINK_FOLLOW,
                    )
                }
            } else {
                -1
            };
            if result < 0 {
                if immutable
                    && !matches!(
                        std::io::Error::last_os_error().raw_os_error(),
                        Some(libc::EXDEV | libc::ENOENT)
                    )
                {
                    return Err(std::io::Error::last_os_error())
                        .context("link immutable ancestor RAM");
                }
                // A transferred writable file or unlinked pinned ancestor needs
                // an independent copy; never change the admitted source's mode.
                let fd = unsafe {
                    libc::openat(
                        directory.as_raw_fd(),
                        destination_name.as_ptr(),
                        libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_RDWR
                            | libc::O_CLOEXEC
                            | libc::O_NOFOLLOW,
                        0o600,
                    )
                };
                if fd < 0 {
                    return Err(std::io::Error::last_os_error())
                        .context("create independent ancestor RAM");
                }
                let copied = unsafe { File::from_raw_fd(fd) };
                sparse_copy(source, &copied, source.metadata()?.len(), deadline)?;
                copied.set_permissions(std::fs::Permissions::from_mode(0o400))?;
                copied.sync_all()?;
            } else {
                let linked = open(directory, name)?;
                use std::os::unix::fs::MetadataExt;
                ensure!(
                    (source.metadata()?.dev(), source.metadata()?.ino())
                        == (linked.metadata()?.dev(), linked.metadata()?.ino()),
                    "ancestor RAM binding changed"
                );
            }
        }
    }
    let memory = open(directory, "memory.bin")?;
    memory.set_permissions(std::fs::Permissions::from_mode(0o400))?;
    memory.sync_all()?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            b"memory-index.json\0".as_ptr().cast(),
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("create memory index");
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(&encoded)?;
    file.sync_all()?;
    check_deadline(deadline)
}

#[derive(Default)]
struct CopyReport {
    reflink: bool,
    kernel_bytes: u64,
    read_bytes: u64,
    write_bytes: u64,
}

impl CopyReport {
    fn method(&self) -> &'static str {
        match (self.reflink, self.kernel_bytes > 0, self.read_bytes > 0) {
            (true, _, _) => "reflink",
            (_, true, false) => "copy_file_range",
            (_, true, true) => "mixed",
            (_, false, true) => "userspace_sparse",
            _ => "holes",
        }
    }
}

enum Extent {
    Data { start: u64, end: u64 },
    End,
    Unsupported,
}

fn data_extent(file: &File, offset: u64, length: u64, deadline: Instant) -> Result<Extent> {
    loop {
        check_deadline(deadline)?;
        let start = unsafe { libc::lseek(file.as_raw_fd(), offset as i64, libc::SEEK_DATA) };
        if start < 0 {
            let error = std::io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::ENXIO) => Ok(Extent::End),
                Some(libc::EINTR) => continue,
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) => Ok(Extent::Unsupported),
                _ => Err(error.into()),
            };
        }
        ensure!(
            start as u64 >= offset && (start as u64) < length,
            "invalid RAM data extent"
        );
        let hole = unsafe { libc::lseek(file.as_raw_fd(), start, libc::SEEK_HOLE) };
        if hole < 0 {
            let error = std::io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) => Ok(Extent::Unsupported),
                _ => Err(error.into()),
            };
        }
        let end = (hole as u64).min(length);
        ensure!((start as u64) < end, "invalid RAM hole extent");
        return Ok(Extent::Data {
            start: start as u64,
            end,
        });
    }
}

// SEEK_DATA/HOLE may legally report a whole sparse file as DATA. In that case
// kernel copying would allocate the hidden holes; keep the zero-page fallback.
fn sparse_extents_fit(file: &File, length: u64, allocated: u64, deadline: Instant) -> Result<bool> {
    let mut offset = 0;
    let mut reported = 0;
    while offset < length {
        match data_extent(file, offset, length, deadline)? {
            Extent::End => return Ok(true),
            Extent::Unsupported => return Ok(false),
            Extent::Data { start, end } => {
                reported += end - start;
                if reported > allocated {
                    return Ok(false);
                }
                offset = end;
            }
        }
    }
    Ok(true)
}

fn sparse_copy(source: &File, output: &File, length: u64, deadline: Instant) -> Result<CopyReport> {
    check_deadline(deadline)?;
    let input = source.metadata()?;
    let target = output.metadata()?;
    // Validate before truncating or cloning: a caller error must never mutate
    // an admitted ancestor, including through a different descriptor/hardlink.
    ensure!(
        input.is_file()
            && target.is_file()
            && (input.dev(), input.ino()) != (target.dev(), target.ino())
            && input.len() == length
            && length <= i64::MAX as u64
            && target.len() == 0,
        "sparse RAM copy requires an independent empty regular file"
    );
    let flags = unsafe { libc::fcntl(output.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    ensure!(
        flags & libc::O_APPEND == 0,
        "sparse RAM output is append-only"
    );
    let mut report = CopyReport::default();
    if length == 0 {
        return Ok(report);
    }
    loop {
        check_deadline(deadline)?;
        match kata_sys_util::fs::reflink_clone(source, output) {
            Ok(()) => {
                check_deadline(deadline)?;
                ensure!(
                    output.metadata()?.len() == length,
                    "cloned RAM length differs"
                );
                report.reflink = true;
                return Ok(report);
            }
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => continue,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(
                        libc::EXDEV | libc::EOPNOTSUPP | libc::ENOTTY | libc::EINVAL | libc::ENOSYS
                    )
                ) =>
            {
                break
            }
            Err(error) => return Err(error).context("reflink independent RAM copy"),
        }
    }
    // Clear failed-clone output when needed; a pristine file needs only extension.
    let after_clone = output.metadata()?;
    if after_clone.len() != 0 || after_clone.blocks() != 0 {
        output.set_len(0)?;
    }
    output.set_len(length)?;
    // SEEK_DATA/HOLE change an open-file description's offset. Reopen the held
    // object so ancestor consumers retain their independent descriptor state.
    let seek = File::open(format!("/proc/self/fd/{}", source.as_raw_fd()))?;
    let mut offset = 0u64;
    let mut buffer = Vec::new();
    let mut extents = true;
    // Avoid Linux 5.3-5.18's cross-filesystem copy_file_range false successes.
    let mut kernel_copy = input.dev() == target.dev();
    let allocated = input.blocks() * 512;
    if kernel_copy && allocated < length {
        kernel_copy = sparse_extents_fit(&seek, length, allocated, deadline)?;
    }
    while offset < length {
        check_deadline(deadline)?;
        let mut end = length;
        if extents {
            match data_extent(&seek, offset, length, deadline)? {
                Extent::End => break,
                Extent::Unsupported => {
                    extents = false;
                    kernel_copy = false;
                }
                Extent::Data { start, end: hole } => {
                    offset = start;
                    end = hole;
                }
            }
        }
        while kernel_copy && offset < end {
            check_deadline(deadline)?;
            let amount = (end - offset).min(COPY_BATCH as u64) as usize;
            let mut from = offset as libc::loff_t;
            let mut to = from;
            let copied = unsafe {
                libc::copy_file_range(
                    source.as_raw_fd(),
                    &mut from,
                    output.as_raw_fd(),
                    &mut to,
                    amount,
                    0,
                )
            };
            if copied > 0 {
                ensure!(
                    copied as usize <= amount,
                    "kernel RAM copy exceeded requested range"
                );
                offset += copied as u64;
                report.kernel_bytes += copied as u64;
                continue;
            }
            if copied < 0 {
                let error = std::io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EXDEV | libc::EINVAL) => {}
                    _ => return Err(error).context("kernel independent RAM copy"),
                }
            }
            // A zero/unsupported copy resumes at the first uncopied byte.
            // Positive short copies above remain eligible for kernel copying.
            kernel_copy = false;
        }
        if offset < end {
            if buffer.is_empty() {
                buffer.resize(COPY_BATCH, 0);
            }
            report.write_bytes +=
                copy_sparse_pages(source, output, offset, end, &mut buffer, deadline)?;
            report.read_bytes += end - offset;
            offset = end;
        }
    }
    check_deadline(deadline)?;
    Ok(report)
}

fn copy_sparse_pages(
    source: &File,
    output: &File,
    mut offset: u64,
    end: u64,
    buffer: &mut [u8],
    deadline: Instant,
) -> Result<u64> {
    ensure!(!buffer.is_empty(), "empty sparse copy buffer");
    let mut written = 0;
    while offset < end {
        check_deadline(deadline)?;
        let size = (end - offset).min(buffer.len() as u64) as usize;
        source.read_exact_at(&mut buffer[..size], offset)?;
        // Filesystems without extent reporting still keep zero pages sparse.
        let mut run = None;
        for (number, page) in buffer[..size].chunks(4096).enumerate() {
            if page.iter().any(|byte| *byte != 0) {
                run.get_or_insert(number * 4096);
            } else if let Some(first) = run.take() {
                output.write_all_at(&buffer[first..number * 4096], offset + first as u64)?;
                written += (number * 4096 - first) as u64;
            }
        }
        if let Some(first) = run {
            output.write_all_at(&buffer[first..size], offset + first as u64)?;
            written += (size - first) as u64;
        }
        offset += size as u64;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dragonball::{
        address_space_manager::GuestMemoryRegionState, memory_tracking::MemoryRange,
        snapshot::memory::MemoryDataRange,
    };
    use std::{fs, os::unix::fs::MetadataExt, time::Duration};

    #[test]
    #[cfg(target_os = "linux")]
    fn fragmented_memory_metadata_uses_bounded_file_reads() {
        let temporary = tempfile::tempdir().unwrap();
        let length = 16 * 1024 * 1024;
        let mut state = MicrovmState::default();
        state.header.format_epoch = dragonball::snapshot::FORMAT_EPOCH;
        state.memory_state = Some(GuestMemoryState {
            regions: vec![GuestMemoryRegionState {
                guest_addr: 0,
                file_offset: 0,
                size: length,
            }],
        });
        let delta = MemoryDelta {
            data_bytes: 256 * 4096,
            data_ranges: (0..256)
                .map(|page| MemoryDataRange {
                    image_offset: page * 8192,
                    file_offset: page * 4096,
                    length: 4096,
                })
                .collect(),
            zero_ranges: (0..256)
                .map(|page| MemoryRange {
                    image_offset: page * 8192 + 4096,
                    length: 4096,
                })
                .collect(),
        };
        let mut parent = None;
        let mut latest = None;
        for depth in 1..=MAX_LAYERS {
            let path = temporary.path().join(depth.to_string());
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            let directory = Arc::new(File::open(&path).unwrap());
            let file = File::create(path.join("memory.bin")).unwrap();
            if depth == 1 {
                file.set_len(length).unwrap();
            } else {
                state.memory_delta = Some(delta.clone());
                file.set_len(delta.data_bytes).unwrap();
            }
            seal(
                &directory,
                &state,
                parent.as_ref(),
                Instant::now() + Duration::from_secs(30),
            )
            .unwrap();
            if depth < MAX_LAYERS {
                parent = Some(MemoryParent::load(directory.clone(), &state, length).unwrap());
            }
            latest = Some((path, directory));
        }
        let (path, directory) = latest.unwrap();
        fs::write(path.join("state.json"), serde_json::to_vec(&state).unwrap()).unwrap();
        let native = File::open(path.join("state.json")).unwrap();
        let metadata_bytes = native.metadata().unwrap().len()
            + path.join("memory-index.json").metadata().unwrap().len();
        let read_calls = || {
            fs::read_to_string("/proc/thread-self/io")
                .unwrap()
                .lines()
                .find_map(|line| line.strip_prefix("syscr: "))
                .unwrap()
                .parse::<u64>()
                .unwrap()
        };
        let before = read_calls();
        let decoded = super::state(&native).unwrap();
        let admitted = MemoryParent::load(directory, &decoded, length).unwrap();
        let reads = read_calls() - before;
        eprintln!("{} reads for {} metadata bytes", reads, metadata_bytes);
        assert_eq!(admitted.index.layers.len(), MAX_LAYERS);
        // Per-thread accounting excludes other tests. Allow small buffers and
        // fixed overhead while rejecting one file read per JSON byte.
        assert!(
            reads < metadata_bytes / 1024 + 64,
            "{} reads for {} metadata bytes",
            reads,
            metadata_bytes
        );
    }

    #[test]
    fn sparse_memory_copy_preserves_holes_offsets_and_independent_writes() {
        let length = 16 * 1024 * 1024;
        let mut source = tempfile::tempfile().unwrap();
        source.set_len(length).unwrap();
        source.write_all_at(&[0; 4096], 512 * 1024).unwrap();
        source
            .write_all_at(&vec![0x5a; 2 * 1024 * 1024], 1024 * 1024)
            .unwrap();
        source.write_all_at(&[0x7b; 4096], length - 4096).unwrap();
        source.seek(SeekFrom::Start(19)).unwrap();
        let source_mode = source.metadata().unwrap().mode();
        let limit = Instant::now() + Duration::from_secs(5);
        for fallback in [false, true] {
            let output = tempfile::tempfile().unwrap();
            if fallback {
                // This is the real buffered fallback used when extent/kernel
                // copy support is unavailable, including allocated zero pages.
                output.set_len(length).unwrap();
                let mut buffer = vec![0; COPY_BATCH];
                copy_sparse_pages(&source, &output, 0, length, &mut buffer, limit).unwrap();
            } else {
                sparse_copy(&source, &output, length, limit).unwrap();
            }
            assert_eq!(source.stream_position().unwrap(), 19);
            assert_eq!(source.metadata().unwrap().len(), length);
            assert_eq!(source.metadata().unwrap().mode(), source_mode);
            assert_eq!(output.metadata().unwrap().len(), length);
            assert!(output.metadata().unwrap().blocks() * 512 < length / 4);
            let mut page = [0; 4096];
            output.read_exact_at(&mut page, 0).unwrap();
            assert_eq!(page, [0; 4096]);
            output.read_exact_at(&mut page, 1024 * 1024).unwrap();
            assert_eq!(page, [0x5a; 4096]);
            output.read_exact_at(&mut page, length - 4096).unwrap();
            assert_eq!(page, [0x7b; 4096]);
            output.write_all_at(&[0xe1; 4096], 1024 * 1024).unwrap();
            source.read_exact_at(&mut page, 1024 * 1024).unwrap();
            assert_eq!(page, [0x5a; 4096]);
        }
    }

    #[test]
    fn sparse_memory_copy_rejects_self_copy_before_truncation() {
        let source = tempfile::tempfile().unwrap();
        source.write_all_at(&[0x6a; 8192], 0).unwrap();
        let alias = source.try_clone().unwrap();
        assert!(sparse_copy(
            &source,
            &alias,
            4096,
            Instant::now() + Duration::from_secs(1)
        )
        .is_err());
        assert_eq!(source.metadata().unwrap().len(), 8192);
        let mut tail = [0; 4096];
        source.read_exact_at(&mut tail, 4096).unwrap();
        assert_eq!(tail, [0x6a; 4096]);
    }

    #[test]
    fn incremental_memory_chain_is_self_contained_and_preserves_ancestors() {
        let temporary = tempfile::tempdir().unwrap();
        let make = |name: &str| {
            let path = temporary.path().join(name);
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            (path.clone(), Arc::new(File::open(path).unwrap()))
        };
        let limit = || Instant::now() + Duration::from_secs(5);
        let (base_path, base_directory) = make("base");
        fs::write(base_path.join("memory.bin"), [0x7d; 16384]).unwrap();
        let mut state = MicrovmState::default();
        state.memory_state = Some(GuestMemoryState {
            regions: vec![GuestMemoryRegionState {
                guest_addr: 0,
                file_offset: 0,
                size: 16384,
            }],
        });
        seal(&base_directory, &state, None, limit()).unwrap();
        let parent = MemoryParent::load(base_directory.clone(), &state, 16384).unwrap();
        let base = open(&base_directory, "memory.bin").unwrap();
        let (delta_path, directory) = make("delta");
        fs::write(delta_path.join("memory.bin"), [0x4c; 4096]).unwrap();
        state.memory_delta = Some(MemoryDelta {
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
        });
        seal(&directory, &state, Some(&parent), limit()).unwrap();
        assert_eq!(
            base.metadata().unwrap().ino(),
            open(&directory, "memory-parent-0.bin")
                .unwrap()
                .metadata()
                .unwrap()
                .ino()
        );
        drop(parent);
        drop(base_directory);
        fs::remove_dir_all(base_path).unwrap();
        assert!(MemoryParent::load(directory.clone(), &state, 8192).is_err());
        let parent = MemoryParent::load(directory.clone(), &state, 16384).unwrap();
        let view = parent.materialize(limit()).unwrap();
        let mut page = [0; 4096];
        view.read_exact_at(&mut page, 0).unwrap();
        assert_eq!(page, [0; 4096]);
        view.read_exact_at(&mut page, 4096).unwrap();
        assert_eq!(page, [0x4c; 4096]);
        view.read_exact_at(&mut page, 8192).unwrap();
        assert_eq!(page, [0x7d; 4096]);
        base.read_exact_at(&mut page, 0).unwrap();
        assert_eq!(page, [0x7d; 4096]);
        assert_eq!(
            fs::read_dir(&delta_path).unwrap().count(),
            3,
            "restore added named input artifacts"
        );
        let index_path = delta_path.join("memory-index.json");
        let mut index: Index = serde_json::from_slice(&fs::read(&index_path).unwrap()).unwrap();
        index
            .layers
            .last_mut()
            .unwrap()
            .delta
            .as_mut()
            .unwrap()
            .zero_ranges[0]
            .image_offset = 4096;
        fs::write(&index_path, serde_json::to_vec(&index).unwrap()).unwrap();
        assert!(MemoryParent::load(directory, &state, 16384).is_err());
    }
}
