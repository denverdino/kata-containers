// Copyright (C) 2026 Ant Group. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Compact RAM changes relative to an immutable complete memory image.

use std::fs::File;
use std::io::{Error, ErrorKind, Result};
use std::os::unix::{fs::FileExt, fs::MetadataExt, io::AsRawFd};
use std::time::Instant;

use serde_derive::{Deserialize, Serialize};

use super::capture::check_deadline;
use crate::memory_tracking::MemoryRange;

/// A nonzero run stored contiguously in the compact DATA file.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MemoryDataRange {
    /// Offset in the complete packed RAM image, excluding GPA holes.
    pub image_offset: u64,
    /// Offset in the compact DATA file.
    pub file_offset: u64,
    /// Page-aligned byte count.
    pub length: u64,
}

/// Changes since the activation's loaded base; omitted pages inherit that base.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MemoryDelta {
    /// Exact compact file length, independent of configured RAM size.
    pub data_bytes: u64,
    /// Sorted, disjoint nonzero runs with contiguous compact file offsets.
    pub data_ranges: Vec<MemoryDataRange>,
    /// Sorted, disjoint zero overrides; never interpreted as inherited holes.
    pub zero_ranges: Vec<MemoryRange>,
}

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidData, "invalid incremental RAM ranges")
}

impl MemoryDelta {
    pub(crate) fn push_data(&mut self, range: MemoryDataRange) {
        self.data_bytes += range.length;
        if let Some(last) = self.data_ranges.last_mut() {
            if last.image_offset + last.length == range.image_offset
                && last.file_offset + last.length == range.file_offset
            {
                last.length += range.length;
                return;
            }
        }
        self.data_ranges.push(range);
    }

    /// Validate the complete encoding before any destination is changed.
    pub fn validate(&self, memory_bytes: u64, file_bytes: u64) -> Result<()> {
        if memory_bytes == 0 || memory_bytes % 4096 != 0 || self.data_bytes != file_bytes {
            return Err(invalid());
        }
        let mut packed = 0u64;
        let mut prior = 0u64;
        for range in &self.data_ranges {
            let end = checked_end(range.image_offset, range.length, memory_bytes)?;
            if range.image_offset < prior || range.file_offset != packed {
                return Err(invalid());
            }
            packed = packed.checked_add(range.length).ok_or_else(invalid)?;
            prior = end;
        }
        if packed != self.data_bytes {
            return Err(invalid());
        }
        prior = 0;
        let mut data = self.data_ranges.iter().peekable();
        for zero in &self.zero_ranges {
            let end = checked_end(zero.image_offset, zero.length, memory_bytes)?;
            if zero.image_offset < prior {
                return Err(invalid());
            }
            while data
                .peek()
                .is_some_and(|range| range.image_offset + range.length <= zero.image_offset)
            {
                data.next();
            }
            if data.peek().is_some_and(|range| range.image_offset < end) {
                return Err(invalid());
            }
            prior = end;
        }
        Ok(())
    }

    /// Apply a checked delta to a caller-owned independent complete RAM image.
    /// The source is retained and never modified, including on deadline failure.
    pub fn apply(&self, data: &File, output: &File, deadline: Instant) -> Result<()> {
        check_deadline(deadline)?;
        let source = data.metadata()?;
        let target = output.metadata()?;
        self.validate(target.len(), source.len())?;
        if !source.is_file()
            || !target.is_file()
            || (source.dev(), source.ino()) == (target.dev(), target.ino())
        {
            return Err(invalid());
        }
        let flags = unsafe { libc::fcntl(output.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(Error::last_os_error());
        }
        if flags & libc::O_APPEND != 0 {
            return Err(invalid());
        }
        let mut buffer = vec![0u8; 1024 * 1024];
        for range in &self.data_ranges {
            let mut copied = 0;
            while copied < range.length {
                check_deadline(deadline)?;
                let length = (range.length - copied).min(buffer.len() as u64) as usize;
                data.read_exact_at(&mut buffer[..length], range.file_offset + copied)?;
                output.write_all_at(&buffer[..length], range.image_offset + copied)?;
                copied += length as u64;
            }
        }
        buffer.fill(0);
        for range in &self.zero_ranges {
            check_deadline(deadline)?;
            // Punching the independent output preserves sparse zero overrides.
            let result = unsafe {
                libc::fallocate(
                    output.as_raw_fd(),
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    range.image_offset as i64,
                    range.length as i64,
                )
            };
            if result == 0 {
                continue;
            }
            let error = Error::last_os_error();
            if !matches!(
                error.raw_os_error(),
                Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL)
            ) {
                return Err(error);
            }
            let mut written = 0;
            while written < range.length {
                check_deadline(deadline)?;
                let length = (range.length - written).min(buffer.len() as u64) as usize;
                output.write_all_at(&buffer[..length], range.image_offset + written)?;
                written += length as u64;
            }
        }
        check_deadline(deadline)
    }
}

fn checked_end(offset: u64, length: u64, limit: u64) -> Result<u64> {
    let end = offset.checked_add(length).ok_or_else(invalid)?;
    if length == 0
        || offset % 4096 != 0
        || length % 4096 != 0
        || end > limit
        || end > i64::MAX as u64
    {
        return Err(invalid());
    }
    Ok(end)
}
