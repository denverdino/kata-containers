// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

//! Local writable-tree archives. Every component is opened relative to a held
//! directory, without following workload symlinks. Extraction requires a fresh
//! tree owned exclusively by the restore transaction.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    convert::TryInto,
    ffi::{CString, OsStr, OsString},
    fs::{self, File, Metadata},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        io::{AsRawFd, FromRawFd},
    },
    path::{Component, Path, PathBuf},
    time::Instant,
};

use super::SnapshotSource;
use anyhow::{ensure, Context, Result};
use tar::{Archive, Builder, EntryType, Header};
use xattr::FileExt;

const MAX_METADATA: u64 = 1024 * 1024;
const MAX_SPARSE_BLOCKS: usize = 2048;
const MAX_EXTENTS: usize = 4 + 21 * MAX_SPARSE_BLOCKS;
const MTIME: &str = "KATA.snapshot.mtime";
const MTIME_NS: &str = "KATA.snapshot.mtime-nsec";
// PAX keys/values are text. Encoding both fields also supports Linux attribute
// names containing non-UTF8 bytes, '=' or newlines.
const XATTR: &str = "KATA.snapshot.xattr.";

fn budget(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "storage archive deadline",
        ));
    }
    Ok(())
}

struct Budget<T> {
    inner: T,
    deadline: Instant,
}

impl<T: Read> Read for Budget<T> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        budget(self.deadline)?;
        self.inner.read(buffer)
    }
}
impl<T: Write> Write for Budget<T> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        budget(self.deadline)?;
        self.inner.write(buffer)
    }
    fn flush(&mut self) -> io::Result<()> {
        budget(self.deadline)?;
        self.inner.flush()
    }
}
impl<T: Seek> Seek for Budget<T> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        budget(self.deadline)?;
        self.inner.seek(position)
    }
}

fn fd_path(file: &File) -> PathBuf {
    format!("/proc/self/fd/{}", file.as_raw_fd()).into()
}

// safe-path's O_PATH child opens follow symlinks; capture also needs to inspect
// symlink nodes themselves. Use O_NOFOLLOW for the one direct component here.
fn child(parent: &File, name: &OsStr, flags: i32) -> io::Result<File> {
    let name = CString::new(name.as_bytes())?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn keep_xattr(name: &[u8]) -> bool {
    name.starts_with(b"user.")
        || matches!(
            name,
            b"trusted.overlay.opaque"
                | b"trusted.overlay.redirect"
                | b"trusted.overlay.metacopy"
                | b"system.posix_acl_access"
                | b"system.posix_acl_default"
        )
}

fn metadata_extensions(file: &File, metadata: &Metadata) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut values = BTreeMap::from([
        (MTIME.into(), metadata.mtime().to_string().into_bytes()),
        (
            MTIME_NS.into(),
            metadata.mtime_nsec().to_string().into_bytes(),
        ),
    ]);
    let mut bytes = 128usize;
    for name in file.list_xattr()? {
        if keep_xattr(name.as_bytes()) {
            let value = file
                .get_xattr(&name)?
                .context("archive attribute disappeared")?;
            bytes += (name.as_bytes().len() + value.len()) * 2 + XATTR.len() + 32;
            ensure!(
                bytes <= MAX_METADATA as usize,
                "archive metadata exceeds limit"
            );
            values.insert(
                format!("{XATTR}{}", hex::encode(name.as_bytes())),
                hex::encode(value).into_bytes(),
            );
        }
    }
    ensure!(
        values
            .iter()
            .map(|(k, v)| k.len() + v.len() + 32)
            .sum::<usize>()
            <= MAX_METADATA as usize,
        "archive metadata exceeds limit"
    );
    Ok(values)
}

// O_PATH pins FIFOs/whiteouts without opening them. xattr's path helpers use
// l*xattr; these following syscalls instead act on the pinned proc descriptor.
struct SpecialAttributes(CString);

impl SpecialAttributes {
    fn new(file: &File) -> Result<Self> {
        Ok(Self(CString::new(fd_path(file).as_os_str().as_bytes())?))
    }

    fn names(&self) -> Result<Vec<CString>> {
        let length = unsafe { libc::listxattr(self.0.as_ptr(), std::ptr::null_mut(), 0) };
        ensure!(
            length >= 0,
            "list special attributes: {}",
            io::Error::last_os_error()
        );
        ensure!(
            length as u64 <= MAX_METADATA,
            "special attribute names exceed limit"
        );
        let mut bytes = vec![0u8; length as usize];
        let count =
            unsafe { libc::listxattr(self.0.as_ptr(), bytes.as_mut_ptr().cast(), bytes.len()) };
        if count < 0 {
            return Err(io::Error::last_os_error()).context("read special attribute names");
        }
        ensure!(count as usize == bytes.len(), "special attributes changed");
        bytes
            .split(|byte| *byte == 0)
            .filter(|name| !name.is_empty())
            .map(|name| CString::new(name).map_err(Into::into))
            .collect()
    }

    fn capture(&self, metadata: &Metadata) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut values = BTreeMap::from([
            (MTIME.into(), metadata.mtime().to_string().into_bytes()),
            (
                MTIME_NS.into(),
                metadata.mtime_nsec().to_string().into_bytes(),
            ),
        ]);
        let mut total = 0;
        for name in self.names()? {
            if !keep_xattr(name.as_bytes()) {
                continue;
            }
            let length =
                unsafe { libc::getxattr(self.0.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
            ensure!(
                length >= 0,
                "get special attribute: {}",
                io::Error::last_os_error()
            );
            total += (length as u64 + name.as_bytes().len() as u64) * 2 + 64;
            ensure!(total <= MAX_METADATA, "special metadata exceeds limit");
            let mut value = vec![0u8; length as usize];
            let count = unsafe {
                libc::getxattr(
                    self.0.as_ptr(),
                    name.as_ptr(),
                    value.as_mut_ptr().cast(),
                    value.len(),
                )
            };
            if count < 0 {
                return Err(io::Error::last_os_error()).context("read special attribute");
            }
            ensure!(count as usize == value.len(), "special attribute changed");
            values.insert(
                format!("{XATTR}{}", hex::encode(name.as_bytes())),
                hex::encode(value).into_bytes(),
            );
        }
        Ok(values)
    }

    fn apply(&self, metadata: &EntryMetadata) -> Result<()> {
        if unsafe { libc::chown(self.0.as_ptr(), metadata.uid, metadata.gid) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        for name in self.names()? {
            if keep_xattr(name.as_bytes())
                && unsafe { libc::removexattr(self.0.as_ptr(), name.as_ptr()) } != 0
            {
                return Err(io::Error::last_os_error())
                    .context("remove inherited special attribute");
            }
        }
        if unsafe { libc::chmod(self.0.as_ptr(), metadata.mode) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        for (name, value) in &metadata.xattrs {
            let name = CString::new(name.as_bytes())?;
            if unsafe {
                libc::setxattr(
                    self.0.as_ptr(),
                    name.as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                )
            } != 0
            {
                return Err(io::Error::last_os_error()).context("restore special attribute");
            }
        }
        if unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                self.0.as_ptr(),
                metadata.times().as_ptr(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }
}

/// The caller owns and supervises this blocking job and seals the output only
/// after every parallel native/filesystem capture job has joined successfully.
/// Exclusions retain directory mountpoint metadata without archiving descendants.
pub fn create(
    source: &SnapshotSource,
    output: &mut File,
    include_root: bool,
    exclusions: &[PathBuf],
    deadline: Instant,
) -> Result<()> {
    source.verify_current()?;
    ensure!(
        source.handle.metadata()?.is_dir(),
        "tree archive requires a directory"
    );
    for path in exclusions {
        validate_relative(path, false)?;
    }
    let mut builder = Builder::new(BufWriter::with_capacity(
        64 * 1024,
        Budget {
            inner: output,
            deadline,
        },
    ));
    builder.follow_symlinks(false);
    builder.sparse(true);
    let mut links = HashMap::new();
    write_tree(
        &mut builder,
        &source.handle,
        Path::new("."),
        include_root,
        exclusions,
        &mut links,
        deadline,
    )?;
    builder.into_inner()?.flush()?;
    source.verify_current()?;
    budget(deadline)?;
    Ok(())
}

fn write_tree<W: Write>(
    builder: &mut Builder<W>,
    directory: &File,
    relative: &Path,
    include_self: bool,
    exclusions: &[PathBuf],
    links: &mut HashMap<(u64, u64), PathBuf>,
    deadline: Instant,
) -> Result<()> {
    budget(deadline)?;
    if include_self {
        let metadata = directory.metadata()?;
        let extensions = metadata_extensions(directory, &metadata)?;
        builder
            .append_pax_extensions(extensions.iter().map(|(k, v)| (k.as_str(), v.as_slice())))?;
        let mut header = Header::new_gnu();
        header.set_metadata(&metadata);
        header.set_entry_type(EntryType::Directory);
        header.set_size(0);
        builder.append_data(&mut header, relative, io::empty())?;
    }
    // Restored guest mounts still refer to this directory's logical FUSE inode.
    // Retain the node even though the tree beneath the mount is not captured.
    if exclusions.iter().any(|excluded| relative == excluded) {
        return Ok(());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(fd_path(directory))? {
        budget(deadline)?;
        ensure!(
            names.len() < 1_048_576,
            "archive directory entry count exceeds limit"
        );
        names.push(entry?.file_name());
    }
    names.sort();
    for name in names {
        budget(deadline)?;
        let path = if relative == Path::new(".") {
            PathBuf::from(&name)
        } else {
            relative.join(&name)
        };
        validate_relative(&path, false)?;
        let pinned = child(directory, &name, libc::O_PATH)?;
        let metadata = pinned.metadata()?;
        let kind = metadata.file_type();
        ensure!(
            !exclusions.contains(&path) || kind.is_dir(),
            "excluded mountpoint must be a directory"
        );
        ensure!(
            !kind.is_socket(),
            "socket paths require qualified native socket restoration"
        );
        ensure!(
            kind.is_file()
                || kind.is_dir()
                || kind.is_symlink()
                || kind.is_fifo()
                || (kind.is_char_device() && metadata.rdev() == 0),
            "unsupported device in writable tree"
        );
        if !kind.is_dir() && metadata.nlink() > 1 {
            if let Some(target) = links.get(&(metadata.dev(), metadata.ino())) {
                let mut header = Header::new_gnu();
                header.set_metadata(&metadata);
                header.set_entry_type(EntryType::Link);
                header.set_size(0);
                builder.append_link(&mut header, &path, target)?;
                continue;
            }
            links.insert((metadata.dev(), metadata.ino()), path.clone());
        }
        if kind.is_dir() || kind.is_file() {
            let mut file = child(
                directory,
                &name,
                libc::O_RDONLY
                    | libc::O_NONBLOCK
                    | if kind.is_dir() { libc::O_DIRECTORY } else { 0 },
            )?;
            let actual = file.metadata()?;
            ensure!(
                actual.dev() == metadata.dev() && actual.ino() == metadata.ino(),
                "archive entry changed while opening"
            );
            if kind.is_dir() {
                write_tree(builder, &file, &path, true, exclusions, links, deadline)?;
                continue;
            }
            let extensions = metadata_extensions(&file, &actual)?;
            builder.append_pax_extensions(
                extensions.iter().map(|(k, v)| (k.as_str(), v.as_slice())),
            )?;
            append_file(builder, &path, &mut file, &actual, deadline)?;
        } else {
            let extensions = if kind.is_symlink() {
                BTreeMap::from([
                    (MTIME.into(), metadata.mtime().to_string().into_bytes()),
                    (
                        MTIME_NS.into(),
                        metadata.mtime_nsec().to_string().into_bytes(),
                    ),
                ])
            } else {
                SpecialAttributes::new(&pinned)?.capture(&metadata)?
            };
            builder.append_pax_extensions(
                extensions.iter().map(|(k, v)| (k.as_str(), v.as_slice())),
            )?;
            let mut header = Header::new_gnu();
            header.set_metadata(&metadata);
            header.set_size(0);
            if kind.is_symlink() {
                // readlink on the O_PATH descriptor pins the symlink itself.
                let empty = CString::new("")?;
                let mut bytes = vec![0u8; 4097];
                let count = unsafe {
                    libc::readlinkat(
                        pinned.as_raw_fd(),
                        empty.as_ptr(),
                        bytes.as_mut_ptr().cast(),
                        bytes.len(),
                    )
                };
                if count < 0 {
                    return Err(io::Error::last_os_error()).context("read archive symlink");
                }
                ensure!(
                    (count as usize) < bytes.len(),
                    "archive symlink exceeds limit"
                );
                bytes.truncate(count as usize);
                header.set_entry_type(EntryType::Symlink);
                builder.append_link(
                    &mut header,
                    &path,
                    PathBuf::from(OsString::from_vec(bytes)),
                )?;
            } else {
                header.set_entry_type(if kind.is_fifo() {
                    EntryType::Fifo
                } else {
                    EntryType::Char
                });
                header.set_device_major(0)?;
                header.set_device_minor(0)?;
                builder.append_data(&mut header, &path, io::empty())?;
            }
        }
    }
    Ok(())
}

fn validate_relative(path: &Path, allow_root: bool) -> Result<()> {
    ensure!(
        path.as_os_str().as_bytes().len() <= 4096 && !path.as_os_str().as_bytes().contains(&0),
        "invalid archive path length"
    );
    ensure!(
        path.components().count() <= 256,
        "archive path depth exceeds limit"
    );
    if allow_root && path == Path::new(".") {
        return Ok(());
    }
    ensure!(
        !path.as_os_str().is_empty()
            && path.components().all(|p| matches!(p, Component::Normal(_))),
        "archive path must be relative without traversal"
    );
    Ok(())
}

fn extents(file: &mut File, size: u64, deadline: Instant) -> Result<Vec<(u64, u64)>> {
    ensure!(size <= i64::MAX as u64, "archive file exceeds seek range");
    let mut extents = Vec::new();
    let mut position = 0;
    while position < size {
        budget(deadline)?;
        let data = unsafe { libc::lseek(file.as_raw_fd(), position as i64, libc::SEEK_DATA) };
        if data < 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ENXIO) => break,
                Some(libc::EINVAL | libc::EOPNOTSUPP) if position == 0 => {
                    return Ok(vec![(0, size)])
                }
                _ => return Err(error).context("find archive data extent"),
            }
        }
        ensure!(
            data as u64 >= position && (data as u64) < size,
            "invalid data extent offset"
        );
        let hole = unsafe { libc::lseek(file.as_raw_fd(), data, libc::SEEK_HOLE) };
        if hole < 0 {
            return Err(io::Error::last_os_error()).context("find archive hole");
        }
        ensure!(
            hole > data && (hole as u64) <= size,
            "invalid archive hole offset"
        );
        ensure!(
            extents.len() < MAX_EXTENTS - 1,
            "sparse extent map exceeds limit"
        );
        extents.push((data as u64, (hole - data) as u64));
        position = hole as u64;
    }
    if position < size {
        extents.push((size, 0));
    }
    Ok(extents)
}

struct ExtentReader<'a> {
    file: &'a mut File,
    extents: std::vec::IntoIter<(u64, u64)>,
    remaining: u64,
    deadline: Instant,
}

impl Read for ExtentReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        budget(self.deadline)?;
        if buffer.is_empty() {
            return Ok(0);
        }
        while self.remaining == 0 {
            let Some((offset, length)) = self.extents.next() else {
                return Ok(0);
            };
            self.file.seek(SeekFrom::Start(offset))?;
            self.remaining = length;
        }
        let limit = buffer.len().min(self.remaining as usize);
        let count = self.file.read(&mut buffer[..limit])?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "archive file shrank",
            ));
        }
        self.remaining -= count as u64;
        Ok(count)
    }
}

fn append_file<W: Write>(
    builder: &mut Builder<W>,
    path: &Path,
    file: &mut File,
    metadata: &Metadata,
    deadline: Instant,
) -> Result<()> {
    let extents = extents(file, metadata.len(), deadline)?;
    let dense = extents.as_slice() == [(0, metadata.len())] || metadata.len() == 0;
    let mut header = Header::new_gnu();
    header.set_metadata(metadata);
    let mut extensions = Vec::new();
    if !dense {
        header.set_entry_type(EntryType::GNUSparse);
        header.set_size(extents.iter().map(|(_, length)| *length).sum());
        let gnu = header.as_gnu_mut().unwrap();
        gnu.set_real_size(metadata.len());
        for (slot, (offset, length)) in gnu.sparse.iter_mut().zip(&extents) {
            slot.set_offset(*offset);
            slot.set_length(*length);
        }
        gnu.set_is_extended(extents.len() > 4);
        for (index, chunk) in extents[extents.len().min(4)..].chunks(21).enumerate() {
            budget(deadline)?;
            let mut extension = tar::GnuExtSparseHeader::new();
            for (slot, (offset, length)) in extension.sparse.iter_mut().zip(chunk) {
                slot.set_offset(*offset);
                slot.set_length(*length);
            }
            extension.set_is_extended(4 + (index + 1) * 21 < extents.len());
            extensions.extend_from_slice(extension.as_bytes());
        }
    }
    let payload = ExtentReader {
        file,
        extents: extents.into_iter(),
        remaining: 0,
        deadline,
    };
    // GNU extension blocks are multiples of 512 and are excluded from the
    // header's payload size. append_data pads the combined stream identically.
    builder.append_data(
        &mut header,
        path,
        io::Cursor::new(extensions).chain(BufReader::with_capacity(128 * 1024, payload)),
    )?;
    Ok(())
}

fn open_parent(root: &File, path: &Path) -> Result<File> {
    let mut directory = root.try_clone()?;
    if let Some(parent) = path.parent() {
        for component in parent.components() {
            let Component::Normal(name) = component else {
                anyhow::bail!("invalid archive parent");
            };
            directory = child(&directory, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        }
    }
    Ok(directory)
}

#[derive(Clone)]
struct EntryMetadata {
    uid: u32,
    gid: u32,
    mode: u32,
    seconds: i64,
    nanos: i64,
    xattrs: BTreeMap<OsString, Vec<u8>>,
}

impl EntryMetadata {
    fn times(&self) -> [libc::timespec; 2] {
        [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            libc::timespec {
                tv_sec: self.seconds,
                tv_nsec: self.nanos,
            },
        ]
    }

    fn read<R: Read>(entry: &mut tar::Entry<'_, R>) -> Result<Self> {
        let header = entry.header();
        let hardlink = header.entry_type().is_hard_link();
        let fallback_seconds = header.mtime()?;
        let mut signed_seconds = None;
        let mut metadata = Self {
            uid: header.uid()?.try_into()?,
            gid: header.gid()?.try_into()?,
            mode: header.mode()? & 0o7777,
            seconds: 0,
            nanos: 0,
            xattrs: BTreeMap::new(),
        };
        if let Some(extensions) = entry.pax_extensions()? {
            let mut bytes = 0;
            let mut keys = HashSet::new();
            for extension in extensions {
                let extension = extension?;
                bytes += extension.key_bytes().len() + extension.value_bytes().len();
                ensure!(
                    bytes <= MAX_METADATA as usize,
                    "archive metadata exceeds limit"
                );
                ensure!(
                    keys.insert(extension.key_bytes().to_vec()),
                    "duplicate archive metadata"
                );
                let key = extension.key()?;
                match key {
                    MTIME => signed_seconds = Some(extension.value()?.parse::<i64>()?),
                    MTIME_NS => metadata.nanos = extension.value()?.parse()?,
                    _ => {
                        if let Some(encoded) = key.strip_prefix(XATTR) {
                            let name = hex::decode(encoded)?;
                            ensure!(
                                !name.contains(&0) && keep_xattr(&name),
                                "unsupported archive attribute"
                            );
                            ensure!(
                                metadata
                                    .xattrs
                                    .insert(
                                        OsString::from_vec(name),
                                        hex::decode(extension.value_bytes())?
                                    )
                                    .is_none(),
                                "duplicate archive attribute"
                            );
                        }
                    }
                }
            }
        }
        metadata.seconds = match signed_seconds {
            Some(seconds) => seconds,
            // A hardlink inherits the already restored inode's metadata.
            None if hardlink => 0,
            None => fallback_seconds.try_into()?,
        };
        ensure!(
            (0..1_000_000_000).contains(&metadata.nanos),
            "invalid archive nanoseconds"
        );
        Ok(metadata)
    }

    fn apply(&self, file: &File) -> Result<()> {
        if unsafe { libc::fchown(file.as_raw_fd(), self.uid, self.gid) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        for name in file.list_xattr()? {
            if keep_xattr(name.as_bytes()) {
                file.remove_xattr(name)?;
            }
        }
        file.set_permissions(fs::Permissions::from_mode(self.mode))?;
        for (name, value) in &self.xattrs {
            file.set_xattr(name, value)?;
        }
        let times = self.times();
        if unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }
}

/// Bound metadata before tar-rs allocates its PAX/long-name/sparse maps.
/// GNU sparse extension blocks precede, and are excluded from, payload size.
fn validate_headers(input: &mut File, deadline: Instant) -> Result<()> {
    input.rewind()?;
    let length = input.metadata()?.len();
    let mut pending_size = None;
    loop {
        budget(deadline)?;
        let mut bytes = [0u8; 512];
        input.read_exact(&mut bytes)?;
        if bytes.iter().all(|byte| *byte == 0) {
            input.read_exact(&mut bytes)?;
            ensure!(
                bytes.iter().all(|byte| *byte == 0),
                "invalid archive end marker"
            );
            let mut tail = [0; 64 * 1024];
            loop {
                budget(deadline)?;
                let count = input.read(&mut tail)?;
                if count == 0 {
                    break;
                }
                ensure!(
                    tail[..count].iter().all(|byte| *byte == 0),
                    "data after archive end marker"
                );
            }
            break;
        }
        let header = Header::from_byte_slice(&bytes);
        let checksum = bytes[..148]
            .iter()
            .chain(&bytes[156..])
            .fold(8 * 32, |sum, byte| sum + u32::from(*byte));
        ensure!(
            header.cksum()? == checksum,
            "archive header checksum mismatch"
        );
        let kind = header.entry_type();
        let size = header.entry_size()?;
        if kind.is_pax_local_extensions() || kind.is_gnu_longname() || kind.is_gnu_longlink() {
            ensure!(size <= MAX_METADATA, "archive extension exceeds limit");
            let mut data = vec![0; size as usize];
            input.read_exact(&mut data)?;
            if kind.is_pax_local_extensions() {
                for extension in tar::PaxExtensions::new(&data) {
                    let extension = extension?;
                    if extension.key_bytes() == b"size" {
                        ensure!(pending_size.is_none(), "duplicate PAX size");
                        pending_size = Some(extension.value()?.parse::<u64>()?);
                    }
                }
            }
            let padding = (512 - size % 512) % 512;
            input.seek(SeekFrom::Current(padding as i64))?;
            continue;
        }
        ensure!(
            pending_size.take().is_none_or(|declared| declared == size),
            "PAX size differs from native archive header"
        );
        ensure!(
            kind.is_file() || kind.is_gnu_sparse() || size == 0,
            "non-file archive entry contains payload data"
        );
        ensure!(
            kind.is_file()
                || kind.is_gnu_sparse()
                || kind.is_dir()
                || kind.is_symlink()
                || kind.is_hard_link()
                || kind.is_fifo()
                || kind.is_character_special(),
            "unsupported archive entry type"
        );
        if kind.is_gnu_sparse() {
            let mut extended = header
                .as_gnu()
                .context("invalid GNU sparse header")?
                .is_extended();
            let mut blocks = 0;
            while extended {
                budget(deadline)?;
                blocks += 1;
                ensure!(
                    blocks <= MAX_SPARSE_BLOCKS,
                    "sparse extent map exceeds limit"
                );
                let mut extension = tar::GnuExtSparseHeader::new();
                input.read_exact(extension.as_mut_bytes())?;
                extended = extension.is_extended();
            }
        }
        let padded = size.checked_add(511).context("archive size overflow")? & !511;
        let next = input
            .stream_position()?
            .checked_add(padded)
            .context("archive offset overflow")?;
        ensure!(next <= length, "truncated archive payload");
        input.seek(SeekFrom::Start(next))?;
    }
    ensure!(pending_size.is_none(), "PAX metadata has no file entry");
    input.rewind()?;
    Ok(())
}

/// Extract into a fresh, exclusively owned directory. Root metadata belongs to
/// the archive only for rootfs uppers; volumes retain caller-owned root metadata.
pub fn extract(
    input: &mut File,
    destination: &SnapshotSource,
    restore_root: bool,
    deadline: Instant,
) -> Result<()> {
    ensure!(
        input.metadata()?.is_file(),
        "tree archive input is not a regular file"
    );
    destination.verify_current()?;
    ensure!(
        destination.handle.metadata()?.is_dir(),
        "tree restore requires a directory"
    );
    ensure!(
        fs::read_dir(fd_path(&destination.handle))?.next().is_none(),
        "tree restore destination is not empty"
    );
    validate_headers(input, deadline)?;
    let mut archive = Archive::new(BufReader::with_capacity(
        64 * 1024,
        Budget {
            inner: input,
            deadline,
        },
    ));
    archive.set_overwrite(false);
    archive.set_preserve_ownerships(false);
    let root = &destination.handle;
    let mut seen = HashSet::new();
    let mut linkable = HashMap::new();
    let mut directories = Vec::new();
    for entry in archive.entries()? {
        budget(deadline)?;
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        validate_relative(&path, true)?;
        ensure!(seen.insert(path.clone()), "duplicate archive entry");
        let kind = entry.header().entry_type();
        let metadata = EntryMetadata::read(&mut entry)?;
        if path == Path::new(".") {
            ensure!(kind.is_dir(), "archive root entry is not a directory");
            if restore_root {
                directories.push((path, metadata));
            }
            continue;
        }
        let parent = open_parent(root, &path)?;
        let leaf = path.file_name().context("archive entry has no name")?;
        let target = fd_path(&parent).join(leaf);
        if kind.is_dir() {
            fs::create_dir(&target)?;
            directories.push((path.clone(), metadata));
        } else if kind.is_file() || kind.is_gnu_sparse() {
            // tar-rs writes sparse extents with seek, rather than filling holes.
            entry.set_preserve_permissions(false);
            entry.set_preserve_mtime(false);
            entry.set_unpack_xattrs(false);
            entry.unpack(&target)?;
            let file = child(&parent, leaf, libc::O_RDONLY | libc::O_NONBLOCK)?;
            ensure!(file.metadata()?.is_file(), "restored file changed type");
            metadata.apply(&file)?;
        } else if kind.is_hard_link() {
            let source = entry
                .link_name()?
                .context("missing hardlink target")?
                .into_owned();
            validate_relative(&source, false)?;
            ensure!(
                linkable.contains_key(&source),
                "hardlink must reference an earlier non-directory entry"
            );
            let source_parent = open_parent(root, &source)?;
            let file = child(&source_parent, source.file_name().unwrap(), libc::O_PATH)?;
            let identity = file.metadata()?;
            ensure!(
                linkable[&source] == (identity.dev(), identity.ino()),
                "hardlink source changed"
            );
            let from = CString::new(source.file_name().unwrap().as_bytes())?;
            let to = CString::new(leaf.as_bytes())?;
            if unsafe {
                libc::linkat(
                    source_parent.as_raw_fd(),
                    from.as_ptr(),
                    parent.as_raw_fd(),
                    to.as_ptr(),
                    0,
                )
            } != 0
            {
                return Err(io::Error::last_os_error()).context("restore hardlink");
            }
        } else if kind.is_symlink() {
            let link = entry.link_name()?.context("missing symlink target")?;
            ensure!(
                !link.as_os_str().as_bytes().is_empty()
                    && link.as_os_str().as_bytes().len() <= 4096,
                "invalid symlink target"
            );
            std::os::unix::fs::symlink(&link, &target)?;
            let name = CString::new(leaf.as_bytes())?;
            if unsafe {
                libc::fchownat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    metadata.uid,
                    metadata.gid,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(io::Error::last_os_error().into());
            }
            if unsafe {
                libc::utimensat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    metadata.times().as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(io::Error::last_os_error().into());
            }
        } else if kind.is_fifo() || kind.is_character_special() {
            ensure!(
                !kind.is_character_special()
                    || (entry.header().device_major()? == Some(0)
                        && entry.header().device_minor()? == Some(0)),
                "only overlay whiteout devices may be restored"
            );
            let name = CString::new(leaf.as_bytes())?;
            let mode = if kind.is_fifo() {
                libc::S_IFIFO
            } else {
                libc::S_IFCHR
            } | 0o600;
            if unsafe { libc::mknodat(parent.as_raw_fd(), name.as_ptr(), mode, 0) } != 0 {
                return Err(io::Error::last_os_error()).context("restore FIFO or whiteout");
            }
            let file = child(&parent, leaf, libc::O_PATH)?;
            SpecialAttributes::new(&file)?.apply(&metadata)?;
        } else {
            anyhow::bail!("unsupported archive entry type");
        }
        if !kind.is_dir() {
            let file = child(&parent, leaf, libc::O_PATH)?;
            let metadata = file.metadata()?;
            linkable.insert(path, (metadata.dev(), metadata.ino()));
        }
    }
    ensure!(
        !restore_root || seen.contains(Path::new(".")),
        "rootfs archive omits root directory metadata"
    );
    for (path, metadata) in directories.into_iter().rev() {
        budget(deadline)?;
        if path == Path::new(".") {
            metadata.apply(root)?;
        } else {
            let parent = open_parent(root, &path)?;
            let directory = child(
                &parent,
                path.file_name().unwrap(),
                libc::O_RDONLY | libc::O_DIRECTORY,
            )?;
            metadata.apply(&directory)?;
        }
    }
    destination.verify_current()?;
    budget(deadline)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    fn source(path: &Path) -> SnapshotSource {
        SnapshotSource::open(path, false).unwrap()
    }

    #[test]
    fn checkpoint_archive_roundtrip_preserves_metadata_links_sparse_and_exclusions() {
        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("source");
        let restored = directory.path().join("restored");
        fs::create_dir(&original).unwrap();
        fs::create_dir(&restored).unwrap();
        fs::set_permissions(&original, fs::Permissions::from_mode(0o751)).unwrap();
        fs::create_dir(original.join("subdir")).unwrap();
        fs::create_dir(original.join("live-csi")).unwrap();
        fs::write(original.join("live-csi/secret"), b"must not be captured").unwrap();
        fs::set_permissions(original.join("live-csi"), fs::Permissions::from_mode(0o710)).unwrap();
        xattr::set(
            original.join("live-csi"),
            "user.mountpoint",
            b"mount directory",
        )
        .unwrap();
        let name = original.join("subdir/data");
        fs::write(&name, b"application data").unwrap();
        fs::hard_link(&name, original.join("linked")).unwrap();
        std::os::unix::fs::symlink("/guest/absolute/target", original.join("symlink")).unwrap();
        fs::hard_link(original.join("symlink"), original.join("symlink-copy")).unwrap();
        xattr::set(&name, "user.snapshot", b"value\0with\nbytes").unwrap();
        let binary_name = OsString::from_vec(b"user.binary=\n\xff".to_vec());
        xattr::set(&name, &binary_name, b"binary name").unwrap();
        xattr::set(&original, "user.root", b"root value").unwrap();
        let sparse_path = original.join("sparse");
        let mut sparse = File::create(&sparse_path).unwrap();
        sparse.set_len(64 * 1024 * 1024).unwrap();
        sparse.seek(SeekFrom::Start(32 * 1024 * 1024)).unwrap();
        sparse.write_all(b"extent").unwrap();
        let data_file = File::open(&name).unwrap();
        let times = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            libc::timespec {
                tv_sec: -1,
                tv_nsec: 5678,
            },
        ];
        assert_eq!(
            unsafe { libc::futimens(data_file.as_raw_fd(), times.as_ptr()) },
            0
        );
        let mountpoint = File::open(original.join("live-csi")).unwrap();
        assert_eq!(
            unsafe { libc::futimens(mountpoint.as_raw_fd(), times.as_ptr()) },
            0
        );
        let mut archive = tempfile::tempfile().unwrap();
        create(
            &source(&original),
            &mut archive,
            true,
            &["live-csi".into()],
            deadline(),
        )
        .unwrap();
        // Both tmpfs and ext4 expose SEEK_HOLE in the qualification profile.
        assert!(archive.metadata().unwrap().len() < 1024 * 1024);
        extract(&mut archive, &source(&restored), true, deadline()).unwrap();
        assert_eq!(
            fs::read(restored.join("subdir/data")).unwrap(),
            b"application data"
        );
        assert_eq!(
            fs::metadata(restored.join("linked")).unwrap().ino(),
            fs::metadata(restored.join("subdir/data")).unwrap().ino()
        );
        assert_eq!(
            fs::read_link(restored.join("symlink")).unwrap(),
            Path::new("/guest/absolute/target")
        );
        assert_eq!(
            fs::symlink_metadata(restored.join("symlink"))
                .unwrap()
                .ino(),
            fs::symlink_metadata(restored.join("symlink-copy"))
                .unwrap()
                .ino()
        );
        assert_eq!(
            xattr::get(restored.join("linked"), "user.snapshot").unwrap(),
            Some(b"value\0with\nbytes".to_vec())
        );
        assert_eq!(
            xattr::get(restored.join("linked"), &binary_name).unwrap(),
            Some(b"binary name".to_vec())
        );
        assert_eq!(
            xattr::get(&restored, "user.root").unwrap(),
            Some(b"root value".to_vec())
        );
        assert_eq!(fs::metadata(&restored).unwrap().mode() & 0o7777, 0o751);
        let metadata = fs::metadata(restored.join("linked")).unwrap();
        assert_eq!((metadata.mtime(), metadata.mtime_nsec()), (-1, 5678));
        let mountpoint = restored.join("live-csi");
        assert!(mountpoint.is_dir());
        assert_eq!(fs::read_dir(&mountpoint).unwrap().count(), 0);
        let metadata = fs::metadata(&mountpoint).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o710);
        assert_eq!((metadata.mtime(), metadata.mtime_nsec()), (-1, 5678));
        assert_eq!(
            xattr::get(&mountpoint, "user.mountpoint").unwrap(),
            Some(b"mount directory".to_vec())
        );
        let metadata = fs::metadata(restored.join("sparse")).unwrap();
        assert_eq!(metadata.len(), 64 * 1024 * 1024);
        assert!(metadata.blocks() * 512 < 1024 * 1024);
        let mut restored_sparse = File::open(restored.join("sparse")).unwrap();
        restored_sparse
            .seek(SeekFrom::Start(32 * 1024 * 1024))
            .unwrap();
        let mut extent = [0; 6];
        restored_sparse.read_exact(&mut extent).unwrap();
        assert_eq!(&extent, b"extent");
    }

    #[test]
    fn checkpoint_archive_fragmented_sparse_extensions_preserve_following_file() {
        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("source");
        let restored = directory.path().join("restored");
        fs::create_dir(&original).unwrap();
        fs::create_dir(&restored).unwrap();
        let mut fragmented = File::create(original.join("fragmented")).unwrap();
        fragmented.set_len(128 * 1024 * 1024).unwrap();
        for index in 0..32u64 {
            fragmented
                .seek(SeekFrom::Start(index * 2 * 1024 * 1024))
                .unwrap();
            fragmented.write_all(&[index as u8 + 1; 4096]).unwrap();
        }
        fs::write(original.join("z-following"), b"following payload").unwrap();
        let mut archive = tempfile::tempfile().unwrap();
        create(&source(&original), &mut archive, true, &[], deadline()).unwrap();
        assert!(archive.metadata().unwrap().len() < 1024 * 1024);
        extract(&mut archive, &source(&restored), true, deadline()).unwrap();
        assert_eq!(
            fs::read(restored.join("z-following")).unwrap(),
            b"following payload"
        );
        let mut file = File::open(restored.join("fragmented")).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 128 * 1024 * 1024);
        for index in 0..32u64 {
            file.seek(SeekFrom::Start(index * 2 * 1024 * 1024)).unwrap();
            let mut block = [0; 4096];
            file.read_exact(&mut block).unwrap();
            assert_eq!(block, [index as u8 + 1; 4096]);
        }
        let mut file = File::open(original.join("fragmented")).unwrap();
        assert!(extents(&mut file, 128 * 1024 * 1024, Instant::now()).is_err());
    }

    #[test]
    fn checkpoint_archive_volume_preserves_destination_root_and_rejects_nonempty_tree() {
        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("source");
        let restored = directory.path().join("restored");
        fs::create_dir(&original).unwrap();
        fs::create_dir(&restored).unwrap();
        fs::write(original.join("data"), b"volume").unwrap();
        fs::set_permissions(&restored, fs::Permissions::from_mode(0o710)).unwrap();
        xattr::set(&restored, "user.host", b"owned by caller").unwrap();
        let before = fs::metadata(&restored).unwrap();
        let mut archive = tempfile::tempfile().unwrap();
        create(&source(&original), &mut archive, true, &[], deadline()).unwrap();
        extract(&mut archive, &source(&restored), false, deadline()).unwrap();
        let after = fs::metadata(&restored).unwrap();
        assert_eq!(
            (after.uid(), after.gid(), after.mode()),
            (before.uid(), before.gid(), before.mode())
        );
        assert_eq!(
            xattr::get(&restored, "user.host").unwrap(),
            Some(b"owned by caller".to_vec())
        );
        assert!(extract(&mut archive, &source(&restored), false, deadline()).is_err());
        let mut output = tempfile::tempfile().unwrap();
        assert!(create(&source(&original), &mut output, true, &[], Instant::now()).is_err());
        assert_eq!(output.metadata().unwrap().len(), 0);
        std::os::unix::fs::symlink("data", original.join("link")).unwrap();
        for name in ["data", "link"] {
            let mut output = tempfile::tempfile().unwrap();
            assert!(create(
                &source(&original),
                &mut output,
                true,
                &[name.into()],
                deadline()
            )
            .unwrap_err()
            .to_string()
            .contains("excluded mountpoint must be a directory"));
        }
        let _socket = std::os::unix::net::UnixListener::bind(original.join("socket")).unwrap();
        let mut output = tempfile::tempfile().unwrap();
        assert!(
            create(&source(&original), &mut output, true, &[], deadline())
                .unwrap_err()
                .to_string()
                .contains("socket")
        );
    }

    fn append_raw<W: Write>(
        builder: &mut Builder<W>,
        path: &[u8],
        kind: EntryType,
        link: Option<&str>,
    ) {
        let mut header = Header::new_gnu();
        header.set_mode(0o600);
        header.set_uid(unsafe { libc::geteuid() }.into());
        header.set_gid(unsafe { libc::getegid() }.into());
        header.set_mtime(0);
        header.set_size(0);
        header.set_entry_type(kind);
        header.as_mut_bytes()[..path.len()].copy_from_slice(path);
        if let Some(link) = link {
            header.set_link_name(link).unwrap();
        }
        header.set_cksum();
        builder.append(&header, io::empty()).unwrap();
    }

    #[test]
    fn checkpoint_archive_rejects_traversal_symlink_parents_hardlink_escape_and_duplicates() {
        for attack in 0..6 {
            let directory = tempfile::tempdir().unwrap();
            let restored = directory.path().join("restored");
            fs::create_dir(&restored).unwrap();
            let sentinel = directory.path().join("sentinel");
            fs::write(&sentinel, b"unchanged").unwrap();
            let mut archive = tempfile::tempfile().unwrap();
            {
                let mut builder = Builder::new(&mut archive);
                match attack {
                    0 => append_raw(&mut builder, b"../sentinel", EntryType::Regular, None),
                    1 => append_raw(&mut builder, b"/absolute", EntryType::Regular, None),
                    2 => {
                        append_raw(&mut builder, b"link", EntryType::Symlink, Some(".."));
                        append_raw(&mut builder, b"link/sentinel", EntryType::Regular, None);
                    }
                    3 => append_raw(&mut builder, b"link", EntryType::Link, Some("../sentinel")),
                    4 => {
                        append_raw(&mut builder, b"file", EntryType::Regular, None);
                        append_raw(&mut builder, b"file", EntryType::Regular, None);
                    }
                    _ => {
                        let mut header = Header::new_gnu();
                        header.set_path("oversized").unwrap();
                        header.set_entry_type(EntryType::XHeader);
                        header.set_size(MAX_METADATA + 1);
                        header.set_cksum();
                        builder.get_mut().write_all(header.as_bytes()).unwrap();
                    }
                }
                builder.finish().unwrap();
            }
            assert!(
                extract(&mut archive, &source(&restored), false, deadline()).is_err(),
                "attack {attack} accepted"
            );
            assert_eq!(fs::read(&sentinel).unwrap(), b"unchanged");
        }
    }

    #[test]
    #[ignore = "requires root and MKNOD capability"]
    fn checkpoint_archive_preserves_whiteout_fifo_and_acl() {
        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("source");
        let restored = directory.path().join("restored");
        fs::create_dir(&original).unwrap();
        fs::create_dir(&restored).unwrap();
        for (name, mode) in [("deleted", libc::S_IFCHR), ("fifo", libc::S_IFIFO)] {
            let path = CString::new(original.join(name).as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mknod(path.as_ptr(), mode | 0o640, 0) }, 0);
        }
        fs::hard_link(original.join("fifo"), original.join("fifo-copy")).unwrap();
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, permission, id) in [
            (1u16, 7u16, u32::MAX),
            (2, 4, 12345),
            (4, 5, u32::MAX),
            (16, 5, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&permission.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        xattr::set(&original, "system.posix_acl_access", &acl).unwrap();
        xattr::set(&original, "system.posix_acl_default", &acl).unwrap();
        xattr::set(original.join("fifo"), "system.posix_acl_access", &acl).unwrap();
        let mut archive = tempfile::tempfile().unwrap();
        create(&source(&original), &mut archive, true, &[], deadline()).unwrap();
        extract(&mut archive, &source(&restored), true, deadline()).unwrap();
        let whiteout = fs::symlink_metadata(restored.join("deleted")).unwrap();
        assert!(whiteout.file_type().is_char_device());
        assert_eq!(whiteout.rdev(), 0);
        assert!(fs::symlink_metadata(restored.join("fifo"))
            .unwrap()
            .file_type()
            .is_fifo());
        assert_eq!(
            fs::symlink_metadata(restored.join("fifo")).unwrap().ino(),
            fs::symlink_metadata(restored.join("fifo-copy"))
                .unwrap()
                .ino()
        );
        for name in ["system.posix_acl_access", "system.posix_acl_default"] {
            assert_eq!(xattr::get(&restored, name).unwrap(), Some(acl.clone()));
        }
        assert_eq!(
            xattr::get(restored.join("fifo"), "system.posix_acl_access").unwrap(),
            Some(acl)
        );
    }
}
