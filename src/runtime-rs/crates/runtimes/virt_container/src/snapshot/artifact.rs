// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

//! Opaque bounded file inventory for Worker transport. SHA-256 is admitted at
//! persistence/transfer boundaries; this seal records layout and logical sizes.

use super::storage_descriptor::{open_child, seal_document, verify_root};
use anyhow::{ensure, Result};
use common::snapshot::operation::Fidelity;
use resource::snapshot::SnapshotSource;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::File, io::Read, os::fd::AsRawFd, time::Instant};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactFile {
    path: String,
    logical_bytes: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    version: u32,
    fidelity: Fidelity,
    files: Vec<ArtifactFile>,
    data_files: Vec<String>,
}

pub(super) fn directory_files(directory: &File, native: bool) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("non-UTF8 artifact name"))?;
        // open_child rejects directories, links and uncontrolled files.
        if native {
            hypervisor::snapshot::open_native_file(directory, &name)?;
        } else {
            open_child(directory, &name, false)?;
        }
        names.push(name);
        ensure!(names.len() <= 512, "artifact file inventory exceeds limit");
    }
    names.sort();
    Ok(names)
}

pub(super) fn seal(root: &SnapshotSource, fidelity: Fidelity, deadline: Instant) -> Result<()> {
    verify_root(root)?;
    let mut files = BTreeMap::new();
    let mut insert = |path: String, file: File| -> Result<()> {
        ensure!(
            files.insert(path, file.metadata()?.len()).is_none(),
            "duplicate artifact file"
        );
        ensure!(files.len() <= 512, "artifact inventory exceeds limit");
        Ok(())
    };
    for name in if fidelity == Fidelity::Volumes {
        vec!["volumes.json"]
    } else if fidelity == Fidelity::Memory {
        vec!["memory.json", "storage.json", "volumes.json"]
    } else {
        vec!["storage.json", "volumes.json"]
    } {
        insert(name.into(), open_child(&root.handle, name, false)?)?;
    }
    for name in ["rootfs", "fs", "native"] {
        if (name == "rootfs" && fidelity == Fidelity::Volumes)
            || (name == "native" && fidelity != Fidelity::Memory)
        {
            continue;
        }
        let directory = match open_child(&root.handle, name, true) {
            Ok(directory) => directory,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue
            }
            Err(error) => return Err(error),
        };
        for file in directory_files(&directory, name == "native")? {
            insert(
                format!("{name}/{file}"),
                if name == "native" {
                    hypervisor::snapshot::open_native_file(&directory, &file)?
                } else {
                    open_child(&directory, &file, false)?
                },
            )?;
        }
    }
    let data_files = files
        .keys()
        .filter(|path| path.as_str() == "volumes.json" || path.starts_with("fs/"))
        .cloned()
        .collect();
    let artifact = Artifact {
        version: 1,
        fidelity,
        files: files
            .into_iter()
            .map(|(path, logical_bytes)| ArtifactFile {
                path,
                logical_bytes,
            })
            .collect(),
        data_files,
    };
    seal_document(
        root,
        "artifact.json",
        &serde_json::to_vec(&artifact)?,
        deadline,
    )
}

pub(super) fn verify(root: &SnapshotSource, fidelity: Fidelity) -> Result<()> {
    verify_root(root)?;
    let file = open_child(&root.handle, "artifact.json", false)?;
    ensure!(
        file.metadata()?.len() <= 256 * 1024,
        "artifact descriptor exceeds limit"
    );
    let mut bytes = Vec::new();
    file.take(256 * 1024 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 256 * 1024,
        "artifact descriptor grew beyond limit"
    );
    let artifact: Artifact = serde_json::from_slice(&bytes)?;
    ensure!(
        artifact.version == 1
            && artifact.fidelity == fidelity
            && !artifact.files.is_empty()
            && artifact.files.len() <= 512,
        "invalid artifact descriptor"
    );
    let mut files = BTreeMap::new();
    for entry in artifact.files {
        let parts: Vec<_> = entry.path.split('/').collect();
        let file = match parts.as_slice() {
            [name] if matches!(*name, "memory.json" | "storage.json" | "volumes.json") => {
                open_child(&root.handle, name, false)?
            }
            [directory, name] if matches!(*directory, "native" | "rootfs" | "fs") => {
                let parent = open_child(&root.handle, directory, true)?;
                if *directory == "native" {
                    hypervisor::snapshot::open_native_file(&parent, name)?
                } else {
                    open_child(&parent, name, false)?
                }
            }
            _ => anyhow::bail!("invalid artifact relative path"),
        };
        ensure!(
            file.metadata()?.len() == entry.logical_bytes
                && files.insert(entry.path, entry.logical_bytes).is_none(),
            "artifact file inventory changed"
        );
    }
    let data: Vec<_> = files
        .keys()
        .filter(|path| path.as_str() == "volumes.json" || path.starts_with("fs/"))
        .cloned()
        .collect();
    ensure!(
        data == artifact.data_files,
        "artifact data inventory changed"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

    #[test]
    fn artifact_inventory_seals_dynamic_native_and_independent_data_files() {
        let temporary = tempfile::tempdir().unwrap();
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700)).unwrap();
        for directory in ["native", "rootfs", "fs"] {
            fs::create_dir(temporary.path().join(directory)).unwrap();
        }
        for name in [
            "memory.json",
            "storage.json",
            "volumes.json",
            "rootfs/task-a.tar",
            "rootfs/task-b.tar",
            "fs/shared.tar",
            "native/config.json",
            "native/state.json",
            "native/memory-ranges",
        ] {
            fs::write(temporary.path().join(name), name.as_bytes()).unwrap();
        }
        let root = SnapshotSource::open(temporary.path(), false).unwrap();
        seal(
            &root,
            Fidelity::Memory,
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        verify(&root, Fidelity::Memory).unwrap();
        let descriptor: Artifact =
            serde_json::from_slice(&fs::read(temporary.path().join("artifact.json")).unwrap())
                .unwrap();
        assert_eq!(descriptor.files.len(), 9);
        assert_eq!(descriptor.data_files, ["fs/shared.tar", "volumes.json"]);
        assert!(descriptor
            .files
            .iter()
            .any(|file| file.path == "native/config.json"));
        assert!(!descriptor
            .files
            .iter()
            .any(|file| file.path == "artifact.json"));
        fs::write(temporary.path().join("fs/shared.tar"), "changed size").unwrap();
        assert!(verify(&root, Fidelity::Memory).is_err());
    }

    #[test]
    fn artifact_inventory_rejects_native_symlinks() {
        let temporary = tempfile::tempdir().unwrap();
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["memory.json", "storage.json", "volumes.json"] {
            fs::write(temporary.path().join(name), "{}").unwrap();
        }
        fs::create_dir(temporary.path().join("native")).unwrap();
        std::os::unix::fs::symlink(
            temporary.path().join("memory.json"),
            temporary.path().join("native/state.json"),
        )
        .unwrap();
        let root = SnapshotSource::open(temporary.path(), false).unwrap();
        assert!(seal(
            &root,
            Fidelity::Memory,
            Instant::now() + Duration::from_secs(10)
        )
        .is_err());
        assert!(!temporary.path().join("artifact.json").exists());
    }
}
