// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

//! Snapshot identities refer to resources already registered by the runtime.

pub mod archive;

use std::{
    collections::{HashMap, HashSet},
    fs::{File, OpenOptions},
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use anyhow::{ensure, Context, Result};
use kata_sys_util::validate::verify_id;
use serde::Deserialize;

pub const RESOURCES_ANNOTATION: &str = "io.katacontainers.sandbox.snapshot.resources";
pub const ROOTFS_DIGEST_ANNOTATION: &str = "io.katacontainers.sandbox.snapshot.rootfs-digest";

/// The trusted caller binds a re-materialized lower to verified image content.
/// This does not verify an arbitrary directory's contents on the caller's behalf.
pub fn immutable_rootfs_digest(
    annotations: Option<&HashMap<String, String>>,
) -> Result<Option<&str>> {
    let Some(value) = annotations.and_then(|values| values.get(ROOTFS_DIGEST_ANNOTATION)) else {
        return Ok(None);
    };
    ensure!(
        value.starts_with("sha256:")
            && value.len() == 71
            && value.as_bytes()[7..]
                .iter()
                .all(|byte| byte.is_ascii_hexdigit()),
        "invalid immutable rootfs digest"
    );
    Ok(Some(value))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourcePolicy {
    Immutable,
    Private,
    ExternalLive,
    Regenerated,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceDeclaration {
    pub id: String,
    pub destination: String,
    pub policy: ResourcePolicy,
    pub content_digest: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskResourceDeclarations {
    pub activation_id: String,
    pub resources: Vec<ResourceDeclaration>,
}

impl TaskResourceDeclarations {
    /// Stable names let restored FUSE handles address the same logical mount.
    pub fn volume_target(&self, destination: &Path) -> Result<String> {
        let resource = self
            .resources
            .iter()
            .find(|resource| Path::new(&resource.destination) == destination)
            .context("host volume lacks a declared snapshot resource")?;
        let directory = match resource.policy {
            ResourcePolicy::ExternalLive | ResourcePolicy::Regenerated => "snapshot-live",
            ResourcePolicy::Private | ResourcePolicy::Immutable => "snapshot-private",
        };
        Ok(format!("{directory}/{}", resource.id))
    }

    pub fn parse(annotations: Option<&HashMap<String, String>>) -> Result<Option<Self>> {
        let Some(value) = annotations.and_then(|values| values.get(RESOURCES_ANNOTATION)) else {
            return Ok(None);
        };
        ensure!(
            value.len() <= 64 * 1024,
            "snapshot resource annotation exceeds size limit"
        );
        let declaration: Self =
            serde_json::from_str(value).context("snapshot resource annotation")?;
        ensure!(
            declaration.activation_id.len() <= 128,
            "activation identity exceeds size limit"
        );
        verify_id(&declaration.activation_id).context("invalid resource activation identity")?;
        ensure!(
            !declaration.resources.is_empty() && declaration.resources.len() <= 256,
            "invalid snapshot resource count"
        );
        let mut ids: HashMap<&str, &ResourceDeclaration> = HashMap::new();
        let mut destinations = HashSet::new();
        for resource in &declaration.resources {
            ensure!(
                resource.id.len() <= 128,
                "resource identity exceeds size limit"
            );
            verify_id(&resource.id).context("invalid snapshot resource identity")?;
            if let Some(digest) = &resource.content_digest {
                ensure!(
                    resource.policy == ResourcePolicy::Immutable
                        && digest.starts_with("sha256:")
                        && digest.len() == 71
                        && digest.as_bytes()[7..]
                            .iter()
                            .all(|byte| byte.is_ascii_hexdigit()),
                    "content digest requires an immutable resource and valid SHA-256"
                );
            }
            let path = Path::new(&resource.destination);
            ensure!(
                resource.destination.len() <= 4096
                    && !resource.destination.contains('\0')
                    && path.is_absolute()
                    && path
                        .components()
                        .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
                    && path.components().collect::<PathBuf>().as_os_str() == path.as_os_str(),
                "resource destination must be a normalized absolute guest path"
            );
            if let Some(previous) = ids.insert(&resource.id, resource) {
                ensure!(
                    previous.destination != "/"
                        && resource.destination != "/"
                        && previous.policy == resource.policy
                        && previous.content_digest == resource.content_digest,
                    "repeated volume resource has an incompatible declaration"
                );
            }
            ensure!(
                destinations.insert(&resource.destination),
                "duplicate task resource destination"
            );
        }
        ensure!(
            destinations.contains(&"/".to_string()),
            "snapshot resource declaration omits rootfs"
        );
        Ok(Some(declaration))
    }
}

/// The source comes from a registered Rootfs/Volume, never from the input plan.
/// Retaining the descriptor pins its identity throughout validation and capture.
#[derive(Clone, Debug)]
pub struct SnapshotSource {
    pub path: PathBuf,
    pub handle: Arc<File>,
    pub readonly: bool,
    registered_path: Option<PathBuf>,
}

impl SnapshotSource {
    pub fn open(path: &Path, readonly: bool) -> Result<Self> {
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .context("open registered snapshot source")?;
        let metadata = handle.metadata()?;
        ensure!(
            metadata.is_file() || metadata.is_dir(),
            "snapshot source is not a regular file or directory"
        );
        let canonical = path
            .canonicalize()
            .context("resolve registered snapshot source")?;
        let current = std::fs::metadata(&canonical)?;
        ensure!(
            metadata.dev() == current.dev() && metadata.ino() == current.ino(),
            "snapshot source changed while opening"
        );
        Ok(Self {
            registered_path: (path != canonical.as_path()).then(|| path.to_path_buf()),
            path: canonical,
            handle: Arc::new(handle),
            readonly,
        })
    }

    pub fn registered_path(&self) -> &Path {
        self.registered_path.as_deref().unwrap_or(&self.path)
    }

    pub fn same_object(&self, other: &Self) -> Result<bool> {
        let left = self.handle.metadata()?;
        let right = other.handle.metadata()?;
        Ok(left.dev() == right.dev() && left.ino() == right.ino())
    }

    pub fn verify_current(&self) -> Result<()> {
        let pinned = self.handle.metadata()?;
        let current = std::fs::symlink_metadata(&self.path)?;
        ensure!(
            pinned.dev() == current.dev() && pinned.ino() == current.ino(),
            "registered snapshot source was replaced"
        );
        Ok(())
    }

    pub fn verify_registration(&self) -> Result<()> {
        self.verify_current()?;
        if let Some(path) = &self.registered_path {
            let pinned = self.handle.metadata()?;
            let current = std::fs::symlink_metadata(path)?;
            ensure!(
                pinned.dev() == current.dev()
                    && pinned.ino() == current.ino()
                    && path.canonicalize()? == self.path,
                "registered snapshot source path was rebound"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct SnapshotMount {
    pub destination: PathBuf,
    pub source: SnapshotSource,
}

#[derive(Clone, Debug)]
pub struct SnapshotResourceBinding {
    pub id: String,
    pub mount: SnapshotMount,
}

/// A location within a filesystem, independent of bind mount aliases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotLocation {
    pub device: String,
    pub path: PathBuf,
}

impl SnapshotLocation {
    pub fn overlaps(&self, other: &Self) -> bool {
        self.device == other.device
            && (self.path.starts_with(&other.path) || other.path.starts_with(&self.path))
    }
}

pub struct SnapshotMountTable(Vec<procfs::process::MountInfo>);

impl SnapshotMountTable {
    pub fn read() -> Result<Self> {
        let mut mounts = procfs::process::Process::myself()?.mountinfo()?;
        for mount in &mut mounts {
            mount.root = kata_sys_util::mount::unescape_mount_field(&mount.root);
            mount.mount_point = kata_sys_util::mount::unescape_mount_field(
                mount.mount_point.to_str().context("non-UTF8 mount point")?,
            )
            .into();
        }
        Ok(Self(mounts))
    }

    pub fn location(&self, source: &SnapshotSource) -> Result<SnapshotLocation> {
        let fdinfo =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", source.handle.as_raw_fd()))?;
        let mount_id: i32 = fdinfo
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:"))
            .context("snapshot source has no mount identity")?
            .trim()
            .parse()?;
        let mount = self
            .0
            .iter()
            .find(|mount| mount.mnt_id == mount_id)
            .context("snapshot source mount left the runtime namespace")?;
        let relative = source
            .path
            .strip_prefix(&mount.mount_point)
            .context("snapshot source changed mount identity")?;
        let metadata = source.handle.metadata()?;
        ensure!(
            mount.majmin
                == format!(
                    "{}:{}",
                    libc::major(metadata.dev()),
                    libc::minor(metadata.dev())
                ),
            "snapshot source filesystem changed"
        );
        Ok(SnapshotLocation {
            device: mount.majmin.clone(),
            path: Path::new(&mount.root).join(relative),
        })
    }

    pub fn reject_nested_mounts(&self, source: &SnapshotSource) -> Result<()> {
        ensure!(
            self.0.iter().all(|mount| mount.mount_point == source.path
                || !mount.mount_point.starts_with(&source.path)),
            "snapshot source contains a nested host mount"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_immutable_lower_receipt_is_explicit_and_validated() {
        assert!(immutable_rootfs_digest(None).unwrap().is_none());
        for value in [
            "sha256:abc".to_string(),
            "md5:123".into(),
            format!("sha256:{}", "g".repeat(64)),
        ] {
            assert!(immutable_rootfs_digest(Some(&HashMap::from([(
                ROOTFS_DIGEST_ANNOTATION.into(),
                value
            )])))
            .is_err());
        }
        let value = format!("sha256:{}", "a".repeat(64));
        let annotations = HashMap::from([(ROOTFS_DIGEST_ANNOTATION.into(), value.clone())]);
        assert_eq!(
            immutable_rootfs_digest(Some(&annotations)).unwrap(),
            Some(value.as_str())
        );
    }

    fn parse(value: &str) -> Result<Option<TaskResourceDeclarations>> {
        let values = [(RESOURCES_ANNOTATION.into(), value.into())]
            .iter()
            .cloned()
            .collect();
        TaskResourceDeclarations::parse(Some(&values))
    }

    #[test]
    fn snapshot_resources_reject_host_paths_and_ambiguous_declarations() {
        let valid = r#"{"activation_id":"activation-1","resources":[{"id":"root","destination":"/","policy":"private"},{"id":"state","destination":"/state","policy":"private"}]}"#;
        let declaration = parse(valid).unwrap().unwrap();
        assert_eq!(declaration.resources.len(), 2);
        for value in [
            valid.replace("/state", "/../state"),
            valid.replace("/state", "state"),
            valid.replace("/state", "/state/"),
            valid.replace("/state", "/"),
            valid.replace("\"state\"", "\"root\""),
            valid.replace("\"destination\":\"/state\"", "\"host_path\":\"/secret\""),
            valid.replace("activation-1", "../other"),
        ] {
            assert!(parse(&value).is_err(), "accepted {}", value);
        }
        let mut repeated: serde_json::Value = serde_json::from_str(valid).unwrap();
        let mut alias = repeated["resources"][1].clone();
        alias["destination"] = "/state-copy".into();
        repeated["resources"].as_array_mut().unwrap().push(alias);
        for (first_policy, first_digest, second_policy, second_digest, allowed) in [
            ("private", None, "private", None, true),
            ("private", None, "regenerated", None, false),
            ("immutable", None, "immutable", None, true),
            ("immutable", Some('a'), "immutable", Some('a'), true),
            ("immutable", Some('a'), "immutable", Some('b'), false),
            ("immutable", None, "immutable", Some('a'), false),
        ] {
            let mut value = repeated.clone();
            for (index, policy, digest) in [
                (1, first_policy, first_digest),
                (2, second_policy, second_digest),
            ] {
                value["resources"][index]["policy"] = policy.into();
                if let Some(digit) = digest {
                    value["resources"][index]["content_digest"] =
                        format!("sha256:{}", digit.to_string().repeat(64)).into();
                }
            }
            let declaration = parse(&value.to_string());
            assert_eq!(declaration.is_ok(), allowed, "declaration {}", value);
            if let Ok(Some(declaration)) = declaration {
                assert_eq!(
                    declaration.volume_target(Path::new("/state")).unwrap(),
                    declaration.volume_target(Path::new("/state-copy")).unwrap()
                );
            }
        }
        assert!(TaskResourceDeclarations::parse(None).unwrap().is_none());
    }

    #[test]
    fn snapshot_volume_targets_preserve_live_identity_scopes_and_reject_unbound_mounts() {
        for (policy, directory) in [
            ("private", "snapshot-private"),
            ("immutable", "snapshot-private"),
            ("external_live", "snapshot-live"),
            ("regenerated", "snapshot-live"),
        ] {
            let value = format!(
                r#"{{"activation_id":"first","resources":[{{"id":"root","destination":"/","policy":"private"}},{{"id":"shared-data","destination":"/data","policy":"{policy}"}}]}}"#
            );
            let first = parse(&value).unwrap().unwrap();
            let second = parse(&value.replace("first", "second")).unwrap().unwrap();
            let target = format!("{directory}/shared-data");
            assert_eq!(first.volume_target(Path::new("/data")).unwrap(), target);
            assert_eq!(second.volume_target(Path::new("/data")).unwrap(), target);
            assert!(first.volume_target(Path::new("/other")).is_err());
            assert!(parse(&value.replace(policy, "unknown-policy")).is_err());
        }
        assert!(parse(
            r#"{"activation_id":"first","resources":[{"id":"root","destination":"/"}]}"#
        )
        .is_err());
    }

    #[test]
    fn snapshot_source_pins_identity_and_rejects_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state");
        std::fs::create_dir(&path).unwrap();
        let source = SnapshotSource::open(&path, false).unwrap();
        let alias = SnapshotSource::open(&path, false).unwrap();
        assert!(source.same_object(&alias).unwrap());
        std::fs::rename(&path, directory.path().join("old")).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(source.verify_current().is_err());
        assert!(!source
            .same_object(&SnapshotSource::open(&path, false).unwrap())
            .unwrap());
        std::os::unix::fs::symlink(directory.path().join("old"), directory.path().join("link"))
            .unwrap();
        assert!(SnapshotSource::open(&directory.path().join("link"), false).is_err());
    }

    #[test]
    #[ignore = "requires root and mount namespace capabilities"]
    fn snapshot_bind_mount_aliases_and_nested_mounts_are_detected() {
        use nix::mount::{mount, umount, MsFlags};
        if !crate::test_utils::in_private_mount_namespace(
            "snapshot::tests::snapshot_bind_mount_aliases_and_nested_mounts_are_detected",
        ) {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        let alias = directory.path().join("alias");
        let subtree_alias = directory.path().join("subtree-alias");
        let outside = directory.path().join("outside");
        for path in [
            &source,
            &alias,
            &subtree_alias,
            &outside,
            &source.join("subdir"),
        ] {
            std::fs::create_dir(path).unwrap();
        }
        mount(
            Some(&source),
            &alias,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .unwrap();
        mount(
            Some(&source.join("subdir")),
            &subtree_alias,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .unwrap();
        let mounts = SnapshotMountTable::read().unwrap();
        let location = |path: &Path| {
            mounts
                .location(&SnapshotSource::open(path, false).unwrap())
                .unwrap()
        };
        assert_eq!(location(&source), location(&alias));
        assert!(location(&source).overlaps(&location(&alias.join("subdir"))));
        assert!(location(&source).overlaps(&location(&subtree_alias)));
        assert!(!location(&source).overlaps(&location(&outside)));
        let mut output = location(&alias);
        output.path.push("output");
        assert!(location(&source).overlaps(&output));
        mount(
            Some(&outside),
            &source.join("subdir"),
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .unwrap();
        assert!(SnapshotMountTable::read()
            .unwrap()
            .reject_nested_mounts(&SnapshotSource::open(&source, false).unwrap())
            .is_err());
        umount(&source.join("subdir")).unwrap();
        umount(&subtree_alias).unwrap();
        umount(&alias).unwrap();
    }
}
