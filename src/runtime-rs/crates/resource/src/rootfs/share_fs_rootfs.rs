// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::{
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    sync::Arc,
};

use super::{Rootfs, ROOTFS};
use crate::share_fs::{ShareFs, ShareFsRootfsConfig};
use agent::Storage;
use anyhow::{Context, Result};
use async_trait::async_trait;
use hypervisor::device::device_manager::DeviceManager;
use kata_sys_util::mount::{umount_timeout, Mounter};
use kata_types::mount::Mount;
use oci_spec::runtime as oci;
use tokio::sync::RwLock;

pub(crate) struct ShareFsRootfs {
    guest_path: String,
    share_fs: Arc<dyn ShareFs>,
    config: ShareFsRootfsConfig,
    mounted_bundle_rootfs: bool,
    snapshot_base: Option<PathBuf>,
}

#[derive(Debug)]
struct RootfsCleanupIncomplete(String);

impl std::fmt::Display for RootfsCleanupIncomplete {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "rootfs creation cleanup failed: {}", self.0)
    }
}

impl std::error::Error for RootfsCleanupIncomplete {}

pub(super) struct FailedSnapshotRootfs {
    pub rootfs: Arc<dyn Rootfs>,
}

impl std::fmt::Debug for FailedSnapshotRootfs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("FailedSnapshotRootfs")
    }
}

impl std::fmt::Display for FailedSnapshotRootfs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("snapshot rootfs retains cleanup ownership")
    }
}

impl std::error::Error for FailedSnapshotRootfs {}

impl ShareFsRootfs {
    pub async fn new(
        share_fs: &Arc<dyn ShareFs>,
        cid: &str,
        bundle_path: &str,
        rootfs: Option<&Mount>,
    ) -> Result<Self> {
        let bundle_rootfs = if let Some(rootfs) = rootfs {
            let bundle_rootfs = format!("{bundle_path}/{ROOTFS}");
            rootfs.mount(&bundle_rootfs).context(format!(
                "mount rootfs from {:?} to {}",
                rootfs, bundle_rootfs
            ))?;
            bundle_rootfs
        } else {
            bundle_path.to_string()
        };

        let share_fs_mount = share_fs.get_share_fs_mount();
        let config = ShareFsRootfsConfig {
            cid: cid.to_string(),
            source: bundle_rootfs.to_string(),
            target: ROOTFS.to_string(),
            readonly: false,
            is_rafs: false,
        };

        let mount_result = match share_fs_mount.share_rootfs(&config).await {
            Ok(result) => result,
            Err(error) => {
                let mut failures = Vec::new();
                if let Err(cleanup) = share_fs_mount.umount_rootfs(&config).await {
                    failures.push(format!("partial rootfs share: {cleanup:#}"));
                }
                if rootfs.is_some() {
                    if let Err(cleanup) = umount_timeout(&bundle_rootfs, 0) {
                        failures.push(format!("partial rootfs mount: {cleanup:#}"));
                    }
                }
                if !failures.is_empty() {
                    return Err(error).context(RootfsCleanupIncomplete(failures.join("; ")));
                }
                return Err(error).context("share rootfs");
            }
        };

        Ok(ShareFsRootfs {
            guest_path: mount_result.guest_path,
            share_fs: Arc::clone(share_fs),
            config,
            mounted_bundle_rootfs: rootfs.is_some(),
            snapshot_base: None,
        })
    }

    pub async fn new_snapshot(
        share_fs: &Arc<dyn ShareFs>,
        cid: &str,
        bundle_path: &str,
        root: &oci::Root,
        mut restore: Option<super::RootfsRestore>,
    ) -> Result<Self> {
        if let Some(input) = &restore {
            anyhow::ensure!(
                std::time::Instant::now() < input.deadline,
                "rootfs restore deadline"
            );
        }
        let bundle = Path::new(bundle_path)
            .canonicalize()
            .context("resolve snapshot task bundle")?;
        let lower = if root.path().is_absolute() {
            root.path().clone()
        } else {
            bundle.join(root.path())
        };
        let lower = crate::snapshot::SnapshotSource::open(&lower, true)?;
        anyhow::ensure!(
            lower.handle.metadata()?.is_dir(),
            "snapshot rootfs lower must be a directory"
        );
        let base = bundle.join(".kata-rootfs");
        let bundle_source = crate::snapshot::SnapshotSource::open(&bundle, true)?;
        let table = crate::snapshot::SnapshotMountTable::read()?;
        let mut layout_location = table.location(&bundle_source)?;
        layout_location.path.push(".kata-rootfs");
        anyhow::ensure!(
            !layout_location.overlaps(&table.location(&lower)?),
            "snapshot rootfs layout overlaps its immutable lower"
        );
        for path in [&lower.path, &base] {
            anyhow::ensure!(
                path.to_str().is_some(),
                "snapshot overlay paths must be UTF-8"
            );
            anyhow::ensure!(
                !path
                    .as_os_str()
                    .as_bytes()
                    .iter()
                    .any(|byte| matches!(*byte, b',' | b':' | b'\\')),
                "snapshot overlay paths contain unsupported separators"
            );
        }
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .context("create private snapshot rootfs layout")?;
        let result: Result<Self> = async {
            for name in ["upper", "work", ROOTFS] {
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(base.join(name))?;
            }
            let upper = crate::snapshot::SnapshotSource::open(&base.join("upper"), false)?;
            // A new directory can inherit ACLs from the bundle. Its workload
            // metadata must come from the image root, including absent ACLs.
            use xattr::FileExt;
            for name in upper.handle.list_xattr()? {
                if managed_root_attribute(&name) {
                    upper.handle.remove_xattr(&name)?;
                }
            }
            let metadata = lower.handle.metadata()?;
            if unsafe { libc::fchown(upper.handle.as_raw_fd(), metadata.uid(), metadata.gid()) }
                != 0
            {
                return Err(std::io::Error::last_os_error()).context("set rootfs upper ownership");
            }
            upper
                .handle
                .set_permissions(std::fs::Permissions::from_mode(metadata.mode() & 0o7777))?;
            // The overlay root is the upper directory. Preserve application
            // attributes and ACLs; host security labels and lower overlay
            // bookkeeping belong to the host's policy and layer implementation.
            for name in lower.handle.list_xattr()? {
                if managed_root_attribute(&name) {
                    let value = lower
                        .handle
                        .get_xattr(&name)?
                        .context("rootfs lower metadata changed")?;
                    upper.handle.set_xattr(&name, &value)?;
                }
            }
            if let Some(input) = restore.as_mut() {
                crate::snapshot::archive::extract(&mut input.archive, &upper, true, input.deadline)
                    .context("restore private rootfs upper before mounting")?;
            }
            // Keep the kernel overlay profile identical for capture and restore.
            // Its writable tree and workdir have separate, runtime-owned paths.
            let mount = Mount {
                source: "overlay".into(),
                fs_type: "overlay".into(),
                options: vec![
                    format!("lowerdir={}", lower.path.display()),
                    format!("upperdir={}", upper.path.display()),
                    format!("workdir={}", base.join("work").display()),
                    "index=off".into(),
                    "metacopy=off".into(),
                    "redirect_dir=off".into(),
                    // Guest fsync need not persist this upper across host failure.
                    // Snapshots preserve it in archives; restore rebuilds upper/work.
                    "volatile".into(),
                ],
                ..Default::default()
            };
            let mut rootfs = Self::new(
                share_fs,
                cid,
                base.to_str().context("non-UTF8 snapshot rootfs layout")?,
                Some(&mount),
            )
            .await?;
            rootfs.snapshot_base = Some(base.clone());
            Ok(rootfs)
        }
        .await;
        match result {
            Ok(rootfs) => Ok(rootfs),
            Err(error) => {
                // This constructor created base exclusively. Keep its cleanup
                // owner even if sharing or unmounting failed partway through.
                let owner = Arc::new(Self {
                    guest_path: String::new(),
                    share_fs: share_fs.clone(),
                    config: ShareFsRootfsConfig {
                        cid: cid.into(),
                        source: base
                            .join(ROOTFS)
                            .to_str()
                            .context("non-UTF8 rootfs layout")?
                            .into(),
                        target: ROOTFS.into(),
                        readonly: false,
                        is_rafs: false,
                    },
                    mounted_bundle_rootfs: true,
                    snapshot_base: Some(base),
                });
                match owner.cleanup_resources().await {
                    Ok(()) => Err(error),
                    Err(cleanup) => Err(error)
                        .context(format!("failed snapshot rootfs cleanup: {cleanup:#}"))
                        .context(FailedSnapshotRootfs { rootfs: owner }),
                }
            }
        }
    }

    async fn cleanup_resources(&self) -> Result<()> {
        let share_fs_mount = self.share_fs.get_share_fs_mount();
        share_fs_mount
            .umount_rootfs(&self.config)
            .await
            .context("umount shared rootfs")?;
        if self.mounted_bundle_rootfs {
            umount_timeout(&self.config.source, 0).context("umount bundle rootfs")?;
        }
        if let Some(base) = &self.snapshot_base {
            anyhow::ensure!(
                kata_sys_util::mount::get_mount_points_under(base)?.is_empty(),
                "snapshot rootfs layout retains host mounts"
            );
            match std::fs::remove_dir_all(base) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("remove private snapshot rootfs layout"),
            }
        }
        Ok(())
    }
}

fn managed_root_attribute(name: &std::ffi::OsStr) -> bool {
    let key = name.as_bytes();
    key.starts_with(b"user.")
        || key == b"system.posix_acl_access"
        || key == b"system.posix_acl_default"
}

#[async_trait]
impl Rootfs for ShareFsRootfs {
    async fn snapshot_source(&self) -> Result<crate::snapshot::SnapshotSource> {
        let base = self
            .snapshot_base
            .as_ref()
            .context("rootfs was not prepared for private snapshot capture")?;
        crate::snapshot::SnapshotSource::open(&base.join("upper"), false)
    }
    async fn get_guest_rootfs_path(&self) -> Result<String> {
        Ok(self.guest_path.clone())
    }

    async fn get_rootfs_mount(&self) -> Result<Vec<oci::Mount>> {
        todo!()
    }

    async fn get_storage(&self) -> Option<Vec<Storage>> {
        None
    }

    async fn get_device_id(&self) -> Result<Option<String>> {
        Ok(None)
    }

    async fn cleanup(&self, _device_manager: &RwLock<DeviceManager>) -> Result<()> {
        self.cleanup_resources().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share_fs::do_get_host_path;
    use crate::test_utils::{
        device_manager, in_private_mount_namespace, inline_share_fs, is_mounted, set_immutable,
        SharedTmpfs,
    };
    use std::{fs, path::Path};

    #[actix_rt::test]
    #[ignore = "requires root and mount namespace capabilities"]
    async fn snapshot_rootfs_captures_private_upper_and_preserves_lower() {
        use std::os::unix::fs::FileTypeExt;
        if !in_private_mount_namespace("rootfs::share_fs_rootfs::tests::snapshot_rootfs_captures_private_upper_and_preserves_lower") { return; }
        let tmpfs = SharedTmpfs::new();
        let share_fs = inline_share_fs(&tmpfs.sandbox());
        let lower = tmpfs.path().join("lower");
        let bundle = tmpfs.path().join("bundle");
        fs::create_dir(&lower).unwrap();
        fs::create_dir(&bundle).unwrap();
        fs::set_permissions(&lower, fs::Permissions::from_mode(0o751)).unwrap();
        fs::write(lower.join("original"), b"image contents").unwrap();
        xattr::set(&lower, "user.snapshot-test", b"root metadata").unwrap();
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, permission, id) in [
            (1u16, 7u16, u32::MAX),
            (2, 4, 12345),
            (4, 5, u32::MAX),
            (16, 5, u32::MAX),
            (32, 1, u32::MAX),
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&permission.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        xattr::set(&lower, "system.posix_acl_access", &acl).unwrap();
        xattr::set(&lower, "system.posix_acl_default", &acl).unwrap();
        let mut root = oci::Root::default();
        root.set_path(lower.clone());
        let rootfs =
            ShareFsRootfs::new_snapshot(&share_fs, "cid", bundle.to_str().unwrap(), &root, None)
                .await
                .unwrap();
        let view = Path::new(&rootfs.config.source);
        assert_eq!(
            xattr::get(view, "user.snapshot-test").unwrap(),
            Some(b"root metadata".to_vec())
        );
        assert_eq!(
            xattr::get(view, "system.posix_acl_access").unwrap(),
            Some(acl.clone())
        );
        assert_eq!(
            xattr::get(view, "system.posix_acl_default").unwrap(),
            Some(acl)
        );
        fs::write(view.join("added"), b"private contents").unwrap();
        fs::remove_file(view.join("original")).unwrap();
        let source = rootfs.snapshot_source().await.unwrap();
        assert_eq!(
            fs::read(source.path.join("added")).unwrap(),
            b"private contents"
        );
        let whiteout = fs::symlink_metadata(source.path.join("original")).unwrap();
        assert!(whiteout.file_type().is_char_device());
        assert_eq!(whiteout.rdev(), 0);
        assert_eq!(source.handle.metadata().unwrap().mode() & 0o7777, 0o751);
        assert_eq!(fs::read(lower.join("original")).unwrap(), b"image contents");
        assert!(!lower.join("added").exists());
        let manager = device_manager().await;
        rootfs.cleanup(&manager).await.unwrap();
        rootfs.cleanup(&manager).await.unwrap();
        assert!(!bundle.join(".kata-rootfs").exists());
        assert_eq!(fs::read(lower.join("original")).unwrap(), b"image contents");
    }

    #[actix_rt::test]
    #[ignore = "requires root and mount namespace capabilities"]
    async fn snapshot_rootfs_drops_inherited_host_acl() {
        if !in_private_mount_namespace(
            "rootfs::share_fs_rootfs::tests::snapshot_rootfs_drops_inherited_host_acl",
        ) {
            return;
        }
        let tmpfs = SharedTmpfs::new();
        let share_fs = inline_share_fs(&tmpfs.sandbox());
        let lower = tmpfs.path().join("lower");
        let bundle = tmpfs.path().join("bundle");
        fs::create_dir(&lower).unwrap();
        fs::create_dir(&bundle).unwrap();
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
        xattr::set(&bundle, "system.posix_acl_default", &acl).unwrap();
        let mut root = oci::Root::default();
        root.set_path(lower);
        let rootfs =
            ShareFsRootfs::new_snapshot(&share_fs, "cid", bundle.to_str().unwrap(), &root, None)
                .await
                .unwrap();
        let view = Path::new(&rootfs.config.source);
        for name in ["system.posix_acl_access", "system.posix_acl_default"] {
            assert_eq!(xattr::get(view, name).unwrap(), None);
        }
        fs::create_dir(view.join("child")).unwrap();
        assert_eq!(
            xattr::get(view.join("child"), "system.posix_acl_access").unwrap(),
            None
        );
        rootfs.cleanup(&device_manager().await).await.unwrap();
    }

    #[actix_rt::test]
    #[ignore = "requires root and mount namespace capabilities"]
    async fn snapshot_rootfs_restores_upper_before_mounting_fresh_overlay() {
        if !in_private_mount_namespace("rootfs::share_fs_rootfs::tests::snapshot_rootfs_restores_upper_before_mounting_fresh_overlay") { return; }
        let tmpfs = SharedTmpfs::new();
        let share_fs = inline_share_fs(&tmpfs.sandbox());
        let lower = tmpfs.path().join("lower");
        let before = tmpfs.path().join("before");
        let after = tmpfs.path().join("after");
        for path in [&lower, &before, &after] {
            fs::create_dir(path).unwrap();
        }
        fs::write(lower.join("deleted"), b"immutable image").unwrap();
        let mut root = oci::Root::default();
        root.set_path(lower.clone());
        let original =
            ShareFsRootfs::new_snapshot(&share_fs, "before", before.to_str().unwrap(), &root, None)
                .await
                .unwrap();
        let view = Path::new(&original.config.source);
        let mount = kata_sys_util::mount::get_linux_mount_info(view.to_str().unwrap()).unwrap();
        assert!(mount
            .options
            .iter()
            .any(|option| option == "volatile" || option == "fsync=volatile"));
        fs::remove_file(view.join("deleted")).unwrap();
        fs::write(view.join("added"), b"saved writable layer").unwrap();
        fs::set_permissions(view, fs::Permissions::from_mode(0o711)).unwrap();
        xattr::set(view, "user.saved", b"upper root metadata").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut archive = tempfile::tempfile().unwrap();
        let mut rootless = tempfile::tempfile().unwrap();
        crate::snapshot::archive::create(
            &original.snapshot_source().await.unwrap(),
            &mut rootless,
            false,
            &[],
            deadline,
        )
        .unwrap();
        crate::snapshot::archive::create(
            &original.snapshot_source().await.unwrap(),
            &mut archive,
            true,
            &[],
            deadline,
        )
        .unwrap();
        let devices = device_manager().await;
        original.cleanup(&devices).await.unwrap();
        let restored = ShareFsRootfs::new_snapshot(
            &share_fs,
            "after",
            after.to_str().unwrap(),
            &root,
            Some(super::super::RootfsRestore { archive, deadline }),
        )
        .await
        .unwrap();
        let view = Path::new(&restored.config.source);
        let mount = kata_sys_util::mount::get_linux_mount_info(view.to_str().unwrap()).unwrap();
        assert!(mount
            .options
            .iter()
            .any(|option| option == "volatile" || option == "fsync=volatile"));
        assert!(!view.join("deleted").exists());
        assert_eq!(
            fs::read(view.join("added")).unwrap(),
            b"saved writable layer"
        );
        assert_eq!(fs::metadata(view).unwrap().mode() & 0o7777, 0o711);
        assert_eq!(
            xattr::get(view, "user.saved").unwrap(),
            Some(b"upper root metadata".to_vec())
        );
        assert_eq!(fs::read(lower.join("deleted")).unwrap(), b"immutable image");
        assert!(after.join(".kata-rootfs/work").is_dir());
        restored.cleanup(&devices).await.unwrap();
        let bad = tmpfs.path().join("bad");
        fs::create_dir(&bad).unwrap();
        let error = ShareFsRootfs::new_snapshot(
            &share_fs,
            "bad",
            bad.to_str().unwrap(),
            &root,
            Some(super::super::RootfsRestore {
                archive: rootless,
                deadline,
            }),
        )
        .await
        .err()
        .expect("rootless archive accepted");
        assert!(format!("{error:#}").contains("root directory metadata"));
        assert!(!bad.join(".kata-rootfs").exists());
    }

    #[actix_rt::test]
    #[ignore = "requires root and mount namespace capabilities"]
    async fn snapshot_rootfs_rejects_lower_overlap_before_creating_layout() {
        if !in_private_mount_namespace("rootfs::share_fs_rootfs::tests::snapshot_rootfs_rejects_lower_overlap_before_creating_layout") { return; }
        let tmpfs = SharedTmpfs::new();
        let share_fs = inline_share_fs(&tmpfs.sandbox());
        let bundle = tmpfs.path().join("bundle");
        fs::create_dir(&bundle).unwrap();
        let mut root = oci::Root::default();
        root.set_path(bundle.clone());
        let error =
            ShareFsRootfs::new_snapshot(&share_fs, "cid", bundle.to_str().unwrap(), &root, None)
                .await
                .err()
                .expect("overlapping rootfs accepted");
        assert!(error.to_string().contains("overlap"));
        assert!(!bundle.join(".kata-rootfs").exists());
    }

    #[actix_rt::test]
    #[ignore = "requires root and mount namespace capabilities"]
    async fn snapshot_rootfs_failed_constructor_retains_retryable_cleanup_owner() {
        if !in_private_mount_namespace("rootfs::share_fs_rootfs::tests::snapshot_rootfs_failed_constructor_retains_retryable_cleanup_owner") { return; }
        let tmpfs = SharedTmpfs::new();
        let sid = tmpfs.sandbox();
        let share_fs = inline_share_fs(&sid);
        let lower = tmpfs.path().join("lower");
        let bundle = tmpfs.path().join("bundle");
        fs::create_dir(&lower).unwrap();
        fs::create_dir(&bundle).unwrap();
        fs::write(lower.join("sentinel"), b"image contents").unwrap();
        let target = do_get_host_path(ROOTFS, &sid, "cid", false, false);
        let parent = Path::new(&target).parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        set_immutable(parent, true);
        let manager = device_manager().await;
        let resource = super::super::RootFsResource::new();
        let mut root = oci::Root::default();
        root.set_path(lower.clone());
        let annotations = [(
            crate::snapshot::RESOURCES_ANNOTATION.into(),
            r#"{"activation_id":"activation-1","resources":[{"id":"root","destination":"/","policy":"private"}]}"#
                .into(),
        )]
        .iter()
        .cloned()
        .collect();
        let created = resource
            .handler_rootfs(
                &Some(share_fs),
                &None,
                &manager,
                &hypervisor::qemu::Qemu::new(),
                &sid,
                "cid",
                &root,
                bundle.to_str().unwrap(),
                &[],
                &annotations,
                None,
            )
            .await;
        assert!(created.is_err());
        assert_eq!(resource.inner.read().await.snapshot_cleanup.len(), 1);
        assert!(resource.cleanup_snapshot_roots(&manager).await.is_err());
        assert_eq!(resource.inner.read().await.snapshot_cleanup.len(), 1);
        set_immutable(parent, false);
        resource.cleanup_snapshot_roots(&manager).await.unwrap();
        assert!(resource.inner.read().await.snapshot_cleanup.is_empty());
        assert!(!bundle.join(".kata-rootfs").exists());
        assert_eq!(fs::read(lower.join("sentinel")).unwrap(), b"image contents");
    }

    // Fail removal after detaching the share to test cleanup of the remaining bundle rootfs.
    #[actix_rt::test]
    #[ignore = "requires root and mount namespace capabilities"]
    async fn test_cleanup_retry_after_partial_failure() {
        if !in_private_mount_namespace(
            "rootfs::share_fs_rootfs::tests::test_cleanup_retry_after_partial_failure",
        ) {
            return;
        }
        let tmpfs = SharedTmpfs::new();
        let sid = tmpfs.sandbox();
        let share_fs = inline_share_fs(&sid);
        let device_manager = device_manager().await;

        let layers = tmpfs.path().join("layers");
        for dir in ["lower", "upper", "work"] {
            fs::create_dir_all(layers.join(dir)).unwrap();
        }
        let sentinel = layers.join("lower/sentinel");
        fs::write(&sentinel, b"image data").unwrap();
        let bundle = tmpfs.path().join("bundle");
        let bundle_rootfs = bundle.join(ROOTFS);
        fs::create_dir_all(&bundle_rootfs).unwrap();
        let mount = Mount {
            source: "overlay".into(),
            fs_type: "overlay".into(),
            options: vec![
                format!("lowerdir={}", layers.join("lower").display()),
                format!("upperdir={}", layers.join("upper").display()),
                format!("workdir={}", layers.join("work").display()),
            ],
            ..Default::default()
        };
        let rootfs = ShareFsRootfs::new(&share_fs, "cid", bundle.to_str().unwrap(), Some(&mount))
            .await
            .unwrap();
        let shared_rootfs = do_get_host_path(ROOTFS, &sid, "cid", false, false);
        assert!(is_mounted(&bundle_rootfs));
        assert!(is_mounted(&shared_rootfs));

        let container_dir = Path::new(&shared_rootfs).parent().unwrap().to_owned();
        set_immutable(&container_dir, true);
        let result = rootfs.cleanup(&device_manager).await;
        set_immutable(&container_dir, false);
        assert!(result.is_err());
        assert!(!is_mounted(&shared_rootfs));
        assert!(is_mounted(&bundle_rootfs));

        rootfs.cleanup(&device_manager).await.unwrap();
        assert!(!is_mounted(&bundle_rootfs));
        assert!(!Path::new(&shared_rootfs).exists());
        assert_eq!(fs::read(&sentinel).unwrap(), b"image data");

        rootfs.cleanup(&device_manager).await.unwrap();
    }
}
