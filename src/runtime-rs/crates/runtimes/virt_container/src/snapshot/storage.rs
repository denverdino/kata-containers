// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context, Result};
use common::snapshot::operation::{StorageKind, StoragePlan, StoragePolicy, StorageResource};
use resource::snapshot::{
    SnapshotLocation, SnapshotMountTable, SnapshotResourceBinding, SnapshotSource,
};

#[derive(Debug)]
pub(crate) struct BoundStorageResource {
    pub declaration: StorageResource,
    pub source: SnapshotSource,
    pub destinations: Vec<(String, PathBuf)>,
    location: SnapshotLocation,
    aliases: Vec<PathBuf>,
}

#[derive(Debug)]
pub(crate) struct BoundStoragePlan {
    pub resources: Vec<BoundStorageResource>,
}

impl BoundStoragePlan {
    pub fn resolve(
        plan: &StoragePlan,
        tasks: &[String],
        registered: Vec<(String, Vec<SnapshotResourceBinding>)>,
    ) -> Result<Self> {
        let task_set: HashSet<_> = tasks.iter().collect();
        let registered_tasks: HashSet<_> = registered.iter().map(|(task, _)| task).collect();
        ensure!(
            !tasks.is_empty()
                && task_set.len() == tasks.len()
                && registered_tasks.len() == registered.len()
                && task_set == registered_tasks,
            "registered snapshot task inventory differs from admission"
        );
        let mut resources: HashMap<String, BoundStorageResource> = HashMap::new();
        let mounts = SnapshotMountTable::read()?;
        let declarations: HashMap<_, _> = plan
            .resources
            .iter()
            .map(|resource| (resource.id.as_str(), resource))
            .collect();
        ensure!(
            declarations.len() == plan.resources.len(),
            "duplicate storage resource identity"
        );
        for (task, bindings) in registered {
            let mut seen = HashSet::new();
            for binding in bindings {
                ensure!(
                    seen.insert(binding.mount.destination.clone()),
                    "duplicate registered resource destination for task"
                );
                let declaration = *declarations
                    .get(binding.id.as_str())
                    .context("storage plan omits a registered resource")?;
                ensure!(
                    declaration.tasks.contains(&task),
                    "resource is registered to an undeclared task"
                );
                let rootfs = binding.mount.destination == Path::new("/");
                ensure!(
                    rootfs == (declaration.kind == StorageKind::Rootfs),
                    "storage resource kind differs from registered mount"
                );
                if declaration.policy == StoragePolicy::Immutable {
                    ensure!(
                        binding.mount.source.readonly,
                        "immutable resource is registered writable"
                    );
                }
                binding.mount.source.verify_current()?;
                mounts.reject_nested_mounts(&binding.mount.source)?;
                match resources.get_mut(&binding.id) {
                    Some(resource) => {
                        ensure!(
                            resource.source.readonly == binding.mount.source.readonly
                                && resource.source.same_object(&binding.mount.source)?,
                            "shared resource identity resolves to different backing objects"
                        );
                        resource
                            .destinations
                            .push((task.clone(), binding.mount.destination));
                        let path = binding.mount.source.registered_path();
                        if path != resource.source.registered_path()
                            && !resource.aliases.iter().any(|alias| alias.as_path() == path)
                        {
                            resource.aliases.push(path.to_owned());
                        }
                    }
                    None => {
                        resources.insert(
                            binding.id,
                            BoundStorageResource {
                                declaration: declaration.clone(),
                                location: mounts.location(&binding.mount.source)?,
                                source: binding.mount.source,
                                destinations: vec![(task.clone(), binding.mount.destination)],
                                aliases: Vec::new(),
                            },
                        );
                    }
                }
            }
        }
        ensure!(
            resources.len() == declarations.len(),
            "storage plan references an unregistered resource"
        );
        let mut resources: Vec<_> = resources.into_values().collect();
        resources.sort_by(|left, right| left.declaration.id.cmp(&right.declaration.id));
        for (index, resource) in resources.iter().enumerate() {
            let declared: HashSet<_> = resource.declaration.tasks.iter().collect();
            let bound: HashSet<_> = resource.destinations.iter().map(|(task, _)| task).collect();
            ensure!(
                declared.len() == resource.declaration.tasks.len() && declared == bound,
                "registered resource task coverage differs from storage plan"
            );
            for other in &resources[..index] {
                ensure!(
                    !resource.source.same_object(&other.source)?,
                    "different resource identities alias the same backing object"
                );
                // Logical guest mount exclusions do not authorize overlapping
                // physical backing trees under different resource identities.
                ensure!(
                    !resource.location.overlaps(&other.location),
                    "snapshot backing roots overlap"
                );
            }
        }
        Ok(Self { resources })
    }

    pub fn verify_current(&self) -> Result<()> {
        let mounts = SnapshotMountTable::read()?;
        for resource in &self.resources {
            resource.source.verify_registration()?;
            mounts.reject_nested_mounts(&resource.source)?;
            ensure!(
                mounts.location(&resource.source)? == resource.location,
                "snapshot backing location changed after storage resolution"
            );
            for path in &resource.aliases {
                let alias = SnapshotSource::open(path, resource.source.readonly)?;
                ensure!(
                    resource.source.same_object(&alias)?,
                    "shared snapshot source path was rebound"
                );
                mounts.reject_nested_mounts(&alias)?;
            }
        }
        Ok(())
    }

    pub fn validate_output(&self, output: &Path) -> Result<()> {
        ensure!(!output.exists(), "snapshot output already exists");
        let parent = output
            .parent()
            .context("snapshot output has no parent")?
            .canonicalize()?;
        let output = parent.join(output.file_name().context("snapshot output has no name")?);
        let parent_source = SnapshotSource::open(output.parent().unwrap(), false)?;
        let mut location = SnapshotMountTable::read()?.location(&parent_source)?;
        location.path.push(output.file_name().unwrap());
        for resource in &self.resources {
            ensure!(
                !location.overlaps(&resource.location),
                "snapshot output overlaps a registered resource"
            );
        }
        Ok(())
    }

    pub(super) fn validate_output_source(&self, output: &SnapshotSource) -> Result<()> {
        output.verify_current()?;
        let location = SnapshotMountTable::read()?.location(output)?;
        for resource in &self.resources {
            ensure!(
                !location.overlaps(&resource.location),
                "snapshot output overlaps a registered resource"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::snapshot::operation::Fidelity;
    use resource::snapshot::SnapshotMount;

    fn declaration(id: &str, kind: StorageKind, tasks: &[&str]) -> StorageResource {
        StorageResource {
            id: id.into(),
            kind,
            policy: StoragePolicy::Private,
            tasks: tasks.iter().map(|task| task.to_string()).collect(),
        }
    }

    fn binding(id: &str, destination: &str, path: &Path) -> SnapshotResourceBinding {
        SnapshotResourceBinding {
            id: id.into(),
            mount: SnapshotMount {
                destination: destination.into(),
                source: SnapshotSource::open(path, false).unwrap(),
            },
        }
    }

    #[test]
    fn snapshot_source_rejects_redirect_to_an_alias_of_the_same_inode() {
        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("original");
        let replacement = directory.path().join("replacement");
        let alias = directory.path().join("alias");
        std::fs::create_dir(&original).unwrap();
        std::fs::create_dir(&replacement).unwrap();
        std::fs::write(original.join("state"), b"saved").unwrap();
        std::fs::hard_link(original.join("state"), replacement.join("state")).unwrap();
        std::os::unix::fs::symlink(&original, &alias).unwrap();
        let source = SnapshotSource::open(&alias.join("state"), false).unwrap();
        source.verify_registration().unwrap();

        std::fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&replacement, &alias).unwrap();
        let error = source.verify_registration().unwrap_err();
        assert!(error.to_string().contains("source path was rebound"));
    }

    #[test]
    fn checkpoint_storage_deduplicates_shared_mounts_and_checks_coverage() {
        let directory = tempfile::tempdir().unwrap();
        for name in ["main", "sidecar", "state"] {
            std::fs::create_dir(directory.path().join(name)).unwrap();
        }
        let plan = StoragePlan {
            version: 1,
            activation_id: "activation-1".into(),
            fidelity: Fidelity::Memory,
            resources: vec![
                declaration("main-root", StorageKind::Rootfs, &["main"]),
                declaration("sidecar-root", StorageKind::Rootfs, &["sidecar"]),
                declaration("state", StorageKind::Volume, &["main", "sidecar"]),
            ],
        };
        let bindings = || {
            vec![
                (
                    "main".into(),
                    vec![
                        binding("main-root", "/", &directory.path().join("main")),
                        binding("state", "/state", &directory.path().join("state")),
                        binding("state", "/state-copy", &directory.path().join("state")),
                    ],
                ),
                (
                    "sidecar".into(),
                    vec![
                        binding("sidecar-root", "/", &directory.path().join("sidecar")),
                        binding("state", "/data", &directory.path().join("state")),
                    ],
                ),
            ]
        };
        let tasks = vec!["main".into(), "sidecar".into()];
        let resolved = BoundStoragePlan::resolve(&plan, &tasks, bindings()).unwrap();
        assert_eq!(resolved.resources.len(), 3);
        assert_eq!(
            resolved
                .resources
                .iter()
                .find(|r| r.declaration.id == "state")
                .unwrap()
                .destinations
                .len(),
            3
        );
        resolved
            .validate_output(&directory.path().join("output"))
            .unwrap();
        assert!(resolved
            .validate_output(&directory.path().join("state/output"))
            .is_err());
        let mut duplicate_destination = bindings();
        duplicate_destination[0].1.push(binding(
            "state",
            "/state",
            &directory.path().join("state"),
        ));
        assert!(BoundStoragePlan::resolve(&plan, &tasks, duplicate_destination).is_err());
        let mut repeated_different_source = bindings();
        repeated_different_source[0].1[2] =
            binding("state", "/state-copy", &directory.path().join("sidecar"));
        assert!(BoundStoragePlan::resolve(&plan, &tasks, repeated_different_source).is_err());
        let mut incomplete = bindings();
        incomplete[1].1.pop();
        assert!(BoundStoragePlan::resolve(&plan, &tasks, incomplete).is_err());
        let mut rebound = bindings();
        rebound[1].1[1] = binding("state", "/data", &directory.path().join("main"));
        assert!(BoundStoragePlan::resolve(&plan, &tasks, rebound).is_err());

        let alias = directory.path().join("shared-alias");
        let replacement = directory.path().join("replacement");
        std::fs::create_dir_all(replacement.join("state")).unwrap();
        std::os::unix::fs::symlink(directory.path(), &alias).unwrap();
        let mut aliased = bindings();
        aliased[1].1[1] = binding("state", "/data", &alias.join("state"));
        let resolved = BoundStoragePlan::resolve(&plan, &tasks, aliased).unwrap();
        std::fs::write(directory.path().join("state/restored"), b"restored").unwrap();
        resolved.verify_current().unwrap();

        std::fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&replacement, &alias).unwrap();
        let error = resolved.verify_current().unwrap_err();
        assert!(error.to_string().contains("source path was rebound"));
    }

    #[test]
    fn checkpoint_storage_rejects_aliases_kind_changes_and_unregistered_resources() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        let state = directory.path().join("state");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&state).unwrap();
        let mut plan = StoragePlan {
            version: 1,
            activation_id: "activation-1".into(),
            fidelity: Fidelity::Memory,
            resources: vec![
                declaration("root", StorageKind::Rootfs, &["main"]),
                declaration("state", StorageKind::Volume, &["main"]),
            ],
        };
        let tasks = vec!["main".into()];
        let bindings = |source: &Path| {
            vec![(
                "main".into(),
                vec![
                    binding("root", "/", &root),
                    binding("state", "/state", source),
                ],
            )]
        };
        assert!(BoundStoragePlan::resolve(&plan, &tasks, bindings(&root)).is_err());
        plan.resources[1].kind = StorageKind::Rootfs;
        assert!(BoundStoragePlan::resolve(&plan, &tasks, bindings(&state)).is_err());
        plan.resources[1].kind = StorageKind::Volume;
        plan.resources[1].policy = StoragePolicy::Immutable;
        assert!(BoundStoragePlan::resolve(&plan, &tasks, bindings(&state)).is_err());
        plan.resources[1].policy = StoragePolicy::Private;
        plan.resources
            .push(declaration("missing", StorageKind::Volume, &["main"]));
        assert!(BoundStoragePlan::resolve(&plan, &tasks, bindings(&state)).is_err());
    }
}
