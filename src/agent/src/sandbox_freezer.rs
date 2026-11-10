// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

//! The workload parent is a barrier; container cgroups retain their own limits.

use anyhow::{ensure, Context, Result};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

pub(crate) struct SandboxFreezer {
    parent: PathBuf,
}

impl SandboxFreezer {
    pub(crate) fn new(root: &Path, paths: &[PathBuf], agent_cgroup: &Path) -> Result<Self> {
        let root = root.canonicalize()?;
        ensure!(
            root.join("cgroup.controllers").is_file(),
            "Sandbox freezer requires cgroup v2"
        );
        ensure!(!paths.is_empty(), "Sandbox workload inventory is empty");
        let count = paths.len();
        let paths: HashSet<_> = paths
            .iter()
            .map(|p| p.canonicalize())
            .collect::<std::io::Result<_>>()?;
        ensure!(paths.len() == count, "container cgroups must be distinct");
        let parent = paths
            .iter()
            .next()
            .and_then(|p| p.parent())
            .context("missing workload parent")?
            .to_path_buf();
        ensure!(
            parent != root && parent.starts_with(&root),
            "workload parent must be below the cgroup root"
        );
        ensure!(
            paths.iter().all(|p| p.parent() == Some(parent.as_path())),
            "workload cgroups must share one parent"
        );
        let agent_cgroup = agent_cgroup.canonicalize()?;
        ensure!(
            !agent_cgroup.starts_with(&parent),
            "workload parent contains the Agent"
        );
        ensure!(
            fs::read_to_string(parent.join("cgroup.procs"))?
                .trim()
                .is_empty(),
            "workload parent contains unregistered processes"
        );
        let children: HashSet<_> = fs::read_dir(&parent)?
            .map(|entry| {
                let entry = entry?;
                Ok((entry.file_type()?, entry.path()))
            })
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .filter_map(|(kind, path)| kind.is_dir().then_some(path))
            .collect();
        ensure!(
            children == paths,
            "workload parent contains unregistered cgroups"
        );
        // A child-owned pause must not survive a successful Sandbox thaw.
        for path in &paths {
            ensure!(
                fs::read_to_string(path.join("cgroup.freeze"))?.trim() == "0",
                "container has an independent freezer request"
            );
        }
        Ok(Self { parent })
    }

    pub(crate) fn set(&self, frozen: bool) -> Result<()> {
        fs::write(
            self.parent.join("cgroup.freeze"),
            if frozen { "1" } else { "0" },
        )?;
        Ok(())
    }

    pub(crate) fn is_frozen(&self) -> Result<bool> {
        let events = fs::read_to_string(self.parent.join("cgroup.events"))?;
        match events.lines().find_map(|line| line.strip_prefix("frozen ")) {
            Some("0") => Ok(false),
            Some("1") => Ok(true),
            _ => anyhow::bail!("missing or invalid Sandbox frozen event"),
        }
    }

    pub(crate) fn verify(&self) -> Result<()> {
        ensure!(
            fs::read_to_string(self.parent.join("cgroup.freeze"))?.trim() == "1"
                && self.is_frozen()?,
            "Sandbox workload barrier is not frozen"
        );
        Ok(())
    }
}

pub(crate) fn agent_cgroup(root: &Path) -> Result<PathBuf> {
    let cgroups = fs::read_to_string("/proc/self/cgroup")?;
    let path = cgroups
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .context("Agent requires unified cgroups")?;
    Ok(root.join(path.trim_start_matches('/')))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, Vec<PathBuf>) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("cgroup.controllers"), "cpu memory").unwrap();
        let parent = dir.path().join("workload");
        fs::create_dir(&parent).unwrap();
        fs::write(parent.join("cgroup.procs"), "").unwrap();
        fs::write(parent.join("cgroup.freeze"), "0").unwrap();
        fs::write(parent.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        let paths = ["main", "sidecar"]
            .iter()
            .map(|id| {
                let path = parent.join(id);
                fs::create_dir(&path).unwrap();
                fs::write(path.join("cgroup.freeze"), "0").unwrap();
                fs::write(path.join("memory.max"), "1048576").unwrap();
                path
            })
            .collect();
        (dir, paths)
    }

    #[test]
    fn sandbox_freezer_writes_only_parent_and_requires_completion() {
        let (dir, paths) = fixture();
        let barrier = SandboxFreezer::new(dir.path(), &paths, dir.path()).unwrap();
        barrier.set(true).unwrap();
        assert!(
            barrier.verify().is_err(),
            "request alone must not authorize capture"
        );
        fs::write(
            barrier.parent.join("cgroup.events"),
            "populated 1\nfrozen 1\n",
        )
        .unwrap();
        barrier.verify().unwrap();
        barrier.set(false).unwrap();
        assert!(
            barrier.is_frozen().unwrap(),
            "thaw also requires kernel completion"
        );
        for path in paths {
            assert_eq!(fs::read_to_string(path.join("cgroup.freeze")).unwrap(), "0");
            assert_eq!(
                fs::read_to_string(path.join("memory.max")).unwrap(),
                "1048576"
            );
        }
    }

    #[test]
    fn sandbox_freezer_rejects_unsafe_layouts_before_writing() {
        let (dir, paths) = fixture();
        let root = dir.path();
        for invalid in [
            vec![],
            vec![paths[0].clone()],
            vec![paths[0].clone(), paths[0].clone()],
            vec![root.to_path_buf()],
        ] {
            assert!(SandboxFreezer::new(root, &invalid, root).is_err());
        }
        assert!(SandboxFreezer::new(root, &paths, &paths[0]).is_err());
        fs::write(root.join("workload/cgroup.procs"), "123").unwrap();
        assert!(SandboxFreezer::new(root, &paths, root).is_err());
        fs::write(root.join("workload/cgroup.procs"), "").unwrap();
        fs::write(paths[1].join("cgroup.freeze"), "1").unwrap();
        assert!(SandboxFreezer::new(root, &paths, root).is_err());
        assert_eq!(
            fs::read_to_string(root.join("workload/cgroup.freeze")).unwrap(),
            "0"
        );
    }
}
