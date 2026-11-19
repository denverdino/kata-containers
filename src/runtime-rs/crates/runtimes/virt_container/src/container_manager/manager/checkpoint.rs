// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use async_trait::async_trait;
use common::{
    error::Error,
    snapshot::operation::{Fidelity, Phase},
    types::{RestoredSandboxTask, SandboxCheckpointTask, SandboxRestoreTask},
    CheckpointContext, ContainerCheckpointRestore,
};
use tokio::time::Instant;

use super::VirtContainerManager;
use crate::snapshot::storage::BoundStoragePlan;

#[derive(Default)]
pub(super) struct CheckpointTasks {
    operation_id: Option<String>,
    tasks: HashSet<String>,
    paused: HashSet<String>,
    uncertain: HashSet<String>,
    retired: bool,
    event_guards: HashMap<String, tokio::sync::OwnedRwLockWriteGuard<()>>,
}

pub(super) struct AgentSnapshotFeatures {
    filesystem_sync: bool,
}

fn budget(context: &CheckpointContext) -> Result<()> {
    if Instant::now() >= context.deadline {
        return Err(Error::SandboxOperationDeadline("before task freezer operation".into()).into());
    }
    Ok(())
}

fn task_inventory<'a>(
    tasks: &[SandboxCheckpointTask],
    registered: impl Iterator<Item = &'a String>,
) -> Result<HashSet<String>> {
    let requested: HashSet<_> = tasks.iter().map(|task| task.task_id.clone()).collect();
    let registered: HashSet<_> = registered.cloned().collect();
    if requested.is_empty() || requested.len() != tasks.len() || requested != registered {
        return Err(Error::SandboxOperationPrecondition(
            "checkpoint task set differs from the runtime inventory".into(),
        )
        .into());
    }
    Ok(requested)
}

impl CheckpointTasks {
    pub(super) fn release_stopped_exit_guards(&mut self) {
        // Teardown does not reconcile an uncertain checkpoint outcome.
        self.event_guards.clear();
    }

    fn check_owner(&self, operation_id: &str, tasks: &HashSet<String>) -> Result<()> {
        if !self.uncertain.is_empty() {
            return Err(Error::SandboxOperationPrecondition(
                "task freezer outcome requires supervised source teardown".into(),
            )
            .into());
        }
        if self
            .operation_id
            .as_deref()
            .is_some_and(|id| id != operation_id || self.tasks != *tasks)
        {
            return Err(Error::SandboxOperationPrecondition(
                "another checkpoint owns the task freezer".into(),
            )
            .into());
        }
        Ok(())
    }
}

impl VirtContainerManager {
    pub(crate) async fn save_memory_tasks(
        &self,
        tasks: &[SandboxCheckpointTask],
        context: &CheckpointContext,
    ) -> Result<Vec<crate::snapshot::memory::SavedTask>> {
        let containers = tokio::time::timeout_at(context.deadline, self.containers.read()).await?;
        task_inventory(tasks, containers.keys())?;
        let mut saved = Vec::new();
        for task in tasks {
            saved.push(
                containers[&task.task_id]
                    .save_memory_task(&task.checkpoint_key, context.deadline)
                    .await?,
            );
        }
        Ok(saved)
    }

    pub(crate) async fn prepare_memory_tasks(
        &self,
        tasks: &[SandboxRestoreTask],
        saved: &[crate::snapshot::memory::SavedTask],
        storage: &mut crate::snapshot::storage_descriptor::LoadedStorage,
        context: &CheckpointContext,
    ) -> Result<BoundStoragePlan> {
        let _create = tokio::time::timeout_at(context.deadline, self.create.lock()).await?;
        anyhow::ensure!(
            self.containers.read().await.is_empty(),
            "restore requires an empty task inventory"
        );
        for task in tasks {
            let saved = saved
                .iter()
                .find(|entry| {
                    entry.task_id == task.task_id && entry.checkpoint_key == task.checkpoint_key
                })
                .context("restore task identity differs from captured inventory")?;
            let spec: oci_spec::runtime::Spec = serde_json::from_reader(std::fs::File::open(
                std::path::Path::new(&task.bundle).join("config.json"),
            )?)?;
            saved.validate_request(task, &spec)?;
            let container = super::super::Container::new(
                self.pid,
                common::types::ContainerConfig {
                    container_id: task.task_id.clone(),
                    bundle: task.bundle.clone(),
                    rootfs_mounts: vec![],
                    terminal: false,
                    options: if task.options.is_empty() {
                        None
                    } else {
                        Some(task.options.clone())
                    },
                    stdin: task.stdin.clone(),
                    stdout: task.stdout.clone(),
                    stderr: task.stderr.clone(),
                },
                spec,
                self.agent.clone(),
                self.resource_manager.clone(),
                None,
            )
            .await?;
            let root = storage
                .rootfs(&task.task_id, context.deadline.into_std())?
                .context("missing MEMORY task rootfs")?;
            let prepared = container
                .prepare_memory_rootfs(saved, root, context.deadline)
                .await;
            self.containers
                .write()
                .await
                .insert(task.task_id.clone(), container);
            prepared?;
        }
        let bound = self.restore_private_volumes(storage, context).await?;
        budget(context)?;
        bound.verify_current()?;
        Ok(bound)
    }

    async fn restore_private_volumes(
        &self,
        storage: &mut crate::snapshot::storage_descriptor::LoadedStorage,
        context: &CheckpointContext,
    ) -> Result<BoundStoragePlan> {
        let bound = self.resolve_checkpoint_storage(context).await?;
        let destinations = bound
            .resources
            .iter()
            .filter(|resource| {
                resource.declaration.kind == common::snapshot::operation::StorageKind::Volume
                    && resource.declaration.policy
                        == common::snapshot::operation::StoragePolicy::Private
            })
            .map(|resource| (resource.declaration.id.clone(), resource.source.clone()))
            .collect();
        storage.restore_volumes(&destinations, context.deadline.into_std())?;
        Ok(bound)
    }

    pub(crate) async fn prepare_cold_tasks(
        &self,
        tasks: &[SandboxRestoreTask],
        storage: &mut crate::snapshot::storage_descriptor::LoadedStorage,
        context: &CheckpointContext,
    ) -> Result<()> {
        let _create = tokio::time::timeout_at(context.deadline, self.create.lock()).await?;
        anyhow::ensure!(
            self.containers.read().await.is_empty(),
            "cold restore requires empty task inventory"
        );
        let pid = tokio::time::timeout_at(context.deadline, self.get_vmm_master_tid()).await??;
        let mut specs = Vec::with_capacity(tasks.len());
        for task in tasks {
            budget(context)?;
            anyhow::ensure!(!task.terminal, "cold restore requires noninteractive tasks");
            let spec: oci_spec::runtime::Spec = serde_json::from_reader(std::fs::File::open(
                std::path::Path::new(&task.bundle).join("config.json"),
            )?)?;
            anyhow::ensure!(
                spec.hooks().is_none(),
                "cold restore does not support OCI hooks before activation"
            );
            let container = super::super::Container::new(
                pid,
                common::types::ContainerConfig {
                    container_id: task.task_id.clone(),
                    bundle: task.bundle.clone(),
                    rootfs_mounts: vec![],
                    terminal: false,
                    options: if task.options.is_empty() {
                        None
                    } else {
                        Some(task.options.clone())
                    },
                    stdin: task.stdin.clone(),
                    stdout: task.stdout.clone(),
                    stderr: task.stderr.clone(),
                },
                spec.clone(),
                self.agent.clone(),
                self.resource_manager.clone(),
                None,
            )
            .await?;
            container.validate_snapshot_policies(&context.operation.plan)?;
            let root = storage.rootfs(&task.task_id, context.deadline.into_std())?;
            // Retain cleanup ownership before the first Guest/host side effect.
            self.containers
                .write()
                .await
                .insert(task.task_id.clone(), container);
            let containers = self.containers.read().await;
            let container = &containers[&task.task_id];
            tokio::time::timeout_at(
                context.deadline,
                container.prepare_cold_resources(root, context.deadline),
            )
            .await??;
            specs.push((task.task_id.clone(), spec));
        }
        self.restore_private_volumes(storage, context).await?;
        // Guest create may resolve cwd/exec paths. Restore every shared volume
        // before allowing container init, while Actor Start remains withheld.
        let containers = self.containers.read().await;
        for (id, spec) in specs {
            budget(context)?;
            tokio::time::timeout_at(context.deadline, containers[&id].create_prepared(spec))
                .await??;
        }
        Ok(())
    }

    pub(crate) async fn verify_cold_tasks(
        &self,
        tasks: &[SandboxRestoreTask],
        deadline: Instant,
    ) -> Result<()> {
        let containers = tokio::time::timeout_at(deadline, self.containers.read()).await?;
        anyhow::ensure!(
            tasks.len() == containers.len(),
            "prepared cold task inventory changed"
        );
        for task in tasks {
            containers
                .get(&task.task_id)
                .context("prepared cold task disappeared")?
                .verify_cold_task(deadline)
                .await?;
        }
        Ok(())
    }

    pub(crate) async fn abort_memory_tasks(&self, deadline: Instant) -> Result<()> {
        let mut session = tokio::time::timeout_at(deadline, self.checkpoint.lock()).await?;
        let containers = tokio::time::timeout_at(deadline, self.containers.read()).await?;
        for container in containers.values() {
            container.retire_checkpoint(deadline).await?;
        }
        session.event_guards.clear();
        Ok(())
    }
    pub(crate) async fn retire_checkpoint_tasks(&self, context: &CheckpointContext) -> Result<()> {
        let mut session = tokio::time::timeout_at(context.deadline, self.checkpoint.lock()).await?;
        let tasks: HashSet<_> = context.operation.task_ids.iter().cloned().collect();
        session.check_owner(&context.operation.identity.operation_id, &tasks)?;
        if session.retired {
            return Ok(());
        }
        anyhow::ensure!(
            session.operation_id.as_deref()
                == Some(context.operation.identity.operation_id.as_str())
                && session.tasks == tasks
                && session.event_guards.len() == tasks.len()
                && (context.operation.plan.fidelity == Fidelity::Memory || session.paused == tasks),
            "source task hold is incomplete"
        );
        let containers = tokio::time::timeout_at(context.deadline, self.containers.read()).await?;
        for task in &context.operation.task_ids {
            containers
                .get(task)
                .context("source task disappeared")?
                .retire_checkpoint(context.deadline)
                .await?;
        }
        session.event_guards.clear();
        session.retired = true;
        Ok(())
    }
    pub(crate) async fn verify_checkpoint_agent(
        &self,
        deadline: Instant,
        fidelity: Fidelity,
    ) -> Result<()> {
        let features =
            self.checkpoint_agent_verified
                .get_or_try_init(|| async {
                    let details = tokio::time::timeout_at(
                        deadline,
                        self.agent
                            .get_guest_details(agent::GetGuestDetailsRequest::default()),
                    )
                    .await
                    .map_err(|_| {
                        Error::SandboxOperationDeadline("checking guest freezer capability".into())
                    })??;
                    let (supported, filesystem_sync) =
                        details
                            .agent_details
                            .map(|details| {
                                (
                                    details.extra_features.iter().any(|feature| {
                                        feature == agent::AGENT_FEATURE_SANDBOX_FREEZER
                                    }),
                                    details.extra_features.iter().any(|feature| {
                                        feature == agent::AGENT_FEATURE_FILESYSTEM_SYNC
                                    }),
                                )
                            })
                            .unwrap_or_default();
                    if !supported {
                        return Err(Error::SandboxOperationUnsupported(
                            "Agent does not confirm workload freezer completion".into(),
                        )
                        .into());
                    }
                    Ok::<_, anyhow::Error>(AgentSnapshotFeatures { filesystem_sync })
                })
                .await?;
        if fidelity != Fidelity::Memory && !features.filesystem_sync {
            return Err(Error::SandboxOperationUnsupported(
                "Agent does not support shared-filesystem writeback".into(),
            )
            .into());
        }
        Ok(())
    }

    pub(crate) async fn resolve_checkpoint_storage(
        &self,
        context: &CheckpointContext,
    ) -> Result<BoundStoragePlan> {
        budget(context)?;
        let containers = tokio::time::timeout_at(context.deadline, self.containers.read())
            .await
            .map_err(|_| {
                Error::SandboxOperationDeadline("reading storage task inventory".into())
            })?;
        let requested: HashSet<_> = context.operation.task_ids.iter().collect();
        anyhow::ensure!(
            requested.len() == containers.len()
                && containers.keys().all(|task| requested.contains(task)),
            "storage task inventory differs from admission"
        );
        let mut registered = Vec::with_capacity(containers.len());
        for (task, container) in containers.iter() {
            container.validate_snapshot_policies(&context.operation.plan)?;
            registered.push((
                task.clone(),
                container
                    .checkpoint_storage(&context.operation.plan.activation_id, context.deadline)
                    .await?,
            ));
        }
        BoundStoragePlan::resolve(
            &context.operation.plan,
            &context.operation.task_ids,
            registered,
        )
    }
}

#[async_trait]
impl ContainerCheckpointRestore for VirtContainerManager {
    async fn prepare_checkpoint_tasks(
        &self,
        tasks: &mut [SandboxCheckpointTask],
        context: &CheckpointContext,
    ) -> Result<()> {
        budget(context)?;
        let recovering = context.operation.phase != Phase::Admitted;
        if context.operation.plan.fidelity != Fidelity::Memory && !recovering {
            self.verify_checkpoint_agent(context.deadline, context.operation.plan.fidelity)
                .await?;
        } else if context.operation.plan.fidelity != Fidelity::Memory
            && self.checkpoint_agent_verified.get().is_none()
        {
            return Err(Error::SandboxOperationPrecondition(
                "checkpoint Agent ownership was lost".into(),
            )
            .into());
        }
        let session = tokio::time::timeout_at(context.deadline, self.checkpoint.lock())
            .await
            .map_err(|_| Error::SandboxOperationDeadline("waiting for task ownership".into()))?;
        if !session.uncertain.is_empty() {
            return Err(Error::SandboxOperationPrecondition(
                "task freezer outcome requires supervised source teardown".into(),
            )
            .into());
        }
        if recovering
            && session.operation_id.as_deref()
                != Some(context.operation.identity.operation_id.as_str())
        {
            return Err(Error::SandboxOperationPrecondition(
                "checkpoint task ownership was lost".into(),
            )
            .into());
        }
        let containers = tokio::time::timeout_at(context.deadline, self.containers.read())
            .await
            .map_err(|_| {
                Error::SandboxOperationDeadline("reading checkpoint task inventory".into())
            })?;
        let requested = task_inventory(tasks, containers.keys())?;
        session.check_owner(&context.operation.identity.operation_id, &requested)?;
        for task in tasks {
            let container = containers
                .get(&task.task_id)
                .context("checkpoint task disappeared")?;
            task.rootfs_device_id = container
                .checkpoint_profile(recovering, context.deadline)
                .await?;
        }
        Ok(())
    }

    async fn pause_checkpoint_tasks(
        &self,
        tasks: &[SandboxCheckpointTask],
        context: &CheckpointContext,
    ) -> Result<()> {
        budget(context)?;
        let mut session = tokio::time::timeout_at(context.deadline, self.checkpoint.lock())
            .await
            .map_err(|_| Error::SandboxOperationDeadline("waiting for task ownership".into()))?;
        let id = &context.operation.identity.operation_id;
        let containers = tokio::time::timeout_at(context.deadline, self.containers.read())
            .await
            .map_err(|_| Error::SandboxOperationDeadline("reading task inventory".into()))?;
        let requested = task_inventory(tasks, containers.keys())?;
        session.check_owner(id, &requested)?;
        // Check every task before the first Agent effect. A preexisting pause
        // belongs to its caller and must not be adopted by this transaction.
        for task in tasks {
            containers[&task.task_id]
                .checkpoint_profile(session.paused.contains(&task.task_id), context.deadline)
                .await?;
        }
        session.operation_id = Some(id.clone());
        session.tasks = requested;
        for task in tasks {
            budget(context)?;
            if !session.event_guards.contains_key(&task.task_id) {
                let guard = containers[&task.task_id]
                    .checkpoint_event_guard(context.deadline)
                    .await?;
                session.event_guards.insert(task.task_id.clone(), guard);
            }
        }
        if context.operation.plan.fidelity == Fidelity::Memory {
            // Native capture stops every vCPU and device writer. Keep Guest
            // cgroups runnable in RAM so Agent and applications resume together.
            return Ok(());
        }
        if session.paused.is_empty() {
            if let Err(error) = self
                .agent
                .freeze_sandbox(
                    tasks.iter().map(|task| task.task_id.clone()).collect(),
                    true,
                    context.deadline,
                )
                .await
            {
                session.uncertain = session.tasks.clone();
                return Err(sandbox_freezer_error(error));
            }
            session.paused = session.tasks.clone();
            for task in tasks {
                if let Err(error) = containers[&task.task_id]
                    .record_checkpoint_freeze(true, context.deadline)
                    .await
                {
                    session.uncertain = session.tasks.clone();
                    return Err(error);
                }
            }
        }
        if context.operation.plan.fidelity != Fidelity::Memory {
            budget(context)?;
            self.agent.sync_filesystem(context.deadline).await?;
        }
        Ok(())
    }

    async fn resume_checkpoint_tasks(
        &self,
        tasks: &[SandboxCheckpointTask],
        context: &CheckpointContext,
    ) -> Result<()> {
        let started = std::time::Instant::now();
        budget(context)?;
        let mut session = tokio::time::timeout_at(context.deadline, self.checkpoint.lock())
            .await
            .map_err(|_| Error::SandboxOperationDeadline("waiting for task ownership".into()))?;
        let containers = tokio::time::timeout_at(context.deadline, self.containers.read())
            .await
            .map_err(|_| Error::SandboxOperationDeadline("reading task inventory".into()))?;
        let requested = task_inventory(tasks, containers.keys())?;
        session.check_owner(&context.operation.identity.operation_id, &requested)?;
        let cold_restore = context.operation.identity.kind
            == common::snapshot::operation::OperationKind::Restore
            && context.operation.plan.fidelity != Fidelity::Memory;
        let memory_restore = context.operation.identity.kind
            == common::snapshot::operation::OperationKind::Restore
            && context.operation.plan.fidelity == Fidelity::Memory;
        if !session.paused.is_empty() {
            anyhow::ensure!(
                session.paused == session.tasks,
                "paused task inventory is incomplete"
            );
            if memory_restore {
                // Complete has resumed the VM and connected the Agent. Guest
                // tasks already run; attach IO and update only host Task state.
                for task in tasks {
                    if let Err(error) = containers[&task.task_id]
                        .activate_memory_task(self.containers.clone(), context.deadline)
                        .await
                    {
                        session.uncertain = session.tasks.clone();
                        return Err(error);
                    }
                }
                session.paused.clear();
                return Ok(());
            }
            // Cold tasks wait in exec.fifo under the frozen parent. Queue every
            // Start before opening the barrier, so none can execute early.
            if cold_restore {
                for task in tasks {
                    let process = common::types::ContainerProcess::new(&task.task_id, "")?;
                    let started = tokio::time::timeout_at(
                        context.deadline,
                        containers[&task.task_id].start(self.containers.clone(), &process),
                    )
                    .await;
                    if !matches!(&started, Ok(Ok(()))) {
                        session.uncertain = session.tasks.clone();
                        started??;
                    }
                }
            }
            if let Err(error) = self
                .agent
                .freeze_sandbox(
                    tasks.iter().map(|task| task.task_id.clone()).collect(),
                    false,
                    context.deadline,
                )
                .await
            {
                session.uncertain = session.tasks.clone();
                return Err(sandbox_freezer_error(error));
            }
            if !cold_restore {
                for task in tasks {
                    if let Err(error) = containers[&task.task_id]
                        .record_checkpoint_freeze(false, context.deadline)
                        .await
                    {
                        session.uncertain = session.tasks.clone();
                        return Err(error);
                    }
                }
            }
            session.paused.clear();
        }
        if context.operation.identity.kind != common::snapshot::operation::OperationKind::Restore {
            *session = CheckpointTasks::default();
        }
        info!(sl!(), "sandbox snapshot phase";
            "operation_id" => context.operation.identity.operation_id.as_str(),
            "sandbox_id" => context.operation.identity.sandbox_id.as_str(),
            "generation" => context.operation.sequence,
            "phase" => "tasks-resume",
            "tasks" => tasks.len(),
            "duration_ms" => started.elapsed().as_secs_f64() * 1000.0);
        Ok(())
    }

    async fn restore_tasks(
        &self,
        tasks: &[SandboxRestoreTask],
        restored: &[RestoredSandboxTask],
        context: &CheckpointContext,
    ) -> Result<()> {
        if context.operation.plan.fidelity != Fidelity::Memory {
            self.verify_checkpoint_agent(context.deadline, context.operation.plan.fidelity)
                .await?;
        }
        let started = std::time::Instant::now();
        let mut session = tokio::time::timeout_at(context.deadline, self.checkpoint.lock()).await?;
        if session.operation_id.as_deref() == Some(context.operation.identity.operation_id.as_str())
            && session.paused.len() == tasks.len()
            && session.uncertain.is_empty()
        {
            return Ok(());
        }
        anyhow::ensure!(
            session.operation_id.is_none(),
            "restored task adoption is already owned"
        );
        let pid = tokio::time::timeout_at(context.deadline, self.get_vmm_master_tid()).await??;
        let mut containers =
            tokio::time::timeout_at(context.deadline, self.containers.write()).await?;
        let ids: HashSet<_> = tasks.iter().map(|task| task.task_id.clone()).collect();
        anyhow::ensure!(
            ids.len() == tasks.len()
                && ids.len() == containers.len()
                && restored.len() == tasks.len()
                && containers.keys().all(|id| ids.contains(id)),
            "restore task inventory differs"
        );
        for task in tasks {
            anyhow::ensure!(
                restored.iter().any(|entry| entry.task_id == task.task_id
                    && entry.checkpoint_key == task.checkpoint_key
                    && entry.rootfs_device_id.is_empty()),
                "restored task binding differs"
            );
        }
        session.operation_id = Some(context.operation.identity.operation_id.clone());
        session.tasks = ids;
        for task in tasks {
            let guard = containers[&task.task_id]
                .checkpoint_event_guard(context.deadline)
                .await?;
            session.event_guards.insert(task.task_id.clone(), guard);
        }
        if context.operation.plan.fidelity != Fidelity::Memory {
            let inventory = tasks.iter().map(|task| task.task_id.clone()).collect();
            if let Err(error) = self
                .agent
                .freeze_sandbox(inventory, true, context.deadline)
                .await
            {
                session.uncertain = session.tasks.clone();
                return Err(sandbox_freezer_error(error));
            }
        }
        for task in tasks {
            let container = containers
                .get_mut(&task.task_id)
                .context("prepared task disappeared")?;
            if context.operation.plan.fidelity == Fidelity::Memory {
                container.prepare_memory_task(pid, context.deadline).await?;
            } else {
                container.verify_cold_task(context.deadline).await?;
            }
            session.paused.insert(task.task_id.clone());
        }
        info!(sl!(), "sandbox snapshot phase";
            "operation_id" => context.operation.identity.operation_id.as_str(),
            "sandbox_id" => context.operation.identity.sandbox_id.as_str(),
            "generation" => context.operation.sequence,
            "phase" => "restore-tasks-adopt",
            "tasks" => tasks.len(),
            "duration_ms" => started.elapsed().as_secs_f64() * 1000.0);
        Ok(())
    }

    async fn commit_restore_tasks(&self, context: &CheckpointContext) -> Result<()> {
        let mut session = tokio::time::timeout_at(context.deadline, self.checkpoint.lock()).await?;
        if session.operation_id.as_deref() != Some(context.operation.identity.operation_id.as_str())
        {
            return Ok(());
        }
        anyhow::ensure!(
            session.paused.is_empty(),
            "restore exit publication is not ready to commit"
        );
        self.restore_pending
            .store(false, std::sync::atomic::Ordering::Release);
        *session = CheckpointTasks::default();
        Ok(())
    }
}

fn sandbox_freezer_error(error: anyhow::Error) -> anyhow::Error {
    use containerd_shim_protos::ttrpc::{Code, Error as RpcError};
    if matches!(error.downcast_ref::<RpcError>(), Some(RpcError::RpcStatus(status)) if status.code() == Code::DEADLINE_EXCEEDED)
    {
        return anyhow::Error::new(Error::SandboxOperationDeadline(
            "waiting for Sandbox freezer completion".into(),
        ))
        .context(error);
    }
    error.context("Sandbox freezer outcome")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_inventory_requires_every_live_task_exactly_once() {
        let task = |id: &str| SandboxCheckpointTask {
            checkpoint_key: id.into(),
            task_id: id.into(),
            rootfs_device_id: None,
        };
        let registered = vec!["main".to_string(), "sidecar".to_string()];
        for tasks in [
            vec![],
            vec![task("main")],
            vec![task("main"), task("main")],
            vec![task("main"), task("other")],
        ] {
            assert!(task_inventory(&tasks, registered.iter()).is_err());
        }
        let tasks = vec![task("sidecar"), task("main")];
        assert_eq!(task_inventory(&tasks, registered.iter()).unwrap().len(), 2);
    }

    #[test]
    fn checkpoint_freezer_owner_survives_partial_freeze_and_lost_replies() {
        let tasks: HashSet<_> = ["main".to_string(), "sidecar".to_string()]
            .iter()
            .cloned()
            .collect();
        let mut session = CheckpointTasks {
            operation_id: Some("capture-one".into()),
            tasks: tasks.clone(),
            ..Default::default()
        };
        session.paused.insert("main".into());
        session.check_owner("capture-one", &tasks).unwrap();
        assert!(session.check_owner("capture-two", &tasks).is_err());
        let partial = ["main".to_string()].iter().cloned().collect();
        assert!(session.check_owner("capture-one", &partial).is_err());
        session.uncertain.insert("sidecar".into());
        assert!(session.check_owner("capture-one", &tasks).is_err());
        assert!(session.check_owner("capture-two", &tasks).is_err());
        assert!(session.paused.contains("main"));
    }
}

#[cfg(test)]
#[path = "checkpoint_exit_tests.rs"]
mod exit_tests;
