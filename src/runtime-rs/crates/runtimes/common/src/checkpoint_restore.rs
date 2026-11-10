// Copyright (c) 2026 Ant Group
//
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;

use crate::snapshot::{operation::OperationRecord, SourceDisposition};
use crate::types::{
    CheckpointSandboxRequest, RestoreSandboxInfo, RestoreSandboxRequest, RestoredSandboxTask,
    SandboxCheckpointTask, SandboxRestoreTask,
};

pub const RESTORE_PHASE_OPTION: &str = "io.containerd.pod-restore.phase";
pub const RESTORE_PHASE_PREPARE: &str = "prepare";
pub const RESTORE_PHASE_COMPLETE: &str = "complete";

/// Bound admission and the current call's finite native/cleanup budget.
pub struct CheckpointContext {
    pub operation: OperationRecord,
    pub deadline: tokio::time::Instant,
}

/// Optional Pod-level checkpoint/restore operations supplied by a sandbox runtime.
#[async_trait]
pub trait SandboxCheckpointRestore: Send + Sync {
    /// Validate the exact backend/device/storage profile without changing it.
    async fn validate_checkpoint_sandbox(
        &self,
        req: &CheckpointSandboxRequest,
        context: &CheckpointContext,
    ) -> Result<()>;
    /// Freeze all native writers, capture and durably seal the complete payload.
    /// Keep the hold on success. Repeated calls reconcile the same operation.
    /// The stored admission deadline forbids new capture work after expiry;
    /// a later call budget permits only reconciliation of existing effects.
    async fn checkpoint_sandbox(
        &self,
        req: &CheckpointSandboxRequest,
        context: &CheckpointContext,
    ) -> Result<()>;
    /// Resume native execution, or confirm all VM resources have been released.
    /// Release must never resume the guest. Repeated calls must be idempotent.
    async fn finish_checkpoint_sandbox(
        &self,
        req: &CheckpointSandboxRequest,
        context: &CheckpointContext,
        disposition: SourceDisposition,
    ) -> Result<()>;
    async fn validate_restore_sandbox(
        &self,
        req: &RestoreSandboxRequest,
        context: &CheckpointContext,
    ) -> Result<()>;
    async fn prepare_restore_sandbox(
        &self,
        req: &RestoreSandboxRequest,
        context: &CheckpointContext,
    ) -> Result<RestoreSandboxInfo>;
    async fn complete_restore_sandbox(
        &self,
        req: &RestoreSandboxRequest,
        context: &CheckpointContext,
    ) -> Result<RestoreSandboxInfo>;
    async fn cleanup_restore_sandbox(&self, context: &CheckpointContext) -> Result<()>;
    /// Join capture jobs and release an unsealed hold, leaving the source able
    /// to resume its tasks. Reject a sealed payload, including a lost capture
    /// reply. Failure or uncertainty must return an error.
    async fn cleanup_sandbox_checkpoint(
        &self,
        req: &CheckpointSandboxRequest,
        context: &CheckpointContext,
    ) -> Result<()>;
}

/// Optional task operations needed to checkpoint and restore an entire sandbox.
#[async_trait]
pub trait ContainerCheckpointRestore: Send + Sync {
    /// Resolve the exact task inventory without changing task state. New
    /// operations accept only the qualified running profile; retries recover
    /// metadata locally while the VM may be held.
    async fn prepare_checkpoint_tasks(
        &self,
        tasks: &mut [SandboxCheckpointTask],
        context: &CheckpointContext,
    ) -> Result<()>;
    /// Retain the admitted task inventory and exit guards. Lower fidelities
    /// freeze Guest tasks; MEMORY relies on the subsequent native VM hold.
    async fn pause_checkpoint_tasks(
        &self,
        tasks: &[SandboxCheckpointTask],
        context: &CheckpointContext,
    ) -> Result<()>;
    /// Restore host Task state and IO after native execution is ready. Lower
    /// fidelities also release their Guest workload barrier.
    async fn resume_checkpoint_tasks(
        &self,
        tasks: &[SandboxCheckpointTask],
        context: &CheckpointContext,
    ) -> Result<()>;
    async fn restore_tasks(
        &self,
        tasks: &[SandboxRestoreTask],
        restored: &[RestoredSandboxTask],
        context: &CheckpointContext,
    ) -> Result<()>;
    /// Release exit publishers only after the activated result is durable.
    async fn commit_restore_tasks(&self, context: &CheckpointContext) -> Result<()>;
}

/// A complete Pod-level checkpoint/restore capability for one runtime instance.
#[derive(Clone)]
pub struct CheckpointRestoreRuntime {
    pub sandbox: Arc<dyn SandboxCheckpointRestore>,
    pub container_manager: Arc<dyn ContainerCheckpointRestore>,
}
