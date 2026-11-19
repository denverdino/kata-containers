// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    convert::TryInto,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use common::{
    error::Error,
    snapshot::{
        operation::{
            AdmissionRejected, OperationFence, OperationGate, OperationIdentity, OperationJournal,
            OperationKind, OperationRecord, Outcome, Phase,
        },
        SnapshotOutcomeUnknown, SourceDisposition,
    },
    types::{CheckpointSandboxRequest, SandboxRequest, SandboxResponse},
    CheckpointContext, CheckpointRestoreRuntime,
};
use tokio::{sync::OwnedSemaphorePermit, task::JoinHandle, time::Instant};

const CLEANUP_BUDGET: Duration = Duration::from_secs(20);

fn capture_phase(identity: &OperationIdentity, phase: &str, started: Instant) {
    slog::info!(slog_scope::logger(), "sandbox capture journal phase";
        "sandbox_id" => identity.sandbox_id.as_str(),
        "operation_id" => identity.operation_id.as_str(),
        "phase" => phase,
        "duration_ms" => started.elapsed().as_secs_f64() * 1000.0,
    );
}

pub(crate) enum ResultLookup {
    Completed(SandboxResponse),
    CheckpointJournal(OperationJournal, OwnedSemaphorePermit),
    Absent,
}

pub(crate) async fn replay_result(
    req: &SandboxRequest,
    gate: Arc<OperationGate>,
    journal_io: Arc<tokio::sync::Semaphore>,
    deadline: Instant,
    active_runtime: impl FnOnce() -> Result<Option<CheckpointRestoreRuntime>> + Send + 'static,
) -> Result<ResultLookup> {
    use common::snapshot::{OPERATION_ID_OPTION, STORAGE_PLAN_OPTION};

    let query = match req {
        SandboxRequest::CheckpointSandbox(request) => request.is_result_query()?,
        _ => false,
    };
    let (identity, plan_path, mut task_ids, prepare) = match req {
        SandboxRequest::CheckpointSandbox(request) => {
            if !request.options.contains_key(OPERATION_ID_OPTION) {
                return Ok(ResultLookup::Absent);
            }
            let Some(plan) = request.options.get(STORAGE_PLAN_OPTION) else {
                return Ok(ResultLookup::Absent);
            };
            (
                if query {
                    OperationIdentity {
                        sandbox_id: request.sandbox_id.clone(),
                        operation_id: request.options[OPERATION_ID_OPTION].clone(),
                        kind: OperationKind::Suspend,
                        request: serde_json::json!({"output_path": request.output_path}),
                    }
                } else {
                    OperationIdentity::checkpoint(request)?
                },
                PathBuf::from(plan),
                request
                    .tasks
                    .iter()
                    .map(|task| task.task_id.clone())
                    .collect::<Vec<_>>(),
                false,
            )
        }
        SandboxRequest::RestoreSandbox(request) => {
            if !request.options.contains_key(OPERATION_ID_OPTION) {
                return Ok(ResultLookup::Absent);
            }
            let Some(plan) = request.options.get(STORAGE_PLAN_OPTION) else {
                return Ok(ResultLookup::Absent);
            };
            (
                OperationIdentity::restore(request)?,
                PathBuf::from(plan),
                request
                    .tasks
                    .iter()
                    .map(|task| task.task_id.clone())
                    .collect::<Vec<_>>(),
                request
                    .options
                    .get(common::RESTORE_PHASE_OPTION)
                    .map(String::as_str)
                    == Some(common::RESTORE_PHASE_PREPARE),
            )
        }
        _ => unreachable!(),
    };
    task_ids.sort();
    let handle = tokio::runtime::Handle::current();
    let permit = tokio::time::timeout_at(deadline, journal_io.acquire_owned())
        .await
        .map_err(|_| Error::SandboxOperationDeadline("waiting for terminal-result reader".into()))?
        .context("terminal-result reader is closed")?;
    let replay = tokio::task::spawn_blocking(move || -> Result<ResultLookup> {
        let input_root = plan_path.parent().context("storage plan has no parent")?;
        let started = Instant::now();
        let journal = OperationJournal::open_existing(input_root, &identity.sandbox_id)?;
        let record = match &journal {
            Some(journal) => journal.get(&identity.operation_id)?,
            None => None,
        };
        let checkpoint = identity.kind != OperationKind::Restore && !query;
        if checkpoint {
            capture_phase(&identity, "lookup", started);
        }
        let pending = || match journal {
            Some(journal) if checkpoint => ResultLookup::CheckpointJournal(journal, permit),
            _ => ResultLookup::Absent,
        };
        let Some(record) = record else {
            if query {
                return Err(Error::SandboxOperationNotFound(identity.operation_id.clone()).into());
            }
            return Ok(pending());
        };
        let matches = if query {
            record.identity.sandbox_id == identity.sandbox_id
                && record.identity.kind == OperationKind::Suspend
                && record.identity.request.get("output_path") == identity.request.get("output_path")
                && record.plan_path == plan_path
        } else {
            record.matches_request(&identity, &plan_path, &task_ids)
        };
        if !matches {
            return Err(Error::SandboxOperationPrecondition(
                "operation ID was reused with different inputs".into(),
            )
            .into());
        }
        if record.phase != Phase::Completed {
            if query {
                return Err(Error::SandboxOperationPrecondition(
                    "capture result is not complete".into(),
                )
                .into());
            }
            return Ok(pending());
        }
        if record.identity.kind == OperationKind::Restore
            && record.outcome == Some(Outcome::Activated)
        {
            if let Some(runtime) = active_runtime()? {
                handle.block_on(runtime.container_manager.commit_restore_tasks(
                    &common::CheckpointContext {
                        operation: record.clone(),
                        deadline,
                    },
                ))?;
            }
        }
        gate.acknowledge_terminal(
            &record.identity.operation_id,
            record.outcome.context("terminal outcome is missing")?,
        );
        if prepare && record.outcome == Some(Outcome::Activated) {
            return Err(Error::SandboxOperationPrecondition(
                "restore already completed; prepare cannot be repeated".into(),
            )
            .into());
        }
        terminal_response(record, "the operation failed").map(ResultLookup::Completed)
    });
    tokio::time::timeout_at(deadline, replay)
        .await
        .map_err(|_| Error::SandboxOperationDeadline("reading terminal result".into()))?
        .context("terminal-result reader failed")?
}

fn terminal_response(record: OperationRecord, failure: &str) -> Result<SandboxResponse> {
    match (record.identity.kind, record.outcome) {
        (OperationKind::Checkpoint, Some(Outcome::Resumed))
        | (OperationKind::Suspend, Some(Outcome::Released)) => {
            Ok(SandboxResponse::CheckpointSandbox)
        }
        (OperationKind::Restore, Some(Outcome::Activated)) => Ok(SandboxResponse::RestoreSandbox(
            record
                .restore_result
                .context("terminal restore result is missing")?,
        )),
        (_, Some(Outcome::FailedRunning | Outcome::FailedReleased | Outcome::Rejected)) => Err(
            Error::SandboxOperationPrecondition(record.error.unwrap_or_else(|| failure.into()))
                .into(),
        ),
        _ => anyhow::bail!("invalid terminal operation result"),
    }
}

#[derive(Default)]
pub(crate) struct RestoreExpiry {
    pending: Mutex<Option<(String, JoinHandle<()>)>>,
}

impl RestoreExpiry {
    fn schedule(&self, operation_id: &str, start: impl FnOnce() -> JoinHandle<()>) {
        let mut pending = self.pending.lock().expect("restore expiry lock poisoned");
        if pending
            .as_ref()
            .is_some_and(|(id, task)| id == operation_id && !task.is_finished())
        {
            return;
        }
        if let Some((_, previous)) = pending.replace((operation_id.to_owned(), start())) {
            previous.abort();
        }
    }

    fn cancel(&self, operation_id: &str) {
        let mut pending = self.pending.lock().expect("restore expiry lock poisoned");
        if pending.as_ref().is_some_and(|(id, _)| id == operation_id) {
            if let Some((_, task)) = pending.take() {
                task.abort();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn task_id(&self) -> Option<tokio::task::Id> {
        self.pending
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, task)| task.id())
    }
}

pub(crate) async fn restore<F>(
    runtime: F,
    gate: Arc<OperationGate>,
    journal_io: Arc<tokio::sync::Semaphore>,
    expiry: Arc<RestoreExpiry>,
    request: common::types::RestoreSandboxRequest,
    deadline: Instant,
) -> Result<SandboxResponse>
where
    F: std::future::Future<Output = Result<CheckpointRestoreRuntime>> + Send + 'static,
{
    let identity = OperationIdentity::restore(&request)?;
    let options = request.validate()?;
    let stage = options.stage;
    let plan_path = options
        .storage_plan
        .context("restore requires storage-plan")?;
    let permit = tokio::time::timeout_at(deadline, journal_io.clone().acquire_owned()).await??;
    let fence = gate.begin(&identity.operation_id, deadline).await?;
    let handle = tokio::runtime::Handle::current();
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // Initialization cannot start until this operation holds the fence.
        // Its host setup can overlap journal IO; both precede VM preparation.
        let initialization = handle.spawn(runtime);
        let admission = (|| {
            let input_root = Path::new(&plan_path)
                .parent()
                .context("storage plan has no parent")?
                .to_path_buf();
            let mut journal = OperationJournal::open(&input_root, &identity.sandbox_id)?;
            let end = unix_ms()?
                .checked_add(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .try_into()?,
                )
                .context("restore deadline overflow")?;
            let tasks: Vec<_> = request
                .tasks
                .iter()
                .map(|task| task.task_id.clone())
                .collect();
            let record = journal.admit(identity, Path::new(&plan_path), &tasks, end)?;
            Ok::<_, anyhow::Error>((journal, record, input_root))
        })();
        // Retain the fence and journal permit until initialization has joined,
        // including when admission fails or the caller has already timed out.
        let initialized = handle
            .block_on(initialization)
            .context("restore runtime initialization task failed")
            .and_then(|result| result);
        let (mut journal, record, input_root) = match admission {
            Ok(admission) => admission,
            Err(error) => {
                if let Err(initialization_error) = initialized {
                    return Err(initialization_error.context(SnapshotOutcomeUnknown(
                        "runtime initialization did not complete".into(),
                    )));
                }
                if error.is::<AdmissionRejected>() {
                    fence.reject_admission();
                }
                return Err(error);
            }
        };
        let runtime = match initialized {
            Ok(runtime) => runtime,
            Err(error) => {
                let rejected = matches!(
                    error.downcast_ref::<Error>(),
                    Some(Error::SandboxOperationUnsupported(_))
                ) && record.phase == Phase::Admitted
                    && !record.uncertain;
                if record.phase != Phase::Completed {
                    journal.advance(
                        &record.identity.operation_id,
                        if rejected {
                            Phase::Completed
                        } else {
                            Phase::OutcomeUnknown
                        },
                        rejected.then_some(Outcome::Rejected),
                        Some(error_text(&error)),
                    )?;
                }
                if rejected {
                    fence.reject_admission();
                    return Err(error);
                }
                return Err(error.context(SnapshotOutcomeUnknown(
                    "runtime initialization did not complete".into(),
                )));
            }
        };
        handle.block_on(async move {
            let operation_id = record.identity.operation_id.clone();
            let result = run_restore(
                &runtime,
                &mut journal,
                &request,
                record,
                fence,
                deadline,
                &expiry,
            )
            .await;
            if matches!(gate.status().phase, None | Some(Phase::Completed)) {
                expiry.cancel(&operation_id);
            }
            if result.is_ok() && stage == common::snapshot::RestoreStage::Prepare {
                let record = journal
                    .get(&operation_id)?
                    .context("restore record disappeared")?;
                expiry.schedule(&operation_id, || {
                    tokio::spawn(expire_restore(
                        runtime, gate, journal_io, input_root, record,
                    ))
                });
            }
            result
        })
    });
    tokio::time::timeout_at(deadline, worker)
        .await
        .map_err(|_| Error::SandboxOperationDeadline("waiting for restore result".into()))?
        .context("restore supervisor failed")?
}

pub(super) async fn expire_restore(
    runtime: CheckpointRestoreRuntime,
    gate: Arc<OperationGate>,
    journal_io: Arc<tokio::sync::Semaphore>,
    input_root: PathBuf,
    record: OperationRecord,
) {
    let remaining = match unix_ms() {
        Ok(now) => record.deadline_unix_ms.saturating_sub(now),
        Err(_) => 0,
    };
    tokio::time::sleep_until(Instant::now() + Duration::from_millis(remaining)).await;
    let deadline = Instant::now() + CLEANUP_BUDGET;
    let Ok(Ok(permit)) = tokio::time::timeout_at(deadline, journal_io.acquire_owned()).await else {
        return;
    };
    let Ok(fence) = gate.begin(&record.identity.operation_id, deadline).await else {
        return;
    };
    let handle = tokio::runtime::Handle::current();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        handle.block_on(async move {
            let mut journal = OperationJournal::open(&input_root, &record.identity.sandbox_id)?;
            let current = journal
                .get(&record.identity.operation_id)?
                .context("prepared restore record disappeared")?;
            if current.phase != Phase::Prepared {
                fence.reject_admission();
                return Ok::<_, anyhow::Error>(());
            }
            let context = CheckpointContext {
                operation: current,
                deadline,
            };
            cleanup_failed_restore(
                &runtime,
                &mut journal,
                context,
                fence,
                anyhow::anyhow!("prepared restore lease expired"),
            )
            .await?;
            Ok(())
        })
    })
    .await;
    if !matches!(result, Ok(Ok(()))) {
        error!(
            sl!(),
            "prepared restore cleanup did not complete: {:?}", result
        );
    }
}

async fn run_restore(
    runtime: &CheckpointRestoreRuntime,
    journal: &mut OperationJournal,
    request: &common::types::RestoreSandboxRequest,
    record: OperationRecord,
    fence: OperationFence,
    caller_deadline: Instant,
    expiry: &RestoreExpiry,
) -> Result<SandboxResponse> {
    use common::snapshot::RestoreStage;
    let stage = request.validate()?.stage;
    let id = record.identity.operation_id.clone();
    let reconcile_prepared = record.phase == Phase::Prepared;
    let remaining = Duration::from_millis(record.deadline_unix_ms.saturating_sub(unix_ms()?));
    let mut context = CheckpointContext {
        operation: record,
        deadline: caller_deadline.min(Instant::now() + remaining),
    };
    fence.set_phase(context.operation.phase);
    if context.operation.phase == Phase::Completed {
        if context.operation.outcome == Some(Outcome::Activated) {
            anyhow::ensure!(stage != RestoreStage::Prepare, "restore already completed");
            runtime
                .container_manager
                .commit_restore_tasks(&context)
                .await?;
            fence.finish(None);
            return terminal_response(context.operation, "restore operation already failed");
        }
        fence.finish(Some(Phase::Completed));
        anyhow::bail!("restore operation already failed");
    }
    if context.operation.phase == Phase::Admitted {
        if stage == RestoreStage::Complete {
            // Complete cannot construct a fresh VM or adopt a new operation.
            journal.advance(
                &id,
                Phase::Completed,
                Some(Outcome::Rejected),
                Some("restore must be prepared before complete".into()),
            )?;
            fence.reject_admission();
            anyhow::bail!("restore must be prepared before complete");
        }
        if !context.operation.uncertain {
            let validation = async {
                require_budget(&context)?;
                runtime
                    .sandbox
                    .validate_restore_sandbox(request, &context)
                    .await
            }
            .await;
            if let Err(error) = validation {
                journal.advance(
                    &id,
                    Phase::Completed,
                    Some(Outcome::Rejected),
                    Some(error_text(&error)),
                )?;
                fence.reject_admission();
                return Err(error);
            }
            // Durable before the first host or native side effect.
            context.operation = journal.advance(&id, Phase::OutcomeUnknown, None, None)?;
        }
        let preparation = async {
            require_budget(&context)?;
            let info = runtime
                .sandbox
                .prepare_restore_sandbox(request, &context)
                .await?;
            runtime
                .container_manager
                .restore_tasks(&request.tasks, &info.tasks, &context)
                .await?;
            Ok::<_, anyhow::Error>(info)
        }
        .await;
        let info = match preparation {
            Ok(info) => info,
            Err(error) => return fail_restore(runtime, journal, context, fence, error).await,
        };
        context.operation = journal.prepare_restore(&id, info)?;
        fence.set_phase(Phase::Prepared);
    }
    if reconcile_prepared {
        let reconciled = async {
            require_budget(&context)?;
            let info = runtime
                .sandbox
                .prepare_restore_sandbox(request, &context)
                .await?;
            anyhow::ensure!(
                Some(&info) == context.operation.restore_result.as_ref(),
                "prepared restore ownership changed"
            );
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = reconciled {
            return fail_restore(runtime, journal, context, fence, error).await;
        }
    }
    if stage == RestoreStage::Prepare {
        anyhow::ensure!(
            context.operation.phase == Phase::Prepared && !context.operation.uncertain,
            "restore is not safely prepared"
        );
        if Instant::now() >= context.deadline {
            return fail_restore(
                runtime,
                journal,
                context,
                fence,
                anyhow::anyhow!("prepared restore lease expired"),
            )
            .await;
        }
        let info = context
            .operation
            .restore_result
            .clone()
            .context("prepared result is missing")?;
        fence.finish(Some(Phase::Prepared));
        return Ok(SandboxResponse::RestoreSandbox(info));
    }
    if context.operation.phase == Phase::Prepared {
        context.operation = journal.advance(&id, Phase::Activating, None, None)?;
        fence.set_phase(Phase::Activating);
    }
    anyhow::ensure!(
        context.operation.phase == Phase::Activating,
        "restore activation phase is invalid"
    );
    let activation = async {
        require_budget(&context)?;
        let info = runtime
            .sandbox
            .complete_restore_sandbox(request, &context)
            .await?;
        let tasks: Vec<_> = request
            .tasks
            .iter()
            .map(|task| common::types::SandboxCheckpointTask {
                checkpoint_key: task.checkpoint_key.clone(),
                task_id: task.task_id.clone(),
                rootfs_device_id: None,
            })
            .collect();
        runtime
            .container_manager
            .resume_checkpoint_tasks(&tasks, &context)
            .await?;
        Ok::<_, anyhow::Error>(info)
    }
    .await;
    let info = match activation {
        Ok(info) => info,
        Err(error) => return fail_restore(runtime, journal, context, fence, error).await,
    };
    context.operation = journal.advance(&id, Phase::Completed, Some(Outcome::Activated), None)?;
    expiry.cancel(&id);
    runtime
        .container_manager
        .commit_restore_tasks(&context)
        .await?;
    fence.finish(None);
    Ok(SandboxResponse::RestoreSandbox(info))
}

async fn fail_restore(
    runtime: &CheckpointRestoreRuntime,
    journal: &mut OperationJournal,
    mut context: CheckpointContext,
    fence: OperationFence,
    error: anyhow::Error,
) -> Result<SandboxResponse> {
    context.deadline = Instant::now() + CLEANUP_BUDGET;
    Err(cleanup_failed_restore(runtime, journal, context, fence, error).await?)
}

async fn cleanup_failed_restore(
    runtime: &CheckpointRestoreRuntime,
    journal: &mut OperationJournal,
    context: CheckpointContext,
    fence: OperationFence,
    error: anyhow::Error,
) -> Result<anyhow::Error> {
    let id = &context.operation.identity.operation_id;
    match runtime.sandbox.cleanup_restore_sandbox(&context).await {
        Ok(()) => {
            journal.advance(
                id,
                Phase::Completed,
                Some(Outcome::FailedReleased),
                Some(error_text(&error)),
            )?;
            fence.finish(Some(Phase::Completed));
            Ok(error)
        }
        Err(cleanup) => {
            journal.advance(id, Phase::OutcomeUnknown, None, Some(error_text(&cleanup)))?;
            Err(error.context(format!("restore cleanup unconfirmed: {cleanup:#}")))
        }
    }
}

fn unix_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()
        .context("operation clock overflow")
}

/// A timed-out caller never drops an in-flight effect or its admission fence.
/// All journal IO stays on this one blocking job; native implementations must
/// supervise their own jobs and honor the finite context budget.
pub(crate) async fn checkpoint(
    runtime: CheckpointRestoreRuntime,
    gate: Arc<OperationGate>,
    journal_io: Arc<tokio::sync::Semaphore>,
    request: CheckpointSandboxRequest,
    deadline: Instant,
    existing: Option<(OperationJournal, OwnedSemaphorePermit)>,
) -> Result<SandboxResponse> {
    let identity = OperationIdentity::checkpoint(&request)?;
    let plan_path = request
        .validate()?
        .storage_plan
        .context("checkpoint requires storage-plan")?;
    let (existing, journal_permit) = match existing {
        Some((journal, permit)) => (Some(journal), permit),
        None => {
            let permit = tokio::time::timeout_at(deadline, journal_io.acquire_owned())
                .await
                .map_err(|_| {
                    Error::SandboxOperationDeadline("waiting for checkpoint journal IO".into())
                })?
                .context("checkpoint journal IO is closed")?;
            (None, permit)
        }
    };
    let fence = gate.begin(&identity.operation_id, deadline).await?;
    let handle = tokio::runtime::Handle::current();
    let worker = tokio::task::spawn_blocking(move || {
        let _journal_permit = journal_permit;
        handle.block_on(async move {
            let input_root = Path::new(&plan_path)
                .parent()
                .context("storage plan has no parent")?;
            let started = Instant::now();
            let phase = if existing.is_some() { "reuse" } else { "open" };
            let mut journal = match existing {
                Some(mut journal) => {
                    journal.prepare_admission()?;
                    journal
                }
                None => OperationJournal::open(input_root, &identity.sandbox_id)?,
            };
            capture_phase(&identity, phase, started);
            let remaining = deadline.saturating_duration_since(Instant::now());
            let end = unix_ms()?
                .checked_add(remaining.as_millis().try_into()?)
                .context("operation deadline overflow")?;
            let tasks: Vec<_> = request
                .tasks
                .iter()
                .map(|task| task.task_id.clone())
                .collect();
            let started = Instant::now();
            let record = match journal.admit(identity, Path::new(&plan_path), &tasks, end) {
                Ok(record) => record,
                Err(error) if error.is::<AdmissionRejected>() => {
                    fence.reject_admission();
                    return Err(error);
                }
                Err(error) => return Err(error),
            };
            capture_phase(&record.identity, "admit", started);
            run_checkpoint(&runtime, &mut journal, request, record, fence, deadline).await
        })
    });
    tokio::time::timeout_at(deadline, worker)
        .await
        .map_err(|_| Error::SandboxOperationDeadline("waiting for checkpoint result".into()))?
        .context("checkpoint supervisor failed")?
}

async fn run_checkpoint(
    runtime: &CheckpointRestoreRuntime,
    journal: &mut OperationJournal,
    mut request: CheckpointSandboxRequest,
    record: OperationRecord,
    fence: OperationFence,
    caller_deadline: Instant,
) -> Result<SandboxResponse> {
    let operation_id = record.identity.operation_id.clone();
    let disposition = match record.identity.kind {
        OperationKind::Checkpoint => SourceDisposition::Resume,
        OperationKind::Suspend => SourceDisposition::Release,
        OperationKind::Restore => unreachable!(),
    };
    if record.phase == Phase::Completed {
        if record.outcome == Some(Outcome::Rejected) {
            fence.reject_admission();
        } else {
            let phase = match record.outcome {
                Some(Outcome::Resumed | Outcome::FailedRunning) => None,
                _ => Some(Phase::Completed),
            };
            fence.finish(phase);
        }
        return terminal_response(record, "checkpoint failed");
    }
    let remaining = Duration::from_millis(record.deadline_unix_ms.saturating_sub(unix_ms()?));
    let deadline = caller_deadline.min(Instant::now() + remaining);
    let mut context = CheckpointContext {
        operation: record,
        deadline,
    };
    fence.set_phase(context.operation.phase);

    if matches!(context.operation.phase, Phase::Admitted | Phase::Capturing) {
        // Retry budgets permit reconciliation/cleanup; they never authorize a
        // new capture past the original durable deadline.
        if context.operation.uncertain || context.operation.phase == Phase::Capturing {
            context.deadline = caller_deadline.min(Instant::now() + CLEANUP_BUDGET);
        }
        if context.operation.phase == Phase::Admitted && context.operation.uncertain {
            return Err(Error::SandboxOperationPrecondition(
                "native preflight outcome requires supervised source teardown".into(),
            )
            .into());
        }
        if context.operation.phase == Phase::Admitted {
            let started = Instant::now();
            let preflight: Result<()> = async {
                require_budget(&context)?;
                runtime
                    .sandbox
                    .validate_checkpoint_sandbox(&request, &context)
                    .await?;
                runtime
                    .container_manager
                    .prepare_checkpoint_tasks(&mut request.tasks, &context)
                    .await?;
                require_budget(&context)?;
                Ok(())
            }
            .await;
            if let Err(error) = preflight {
                if error.is::<SnapshotOutcomeUnknown>() {
                    journal.advance(
                        &operation_id,
                        Phase::OutcomeUnknown,
                        None,
                        Some(error_text(&error)),
                    )?;
                    return Err(error);
                }
                journal.advance(
                    &operation_id,
                    Phase::Completed,
                    Some(Outcome::Rejected),
                    Some(error_text(&error)),
                )?;
                fence.reject_admission();
                return Err(error);
            }
            capture_phase(&context.operation.identity, "preflight", started);
            let started = Instant::now();
            context.operation = journal.advance(&operation_id, Phase::Capturing, None, None)?;
            capture_phase(&context.operation.identity, "capturing", started);
            fence.set_phase(Phase::Capturing);
        } else {
            // Recover only local task metadata; no task state may change here.
            runtime
                .container_manager
                .prepare_checkpoint_tasks(&mut request.tasks, &context)
                .await?;
        }
        let capture = async {
            // Native/task implementations reconcile partial freezes and lost
            // capture replies using the bound operation, never a new generation.
            runtime
                .container_manager
                .pause_checkpoint_tasks(&request.tasks, &context)
                .await?;
            runtime.sandbox.checkpoint_sandbox(&request, &context).await
        }
        .await;
        if let Err(error) = capture {
            return rollback(runtime, journal, &request, context, fence, error).await;
        }
        // If this sync fails, retain the hold and the closed gate. Cleanup
        // cannot assume that a visible candidate is unsealed.
        let started = Instant::now();
        context.operation = journal.advance(&operation_id, Phase::Sealed, None, None)?;
        capture_phase(&context.operation.identity, "sealed", started);
        fence.set_phase(Phase::Sealed);
    }

    context.deadline = Instant::now() + CLEANUP_BUDGET;
    if context.operation.phase == Phase::Sealed {
        let started = Instant::now();
        context.operation = journal.advance(&operation_id, Phase::Finishing, None, None)?;
        capture_phase(&context.operation.identity, "finishing", started);
        fence.set_phase(Phase::Finishing);
    }
    anyhow::ensure!(
        context.operation.phase == Phase::Finishing,
        "invalid checkpoint recovery phase"
    );
    let finish = async {
        runtime
            .sandbox
            .finish_checkpoint_sandbox(&request, &context, disposition)
            .await?;
        if disposition == SourceDisposition::Resume {
            runtime
                .container_manager
                .resume_checkpoint_tasks(&request.tasks, &context)
                .await?;
        }
        Ok(())
    }
    .await;
    if let Err(error) = finish {
        journal.advance(
            &operation_id,
            Phase::OutcomeUnknown,
            None,
            Some(error_text(&error)),
        )?;
        return Err(error);
    }
    let outcome = match disposition {
        SourceDisposition::Resume => Outcome::Resumed,
        SourceDisposition::Release => Outcome::Released,
    };
    let started = Instant::now();
    let completed = journal.advance(&operation_id, Phase::Completed, Some(outcome), None)?;
    capture_phase(&completed.identity, "completed", started);
    fence.finish(if disposition == SourceDisposition::Resume {
        None
    } else {
        Some(Phase::Completed)
    });
    Ok(SandboxResponse::CheckpointSandbox)
}

fn require_budget(context: &CheckpointContext) -> Result<()> {
    if Instant::now() >= context.deadline || unix_ms()? >= context.operation.deadline_unix_ms {
        return Err(Error::SandboxOperationDeadline("before native capture".into()).into());
    }
    Ok(())
}

async fn rollback(
    runtime: &CheckpointRestoreRuntime,
    journal: &mut OperationJournal,
    request: &CheckpointSandboxRequest,
    mut context: CheckpointContext,
    fence: OperationFence,
    error: anyhow::Error,
) -> Result<SandboxResponse> {
    context.deadline = Instant::now() + CLEANUP_BUDGET;
    let cleanup = async {
        // This must reject a sealed payload, including a lost capture reply.
        runtime
            .sandbox
            .cleanup_sandbox_checkpoint(request, &context)
            .await?;
        runtime
            .container_manager
            .resume_checkpoint_tasks(&request.tasks, &context)
            .await
    }
    .await;
    let id = &context.operation.identity.operation_id;
    match cleanup {
        Ok(()) => {
            journal.advance(
                id,
                Phase::Completed,
                Some(Outcome::FailedRunning),
                Some(error_text(&error)),
            )?;
            fence.finish(None);
            Err(error)
        }
        Err(cleanup_error) => {
            journal.advance(
                id,
                Phase::OutcomeUnknown,
                None,
                Some(error_text(&cleanup_error)),
            )?;
            Err(error.context(format!("source reconciliation failed: {cleanup_error:#}")))
        }
    }
}

fn error_text(error: &anyhow::Error) -> String {
    let mut text = format!("{error:#}");
    if text.len() > 4096 {
        let mut boundary = 4096;
        while !text.is_char_boundary(boundary) {
            boundary -= 1;
        }
        text.truncate(boundary);
    }
    text
}
