// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashSet,
    ffi::{CString, OsStr},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::fd::AsRawFd,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::{Arc, Mutex},
};

use anyhow::{ensure, Context, Result};
use kata_sys_util::validate::verify_id;
use nix::{
    fcntl::{Flock, FlockArg},
    libc,
    unistd::geteuid,
};
use safe_path::PinnedPathBuf;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{
    sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock},
    time::Instant,
};

use crate::error::Error;
use crate::types::{CheckpointSandboxRequest, RestoreSandboxInfo, RestoreSandboxRequest};

const MAX_DOCUMENT: usize = 2 * 1024 * 1024;
const MAX_BOOTSTRAP_ENTRIES: usize = 1040;

fn precondition(message: &str) -> anyhow::Error {
    Error::SandboxOperationPrecondition(message.into()).into()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Checkpoint,
    Suspend,
    Restore,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Admitted,
    Capturing,
    Sealed,
    Finishing,
    Prepared,
    Activating,
    Completed,
    Closing,
    OutcomeUnknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Resumed,
    Released,
    Activated,
    FailedRunning,
    FailedReleased,
    Rejected,
}

#[derive(Debug, thiserror::Error)]
#[error("snapshot admission rejected before mutation")]
pub struct AdmissionRejected;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fidelity {
    Memory,
    Rootfs,
    Volumes,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoragePolicy {
    Immutable,
    Private,
    ExternalLive,
    Regenerated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageKind {
    Rootfs,
    Volume,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageResource {
    pub id: String,
    pub kind: StorageKind,
    pub policy: StoragePolicy,
    pub tasks: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePlan {
    pub version: u32,
    pub activation_id: String,
    pub fidelity: Fidelity,
    pub resources: Vec<StorageResource>,
}

impl StoragePlan {
    fn normalize(&mut self, tasks: &[String]) -> Result<()> {
        check_id(&self.activation_id)?;
        ensure!(self.version == 1, "unsupported storage plan version");
        ensure!(
            !self.resources.is_empty() && self.resources.len() <= 256,
            "invalid storage resource count"
        );
        let task_set: HashSet<_> = tasks.iter().collect();
        for task in tasks {
            check_id(task)?;
        }
        ensure!(
            !task_set.is_empty() && task_set.len() == tasks.len() && tasks.len() <= 128,
            "invalid operation task set"
        );
        let mut ids = HashSet::new();
        let mut rootfs_tasks = HashSet::new();
        for resource in &mut self.resources {
            check_id(&resource.id)?;
            ensure!(
                ids.insert(resource.id.clone()),
                "duplicate storage resource ID"
            );
            ensure!(
                !resource.tasks.is_empty() && resource.tasks.len() <= 128,
                "invalid storage task count"
            );
            resource.tasks.sort();
            for (index, task) in resource.tasks.iter().enumerate() {
                ensure!(
                    task_set.contains(task),
                    "storage references an unknown task"
                );
                ensure!(
                    index == 0 || task != &resource.tasks[index - 1],
                    "duplicate storage task"
                );
                if resource.kind == StorageKind::Rootfs {
                    ensure!(
                        rootfs_tasks.insert(task.clone()),
                        "multiple rootfs resources for a task"
                    );
                }
            }
            if resource.kind == StorageKind::Rootfs {
                ensure!(
                    resource.policy == StoragePolicy::Private,
                    "rootfs changes require private capture policy"
                );
            }
        }
        ensure!(
            rootfs_tasks.len() == task_set.len(),
            "storage plan omits a task rootfs"
        );
        self.resources.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(())
    }
}

fn check_id(id: &str) -> Result<()> {
    ensure!(id.len() <= 128, "operation identity exceeds size limit");
    verify_id(id).context("invalid operation identity")
}

/// Caller inputs exclude transport deadlines and the restore phase. Both phases
/// bind the same request, including the original storage-plan reference.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationIdentity {
    pub sandbox_id: String,
    pub operation_id: String,
    pub kind: OperationKind,
    pub request: Value,
}

impl OperationIdentity {
    pub fn checkpoint(request: &CheckpointSandboxRequest) -> Result<Self> {
        let options = request.validate()?;
        let operation_id = options
            .operation_id
            .context("retryable checkpoint requires operation-id")?;
        let mut tasks: Vec<_> = request
            .tasks
            .iter()
            .map(|task| (&task.checkpoint_key, &task.task_id))
            .collect();
        tasks.sort();
        Ok(Self {
            sandbox_id: request.sandbox_id.clone(),
            operation_id,
            kind: match options.intent {
                super::SnapshotIntent::Checkpoint => OperationKind::Checkpoint,
                super::SnapshotIntent::Suspend => OperationKind::Suspend,
            },
            request: serde_json::json!({"output_path": request.output_path,
                "tasks": tasks, "options": request.options}),
        })
    }

    pub fn restore(request: &RestoreSandboxRequest) -> Result<Self> {
        let options = request.validate()?;
        let staged = options.stage != super::RestoreStage::Single;
        let operation_id = options
            .operation_id
            .context("retryable restore requires operation-id")?;
        let mut tasks: Vec<_> = request.tasks.iter().collect();
        tasks.sort_by(|left, right| left.checkpoint_key.cmp(&right.checkpoint_key));
        let tasks: Vec<_> = tasks
            .iter()
            .map(|task| {
                serde_json::json!({
                    "checkpoint_key": task.checkpoint_key, "task_id": task.task_id,
                    "bundle": task.bundle, "terminal": task.terminal,
                    "stdin": task.stdin, "stdout": task.stdout, "stderr": task.stderr,
                    "options_type_url": task.options_type_url, "options": task.options,
                })
            })
            .collect();
        let mut options = request.options.clone();
        options.remove(crate::RESTORE_PHASE_OPTION);
        let sandbox = &request.sandbox_config;
        Ok(Self {
            sandbox_id: sandbox.sandbox_id.clone(),
            operation_id,
            kind: OperationKind::Restore,
            request: serde_json::json!({"checkpoint_path": request.checkpoint_path, "staged": staged,
            "tasks": tasks, "options": options, "sandbox": {
                "hostname": sandbox.hostname, "dns": sandbox.dns,
                "netns": sandbox.network_env.netns,
                "network_created": sandbox.network_env.network_created,
                "annotations": sandbox.annotations, "hooks": sandbox.hooks,
                "state": sandbox.state, "shm_size": sandbox.shm_size,
            }}),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRecord {
    pub version: u32,
    pub sequence: u64,
    pub identity: OperationIdentity,
    pub plan: StoragePlan,
    pub plan_path: std::path::PathBuf,
    pub task_ids: Vec<String>,
    pub deadline_unix_ms: u64,
    pub phase: Phase,
    pub candidate_sealed: bool,
    pub uncertain: bool,
    pub outcome: Option<Outcome>,
    pub error: Option<String>,
    pub restore_result: Option<RestoreSandboxInfo>,
}

impl OperationRecord {
    pub fn matches_request(
        &self,
        identity: &OperationIdentity,
        plan_path: &Path,
        task_ids: &[String],
    ) -> bool {
        &self.identity == identity && self.plan_path == plan_path && self.task_ids.as_slice() == task_ids
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "unsupported operation record version");
        ensure!(self.sequence > 0, "operation sequence is missing");
        check_id(&self.identity.sandbox_id)?;
        check_id(&self.identity.operation_id)?;
        let mut plan = self.plan.clone();
        plan.normalize(&self.task_ids)?;
        ensure!(plan == self.plan, "stored storage plan is not normalized");
        ensure!(
            !matches!(self.phase, Phase::OutcomeUnknown | Phase::Closing),
            "uncertainty must retain the last operation phase"
        );
        ensure!(
            !self.uncertain || self.phase != Phase::Completed,
            "terminal outcome is uncertain"
        );
        ensure!(self.deadline_unix_ms > 0, "missing operation deadline");
        ensure!(
            self.error
                .as_ref()
                .map_or(true, |error| error.len() <= 4096),
            "operation error exceeds size limit"
        );
        ensure!(
            (self.phase == Phase::Completed) == self.outcome.is_some(),
            "terminal phase and outcome disagree"
        );
        if self.phase == Phase::Sealed {
            ensure!(self.candidate_sealed, "sealed phase lacks a candidate");
        }
        if self.identity.kind == OperationKind::Restore
            && (matches!(self.phase, Phase::Prepared | Phase::Activating)
                || self.outcome == Some(Outcome::Activated))
        {
            ensure!(
                self.restore_result.is_some(),
                "restore result has not been recorded"
            );
        }
        if let Some(result) = &self.restore_result {
            ensure!(
                self.identity.kind == OperationKind::Restore && result.pid > 0,
                "invalid restore result"
            );
            ensure!(
                result.spec.len() <= 1024 * 1024 && result.spec_type_url.len() <= 1024,
                "restore response exceeds size limit"
            );
            let mut ids = Vec::new();
            let mut keys = HashSet::new();
            let expected = self
                .identity
                .request
                .get("tasks")
                .and_then(Value::as_array)
                .context("restore identity task inventory is missing")?;
            let mut bindings = std::collections::HashMap::new();
            for task in expected {
                let key = task
                    .get("checkpoint_key")
                    .and_then(Value::as_str)
                    .context("restore checkpoint key is missing")?;
                let id = task
                    .get("task_id")
                    .and_then(Value::as_str)
                    .context("restore task ID is missing")?;
                ensure!(
                    bindings.insert(key, id).is_none(),
                    "duplicate restore identity key"
                );
            }
            for task in &result.tasks {
                check_id(&task.task_id)?;
                check_id(&task.checkpoint_key)?;
                ensure!(
                    keys.insert(&task.checkpoint_key) && task.rootfs_device_id.len() <= 4096,
                    "invalid restored task metadata"
                );
                ids.push(task.task_id.clone());
                ensure!(
                    bindings.get(task.checkpoint_key.as_str()).copied()
                        == Some(task.task_id.as_str()),
                    "restore result checkpoint key is bound to a different task"
                );
            }
            ids.sort();
            ensure!(
                ids == self.task_ids && bindings.len() == ids.len(),
                "restore result task set differs from admission"
            );
        }
        match self.outcome {
            Some(Outcome::Resumed) => ensure!(
                self.identity.kind == OperationKind::Checkpoint && self.candidate_sealed,
                "invalid resumed outcome"
            ),
            Some(Outcome::Released) => ensure!(
                self.identity.kind == OperationKind::Suspend && self.candidate_sealed,
                "invalid released outcome"
            ),
            Some(Outcome::Activated) => ensure!(
                self.identity.kind == OperationKind::Restore,
                "invalid activated outcome"
            ),
            Some(Outcome::FailedRunning) => ensure!(
                !(self.identity.kind == OperationKind::Suspend && self.candidate_sealed),
                "a sealed Suspend cannot resume its source"
            ),
            Some(Outcome::Rejected) => ensure!(
                !self.candidate_sealed,
                "sealed operation cannot be rejected"
            ),
            _ => {}
        }
        Ok(())
    }
}

/// Files live in caller-owned private input storage, outside the immutable
/// snapshot payload and Kata's source-shim cleanup directory. IO is synchronous;
/// callers must supervise it on a blocking task and retain the operation fence.
pub struct OperationJournal {
    input_root: PinnedPathBuf,
    operations: PinnedPathBuf,
    root: PinnedPathBuf,
    results: PinnedPathBuf,
    _lock: Flock<File>,
    poisoned: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActiveOperation {
    operation_id: String,
    sequence: u64,
}

impl OperationJournal {
    pub fn open_existing(input_root: &Path, sandbox_id: &str) -> Result<Option<Self>> {
        check_id(sandbox_id)?;
        let input_root = match PinnedPathBuf::from_path(input_root) {
            Ok(root) => root,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        private_directory(&input_root)?;
        let Some(operations) = existing_child(&input_root, ".kata-snapshot-operations")? else {
            return Ok(None);
        };
        let Some(root) = existing_child(&operations, sandbox_id)? else {
            return Ok(None);
        };
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root.as_path().join("lock"))
        {
            Ok(file) => file,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && !has_operation_records(&root, None)? =>
            {
                return Ok(None)
            }
            Err(error) => return Err(error).context("open existing operation lock"),
        };
        ensure!(
            file.metadata()?.is_file(),
            "operation lock is not a regular file"
        );
        // The caller supervises this read on a bounded blocking worker. Waiting
        // preserves historical replay even while another operation owns the VM.
        let lock = Flock::lock(file, FlockArg::LockExclusive)
            .map_err(|(_, error)| std::io::Error::from_raw_os_error(error as i32))
            .context("lock existing operation journal")?;
        let results = match existing_child(&root, "results")? {
            Some(results) => results,
            None if !has_operation_records(&root, None)? => return Ok(None),
            None => anyhow::bail!("operation results directory is missing"),
        };
        // A previous rename may be visible after an interrupted directory sync.
        // Re-establish durability before acknowledging its result.
        for directory in [&input_root, &operations, &root, &results].iter() {
            sync_directory(directory)?;
        }
        Ok(Some(Self {
            input_root,
            operations,
            root,
            results,
            _lock: lock,
            poisoned: false,
        }))
    }

    pub fn open(input_root: &Path, sandbox_id: &str) -> Result<Self> {
        check_id(sandbox_id)?;
        let root_input =
            PinnedPathBuf::from_path(input_root).context("pin operation input root")?;
        private_directory(&root_input)?;
        let operations = private_child(&root_input, ".kata-snapshot-operations")?;
        let root = private_child(&operations, sandbox_id)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root.as_path().join("lock"))?;
        ensure!(
            file.metadata()?.is_file(),
            "operation lock is not a regular file"
        );
        let lock = Flock::lock(file, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, error)| std::io::Error::from_raw_os_error(error as i32))
            .context("lock operation journal")?;
        let results = private_child(&root, "results")?;
        probe_noreplace(&results)?;
        // The probe syncs results. Persist the remaining directory entries after
        // creating the hierarchy, before any admission can acknowledge it.
        for directory in [&root, &operations, &root_input].iter() {
            sync_directory(directory)?;
        }
        let mut journal = Self {
            input_root: root_input,
            operations,
            root,
            results,
            _lock: lock,
            poisoned: false,
        };
        journal.initialize_active()?;
        Ok(journal)
    }

    /// An existing journal is already locked and synced by `open_existing`.
    pub fn prepare_admission(&mut self) -> Result<()> {
        for pinned in [
            &self.input_root,
            &self.operations,
            &self.root,
            &self.results,
        ] {
            let current = PinnedPathBuf::from_path(pinned.target())?;
            private_directory(&current)?;
            let (expected, found) = (pinned.metadata()?, current.metadata()?);
            ensure!(
                expected.dev() == found.dev() && expected.ino() == found.ino(),
                "operation journal directory changed during lookup"
            );
        }
        let expected = self._lock.metadata()?;
        let found = fs::symlink_metadata(self.root.as_path().join("lock"))?;
        ensure!(
            found.is_file() && expected.dev() == found.dev() && expected.ino() == found.ino(),
            "operation journal lock changed during lookup"
        );
        probe_noreplace(&self.results)?;
        self.initialize_active()
    }

    fn initialize_active(&mut self) -> Result<()> {
        if self.active()?.is_none() && !has_operation_records(&self.root, Some(&self.results))? {
            // A durable empty predecessor distinguishes interrupted first
            // admission from a missing or corrupted execution index.
            self.write_active(&ActiveOperation {
                operation_id: String::new(),
                sequence: 0,
            })?;
        }
        Ok(())
    }

    pub fn get(&self, operation_id: &str) -> Result<Option<OperationRecord>> {
        check_id(operation_id)?;
        ensure!(
            !self.poisoned,
            "operation journal requires reconciliation after IO failure"
        );
        let path = self.root.as_path().join(format!("{operation_id}.json"));
        let bytes = match read_document(&path) {
            Ok(bytes) => bytes,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                ensure!(
                    optional_document(
                        &self.results.as_path().join(format!("{operation_id}.json"))
                    )?
                    .is_none(),
                    "terminal result exists without its admission record"
                );
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let mut record: OperationRecord = serde_json::from_slice(&bytes)?;
        record.validate()?;
        ensure!(
            record.phase != Phase::Completed,
            "terminal result must be separate from progress"
        );
        if let Some(result) =
            optional_document(&self.results.as_path().join(format!("{operation_id}.json")))?
        {
            let terminal: OperationRecord = serde_json::from_slice(&result)?;
            terminal.validate()?;
            ensure!(
                terminal.phase == Phase::Completed
                    && terminal.sequence == record.sequence
                    && terminal.identity == record.identity
                    && terminal.plan == record.plan
                    && terminal.plan_path == record.plan_path
                    && terminal.task_ids == record.task_ids
                    && terminal.deadline_unix_ms == record.deadline_unix_ms
                    && terminal.candidate_sealed == record.candidate_sealed
                    && terminal.restore_result == record.restore_result,
                "terminal result differs from its admitted operation"
            );
            record = terminal;
        }
        ensure!(
            record.plan_path.parent() == Some(self.input_root.target()),
            "operation storage plan belongs to another input root"
        );
        ensure!(
            record.identity.operation_id == operation_id
                && self.root.target().file_name() == Some(OsStr::new(&record.identity.sandbox_id)),
            "operation record identity does not match its location"
        );
        Ok(Some(record))
    }

    pub fn admit(
        &mut self,
        identity: OperationIdentity,
        plan_path: &Path,
        tasks: &[String],
        deadline_unix_ms: u64,
    ) -> Result<OperationRecord> {
        check_id(&identity.operation_id)?;
        check_id(&identity.sandbox_id)?;
        let mut task_ids = tasks.to_vec();
        task_ids.sort();
        if let Some(record) = self.get(&identity.operation_id)? {
            if !record.matches_request(&identity, plan_path, &task_ids) {
                return Err(
                    precondition("operation ID was reused with different inputs")
                        .context(AdmissionRejected),
                );
            }
            // The first request consumed the plan. A retry never reopens it or
            // extends the stored deadline, even if the source has disappeared.
            if record.phase != Phase::Completed {
                let active = self
                    .active()?
                    .context("unfinished admission requires reconciliation")?;
                if active.operation_id != record.identity.operation_id
                    || active.sequence != record.sequence
                {
                    ensure!(
                        record.phase == Phase::Admitted
                            && !record.uncertain
                            && active.sequence.checked_add(1) == Some(record.sequence),
                        "unfinished admission cannot replace the active operation"
                    );
                    if active.sequence != 0 {
                        let prior = self
                            .get(&active.operation_id)?
                            .context("active operation record is missing")?;
                        ensure!(
                            prior.phase == Phase::Completed && prior.sequence == active.sequence,
                            "unfinished admission cannot replace a nonterminal operation"
                        );
                    }
                    self.publish_active(&record)?;
                }
            }
            return Ok(record);
        }
        let sequence = if let Some(active) = self.active()? {
            if active.sequence != 0 {
                let previous = self
                    .get(&active.operation_id)?
                    .context("active operation record is missing")?;
                ensure!(
                    previous.sequence == active.sequence,
                    "active operation sequence differs from its record"
                );
                if previous.phase != Phase::Completed {
                    return Err(precondition("another operation requires reconciliation"));
                }
            } else {
                ensure!(
                    !has_operation_records(&self.root, Some(&self.results))?,
                    "first admission requires reconciliation before another operation"
                );
            }
            active
                .sequence
                .checked_add(1)
                .context("operation sequence exhausted")?
        } else {
            anyhow::bail!("operation execution index is missing")
        };
        let parent = plan_path.parent().context("storage plan has no parent")?;
        let root = self.input_root.target();
        ensure!(
            parent == root,
            "storage plan must be directly beneath its input root"
        );
        let file_name = plan_path
            .file_name()
            .context("storage plan has no filename")?;
        let bytes =
            read_document(&self.input_root.as_path().join(file_name)).context(AdmissionRejected)?;
        let mut plan: StoragePlan = serde_json::from_slice(&bytes)
            .context("decode storage plan")
            .context(AdmissionRejected)?;
        plan.normalize(tasks).context(AdmissionRejected)?;
        let record = OperationRecord {
            version: 1,
            sequence,
            identity,
            plan,
            plan_path: plan_path.to_owned(),
            task_ids,
            deadline_unix_ms,
            phase: Phase::Admitted,
            candidate_sealed: false,
            uncertain: false,
            outcome: None,
            error: None,
            restore_result: None,
        };
        self.write(&record)?;
        self.publish_active(&record)?;
        Ok(record)
    }

    pub fn advance(
        &mut self,
        operation_id: &str,
        phase: Phase,
        outcome: Option<Outcome>,
        error: Option<String>,
    ) -> Result<OperationRecord> {
        let mut record = self
            .get(operation_id)?
            .context("operation was not admitted")?;
        ensure!(
            record.phase != Phase::Completed,
            "terminal operation result is immutable"
        );
        self.require_active(&record)?;
        let allowed = match (record.identity.kind, record.phase, phase) {
            (_, _, Phase::OutcomeUnknown) => outcome.is_none(),
            (OperationKind::Restore, Phase::Admitted, Phase::Prepared)
            | (OperationKind::Restore, Phase::Prepared, Phase::Activating)
            | (OperationKind::Restore, Phase::Activating, Phase::Completed) => true,
            (
                OperationKind::Checkpoint | OperationKind::Suspend,
                Phase::Admitted,
                Phase::Capturing,
            )
            | (
                OperationKind::Checkpoint | OperationKind::Suspend,
                Phase::Capturing,
                Phase::Sealed,
            )
            | (
                OperationKind::Checkpoint | OperationKind::Suspend,
                Phase::Sealed,
                Phase::Finishing,
            )
            | (
                OperationKind::Checkpoint | OperationKind::Suspend,
                Phase::Finishing,
                Phase::Completed,
            ) => true,
            (_, Phase::Admitted, Phase::Completed) if outcome == Some(Outcome::Rejected) => true,
            (_, _, Phase::Completed) => matches!(
                outcome,
                Some(Outcome::FailedRunning | Outcome::FailedReleased)
            ),
            _ => false,
        };
        ensure!(allowed, "invalid operation phase transition");
        if phase == Phase::OutcomeUnknown {
            record.uncertain = true;
        } else {
            record.phase = phase;
            record.uncertain = false;
        }
        record.candidate_sealed |= phase == Phase::Sealed;
        record.outcome = outcome;
        record.error = error;
        self.write(&record)?;
        Ok(record)
    }

    pub fn prepare_restore(
        &mut self,
        operation_id: &str,
        result: RestoreSandboxInfo,
    ) -> Result<OperationRecord> {
        let mut record = self
            .get(operation_id)?
            .context("operation was not admitted")?;
        ensure!(
            record.identity.kind == OperationKind::Restore && record.phase == Phase::Admitted,
            "restore preparation requires a reconciled admission"
        );
        self.require_active(&record)?;
        record.phase = Phase::Prepared;
        record.uncertain = false;
        record.restore_result = Some(result);
        self.write(&record)?;
        Ok(record)
    }

    fn active(&self) -> Result<Option<ActiveOperation>> {
        let Some(bytes) = optional_document(&self.root.as_path().join(".active"))? else {
            return Ok(None);
        };
        let active: ActiveOperation = serde_json::from_slice(&bytes)?;
        if active.sequence == 0 {
            ensure!(
                active.operation_id.is_empty(),
                "invalid empty execution index"
            );
        } else {
            check_id(&active.operation_id)?;
        }
        Ok(Some(active))
    }

    fn require_active(&self, record: &OperationRecord) -> Result<()> {
        let active = self
            .active()?
            .context("operation has no execution authority")?;
        ensure!(
            active.operation_id == record.identity.operation_id
                && active.sequence == record.sequence,
            "operation has no execution authority"
        );
        Ok(())
    }

    fn publish_active(&mut self, record: &OperationRecord) -> Result<()> {
        self.write_active(&ActiveOperation {
            operation_id: record.identity.operation_id.clone(),
            sequence: record.sequence,
        })
    }

    fn write_active(&mut self, active: &ActiveOperation) -> Result<()> {
        ensure!(
            !self.poisoned,
            "operation journal requires reconciliation after IO failure"
        );
        let bytes = serde_json::to_vec(active)?;
        let result = persist_document(&self.root, OsStr::new(".active"), &bytes, false);
        if result.is_err() {
            self.poisoned = true;
        }
        result.context("publish operation execution authority")
    }

    fn write(&mut self, record: &OperationRecord) -> Result<()> {
        ensure!(
            !self.poisoned,
            "operation journal requires reconciliation after IO failure"
        );
        record.validate()?;
        ensure!(
            self.root.target().file_name() == Some(OsStr::new(&record.identity.sandbox_id)),
            "operation record belongs to another sandbox"
        );
        let bytes = serde_json::to_vec(record)?;
        ensure!(
            bytes.len() <= MAX_DOCUMENT,
            "operation record exceeds size limit"
        );
        let terminal = record.phase == Phase::Completed;
        let directory = if terminal { &self.results } else { &self.root };
        let name = format!("{}.json", record.identity.operation_id);
        let result = persist_document(directory, OsStr::new(&name), &bytes, terminal);
        if result.is_err() {
            self.poisoned = true;
        }
        result.context("commit operation record")
    }
}

fn persist_document(
    directory: &PinnedPathBuf,
    name: &OsStr,
    bytes: &[u8],
    no_replace: bool,
) -> Result<()> {
    let mut file = tempfile::Builder::new()
        .prefix(".snapshot-")
        .tempfile_in(directory.as_path())?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    if no_replace {
        rename_noreplace(
            &directory.path_fd(),
            file.path()
                .file_name()
                .context("temporary result filename is missing")?,
            name,
        )?;
    } else {
        file.persist(directory.as_path().join(name))
            .map_err(|error| error.error)?;
    }
    sync_directory(directory)
}

fn optional_document(path: &Path) -> Result<Option<Vec<u8>>> {
    match read_document(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn has_operation_records(
    root: &PinnedPathBuf,
    pinned_results: Option<&PinnedPathBuf>,
) -> Result<bool> {
    for (index, entry) in fs::read_dir(root.as_path())?.enumerate() {
        ensure!(
            index <= MAX_BOOTSTRAP_ENTRIES,
            "operation directory exceeds entry limit"
        );
        let entry = entry?;
        if entry.path().extension() == Some(OsStr::new("json")) {
            return Ok(true);
        }
        if entry.file_name() == "results" {
            let reopened;
            let results = match pinned_results {
                Some(results) => results,
                None => {
                    reopened = root.open_child(OsStr::new("results"))?;
                    &reopened
                }
            };
            private_directory(results)?;
            for (index, entry) in fs::read_dir(results.as_path())?.enumerate() {
                ensure!(
                    index <= MAX_BOOTSTRAP_ENTRIES,
                    "too many incomplete result entries"
                );
                let entry = entry?;
                if entry.path().extension() == Some(OsStr::new("json")) {
                    return Ok(true);
                }
                ensure!(
                    entry.file_name().as_bytes().starts_with(b".snapshot-")
                        && entry.file_type()?.is_file(),
                    "unexpected operation result entry"
                );
            }
        }
    }
    Ok(false)
}

/// Atomically publish one child of an already pinned directory without
/// replacing an existing result. The caller supplies the private directory.
pub fn rename_noreplace(
    directory: &impl AsRawFd,
    source: &OsStr,
    destination: &OsStr,
) -> Result<()> {
    for name in [source, destination] {
        let bytes = name.as_bytes();
        ensure!(
            !bytes.is_empty() && bytes != b"." && bytes != b".." && !bytes.contains(&b'/'),
            "rename requires direct child names"
        );
    }
    let source = CString::new(source.as_bytes())?;
    let destination = CString::new(destination.as_bytes())?;
    // Both names are direct children of the pinned private directory. Unlike
    // a hard-link fallback, rename never leaves a second name for the result.
    let status = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            directory.as_raw_fd(),
            source.as_ptr(),
            directory.as_raw_fd(),
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

fn probe_noreplace(directory: &PinnedPathBuf) -> Result<()> {
    let source = tempfile::Builder::new()
        .prefix(".snapshot-probe-")
        .tempfile_in(directory.as_path())?;
    let target = tempfile::Builder::new()
        .prefix(".snapshot-probe-")
        .tempfile_in(directory.as_path())?;
    let target_name = target
        .path()
        .file_name()
        .context("probe filename is missing")?
        .to_owned();
    target.close()?;
    rename_noreplace(
        &directory.path_fd(),
        source
            .path()
            .file_name()
            .context("probe filename is missing")?,
        &target_name,
    )
    .context("operation store requires atomic rename without replacement")?;
    fs::remove_file(directory.as_path().join(target_name))?;
    sync_directory(directory)?;
    Ok(())
}

fn read_document(path: &Path) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == geteuid().as_raw()
            && metadata.mode() & 0o022 == 0,
        "operation input must be an owned regular file without shared writers"
    );
    ensure!(
        metadata.len() <= MAX_DOCUMENT as u64,
        "operation document exceeds size limit"
    );
    let mut bytes = Vec::new();
    file.take((MAX_DOCUMENT + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_DOCUMENT,
        "operation document grew beyond size limit"
    );
    Ok(bytes)
}

fn private_directory(root: &PinnedPathBuf) -> Result<()> {
    let metadata = root.metadata()?;
    ensure!(
        metadata.is_dir() && metadata.uid() == geteuid().as_raw() && metadata.mode() & 0o077 == 0,
        "operation directory must be private and owned"
    );
    Ok(())
}

fn private_child(parent: &PinnedPathBuf, name: &str) -> Result<PinnedPathBuf> {
    let child = match parent.mkdir(OsStr::new(name), 0o700) {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            parent.open_child(OsStr::new(name))?
        }
        Err(error) => return Err(error.into()),
    };
    private_directory(&child)?;
    Ok(child)
}

fn existing_child(parent: &PinnedPathBuf, name: &str) -> Result<Option<PinnedPathBuf>> {
    match parent.open_child(OsStr::new(name)) {
        Ok(child) => {
            private_directory(&child)?;
            Ok(Some(child))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn sync_directory(root: &PinnedPathBuf) -> Result<()> {
    File::open(root.as_path())?
        .sync_all()
        .context("sync operation directory")
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GateStatus {
    pub operation_id: Option<String>,
    pub phase: Option<Phase>,
}

/// Read permits span ordinary mutations. An exclusive operation first drains
/// those permits, then keeps mutations closed across RPCs and uncertain exits.
#[derive(Default)]
pub struct OperationGate {
    mutations: Arc<RwLock<()>>,
    status: Mutex<GateStatus>,
}

impl OperationGate {
    pub fn mutation(self: &Arc<Self>) -> Result<MutationPermit> {
        let permit = self
            .mutations
            .clone()
            .try_read_owned()
            .map_err(|_| precondition("sandbox lifecycle operation is in progress"))?;
        if self.status().phase.is_some() {
            return Err(precondition(
                "sandbox lifecycle requires completion or reconciliation",
            ));
        }
        Ok(MutationPermit {
            gate: self.clone(),
            _permit: permit,
            finished: false,
        })
    }

    pub async fn run<T>(
        self: &Arc<Self>,
        effect: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        let permit = self.mutation()?;
        let result = effect.await;
        permit.complete(&result);
        result
    }

    pub async fn teardown<T>(
        self: &Arc<Self>,
        effect: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        let permit = self
            .mutations
            .clone()
            .try_write_owned()
            .map_err(|_| precondition("active mutations must finish before teardown"))?;
        self.status
            .lock()
            .expect("operation status lock poisoned")
            .phase = Some(Phase::Closing);
        let fence = OperationFence {
            gate: self.clone(),
            _permit: permit,
            finished: false,
            previous: self.status(),
        };
        let result = effect.await;
        if result.is_ok() {
            // Sandbox::shutdown may only have queued its finalizer. Closing
            // admits retries but never proves VM release or reopens mutations.
            fence.finish(Some(Phase::Closing));
        }
        result
    }

    pub fn status(&self) -> GateStatus {
        self.status
            .lock()
            .expect("operation status lock poisoned")
            .clone()
    }

    /// Call under the journal lock after validating the matching immutable
    /// terminal result. This ends a transaction fence, not VM health checks.
    pub fn acknowledge_terminal(self: &Arc<Self>, operation_id: &str, outcome: Outcome) {
        let Ok(_permit) = self.mutations.clone().try_write_owned() else {
            return;
        };
        let mut status = self.status.lock().expect("operation status lock poisoned");
        if status.operation_id.as_deref() != Some(operation_id)
            || status.phase != Some(Phase::OutcomeUnknown)
        {
            return;
        }
        match outcome {
            Outcome::Resumed | Outcome::FailedRunning | Outcome::Rejected | Outcome::Activated => {
                status.operation_id = None;
                status.phase = None;
            }
            Outcome::Released | Outcome::FailedReleased => status.phase = Some(Phase::Completed),
        }
    }

    pub async fn begin(
        self: &Arc<Self>,
        operation_id: &str,
        deadline: Instant,
    ) -> Result<OperationFence> {
        check_id(operation_id)?;
        let permit = tokio::time::timeout_at(deadline, self.mutations.clone().write_owned())
            .await
            .map_err(|_| Error::SandboxOperationDeadline("waiting for active mutations".into()))?;
        if Instant::now() >= deadline {
            return Err(
                Error::SandboxOperationDeadline("before operation admission".into()).into(),
            );
        }
        let mut status = self.status.lock().expect("operation status lock poisoned");
        if status.phase == Some(Phase::Closing) {
            return Err(precondition("sandbox shutdown is in progress"));
        }
        if status.phase.is_some() && status.operation_id.is_none() {
            return Err(precondition(
                "an interrupted mutation requires supervised teardown",
            ));
        }
        if status
            .operation_id
            .as_deref()
            .is_some_and(|active| active != operation_id)
        {
            return Err(precondition("another sandbox operation is active"));
        }
        let previous = status.clone();
        status.operation_id = Some(operation_id.to_owned());
        status.phase.get_or_insert(Phase::Admitted);
        Ok(OperationFence {
            gate: self.clone(),
            _permit: permit,
            finished: false,
            previous,
        })
    }
}

fn known_rejection(error: &anyhow::Error) -> bool {
    use containerd_shim_protos::ttrpc::{Code, Error as RpcError};
    if matches!(
        error.downcast_ref::<Error>(),
        Some(
            Error::ContainerNotFound(_)
                | Error::ProcessNotFound(_)
                | Error::ProcessAlreadyTerminated
                | Error::InvalidSandboxOperation(_)
                | Error::SandboxOperationPrecondition(_)
                | Error::SandboxOperationUnsupported(_)
        )
    ) {
        return true;
    }
    if let Some(rpc_error) = error.downcast_ref::<RpcError>() {
        return matches!(rpc_error, RpcError::RpcStatus(status) if matches!(status.code(), Code::INVALID_ARGUMENT | Code::NOT_FOUND
            | Code::ALREADY_EXISTS | Code::PERMISSION_DENIED | Code::UNAUTHENTICATED
            | Code::FAILED_PRECONDITION | Code::UNIMPLEMENTED));
    }
    error.chain().any(|cause| {
        cause.downcast_ref::<serde_json::Error>().is_some()
            || cause.downcast_ref::<std::io::Error>().is_some_and(|error| {
                matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::PermissionDenied
                        | std::io::ErrorKind::InvalidInput
                        | std::io::ErrorKind::InvalidData
                        | std::io::ErrorKind::AlreadyExists
                )
            })
    })
}

pub struct MutationPermit {
    gate: Arc<OperationGate>,
    _permit: OwnedRwLockReadGuard<()>,
    finished: bool,
}

impl MutationPermit {
    pub fn complete<T>(self, result: &Result<T>) {
        if result
            .as_ref()
            .err()
            .is_none_or(|error| known_rejection(error))
        {
            self.finish();
        }
    }

    pub fn finish(mut self) {
        self.finished = true;
    }
}

impl Drop for MutationPermit {
    fn drop(&mut self) {
        if !self.finished {
            self.gate
                .status
                .lock()
                .expect("operation status lock poisoned")
                .phase = Some(Phase::OutcomeUnknown);
        }
    }
}

pub struct OperationFence {
    gate: Arc<OperationGate>,
    _permit: OwnedRwLockWriteGuard<()>,
    finished: bool,
    previous: GateStatus,
}

impl OperationFence {
    /// Restore admission only after a proven rejection without runtime effects.
    pub fn reject_admission(mut self) {
        *self
            .gate
            .status
            .lock()
            .expect("operation status lock poisoned") = self.previous.clone();
        self.finished = true;
    }

    /// Publish a phase only after its journal update is durable.
    pub fn set_phase(&self, phase: Phase) {
        self.gate
            .status
            .lock()
            .expect("operation status lock poisoned")
            .phase = Some(phase);
    }

    /// Call only after the matching journal update succeeds. A prepared or
    /// suspended sandbox remains closed after the exclusive permit is dropped.
    pub fn finish(mut self, phase: Option<Phase>) {
        let mut status = self
            .gate
            .status
            .lock()
            .expect("operation status lock poisoned");
        status.phase = phase;
        if phase.is_none() {
            status.operation_id = None;
        }
        self.finished = true;
    }
}

impl Drop for OperationFence {
    fn drop(&mut self) {
        if !self.finished {
            let mut status = self
                .gate
                .status
                .lock()
                .expect("operation status lock poisoned");
            if status.phase != Some(Phase::Closing) {
                status.phase = Some(Phase::OutcomeUnknown);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        future::Future,
        os::unix::fs::{symlink, PermissionsExt},
        task::Poll,
        time::Duration,
    };

    fn identity(kind: OperationKind, id: &str) -> OperationIdentity {
        OperationIdentity {
            sandbox_id: "sandbox".into(),
            operation_id: id.into(),
            kind,
            request: if kind == OperationKind::Restore {
                json!({"tasks": [{"checkpoint_key": "main", "task_id": "task"}]})
            } else {
                json!({"output_path": "/private/candidate", "tasks": ["task"]})
            },
        }
    }

    fn write_plan(root: &Path) -> std::path::PathBuf {
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("plan.json");
        fs::write(
            &path,
            serde_json::to_vec(&StoragePlan {
                version: 1,
                activation_id: "activation-1".into(),
                fidelity: Fidelity::Memory,
                resources: vec![StorageResource {
                    id: "task-rootfs".into(),
                    kind: StorageKind::Rootfs,
                    policy: StoragePolicy::Private,
                    tasks: vec!["task".into()],
                }],
            })
            .unwrap(),
        )
        .unwrap();
        path
    }

    fn restored_info() -> RestoreSandboxInfo {
        RestoreSandboxInfo {
            pid: 42,
            created_at: std::time::UNIX_EPOCH + Duration::from_secs(1),
            spec_type_url: "runtime.v1.PodSandboxConfig".into(),
            spec: vec![1, 2],
            tasks: vec![crate::types::RestoredSandboxTask {
                checkpoint_key: "main".into(),
                task_id: "task".into(),
                rootfs_device_id: "rootfs-main".into(),
            }],
        }
    }

    #[test]
    fn snapshot_journal_binds_first_plan_and_replays_without_live_inputs() {
        let root = tempfile::tempdir().unwrap();
        let plan = write_plan(root.path());
        let input = identity(OperationKind::Suspend, "operation-1");
        let tasks = vec!["task".into()];
        let record = {
            let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
            let record = journal.admit(input.clone(), &plan, &tasks, 12345).unwrap();
            fs::write(&plan, b"replacement is not valid JSON").unwrap();
            assert_eq!(
                journal.admit(input.clone(), &plan, &tasks, 99999).unwrap(),
                record
            );
            fs::remove_file(&plan).unwrap();
            assert_eq!(
                journal.admit(input.clone(), &plan, &tasks, 99999).unwrap(),
                record
            );
            let mut changed = input.clone();
            changed.request["output_path"] = json!("/private/different");
            assert!(journal.admit(changed, &plan, &tasks, 99999).is_err());
            let mut changed = input.clone();
            changed.kind = OperationKind::Checkpoint;
            assert!(journal.admit(changed, &plan, &tasks, 99999).is_err());
            record
        };
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        assert_eq!(journal.admit(input, &plan, &tasks, 99999).unwrap(), record);
        assert!(journal
            .admit(
                identity(OperationKind::Suspend, "operation-2"),
                &plan,
                &tasks,
                99999
            )
            .is_err());
    }

    #[test]
    fn snapshot_journal_keeps_disposition_and_terminal_history() {
        for (kind, expected, wrong) in [
            (
                OperationKind::Checkpoint,
                Outcome::Resumed,
                Outcome::Released,
            ),
            (OperationKind::Suspend, Outcome::Released, Outcome::Resumed),
        ] {
            let root = tempfile::tempdir().unwrap();
            let plan = write_plan(root.path());
            let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
            journal
                .admit(
                    identity(kind, "operation-1"),
                    &plan,
                    &["task".into()],
                    12345,
                )
                .unwrap();
            for phase in [Phase::Capturing, Phase::Sealed, Phase::Finishing]
                .iter()
                .copied()
            {
                journal.advance("operation-1", phase, None, None).unwrap();
            }
            assert!(journal
                .advance("operation-1", Phase::Completed, Some(wrong), None)
                .is_err());
            drop(journal);
            let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
            // Reopening never interprets source absence as successful resume or release.
            assert_eq!(
                journal.get("operation-1").unwrap().unwrap().phase,
                Phase::Finishing
            );
            let terminal = journal
                .advance("operation-1", Phase::Completed, Some(expected), None)
                .unwrap();
            assert!(journal
                .advance(
                    "operation-1",
                    Phase::Completed,
                    Some(Outcome::FailedReleased),
                    Some("later source crash".into())
                )
                .is_err());
            fs::remove_file(&plan).unwrap();
            assert_eq!(
                journal
                    .admit(
                        identity(kind, "operation-1"),
                        &plan,
                        &["task".into()],
                        99999
                    )
                    .unwrap(),
                terminal
            );
        }
    }

    #[test]
    fn snapshot_journal_restore_has_one_prepared_operation() {
        let root = tempfile::tempdir().unwrap();
        let plan = write_plan(root.path());
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        journal
            .admit(
                identity(OperationKind::Restore, "restore-1"),
                &plan,
                &["task".into()],
                12345,
            )
            .unwrap();
        assert!(journal
            .advance(
                "restore-1",
                Phase::Completed,
                Some(Outcome::Activated),
                None
            )
            .is_err());
        journal
            .prepare_restore("restore-1", restored_info())
            .unwrap();
        assert!(journal
            .admit(
                identity(OperationKind::Restore, "restore-2"),
                &plan,
                &["task".into()],
                12345
            )
            .is_err());
        journal
            .advance("restore-1", Phase::Activating, None, None)
            .unwrap();
        journal
            .advance(
                "restore-1",
                Phase::Completed,
                Some(Outcome::Activated),
                None,
            )
            .unwrap();
    }

    #[test]
    fn snapshot_journal_rejects_unsafe_inputs_and_concurrent_owners() {
        let root = tempfile::tempdir().unwrap();
        let plan = write_plan(root.path());
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        assert!(OperationJournal::open(root.path(), "sandbox").is_err());
        let linked = root.path().join("linked.json");
        symlink(&plan, &linked).unwrap();
        assert!(journal
            .admit(
                identity(OperationKind::Suspend, "operation-1"),
                &linked,
                &["task".into()],
                12345
            )
            .is_err());
        fs::remove_file(&linked).unwrap();
        fs::hard_link(&plan, &linked).unwrap();
        assert!(journal
            .admit(
                identity(OperationKind::Suspend, "operation-1"),
                &plan,
                &["task".into()],
                12345
            )
            .is_err());
        fs::remove_file(&linked).unwrap();
        fs::set_permissions(&plan, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(journal
            .admit(
                identity(OperationKind::Suspend, "operation-1"),
                &plan,
                &["task".into()],
                12345
            )
            .is_err());
        fs::set_permissions(&plan, fs::Permissions::from_mode(0o600)).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&plan)
            .unwrap()
            .set_len((MAX_DOCUMENT + 1) as u64)
            .unwrap();
        assert!(journal
            .admit(
                identity(OperationKind::Suspend, "operation-1"),
                &plan,
                &["task".into()],
                12345
            )
            .is_err());
        assert!(journal.get("operation-1").unwrap().is_none());
        assert!(OperationJournal::open(root.path(), "../escape").is_err());
    }

    #[test]
    fn snapshot_journal_requires_complete_storage_inventory() {
        let root = tempfile::tempdir().unwrap();
        let plan = write_plan(root.path());
        let bytes = fs::read(&plan).unwrap();
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        for case in [
            "unknown_task",
            "missing_rootfs",
            "duplicate_resource",
            "live_rootfs",
            "unknown_field",
        ]
        .iter()
        {
            let mut value: Value = serde_json::from_slice(&bytes).unwrap();
            match *case {
                "unknown_task" => value["resources"][0]["tasks"] = json!(["other"]),
                "missing_rootfs" => value["resources"][0]["kind"] = json!("volume"),
                "duplicate_resource" => {
                    let resource = value["resources"][0].clone();
                    value["resources"].as_array_mut().unwrap().push(resource);
                }
                "live_rootfs" => value["resources"][0]["policy"] = json!("external_live"),
                "unknown_field" => value["unrecognized"] = json!(true),
                _ => unreachable!(),
            }
            fs::write(&plan, serde_json::to_vec(&value).unwrap()).unwrap();
            assert!(
                journal
                    .admit(
                        identity(OperationKind::Suspend, "operation-1"),
                        &plan,
                        &["task".into()],
                        12345
                    )
                    .is_err(),
                "case {}",
                case
            );
            assert!(journal.get("operation-1").unwrap().is_none());
        }
    }

    #[test]
    fn snapshot_request_identity_normalizes_inventory_and_restore_phase() {
        use super::super::{OPERATION_ID_OPTION, STORAGE_PLAN_OPTION};
        use crate::{
            types::{SandboxCheckpointTask, SandboxConfig, SandboxRestoreTask},
            SandboxNetworkEnv,
        };
        let options = std::collections::HashMap::from([
            (OPERATION_ID_OPTION.into(), "operation-1".into()),
            (STORAGE_PLAN_OPTION.into(), "/private/plan.json".into()),
        ]);
        let mut checkpoint = CheckpointSandboxRequest {
            sandbox_id: "sandbox".into(),
            output_path: "/private/output".into(),
            tasks: vec![
                SandboxCheckpointTask {
                    checkpoint_key: "main".into(),
                    task_id: "main".into(),
                    rootfs_device_id: None,
                },
                SandboxCheckpointTask {
                    checkpoint_key: "sidecar".into(),
                    task_id: "sidecar".into(),
                    rootfs_device_id: None,
                },
            ],
            options: options.clone(),
            operation_deadline: None,
        };
        let checkpoint_identity = OperationIdentity::checkpoint(&checkpoint).unwrap();
        checkpoint.tasks.reverse();
        checkpoint.tasks[0].rootfs_device_id = Some("runtime-derived".into());
        checkpoint.operation_deadline = Some(Instant::now());
        assert_eq!(
            OperationIdentity::checkpoint(&checkpoint).unwrap(),
            checkpoint_identity
        );
        checkpoint.output_path = "/private/changed".into();
        assert_ne!(
            OperationIdentity::checkpoint(&checkpoint).unwrap(),
            checkpoint_identity
        );
        let mut restore = RestoreSandboxRequest {
            sandbox_config: SandboxConfig {
                sandbox_id: "sandbox".into(),
                hostname: "actor".into(),
                dns: vec![],
                network_env: SandboxNetworkEnv {
                    netns: Some("/run/netns/actor".into()),
                    network_created: false,
                },
                annotations: Default::default(),
                hooks: None,
                shm_size: 65536,
                state: serde_json::from_value(
                    json!({"id":"sandbox", "status":"creating", "bundle":"/private/sandbox"}),
                )
                .unwrap(),
            },
            checkpoint_path: "/private/checkpoint".into(),
            options,
            tasks: vec![SandboxRestoreTask {
                checkpoint_key: "main".into(),
                task_id: "main".into(),
                bundle: "/private/main".into(),
                terminal: false,
                stdin: None,
                stdout: Some("/private/out".into()),
                stderr: None,
                options_type_url: String::new(),
                options: vec![],
            }],
            operation_deadline: None,
        };
        restore.options.insert(
            crate::RESTORE_PHASE_OPTION.into(),
            crate::RESTORE_PHASE_PREPARE.into(),
        );
        let prepare = OperationIdentity::restore(&restore).unwrap();
        restore.options.insert(
            crate::RESTORE_PHASE_OPTION.into(),
            crate::RESTORE_PHASE_COMPLETE.into(),
        );
        assert_eq!(OperationIdentity::restore(&restore).unwrap(), prepare);
        let changes: &[fn(&mut RestoreSandboxRequest)] = &[
            |request| request.sandbox_config.network_env.netns = Some("/run/netns/other".into()),
            |request| request.tasks[0].stdout = Some("/private/other-out".into()),
            |request| request.tasks[0].bundle = "/private/other-bundle".into(),
            |request| request.tasks[0].options.push(1),
            |request| {
                request
                    .sandbox_config
                    .annotations
                    .insert("runtime-asset".into(), "other".into());
            },
        ];
        for change in changes {
            let mut changed = restore.clone();
            change(&mut changed);
            assert_ne!(OperationIdentity::restore(&changed).unwrap(), prepare);
        }
        restore.options.remove(crate::RESTORE_PHASE_OPTION);
        assert_ne!(OperationIdentity::restore(&restore).unwrap(), prepare);
    }

    #[tokio::test(start_paused = true)]
    async fn snapshot_gate_drains_mutations_and_holds_prepare() {
        let gate = Arc::new(OperationGate::default());
        let mutation = gate.mutation().unwrap();
        let mut begin =
            Box::pin(gate.begin("operation-1", Instant::now() + Duration::from_secs(10)));
        std::future::poll_fn(|context| {
            assert!(begin.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(gate.status(), GateStatus::default());
        assert!(gate.mutation().is_err());
        mutation.finish();
        let fence = begin.await.unwrap();
        assert!(gate.mutation().is_err());
        assert_eq!(gate.status().operation_id.as_deref(), Some("operation-1"));
        fence.finish(Some(Phase::Prepared));
        assert!(gate.mutation().is_err());
        assert!(gate
            .begin("other", Instant::now() + Duration::from_secs(10))
            .await
            .is_err());
        gate.begin("operation-1", Instant::now() + Duration::from_secs(10))
            .await
            .unwrap()
            .finish(None);
        assert!(gate.mutation().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn snapshot_gate_retains_uncertain_outcome_and_bounds_wait() {
        let gate = Arc::new(OperationGate::default());
        let mutation = gate.mutation().unwrap();
        let mut begin =
            Box::pin(gate.begin("operation-1", Instant::now() + Duration::from_secs(1)));
        std::future::poll_fn(|context| {
            assert!(begin.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(begin.await.is_err());
        mutation.finish();
        assert_eq!(gate.status(), GateStatus::default());
        let fence = gate
            .begin("operation-1", Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        drop(fence);
        assert_eq!(gate.status().phase, Some(Phase::OutcomeUnknown));
        assert!(gate.mutation().is_err());
        assert!(gate
            .begin("other", Instant::now() + Duration::from_secs(1))
            .await
            .is_err());
    }

    #[test]
    fn snapshot_journal_retains_pinned_input_directory() {
        let parent = tempfile::tempdir().unwrap();
        let input = parent.path().join("input");
        fs::create_dir(&input).unwrap();
        let plan = write_plan(&input);
        let mut journal = OperationJournal::open(&input, "sandbox").unwrap();
        fs::rename(&input, parent.path().join("moved")).unwrap();
        fs::create_dir(&input).unwrap();
        fs::set_permissions(&input, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&plan, b"replacement plan must not be consumed").unwrap();
        let record = journal
            .admit(
                identity(OperationKind::Suspend, "operation-1"),
                &plan,
                &["task".into()],
                12345,
            )
            .unwrap();
        assert_eq!(record.plan.activation_id, "activation-1");
        assert!(!input.join(".kata-snapshot-operations").exists());
    }

    #[test]
    fn snapshot_journal_admission_rejects_replaced_lookup_lock() {
        let root = tempfile::tempdir().unwrap();
        let _plan = write_plan(root.path());
        drop(OperationJournal::open(root.path(), "sandbox").unwrap());
        let mut journal = OperationJournal::open_existing(root.path(), "sandbox")
            .unwrap()
            .unwrap();
        journal.prepare_admission().unwrap();

        let lock = root.path().join(".kata-snapshot-operations/sandbox/lock");
        fs::rename(&lock, lock.with_extension("old")).unwrap();
        File::create(&lock).unwrap();
        assert!(journal
            .prepare_admission()
            .unwrap_err()
            .to_string()
            .contains("operation journal lock changed"));
    }

    #[test]
    fn snapshot_journal_reconciles_uncertainty_without_changing_disposition() {
        let root = tempfile::tempdir().unwrap();
        let plan = write_plan(root.path());
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        journal
            .admit(
                identity(OperationKind::Suspend, "operation-1"),
                &plan,
                &["task".into()],
                12345,
            )
            .unwrap();
        for phase in [
            Phase::Capturing,
            Phase::Sealed,
            Phase::Finishing,
            Phase::OutcomeUnknown,
        ]
        .iter()
        .copied()
        {
            journal.advance("operation-1", phase, None, None).unwrap();
        }
        let record = journal.get("operation-1").unwrap().unwrap();
        assert!(record.uncertain && record.candidate_sealed);
        assert_eq!(record.phase, Phase::Finishing);
        assert_eq!(record.identity.kind, OperationKind::Suspend);
        drop(journal);
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        assert!(journal
            .advance(
                "operation-1",
                Phase::Completed,
                Some(Outcome::Resumed),
                None
            )
            .is_err());
        let record = journal
            .advance(
                "operation-1",
                Phase::Completed,
                Some(Outcome::Released),
                None,
            )
            .unwrap();
        assert!(!record.uncertain);
    }

    #[tokio::test]
    async fn snapshot_gate_cancelled_mutation_cannot_be_overtaken_by_capture() {
        let gate = Arc::new(OperationGate::default());
        let late_effect = Arc::new(tokio::sync::Notify::new());
        let (started, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
        let effect = late_effect.clone();
        let mut mutation = Box::pin(gate.run(async move {
            tokio::spawn(async move {
                effect.notified().await;
            });
            started.send(()).unwrap();
            std::future::pending::<Result<()>>().await
        }));
        std::future::poll_fn(|context| {
            assert!(mutation.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        started_rx.recv().await.unwrap();
        drop(mutation);
        late_effect.notify_one();
        assert_eq!(gate.status().phase, Some(Phase::OutcomeUnknown));
        assert!(gate
            .begin("capture", Instant::now() + Duration::from_secs(1))
            .await
            .is_err());
        gate.teardown(async { Ok(()) }).await.unwrap();
        assert_eq!(gate.status().phase, Some(Phase::Closing));
        assert!(gate.mutation().is_err());
        assert!(gate
            .begin("capture", Instant::now() + Duration::from_secs(1))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn snapshot_gate_preserves_cleanup_after_known_rejections() {
        use containerd_shim_protos::ttrpc::{get_status, Code, Error as RpcError};
        let errors: Vec<(anyhow::Error, bool)> = vec![
            (Error::ContainerNotFound("missing".into()).into(), true),
            (
                Error::ProcessNotFound(
                    crate::types::ContainerProcess::new("task", "missing").unwrap(),
                )
                .into(),
                true,
            ),
            (
                std::io::Error::from(std::io::ErrorKind::NotFound).into(),
                true,
            ),
            (
                RpcError::RpcStatus(get_status(Code::INVALID_ARGUMENT, "invalid request")).into(),
                true,
            ),
            (
                RpcError::RpcStatus(get_status(Code::DEADLINE_EXCEEDED, "unknown outcome")).into(),
                false,
            ),
            (Error::AgentConnectionClosed.into(), false),
            (anyhow::anyhow!("native request outcome unavailable"), false),
        ];
        for (error, known) in errors {
            let gate = Arc::new(OperationGate::default());
            assert!(gate.run(async { Err::<(), _>(error) }).await.is_err());
            assert_eq!(gate.status().phase.is_none(), known);
            if known {
                gate.mutation().unwrap().finish();
            } else {
                assert!(gate.mutation().is_err());
            }
        }
    }

    #[tokio::test]
    async fn snapshot_gate_shutdown_is_irreversible_across_retries() {
        let gate = Arc::new(OperationGate::default());
        gate.begin("restore-1", Instant::now() + Duration::from_secs(1))
            .await
            .unwrap()
            .finish(Some(Phase::Prepared));
        gate.teardown(async { Ok(()) }).await.unwrap();
        assert!(gate
            .teardown(async { Err::<(), _>(anyhow::anyhow!("shutdown outcome unavailable")) })
            .await
            .is_err());
        assert_eq!(gate.status().phase, Some(Phase::Closing));
        let mut retry = Box::pin(gate.teardown(std::future::pending::<Result<()>>()));
        std::future::poll_fn(|context| {
            assert!(retry.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(retry);
        assert_eq!(gate.status().phase, Some(Phase::Closing));
        assert!(gate
            .begin("restore-1", Instant::now() + Duration::from_secs(1))
            .await
            .is_err());
    }

    #[test]
    fn snapshot_terminal_result_is_separate_from_mutable_progress() {
        let root = tempfile::tempdir().unwrap();
        let plan = write_plan(root.path());
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        journal
            .admit(
                identity(OperationKind::Checkpoint, "checkpoint-1"),
                &plan,
                &["task".into()],
                12345,
            )
            .unwrap();
        for phase in [Phase::Capturing, Phase::Sealed, Phase::Finishing]
            .iter()
            .copied()
        {
            journal.advance("checkpoint-1", phase, None, None).unwrap();
        }
        let progress_path = root
            .path()
            .join(".kata-snapshot-operations/sandbox/checkpoint-1.json");
        let progress = fs::read(&progress_path).unwrap();
        let terminal = journal
            .advance(
                "checkpoint-1",
                Phase::Completed,
                Some(Outcome::Resumed),
                None,
            )
            .unwrap();
        assert_eq!(fs::read(&progress_path).unwrap(), progress);
        let result_path = root
            .path()
            .join(".kata-snapshot-operations/sandbox/results/checkpoint-1.json");
        assert!(result_path.is_file());
        assert_eq!(journal.get("checkpoint-1").unwrap(), Some(terminal));
        assert!(journal
            .advance("checkpoint-1", Phase::OutcomeUnknown, None, None)
            .is_err());
        fs::remove_file(&progress_path).unwrap();
        assert!(journal.get("checkpoint-1").is_err());
    }

    #[test]
    fn snapshot_restore_result_replays_without_live_runtime_or_plan() {
        let root = tempfile::tempdir().unwrap();
        let plan = write_plan(root.path());
        let input = identity(OperationKind::Restore, "restore-1");
        let info = restored_info();
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        journal
            .admit(input.clone(), &plan, &["task".into()], 12345)
            .unwrap();
        let mut invalid = info.clone();
        invalid.tasks[0].task_id = "other".into();
        assert!(journal.prepare_restore("restore-1", invalid).is_err());
        assert_eq!(
            journal.get("restore-1").unwrap().unwrap().phase,
            Phase::Admitted
        );
        journal.prepare_restore("restore-1", info.clone()).unwrap();
        journal
            .advance("restore-1", Phase::Activating, None, None)
            .unwrap();
        journal
            .advance(
                "restore-1",
                Phase::Completed,
                Some(Outcome::Activated),
                None,
            )
            .unwrap();
        drop(journal);
        fs::remove_file(&plan).unwrap();
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        let result = journal
            .admit(input, &plan, &["task".into()], 99999)
            .unwrap();
        assert_eq!(result.outcome, Some(Outcome::Activated));
        assert_eq!(result.restore_result, Some(info));
        assert_eq!(result.deadline_unix_ms, 12345);
    }

    #[test]
    fn snapshot_existing_journal_lookup_does_not_create_artifacts() {
        let root = tempfile::tempdir().unwrap();
        let plan = write_plan(root.path());
        assert!(OperationJournal::open_existing(root.path(), "sandbox")
            .unwrap()
            .is_none());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        journal
            .admit(
                identity(OperationKind::Checkpoint, "checkpoint-1"),
                &plan,
                &["task".into()],
                12345,
            )
            .unwrap();
        drop(journal);
        let journal = OperationJournal::open_existing(root.path(), "sandbox")
            .unwrap()
            .unwrap();
        assert_eq!(
            journal.get("checkpoint-1").unwrap().unwrap().phase,
            Phase::Admitted
        );
    }

    #[test]
    fn snapshot_restore_result_rejects_swapped_task_keys() {
        let root = tempfile::tempdir().unwrap();
        let plan = write_plan(root.path());
        let mut declaration: StoragePlan =
            serde_json::from_slice(&fs::read(&plan).unwrap()).unwrap();
        declaration.resources.push(StorageResource {
            id: "sidecar-rootfs".into(),
            kind: StorageKind::Rootfs,
            policy: StoragePolicy::Private,
            tasks: vec!["sidecar".into()],
        });
        fs::write(&plan, serde_json::to_vec(&declaration).unwrap()).unwrap();
        let mut input = identity(OperationKind::Restore, "restore-1");
        input.request["tasks"] = json!([{"checkpoint_key":"main", "task_id":"task"},
            {"checkpoint_key":"sidecar", "task_id":"sidecar"}]);
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        journal
            .admit(input, &plan, &["task".into(), "sidecar".into()], 12345)
            .unwrap();
        let mut result = restored_info();
        result.tasks.push(crate::types::RestoredSandboxTask {
            checkpoint_key: "sidecar".into(),
            task_id: "sidecar".into(),
            rootfs_device_id: "rootfs-sidecar".into(),
        });
        let mut swapped = result.clone();
        swapped.tasks[0].task_id = "sidecar".into();
        swapped.tasks[1].task_id = "task".into();
        assert!(journal.prepare_restore("restore-1", swapped).is_err());
        assert_eq!(
            journal.get("restore-1").unwrap().unwrap().phase,
            Phase::Admitted
        );
        journal.prepare_restore("restore-1", result).unwrap();
    }

    #[test]
    fn snapshot_journal_retries_partial_bootstrap_without_discarding_admission() {
        let input = tempfile::tempdir().unwrap();
        let plan = write_plan(input.path());
        let pin = PinnedPathBuf::from_path(input.path()).unwrap();
        let operations = private_child(&pin, ".kata-snapshot-operations").unwrap();
        let root = private_child(&operations, "sandbox").unwrap();
        assert!(OperationJournal::open_existing(input.path(), "sandbox")
            .unwrap()
            .is_none());
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.as_path().join("lock"))
            .unwrap();
        assert!(OperationJournal::open_existing(input.path(), "sandbox")
            .unwrap()
            .is_none());
        let mut journal = OperationJournal::open(input.path(), "sandbox").unwrap();
        journal
            .admit(
                identity(OperationKind::Checkpoint, "checkpoint-1"),
                &plan,
                &["task".into()],
                12345,
            )
            .unwrap();
        drop(journal);
        fs::remove_dir(root.as_path().join("results")).unwrap();
        assert!(OperationJournal::open_existing(input.path(), "sandbox").is_err());
    }

    #[test]
    fn snapshot_admission_uses_active_index_and_keeps_historical_results_independent() {
        let input = tempfile::tempdir().unwrap();
        let plan = write_plan(input.path());
        let mut journal = OperationJournal::open(input.path(), "sandbox").unwrap();
        let first = identity(OperationKind::Checkpoint, "checkpoint-1");
        journal
            .admit(first.clone(), &plan, &["task".into()], 12345)
            .unwrap();
        for phase in [Phase::Capturing, Phase::Sealed, Phase::Finishing]
            .iter()
            .copied()
        {
            journal.advance("checkpoint-1", phase, None, None).unwrap();
        }
        journal
            .advance(
                "checkpoint-1",
                Phase::Completed,
                Some(Outcome::Resumed),
                None,
            )
            .unwrap();
        // Unrelated historical files are not on the next admission's read path.
        fs::write(
            journal.root.as_path().join("unrelated-history.json"),
            b"unavailable historical metadata",
        )
        .unwrap();
        let next = journal
            .admit(
                identity(OperationKind::Checkpoint, "checkpoint-2"),
                &plan,
                &["task".into()],
                12345,
            )
            .unwrap();
        assert_eq!(next.sequence, 2);
        assert_eq!(
            journal
                .admit(first, &plan, &["task".into()], 99999)
                .unwrap()
                .outcome,
            Some(Outcome::Resumed)
        );
        assert!(journal
            .admit(
                identity(OperationKind::Checkpoint, "checkpoint-3"),
                &plan,
                &["task".into()],
                12345
            )
            .is_err());
        fs::remove_file(journal.root.as_path().join("checkpoint-2.json")).unwrap();
        assert!(journal
            .admit(
                identity(OperationKind::Checkpoint, "checkpoint-3"),
                &plan,
                &["task".into()],
                12345
            )
            .is_err());
    }

    #[test]
    fn snapshot_first_admission_recovers_from_durable_empty_predecessor() {
        let input = tempfile::tempdir().unwrap();
        let plan = write_plan(input.path());
        let mut journal = OperationJournal::open(input.path(), "sandbox").unwrap();
        // A crash in the filesystem probe may leave a private temporary file.
        fs::write(
            journal.results.as_path().join(".snapshot-probe-orphan"),
            b"",
        )
        .unwrap();
        let empty = fs::read(journal.root.as_path().join(".active")).unwrap();
        let first = identity(OperationKind::Checkpoint, "checkpoint-1");
        journal
            .admit(first.clone(), &plan, &["task".into()], 12345)
            .unwrap();
        fs::write(journal.root.as_path().join(".active"), empty).unwrap();
        drop(journal);
        let mut journal = OperationJournal::open(input.path(), "sandbox").unwrap();
        assert!(journal
            .advance("checkpoint-1", Phase::Capturing, None, None)
            .is_err());
        assert!(journal
            .admit(
                identity(OperationKind::Checkpoint, "checkpoint-2"),
                &plan,
                &["task".into()],
                12345
            )
            .is_err());
        fs::remove_file(&plan).unwrap();
        journal
            .admit(first, &plan, &["task".into()], 99999)
            .unwrap();
        journal
            .advance("checkpoint-1", Phase::Capturing, None, None)
            .unwrap();
        assert_eq!(journal.active().unwrap().unwrap().sequence, 1);
    }

    #[test]
    fn snapshot_unpublished_admission_gets_authority_only_after_prior_terminal() {
        let input = tempfile::tempdir().unwrap();
        let plan = write_plan(input.path());
        let mut journal = OperationJournal::open(input.path(), "sandbox").unwrap();
        journal
            .admit(
                identity(OperationKind::Checkpoint, "checkpoint-1"),
                &plan,
                &["task".into()],
                12345,
            )
            .unwrap();
        for phase in [Phase::Capturing, Phase::Sealed, Phase::Finishing]
            .iter()
            .copied()
        {
            journal.advance("checkpoint-1", phase, None, None).unwrap();
        }
        journal
            .advance(
                "checkpoint-1",
                Phase::Completed,
                Some(Outcome::Resumed),
                None,
            )
            .unwrap();
        let previous = fs::read(journal.root.as_path().join(".active")).unwrap();
        let second = identity(OperationKind::Checkpoint, "checkpoint-2");
        journal
            .admit(second.clone(), &plan, &["task".into()], 12345)
            .unwrap();
        // Model a crash after the new record sync but before pointer publication.
        fs::write(journal.root.as_path().join(".active"), previous).unwrap();
        assert!(journal
            .advance("checkpoint-2", Phase::Capturing, None, None)
            .is_err());
        fs::remove_file(&plan).unwrap();
        journal
            .admit(second, &plan, &["task".into()], 99999)
            .unwrap();
        journal
            .advance("checkpoint-2", Phase::Capturing, None, None)
            .unwrap();
        assert_eq!(journal.active().unwrap().unwrap().sequence, 2);
    }
}
