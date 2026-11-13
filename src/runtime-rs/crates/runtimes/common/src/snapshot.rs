// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap,
    path::{Component, Path},
    time::Duration,
};

use anyhow::Result;
use kata_sys_util::validate::verify_id;
use tokio::time::Instant;

pub mod operation;
pub use hypervisor::SnapshotOutcomeUnknown;

use crate::{
    error::Error,
    types::{CheckpointSandboxRequest, RestoreSandboxRequest},
};

pub const SNAPSHOT_OPTION_PREFIX: &str = "io.katacontainers.sandbox.snapshot.";
pub const INTENT_OPTION: &str = "io.katacontainers.sandbox.snapshot.intent";
pub const OPERATION_ID_OPTION: &str = "io.katacontainers.sandbox.snapshot.operation-id";
pub const STORAGE_PLAN_OPTION: &str = "io.katacontainers.sandbox.snapshot.storage-plan";
pub const ADMISSION_OPTION: &str = "io.katacontainers.sandbox.snapshot.admission";
pub const ASSET_DIGESTS_OPTION: &str = "io.katacontainers.sandbox.snapshot.asset-digests";
pub const PERSISTENCE_OPTION: &str = "io.katacontainers.sandbox.snapshot.persistence";
pub const BOOT_ID_OPTION: &str = "io.katacontainers.sandbox.snapshot.boot-id";
pub const RESULT_ONLY_OPTION: &str = "io.katacontainers.sandbox.snapshot.result-only";
pub const SUPPORTED_STATUS: &str = "io.katacontainers.sandbox.snapshot.supported";
const DEFAULT_OPERATION_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_OPERATION_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_TASKS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotIntent {
    Checkpoint,
    Suspend,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceDisposition {
    Resume,
    Release,
}

impl SnapshotIntent {
    pub fn disposition(self) -> SourceDisposition {
        match self {
            Self::Checkpoint => SourceDisposition::Resume,
            Self::Suspend => SourceDisposition::Release,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreStage {
    Single,
    Prepare,
    Complete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotOptions {
    pub intent: SnapshotIntent,
    pub cache_boot_id: Option<String>,
    pub operation_id: Option<String>,
    pub storage_plan: Option<String>,
    pub asset_digests: Option<HashMap<String, String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreOptions {
    pub stage: RestoreStage,
    pub operation_id: Option<String>,
    pub storage_plan: Option<String>,
    /// Asserted by the trusted caller after completing snapshot transfer.
    pub transferred_snapshot: bool,
    pub asset_digests: Option<HashMap<String, String>>,
}

fn invalid(message: impl Into<String>) -> anyhow::Error {
    Error::InvalidSandboxOperation(message.into()).into()
}

fn validate_options(options: &HashMap<String, String>, allowed: &[&str]) -> Result<()> {
    if options.len() > 16 {
        return Err(invalid("too many snapshot options"));
    }
    for (key, value) in options {
        if key.len() > 256 || value.len() > 4096 {
            return Err(invalid("snapshot option exceeds size limit"));
        }
        if !allowed.contains(&key.as_str()) {
            return Err(invalid(format!("unsupported snapshot option {key:?}")));
        }
    }
    Ok(())
}

fn operation_id(options: &HashMap<String, String>) -> Result<Option<String>> {
    options
        .get(OPERATION_ID_OPTION)
        .map(|id| {
            verify_id(id).map_err(|_| invalid("invalid snapshot operation ID"))?;
            if id.len() > 128 {
                return Err(invalid("snapshot operation ID exceeds size limit"));
            }
            Ok(id.clone())
        })
        .transpose()
}

fn storage_plan(options: &HashMap<String, String>) -> Result<Option<String>> {
    options
        .get(STORAGE_PLAN_OPTION)
        .map(|path| {
            validate_absolute_path(path)?;
            Ok(path.clone())
        })
        .transpose()
}

fn asset_digests(options: &HashMap<String, String>) -> Result<Option<HashMap<String, String>>> {
    options
        .get(ASSET_DIGESTS_OPTION)
        .map(|value| {
            let digests: HashMap<String, String> = serde_json::from_str(value)
                .map_err(|_| invalid("invalid verified asset digests"))?;
            if !matches!(digests.len(), 3 | 5)
                || digests.values().any(|digest| {
                    digest.len() != 64 || !digest.bytes().all(|v| v.is_ascii_hexdigit())
                })
            {
                return Err(invalid("invalid verified asset digest inventory"));
            }
            Ok(digests)
        })
        .transpose()
}

pub fn validate_absolute_path(value: &str) -> Result<()> {
    let path = Path::new(value);
    if value.len() > 4096
        || value.contains('\0')
        || !path.is_absolute()
        || path.file_name().is_none()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(invalid("snapshot paths must be absolute without traversal"));
    }
    Ok(())
}

impl SnapshotOptions {
    pub fn parse(options: &HashMap<String, String>) -> Result<Self> {
        validate_options(
            options,
            &[
                PERSISTENCE_OPTION,
                BOOT_ID_OPTION,
                INTENT_OPTION,
                OPERATION_ID_OPTION,
                STORAGE_PLAN_OPTION,
                ASSET_DIGESTS_OPTION,
            ],
        )?;
        let cache_boot_id = match options.get(PERSISTENCE_OPTION).map(String::as_str) {
            None | Some("durable") => {
                if options.contains_key(BOOT_ID_OPTION) {
                    return Err(invalid("durable capture cannot specify a cache boot ID"));
                }
                None
            }
            Some("node-cache") => {
                let boot = options
                    .get(BOOT_ID_OPTION)
                    .ok_or_else(|| invalid("node-cache capture requires boot-id"))?;
                if *boot != hypervisor::snapshot::host_boot_id()? {
                    return Err(invalid(
                        "node-cache capture belongs to a different host boot",
                    ));
                }
                Some(boot.clone())
            }
            _ => return Err(invalid("unknown capture persistence")),
        };
        let intent = match options.get(INTENT_OPTION).map(String::as_str) {
            None | Some("checkpoint") => SnapshotIntent::Checkpoint,
            Some("suspend") => SnapshotIntent::Suspend,
            _ => return Err(invalid("unknown snapshot intent")),
        };
        let operation_id = operation_id(options)?;
        let storage_plan = storage_plan(options)?;
        if intent == SnapshotIntent::Suspend && (operation_id.is_none() || storage_plan.is_none()) {
            return Err(invalid("suspend requires operation-id and storage-plan"));
        }
        Ok(Self {
            intent,
            cache_boot_id,
            operation_id,
            storage_plan,
            asset_digests: asset_digests(options)?,
        })
    }
}

impl RestoreOptions {
    pub fn parse(options: &HashMap<String, String>) -> Result<Self> {
        validate_options(
            options,
            &[
                crate::RESTORE_PHASE_OPTION,
                OPERATION_ID_OPTION,
                STORAGE_PLAN_OPTION,
                ADMISSION_OPTION,
                ASSET_DIGESTS_OPTION,
            ],
        )?;
        let stage = match options.get(crate::RESTORE_PHASE_OPTION).map(String::as_str) {
            None => RestoreStage::Single,
            Some(crate::RESTORE_PHASE_PREPARE) => RestoreStage::Prepare,
            Some(crate::RESTORE_PHASE_COMPLETE) => RestoreStage::Complete,
            _ => return Err(invalid("unknown restore phase")),
        };
        let operation_id = operation_id(options)?;
        let storage_plan = storage_plan(options)?;
        let transferred_snapshot = match options.get(ADMISSION_OPTION).map(String::as_str) {
            None => false,
            Some("transferred") => true,
            Some(_) => return Err(invalid("unknown snapshot admission")),
        };
        let asset_digests = asset_digests(options)?;
        if transferred_snapshot && asset_digests.is_none() {
            return Err(invalid("transferred admission requires asset digests"));
        }
        if stage != RestoreStage::Single && operation_id.is_none() {
            return Err(invalid("staged restore requires operation-id"));
        }
        Ok(Self {
            stage,
            operation_id,
            storage_plan,
            transferred_snapshot,
            asset_digests,
        })
    }
}

fn validate_tasks<'a>(tasks: impl Iterator<Item = (&'a str, &'a str)>) -> Result<()> {
    let mut keys = std::collections::HashSet::new();
    let mut ids = std::collections::HashSet::new();
    for (key, id) in tasks {
        if key.len() > 128 || id.len() > 128 || verify_id(key).is_err() || verify_id(id).is_err() {
            return Err(invalid("invalid checkpoint task identity"));
        }
        if !keys.insert(key) || !ids.insert(id) {
            return Err(invalid("duplicate checkpoint key or task ID"));
        }
        if keys.len() > MAX_TASKS {
            return Err(invalid("checkpoint task inventory exceeds size limit"));
        }
    }
    if keys.is_empty() {
        return Err(invalid("empty checkpoint task inventory"));
    }
    Ok(())
}

impl CheckpointSandboxRequest {
    /// A lookup never admits capture, even if the operation is absent or pending.
    pub fn is_result_query(&self) -> Result<bool> {
        let Some(value) = self.options.get(RESULT_ONLY_OPTION) else {
            return Ok(false);
        };
        validate_options(
            &self.options,
            &[RESULT_ONLY_OPTION, OPERATION_ID_OPTION, STORAGE_PLAN_OPTION],
        )?;
        if value != "true" || !self.tasks.is_empty() {
            return Err(invalid("result query requires true and no task inventory"));
        }
        verify_id(&self.sandbox_id).map_err(|_| invalid("invalid sandbox ID"))?;
        validate_absolute_path(&self.output_path)?;
        if operation_id(&self.options)?.is_none() || storage_plan(&self.options)?.is_none() {
            return Err(invalid(
                "result query requires operation-id and storage-plan",
            ));
        }
        Ok(true)
    }

    pub fn validate(&self) -> Result<SnapshotOptions> {
        verify_id(&self.sandbox_id).map_err(|_| invalid("invalid sandbox ID"))?;
        validate_absolute_path(&self.output_path)?;
        validate_tasks(
            self.tasks
                .iter()
                .map(|task| (task.checkpoint_key.as_str(), task.task_id.as_str())),
        )?;
        SnapshotOptions::parse(&self.options)
    }
}

impl RestoreSandboxRequest {
    pub fn validate(&self) -> Result<RestoreOptions> {
        verify_id(&self.sandbox_config.sandbox_id).map_err(|_| invalid("invalid sandbox ID"))?;
        validate_absolute_path(&self.checkpoint_path)?;
        validate_absolute_path(&self.sandbox_config.state.bundle)?;
        if let Some(netns) = &self.sandbox_config.network_env.netns {
            validate_absolute_path(netns)?;
        }
        validate_tasks(
            self.tasks
                .iter()
                .map(|task| (task.checkpoint_key.as_str(), task.task_id.as_str())),
        )?;
        let mut total_options = 0usize;
        for task in &self.tasks {
            validate_absolute_path(&task.bundle)?;
            if task.terminal {
                return Err(Error::SandboxOperationUnsupported(
                    "TTY restore is unsupported".into(),
                )
                .into());
            }
            total_options = total_options.saturating_add(task.options.len());
            if task.options_type_url.len() > 1024
                || task.options.len() > 64 * 1024
                || total_options > 1024 * 1024
            {
                return Err(invalid("restore task options exceed size limit"));
            }
            for pipe in [&task.stdin, &task.stdout, &task.stderr]
                .iter()
                .copied()
                .flatten()
            {
                validate_absolute_path(pipe)?;
            }
        }
        RestoreOptions::parse(&self.options)
    }
}

/// Capture the deadline at service admission, before conversion or lock waits.
pub fn operation_deadline(admitted: Instant, timeout_nano: i64) -> Result<Instant> {
    let timeout = if timeout_nano > 0 {
        Duration::from_nanos(timeout_nano as u64)
    } else {
        DEFAULT_OPERATION_TIMEOUT
    };
    admitted
        .checked_add(timeout.min(MAX_OPERATION_TIMEOUT))
        .ok_or_else(|| invalid("snapshot deadline overflow"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_intent_preserves_checkpoint_default() {
        let options = SnapshotOptions::parse(&HashMap::new()).unwrap();
        assert_eq!(options.intent.disposition(), SourceDisposition::Resume);
        let options = HashMap::from([
            (INTENT_OPTION.into(), "suspend".into()),
            (OPERATION_ID_OPTION.into(), "operation-1".into()),
            (
                STORAGE_PLAN_OPTION.into(),
                "/private/inputs/storage.json".into(),
            ),
        ]);
        assert_eq!(
            SnapshotOptions::parse(&options)
                .unwrap()
                .intent
                .disposition(),
            SourceDisposition::Release
        );
    }

    #[test]
    fn invalid_snapshot_options_are_rejected() {
        for options in [
            HashMap::from([(INTENT_OPTION.into(), "stop".into())]),
            HashMap::from([(INTENT_OPTION.into(), "suspend".into())]),
            HashMap::from([(format!("{SNAPSHOT_OPTION_PREFIX}unknown"), "true".into())]),
            HashMap::from([(OPERATION_ID_OPTION.into(), "../operation".into())]),
            HashMap::from([(STORAGE_PLAN_OPTION.into(), "/private/../escape.json".into())]),
            HashMap::from([(STORAGE_PLAN_OPTION.into(), "relative.json".into())]),
        ] {
            assert!(SnapshotOptions::parse(&options).is_err(), "{:?}", options);
        }
    }

    #[test]
    fn restore_phases_are_explicit() {
        for (phase, expected) in [
            ("prepare", RestoreStage::Prepare),
            ("complete", RestoreStage::Complete),
        ] {
            let options = HashMap::from([
                (crate::RESTORE_PHASE_OPTION.into(), phase.into()),
                (OPERATION_ID_OPTION.into(), "restore-1".into()),
            ]);
            assert_eq!(RestoreOptions::parse(&options).unwrap().stage, expected);
        }
        assert!(RestoreOptions::parse(&HashMap::from([(
            crate::RESTORE_PHASE_OPTION.into(),
            "resume".into()
        )]))
        .is_err());
        assert!(RestoreOptions::parse(&HashMap::from([(
            crate::RESTORE_PHASE_OPTION.into(),
            "prepare".into()
        )]))
        .is_err());
    }

    #[test]
    fn snapshot_verified_admission_requires_complete_asset_digests() {
        let paths = [
            "/proc/self/exe",
            "/kernel",
            "/image",
            "/cloud-hypervisor",
            "/virtiofsd",
        ];
        for count in [3, 5] {
            let digests = serde_json::to_string(
                &paths[..count]
                    .iter()
                    .map(|path| (*path, "a".repeat(64)))
                    .collect::<HashMap<_, _>>(),
            )
            .unwrap();
            let valid = HashMap::from([
                (ADMISSION_OPTION.into(), "transferred".into()),
                (ASSET_DIGESTS_OPTION.into(), digests.clone()),
            ]);
            assert!(RestoreOptions::parse(&valid).unwrap().transferred_snapshot);
            let mut obsolete = valid.clone();
            obsolete.insert(ADMISSION_OPTION.into(), "sha256-verified".into());
            assert!(RestoreOptions::parse(&obsolete).is_err());
            assert_eq!(
                RestoreOptions::parse(&valid)
                    .unwrap()
                    .asset_digests
                    .unwrap()
                    .len(),
                count
            );
            let local =
                RestoreOptions::parse(&HashMap::from([(ASSET_DIGESTS_OPTION.into(), digests)]))
                    .unwrap();
            assert!(!local.transferred_snapshot);
            assert_eq!(local.asset_digests.unwrap().len(), count);
            let capture = HashMap::from([(
                ASSET_DIGESTS_OPTION.into(),
                valid[ASSET_DIGESTS_OPTION].clone(),
            )]);
            assert_eq!(
                SnapshotOptions::parse(&capture)
                    .unwrap()
                    .asset_digests
                    .unwrap()
                    .len(),
                count
            );
        }
        for options in [
            HashMap::from([(ADMISSION_OPTION.into(), "trusted".into())]),
            HashMap::from([(ADMISSION_OPTION.into(), "transferred".into())]),
            HashMap::from([
                (ADMISSION_OPTION.into(), "transferred".into()),
                (ASSET_DIGESTS_OPTION.into(), "{}".into()),
            ]),
        ] {
            assert!(RestoreOptions::parse(&options).is_err());
        }
        for count in [1, 2, 4, 6] {
            let digests = (0..count)
                .map(|index| (format!("/asset-{index}"), "a".repeat(64)))
                .collect::<HashMap<_, _>>();
            let options = HashMap::from([(
                ASSET_DIGESTS_OPTION.into(),
                serde_json::to_string(&digests).unwrap(),
            )]);
            assert!(SnapshotOptions::parse(&options).is_err());
            assert!(RestoreOptions::parse(&options).is_err());
        }
    }

    #[test]
    fn task_inventory_is_unique_and_bounded() {
        assert!(validate_tasks(std::iter::empty()).is_err());
        assert!(validate_tasks([("main", "task-1"), ("main", "task-2")].iter().copied()).is_err());
        assert!(
            validate_tasks([("main", "task-1"), ("sidecar", "task-1")].iter().copied()).is_err()
        );
        assert!(
            validate_tasks([("main", "task-1"), ("sidecar", "task-2")].iter().copied()).is_ok()
        );
        let tasks: Vec<_> = (0..=MAX_TASKS)
            .map(|index| (format!("key-{index}"), format!("task-{index}")))
            .collect();
        assert!(validate_tasks(tasks.iter().map(|(key, id)| (key.as_str(), id.as_str()))).is_err());
    }

    #[test]
    fn deadline_keeps_service_admission_in_the_budget() {
        let admitted = Instant::now();
        assert_eq!(
            operation_deadline(admitted, 100).unwrap(),
            admitted + Duration::from_nanos(100)
        );
        assert_eq!(
            operation_deadline(admitted, 0).unwrap(),
            admitted + DEFAULT_OPERATION_TIMEOUT
        );
        assert_eq!(
            operation_deadline(admitted, i64::MAX).unwrap(),
            admitted + MAX_OPERATION_TIMEOUT
        );
    }
}

#[cfg(test)]
mod cache_persistence_tests {
    use super::*;

    #[test]
    fn cache_capture_requires_current_boot() {
        let boot = hypervisor::snapshot::host_boot_id().unwrap();
        let mut options = HashMap::new();
        assert!(SnapshotOptions::parse(&options)
            .unwrap()
            .cache_boot_id
            .is_none());
        options.insert(PERSISTENCE_OPTION.into(), "node-cache".into());
        assert!(SnapshotOptions::parse(&options).is_err());
        options.insert(BOOT_ID_OPTION.into(), "previous-boot".into());
        assert!(SnapshotOptions::parse(&options).is_err());
        options.insert(BOOT_ID_OPTION.into(), boot.clone());
        assert_eq!(
            SnapshotOptions::parse(&options).unwrap().cache_boot_id,
            Some(boot)
        );
        options.insert(PERSISTENCE_OPTION.into(), "durable".into());
        assert!(SnapshotOptions::parse(&options).is_err());
        options.remove(BOOT_ID_OPTION);
        assert!(SnapshotOptions::parse(&options)
            .unwrap()
            .cache_boot_id
            .is_none());
        options.insert(PERSISTENCE_OPTION.into(), "unknown".into());
        assert!(SnapshotOptions::parse(&options).is_err());
    }
}
