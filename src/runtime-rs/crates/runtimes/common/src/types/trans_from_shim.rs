// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use super::{
    CheckpointSandboxRequest, ContainerConfig, ContainerID, ContainerProcess, ExecProcessRequest,
    KillRequest, ResizePTYRequest, RestoreSandboxRequest, SandboxCheckpointTask, SandboxConfig,
    SandboxID, SandboxNetworkEnv, SandboxRequest, SandboxRestoreTask, SandboxStatusRequest,
    ShutdownRequest, StopSandboxRequest, TaskRequest, UpdateRequest, DEFAULT_SHM_SIZE,
};

use kata_types::mount::Mount;
use std::{
    convert::{From, TryFrom},
    path::PathBuf,
};

use protobuf::Message;
use runtime_spec;

use protocols::api as cri_api_v1;

use anyhow::{anyhow, Context, Result};
use containerd_shim_protos::{api, sandbox_api};

pub const SANDBOX_API_V1: &str = "runtime.v1.PodSandboxConfig";

fn trans_from_shim_mount(from: &api::Mount) -> Mount {
    let options = from.options.to_vec();
    let mut read_only = false;
    for o in &options {
        if o == "ro" {
            read_only = true;
            break;
        }
    }

    Mount {
        source: from.source.clone(),
        destination: PathBuf::from(&from.target),
        fs_type: from.type_.clone(),
        options,
        device_id: None,
        host_shared_fs_path: None,
        read_only,
    }
}

fn dns_config_to_resolv_conf(dns_config: cri_api_v1::DNSConfig) -> Vec<String> {
    let mut dns = dns_config
        .servers
        .into_iter()
        .map(|server| format!("nameserver {server}"))
        .collect::<Vec<_>>();

    if !dns_config.searches.is_empty() {
        dns.push(format!("search {}", dns_config.searches.join(" ")));
    }

    if !dns_config.options.is_empty() {
        dns.push(format!("options {}", dns_config.options.join(" ")));
    }

    dns
}

// There're a lot of information to create a sandbox from CreateSandboxRequest and the internal PodSandboxConfig.
// At present, we only take out part of it to build SandboxConfig.
impl TryFrom<sandbox_api::CreateSandboxRequest> for SandboxRequest {
    type Error = anyhow::Error;
    fn try_from(from: sandbox_api::CreateSandboxRequest) -> Result<Self> {
        let type_url = from.options.type_url.clone();
        if type_url != SANDBOX_API_V1 {
            return Err(anyhow!(format!("unsupported type url: {}", type_url)));
        };

        let config = cri_api_v1::PodSandboxConfig::parse_from_bytes(&from.options.value)?;

        let dns = config
            .dns_config
            .into_option()
            .map(dns_config_to_resolv_conf)
            .unwrap_or_default();

        Ok(SandboxRequest::CreateSandbox(Box::new(SandboxConfig {
            sandbox_id: from.sandbox_id.clone(),
            hostname: config.hostname,
            dns,
            network_env: SandboxNetworkEnv {
                netns: Some(from.netns_path),
                network_created: false,
            },
            annotations: config.annotations.clone(),
            hooks: None,
            state: runtime_spec::State {
                version: Default::default(),
                id: from.sandbox_id,
                status: runtime_spec::ContainerState::Creating,
                pid: 0,
                bundle: from.bundle_path,
                annotations: config.annotations,
            },
            shm_size: DEFAULT_SHM_SIZE,
        })))
    }
}

impl TryFrom<sandbox_api::StartSandboxRequest> for SandboxRequest {
    type Error = anyhow::Error;
    fn try_from(from: sandbox_api::StartSandboxRequest) -> Result<Self> {
        Ok(SandboxRequest::StartSandbox(SandboxID {
            sandbox_id: from.sandbox_id,
        }))
    }
}

impl TryFrom<sandbox_api::PlatformRequest> for SandboxRequest {
    type Error = anyhow::Error;
    fn try_from(from: sandbox_api::PlatformRequest) -> Result<Self> {
        Ok(SandboxRequest::Platform(SandboxID {
            sandbox_id: from.sandbox_id,
        }))
    }
}

impl TryFrom<sandbox_api::StopSandboxRequest> for SandboxRequest {
    type Error = anyhow::Error;
    fn try_from(from: sandbox_api::StopSandboxRequest) -> Result<Self> {
        Ok(SandboxRequest::StopSandbox(StopSandboxRequest {
            sandbox_id: from.sandbox_id,
            timeout_secs: from.timeout_secs,
        }))
    }
}

impl TryFrom<sandbox_api::WaitSandboxRequest> for SandboxRequest {
    type Error = anyhow::Error;
    fn try_from(from: sandbox_api::WaitSandboxRequest) -> Result<Self> {
        Ok(SandboxRequest::WaitSandbox(SandboxID {
            sandbox_id: from.sandbox_id,
        }))
    }
}

impl TryFrom<sandbox_api::SandboxStatusRequest> for SandboxRequest {
    type Error = anyhow::Error;
    fn try_from(from: sandbox_api::SandboxStatusRequest) -> Result<Self> {
        Ok(SandboxRequest::SandboxStatus(SandboxStatusRequest {
            sandbox_id: from.sandbox_id,
            verbose: from.verbose,
        }))
    }
}

impl TryFrom<sandbox_api::PingRequest> for SandboxRequest {
    type Error = anyhow::Error;
    fn try_from(from: sandbox_api::PingRequest) -> Result<Self> {
        Ok(SandboxRequest::Ping(SandboxID {
            sandbox_id: from.sandbox_id,
        }))
    }
}

impl TryFrom<sandbox_api::ShutdownSandboxRequest> for SandboxRequest {
    type Error = anyhow::Error;
    fn try_from(from: sandbox_api::ShutdownSandboxRequest) -> Result<Self> {
        Ok(SandboxRequest::ShutdownSandbox(SandboxID {
            sandbox_id: from.sandbox_id,
        }))
    }
}

impl TryFrom<sandbox_api::CheckpointSandboxRequest> for SandboxRequest {
    type Error = anyhow::Error;

    fn try_from(from: sandbox_api::CheckpointSandboxRequest) -> Result<Self> {
        Ok(SandboxRequest::CheckpointSandbox(
            CheckpointSandboxRequest {
                sandbox_id: from.sandbox_id,
                output_path: from.output_path,
                tasks: from
                    .tasks
                    .into_iter()
                    .map(|task| SandboxCheckpointTask {
                        checkpoint_key: task.checkpoint_key,
                        task_id: task.task_id,
                        rootfs_device_id: None,
                    })
                    .collect(),
                options: from.options,
                operation_deadline: None,
            },
        ))
    }
}

impl TryFrom<sandbox_api::RestoreSandboxRequest> for SandboxRequest {
    type Error = anyhow::Error;

    fn try_from(from: sandbox_api::RestoreSandboxRequest) -> Result<Self> {
        let type_url = from.sandbox_options.type_url.clone();
        if type_url != SANDBOX_API_V1 {
            return Err(anyhow!("unsupported type url: {type_url}"));
        }
        let config = cri_api_v1::PodSandboxConfig::parse_from_bytes(&from.sandbox_options.value)?;
        let dns = config
            .dns_config
            .into_option()
            .map(dns_config_to_resolv_conf)
            .unwrap_or_default();
        let sandbox_id = from.sandbox_id;
        let sandbox_config = SandboxConfig {
            sandbox_id: sandbox_id.clone(),
            hostname: config.hostname,
            dns,
            network_env: SandboxNetworkEnv {
                netns: (!from.netns_path.is_empty()).then_some(from.netns_path),
                network_created: false,
            },
            annotations: config.annotations.clone(),
            hooks: None,
            state: runtime_spec::State {
                version: Default::default(),
                id: sandbox_id,
                status: runtime_spec::ContainerState::Creating,
                pid: 0,
                bundle: from.bundle_path,
                annotations: config.annotations,
            },
            shm_size: DEFAULT_SHM_SIZE,
        };
        let tasks = from
            .tasks
            .into_iter()
            .map(|task| SandboxRestoreTask {
                checkpoint_key: task.checkpoint_key,
                task_id: task.task_id,
                bundle: task.bundle,
                terminal: task.terminal,
                stdin: (!task.stdin.is_empty()).then_some(task.stdin),
                stdout: (!task.stdout.is_empty()).then_some(task.stdout),
                stderr: (!task.stderr.is_empty()).then_some(task.stderr),
                options_type_url: task.options.type_url.clone(),
                options: task.options.value.to_vec(),
            })
            .collect();
        Ok(SandboxRequest::RestoreSandbox(Box::new(
            RestoreSandboxRequest {
                sandbox_config,
                checkpoint_path: from.checkpoint_path,
                options: from.options,
                tasks,
                operation_deadline: None,
            },
        )))
    }
}

impl TryFrom<api::CreateTaskRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::CreateTaskRequest) -> Result<Self> {
        let options = if from.has_options() {
            Some(from.options().value.to_vec())
        } else {
            None
        };
        Ok(TaskRequest::CreateContainer(ContainerConfig {
            container_id: from.id.clone(),
            bundle: from.bundle.clone(),
            rootfs_mounts: from.rootfs.iter().map(trans_from_shim_mount).collect(),
            terminal: from.terminal,
            options,
            stdin: (!from.stdin.is_empty()).then(|| from.stdin.clone()),
            stdout: (!from.stdout.is_empty()).then(|| from.stdout.clone()),
            stderr: (!from.stderr.is_empty()).then(|| from.stderr.clone()),
        }))
    }
}

impl TryFrom<api::CloseIORequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::CloseIORequest) -> Result<Self> {
        Ok(TaskRequest::CloseProcessIO(
            ContainerProcess::new(&from.id, &from.exec_id).context("new process id")?,
        ))
    }
}

impl TryFrom<api::DeleteRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::DeleteRequest) -> Result<Self> {
        Ok(TaskRequest::DeleteProcess(
            ContainerProcess::new(&from.id, &from.exec_id).context("new process id")?,
        ))
    }
}

impl TryFrom<api::ExecProcessRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::ExecProcessRequest) -> Result<Self> {
        let spec = from.spec();
        Ok(TaskRequest::ExecProcess(ExecProcessRequest {
            process: ContainerProcess::new(&from.id, &from.exec_id).context("new process id")?,
            terminal: from.terminal,
            stdin: (!from.stdin.is_empty()).then(|| from.stdin.clone()),
            stdout: (!from.stdout.is_empty()).then(|| from.stdout.clone()),
            stderr: (!from.stderr.is_empty()).then(|| from.stderr.clone()),
            spec_type_url: spec.type_url.to_string(),
            spec_value: spec.value.to_vec(),
        }))
    }
}

impl TryFrom<api::KillRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::KillRequest) -> Result<Self> {
        Ok(TaskRequest::KillProcess(KillRequest {
            process: ContainerProcess::new(&from.id, &from.exec_id).context("new process id")?,
            signal: from.signal,
            all: from.all,
        }))
    }
}

impl TryFrom<api::WaitRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::WaitRequest) -> Result<Self> {
        Ok(TaskRequest::WaitProcess(
            ContainerProcess::new(&from.id, &from.exec_id).context("new process id")?,
        ))
    }
}

impl TryFrom<api::StartRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::StartRequest) -> Result<Self> {
        Ok(TaskRequest::StartProcess(
            ContainerProcess::new(&from.id, &from.exec_id).context("new process id")?,
        ))
    }
}

impl TryFrom<api::StateRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::StateRequest) -> Result<Self> {
        Ok(TaskRequest::StateProcess(
            ContainerProcess::new(&from.id, &from.exec_id).context("new process id")?,
        ))
    }
}

impl TryFrom<api::ShutdownRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::ShutdownRequest) -> Result<Self> {
        Ok(TaskRequest::ShutdownContainer(ShutdownRequest {
            container_id: from.id.to_string(),
            is_now: from.now,
        }))
    }
}

impl TryFrom<api::ResizePtyRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::ResizePtyRequest) -> Result<Self> {
        Ok(TaskRequest::ResizeProcessPTY(ResizePTYRequest {
            process: ContainerProcess::new(&from.id, &from.exec_id).context("new process id")?,
            width: from.width,
            height: from.height,
        }))
    }
}

impl TryFrom<api::PauseRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::PauseRequest) -> Result<Self> {
        Ok(TaskRequest::PauseContainer(ContainerID::new(&from.id)?))
    }
}

impl TryFrom<api::ResumeRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::ResumeRequest) -> Result<Self> {
        Ok(TaskRequest::ResumeContainer(ContainerID::new(&from.id)?))
    }
}

impl TryFrom<api::StatsRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::StatsRequest) -> Result<Self> {
        Ok(TaskRequest::StatsContainer(ContainerID::new(&from.id)?))
    }
}

impl TryFrom<api::UpdateTaskRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::UpdateTaskRequest) -> Result<Self> {
        Ok(TaskRequest::UpdateContainer(UpdateRequest {
            container_id: from.id.to_string(),
            value: from.resources().value.to_vec(),
        }))
    }
}

impl TryFrom<api::PidsRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(_from: api::PidsRequest) -> Result<Self> {
        Ok(TaskRequest::Pid)
    }
}

impl TryFrom<api::ConnectRequest> for TaskRequest {
    type Error = anyhow::Error;
    fn try_from(from: api::ConnectRequest) -> Result<Self> {
        Ok(TaskRequest::ConnectContainer(ContainerID::new(&from.id)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_checkpoint_preserves_wire_inventory_and_options() {
        let options = std::collections::HashMap::from([("option".into(), "value".into())]);
        let request = SandboxRequest::try_from(sandbox_api::CheckpointSandboxRequest {
            sandbox_id: "sandbox".into(),
            output_path: "/private/candidate".into(),
            tasks: vec![sandbox_api::SandboxCheckpointTask {
                checkpoint_key: "main".into(),
                task_id: "task-main".into(),
                ..Default::default()
            }],
            options: options.clone(),
            ..Default::default()
        })
        .unwrap();
        let SandboxRequest::CheckpointSandbox(request) = request else {
            panic!("expected checkpoint")
        };
        assert_eq!(request.sandbox_id, "sandbox");
        assert_eq!(request.output_path, "/private/candidate");
        assert_eq!(request.options, options);
        assert_eq!(request.tasks[0].checkpoint_key, "main");
        assert_eq!(request.tasks[0].task_id, "task-main");
        assert!(request.tasks[0].rootfs_device_id.is_none());
        assert!(request.operation_deadline.is_none());
    }

    #[test]
    fn snapshot_restore_keeps_caller_namespace_and_io() {
        let mut config = cri_api_v1::PodSandboxConfig::new();
        config.hostname = "restored".into();
        let mut dns = cri_api_v1::DNSConfig::new();
        dns.servers = vec!["192.0.2.1".into()];
        config.dns_config = Some(dns).into();
        let request = SandboxRequest::try_from(sandbox_api::RestoreSandboxRequest {
            sandbox_id: "sandbox".into(),
            bundle_path: "/private/bundle".into(),
            checkpoint_path: "/private/snapshot".into(),
            netns_path: "/run/netns/caller".into(),
            sandbox_options: Some(protobuf::well_known_types::any::Any {
                type_url: SANDBOX_API_V1.into(),
                value: config.write_to_bytes().unwrap(),
                ..Default::default()
            })
            .into(),
            tasks: vec![sandbox_api::SandboxRestoreTask {
                checkpoint_key: "main".into(),
                task_id: "task-main".into(),
                bundle: "/private/task".into(),
                stdout: "/private/stdout".into(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
        let SandboxRequest::RestoreSandbox(request) = request else {
            panic!("expected restore")
        };
        assert_eq!(request.sandbox_config.hostname, "restored");
        assert_eq!(request.sandbox_config.dns, ["nameserver 192.0.2.1"]);
        assert_eq!(
            request.sandbox_config.network_env.netns.as_deref(),
            Some("/run/netns/caller")
        );
        assert!(!request.sandbox_config.network_env.network_created);
        assert_eq!(request.tasks[0].stdout.as_deref(), Some("/private/stdout"));
        assert!(request.tasks[0].stdin.is_none());
        assert!(request.operation_deadline.is_none());
        request.validate().unwrap();
        let invalid_inputs: &[(&str, fn(&mut RestoreSandboxRequest))] = &[
            ("relative netns", |r| {
                r.sandbox_config.network_env.netns = Some("relative".into())
            }),
            ("netns traversal", |r| {
                r.sandbox_config.network_env.netns = Some("/run/netns/../other".into())
            }),
            ("netns NUL", |r| {
                r.sandbox_config.network_env.netns = Some("/run/netns/bad\0".into())
            }),
            ("bundle", |r| r.tasks[0].bundle = "relative".into()),
            ("FIFO", |r| {
                r.tasks[0].stdout = Some("/private/../other".into())
            }),
            ("TTY", |r| r.tasks[0].terminal = true),
            ("options size", |r| {
                r.tasks[0].options = vec![0; 64 * 1024 + 1]
            }),
            ("checkpoint", |r| {
                r.checkpoint_path = "/private/../other".into()
            }),
            ("duplicate task", |r| r.tasks.push(r.tasks[0].clone())),
        ];
        for (name, mutate) in invalid_inputs {
            let mut invalid = request.clone();
            mutate(&mut invalid);
            assert!(invalid.validate().is_err(), "{}", name);
        }
    }

    fn convert_create_sandbox_dns(dns_config: Option<cri_api_v1::DNSConfig>) -> Vec<String> {
        let mut config = cri_api_v1::PodSandboxConfig::new();
        config.dns_config = dns_config.into();

        let mut options = protobuf::well_known_types::any::Any::new();
        options.type_url = SANDBOX_API_V1.into();
        options.value = config.write_to_bytes().unwrap();

        let mut request = sandbox_api::CreateSandboxRequest::new();
        request.options = protobuf::MessageField::some(options);

        let request = SandboxRequest::try_from(request).unwrap();
        let SandboxRequest::CreateSandbox(config) = request else {
            panic!("expected create sandbox request");
        };

        config.dns
    }

    #[test]
    fn create_sandbox_formats_dns_config_as_resolv_conf() {
        let mut dns_config = cri_api_v1::DNSConfig::new();
        dns_config.servers = vec!["192.0.2.1".into(), "2001:db8::53".into()];
        dns_config.searches = vec!["example.test".into(), "svc.example.test".into()];
        dns_config.options = vec!["ndots:2".into(), "single-request-reopen".into()];

        assert_eq!(
            convert_create_sandbox_dns(Some(dns_config)),
            [
                "nameserver 192.0.2.1",
                "nameserver 2001:db8::53",
                "search example.test svc.example.test",
                "options ndots:2 single-request-reopen",
            ]
        );
    }

    #[test]
    fn create_sandbox_without_dns_config_has_empty_dns() {
        assert!(convert_create_sandbox_dns(None).is_empty());
    }
}
