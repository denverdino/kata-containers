// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

use std::{collections::HashMap, future::Future, sync::Arc, task::Poll, time::Duration};

use agent::{kata::KataAgent, AgentManager};
use common::{
    message::{Action, Message},
    types::{ContainerConfig, ContainerProcess, SandboxConfig},
    ContainerManager, Sandbox, SandboxNetworkEnv,
};
use containerd_shim_protos::{events::task::TaskExit, ttrpc};
use hypervisor::{hypervisor_persist::HypervisorState, qemu::Qemu, Hypervisor};
use kata_types::config::TomlConfig;
use persist::sandbox_persist::Persist;
use protobuf::Message as ProtobufMessage;
use resource::{
    cgroups::cgroup_persist::CgroupState, manager::ManagerArgs, resource_persist::ResourceState,
    ResourceManager,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixListener,
    sync::{mpsc, Notify},
    task::{JoinHandle, JoinSet},
    time::{timeout, Instant},
};

use super::{super::VirtContainerManager, CheckpointTasks};
use crate::{container_manager::Container, sandbox::VirtSandbox};

// A real KataAgent connection receives either an actual WaitProcess response
// or EOF. No Agent implementation substitutes an RPC error.
async fn serve_agent(listener: UnixListener, exit: Option<u8>, waited: Arc<Notify>) {
    let mut jobs = JoinSet::new();
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let waited = waited.clone();
        jobs.spawn(async move {
            let mut stream = BufReader::new(stream);
            let mut handshake = String::new();
            stream.read_line(&mut handshake).await.unwrap();
            stream.get_mut().write_all(b"OK 1\n").await.unwrap();
            if handshake == "connect 1025\n" {
                std::future::pending::<()>().await;
            }
            assert_eq!(handshake, "connect 1024\n");
            loop {
                let mut header = [0; ttrpc::proto::MESSAGE_HEADER_LENGTH];
                if stream.read_exact(&mut header).await.is_err() {
                    return;
                }
                let header = ttrpc::MessageHeader::from(header);
                let mut payload = vec![0; header.length as usize];
                stream.read_exact(&mut payload).await.unwrap();
                let request = ttrpc::Request::parse_from_bytes(&payload).unwrap();
                assert_eq!(request.service, "grpc.AgentService");
                let mut response = ttrpc::Response::new();
                response.status = Some(ttrpc::get_status(ttrpc::Code::OK, "")).into();
                match request.method.as_str() {
                    "WaitProcess" => {
                        if let Some(exit) = exit {
                            response.payload = vec![8, exit];
                        } else {
                            waited.notify_one();
                            return;
                        }
                    }
                    "StartContainer" | "SignalProcess" | "RemoveContainer" | "OnlineCPUMem" => {}
                    method => panic!("unexpected Agent request {}", method),
                }
                let bytes = response.write_to_bytes().unwrap();
                let header: Vec<u8> =
                    ttrpc::MessageHeader::new_response(header.stream_id, bytes.len() as u32).into();
                stream.get_mut().write_all(&header).await.unwrap();
                stream.get_mut().write_all(&bytes).await.unwrap();
                if request.method == "WaitProcess" {
                    waited.notify_one();
                }
            }
        });
    }
}

struct Fixture {
    _directory: tempfile::TempDir,
    server: JoinHandle<()>,
    sandbox: Arc<VirtSandbox>,
    manager: Arc<VirtContainerManager>,
    process: ContainerProcess,
    messages: mpsc::Receiver<Message>,
    waited: Arc<Notify>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Fixture {
    async fn new(exit: Option<u8>, restored: bool) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let waited = Arc::new(Notify::new());
        let server = tokio::spawn(serve_agent(listener, exit, waited.clone()));
        let agent = Arc::new(KataAgent::new(Default::default()));
        agent
            .start(&format!("hvsock://{}", socket.display()))
            .await
            .unwrap();
        let sid = format!("checkpoint-exit-{}", uuid::Uuid::new_v4());
        let hypervisor: Arc<dyn Hypervisor> = Arc::new(
            Qemu::restore(
                (),
                HypervisorState {
                    id: sid.clone(),
                    ..Default::default()
                },
            )
            .await
            .unwrap(),
        );
        // Only unified v2 protects an empty path from hierarchy-root deletion.
        // Match the cgroup manager's statfs detection without adding ownership.
        let unified = nix::sys::statfs::statfs("/sys/fs/cgroup")
            .expect("inspect the fixture cgroup hierarchy")
            .filesystem_type()
            == nix::sys::statfs::CGROUP2_SUPER_MAGIC;
        let (cgroup_path, overhead_path) = if unified {
            (String::new(), String::new())
        } else {
            let paths = (sid.clone(), format!("{sid}-overhead"));
            let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
                .expect("read fixture cgroup mountinfo");
            let mut cgroup_mounts = 0;
            for line in mountinfo.lines() {
                let (fixed, filesystem) = line
                    .split_once(" - ")
                    .expect("parse fixture mountinfo separator");
                let fixed: Vec<_> = fixed.split_whitespace().collect();
                let filesystem: Vec<_> = filesystem.split_whitespace().collect();
                assert!(
                    fixed.len() >= 6 && filesystem.len() >= 3,
                    "incomplete fixture mountinfo record"
                );
                if filesystem[0] != "cgroup" {
                    continue;
                }
                cgroup_mounts += 1;
                let mount =
                    std::path::PathBuf::from(kata_sys_util::mount::unescape_mount_field(fixed[4]));
                assert!(mount.is_absolute(), "fixture cgroup mount path is relative");
                assert!(
                    !mount
                        .join(&paths.0)
                        .try_exists()
                        .expect("inspect fixture cgroup path"),
                    "fixture cgroup already exists"
                );
                assert!(
                    !mount
                        .join(&paths.1)
                        .try_exists()
                        .expect("inspect fixture overhead path"),
                    "fixture overhead cgroup already exists"
                );
            }
            assert!(cgroup_mounts > 0, "non-v2 fixture has no cgroup mounts");
            paths
        };
        let resources = Arc::new(
            ResourceManager::restore(
                ManagerArgs {
                    sid: sid.clone(),
                    agent: agent.clone(),
                    hypervisor: hypervisor.clone(),
                    config: TomlConfig::default(),
                },
                ResourceState {
                    cgroup_state: Some(CgroupState {
                        path: Some(cgroup_path),
                        overhead_path: Some(overhead_path),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap(),
        );
        let (sender, messages) = mpsc::channel(8);
        let sandbox = Arc::new(
            VirtSandbox::new(
                &sid,
                sender,
                agent.clone(),
                hypervisor.clone(),
                resources.clone(),
                SandboxConfig {
                    sandbox_id: sid.clone(),
                    hostname: String::new(),
                    dns: vec![],
                    network_env: SandboxNetworkEnv::default(),
                    annotations: HashMap::new(),
                    hooks: None,
                    state: runtime_spec::State {
                        version: String::new(),
                        id: sid.clone(),
                        status: runtime_spec::ContainerState::Creating,
                        pid: 0,
                        bundle: String::new(),
                        annotations: HashMap::new(),
                    },
                    shm_size: 0,
                },
                Default::default(),
            )
            .await
            .unwrap(),
        );
        sandbox
            .restore_pending()
            .store(restored, std::sync::atomic::Ordering::Release);
        let manager = Arc::new(VirtContainerManager::new(
            &sid,
            42,
            agent.clone(),
            hypervisor,
            resources.clone(),
            sandbox.oom_notifier(),
            sandbox.restore_pending(),
            sandbox.vmm_exit_confirmed(),
        ));
        let process = ContainerProcess::new(&sid, "").unwrap();
        let container = Container::new(
            42,
            ContainerConfig {
                container_id: sid.clone(),
                bundle: directory.path().display().to_string(),
                rootfs_mounts: vec![],
                terminal: false,
                options: None,
                stdin: None,
                stdout: None,
                stderr: None,
            },
            Default::default(),
            agent,
            resources,
            None,
        )
        .await
        .unwrap();
        let guard = container
            .checkpoint_event_guard(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        manager
            .containers
            .write()
            .await
            .insert(sid.clone(), container);
        *manager.checkpoint.lock().await = CheckpointTasks {
            operation_id: Some("lost-thaw-reply".into()),
            tasks: [sid.clone()].into(),
            paused: [sid.clone()].into(),
            uncertain: [sid.clone()].into(),
            event_guards: [(sid, guard)].into(),
            ..Default::default()
        };
        manager.containers.read().await[process.container_id()]
            .start(manager.containers.clone(), &process)
            .await
            .unwrap();
        Self {
            _directory: directory,
            server,
            sandbox,
            manager,
            process,
            messages,
            waited,
        }
    }

    async fn publication(&self) -> JoinHandle<anyhow::Result<()>> {
        let (sandbox, manager, process) = (
            self.sandbox.clone(),
            self.manager.clone(),
            self.process.clone(),
        );
        let mut publication =
            Box::pin(async move { sandbox.wait_process(manager, process, 42).await });
        // Poll the real waiter into the pending ProcessWatcher path before
        // allowing Shutdown to contend for its publication mutex.
        std::future::poll_fn(|cx| {
            assert!(publication.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        tokio::spawn(publication)
    }

    async fn assert_owned(&self, guards: usize) {
        let session = self.manager.checkpoint.lock().await;
        assert_eq!(session.operation_id.as_deref(), Some("lost-thaw-reply"));
        assert_eq!(
            session.paused,
            [self.process.container_id().to_string()].into()
        );
        assert_eq!(session.uncertain, session.paused);
        assert_eq!(session.event_guards.len(), guards);
    }
}

#[tokio::test]
async fn checkpoint_confirmed_vm_exit_releases_publication_before_shutdown() {
    for exit in [None, Some(37)] {
        let mut fixture = Fixture::new(exit, false).await;
        let publication = fixture.publication().await;
        timeout(Duration::from_secs(2), fixture.waited.notified())
            .await
            .unwrap();
        fixture.assert_owned(1).await;
        assert!(fixture.messages.try_recv().is_err());
        assert!(!publication.is_finished());

        fixture.sandbox.vmm_exit_confirmed().cancel();
        fixture.sandbox.shutdown().await.unwrap();
        let first = timeout(Duration::from_secs(2), fixture.messages.recv())
            .await
            .expect("verified VMM exit must release the retained checkpoint exit guard")
            .unwrap();
        let Action::Event(event) = first.action else {
            panic!("Shutdown ran ahead of TaskExit")
        };
        assert_eq!(event.type_url(), "containerd.events.TaskExit");
        let event = TaskExit::parse_from_bytes(&event.value().unwrap()).unwrap();
        assert_eq!(event.exit_status, exit.unwrap_or(255) as u32);
        timeout(Duration::from_secs(2), publication)
            .await
            .expect("source publication must finish after TaskExit")
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(2), fixture.sandbox.cleanup())
            .await
            .expect("source fixture cleanup must complete")
            .expect("source fixture cleanup failed");
        let second = timeout(Duration::from_secs(2), fixture.messages.recv())
            .await
            .expect("source Shutdown must follow publication and cleanup")
            .unwrap();
        assert!(matches!(second.action, Action::Shutdown));
        fixture.assert_owned(0).await;
    }
}

#[tokio::test]
async fn checkpoint_prepared_restore_keeps_wait_fenced_after_vm_exit() {
    let mut fixture = Fixture::new(None, true).await;
    let publication = fixture.publication().await;
    timeout(Duration::from_secs(2), fixture.waited.notified())
        .await
        .unwrap();
    fixture.sandbox.vmm_exit_confirmed().cancel();
    fixture.sandbox.shutdown().await.unwrap();
    timeout(Duration::from_secs(2), publication)
        .await
        .expect("prepared task publication must retire before Shutdown")
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), fixture.sandbox.cleanup())
        .await
        .expect("prepared fixture cleanup must complete")
        .expect("prepared fixture cleanup failed");
    let message = timeout(Duration::from_secs(2), fixture.messages.recv())
        .await
        .expect("prepared Shutdown must follow retired publication and cleanup")
        .unwrap();
    assert!(matches!(message.action, Action::Shutdown));
    fixture.assert_owned(1).await;
    let mut wait = Box::pin(fixture.manager.wait_process(&fixture.process));
    std::future::poll_fn(|cx| {
        assert!(wait.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn checkpoint_retired_source_wait_does_not_report_exit_after_vm_exit() {
    let fixture = Fixture::new(None, false).await;
    timeout(Duration::from_secs(2), fixture.waited.notified())
        .await
        .unwrap();
    fixture.manager.containers.read().await[fixture.process.container_id()]
        .retire_checkpoint(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(
        fixture.manager.state_process(&fixture.process).await.unwrap().status,
        common::types::ProcessStatus::Paused,
    );
    fixture.sandbox.vmm_exit_confirmed().cancel();
    let mut wait = Box::pin(fixture.manager.wait_process(&fixture.process));
    std::future::poll_fn(|cx| {
        assert!(wait.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}
