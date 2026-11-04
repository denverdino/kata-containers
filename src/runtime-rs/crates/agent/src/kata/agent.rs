// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{Context, Result};
use async_trait::async_trait;
use tracing::instrument;
use ttrpc::context as ttrpc_ctx;

use kata_types::config::Agent as AgentConfig;

use crate::{kata::KataAgent, Agent, AgentManager, HealthService};

/// millisecond to nanosecond
const MILLISECOND_TO_NANOSECOND: i64 = 1_000_000;

/// new ttrpc context with timeout
fn new_ttrpc_ctx(timeout: i64) -> ttrpc_ctx::Context {
    ttrpc_ctx::with_timeout(timeout)
}

fn checkpoint_deadline() -> anyhow::Error {
    ttrpc::Error::RpcStatus(ttrpc::get_status(
        ttrpc::Code::DEADLINE_EXCEEDED,
        "checkpoint Agent budget expired",
    ))
    .into()
}

#[async_trait]
impl AgentManager for KataAgent {
    #[instrument]
    async fn start(&self, address: &str) -> Result<()> {
        info!(sl!(), "begin to connect agent {:?}", address);
        self.set_socket_address(address)
            .await
            .context("set socket")?;
        self.connect_agent_server()
            .await
            .context("connect agent server")?;
        self.start_log_forwarder()
            .await
            .context("connect log forwarder")?;
        Ok(())
    }

    async fn stop(&self) {
        self.stop_log_forwarder().await;
    }

    async fn agent_sock(&self) -> Result<String> {
        self.agent_sock().await
    }

    async fn agent_config(&self) -> AgentConfig {
        self.agent_config().await
    }

    async fn disconnect(&self) -> Result<()> {
        self.disconnect().await.context("disconnect agent")
    }
}

// implement for health service
macro_rules! impl_health_service {
    ($($name: tt | $req: ty | $resp: ty),*) => {
        #[async_trait]
        impl HealthService for KataAgent {
            $(async fn $name(&self, req: $req) -> Result<$resp> {
                let r = req.into();
                let (client, timeout, _) = self.get_health_client().await.context("get health client")?;
                let resp = client.$name(new_ttrpc_ctx(timeout * MILLISECOND_TO_NANOSECOND), &r).await?;
                Ok(resp.into())
            })*
        }
    };
}

impl_health_service!(
    check | crate::CheckRequest | crate::HealthCheckResponse,
    version | crate::CheckRequest | crate::VersionCheckResponse
);

macro_rules! impl_agent {
    ($($name: tt | $req: ty | $resp: ty | $new_timeout: expr),*) => {
        #[async_trait]
        impl Agent for KataAgent {
            async fn verify_container_frozen(&self, req: crate::ContainerID, deadline: tokio::time::Instant) -> Result<crate::Empty> {
                let (client, _, _) = tokio::time::timeout_at(deadline, self.get_agent_client())
                    .await.map_err(|_| checkpoint_deadline())?
                    .context("get frozen-state Agent client")?;
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() { return Err(checkpoint_deadline()); }
                let mut request = protocols::agent::VerifyContainerFrozenRequest::new();
                request.container_id = req.container_id;
                let timeout = remaining.as_nanos().min(i64::MAX as u128) as i64;
                let response = tokio::time::timeout_at(deadline, client.verify_container_frozen(new_ttrpc_ctx(timeout), &request))
                    .await.map_err(|_| checkpoint_deadline())??;
                Ok(response.into())
            }
            async fn sync_filesystem(&self, deadline: tokio::time::Instant) -> Result<crate::Empty> {
                let (client, _, _) = tokio::time::timeout_at(deadline, self.get_agent_client())
                    .await.map_err(|_| checkpoint_deadline())?
                    .context("get filesystem-sync Agent client")?;
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() { return Err(checkpoint_deadline()); }
                let timeout = remaining.as_nanos().min(i64::MAX as u128) as i64;
                let request = protocols::agent::SyncFilesystemRequest::new();
                let response = tokio::time::timeout_at(deadline, client.sync_filesystem(new_ttrpc_ctx(timeout), &request))
                    .await.map_err(|_| checkpoint_deadline())??;
                Ok(response.into())
            }
            async fn freeze_container(
                &self,
                req: crate::ContainerID,
                frozen: bool,
                deadline: tokio::time::Instant,
            ) -> Result<crate::Empty> {
                let (client, _, _) = tokio::time::timeout_at(deadline, self.get_agent_client())
                    .await.map_err(|_| checkpoint_deadline())?
                    .context("get checkpoint Agent client")?;
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() { return Err(checkpoint_deadline()); }
                let timeout = remaining.as_nanos().min(i64::MAX as u128) as i64;
                let response = tokio::time::timeout_at(deadline, async {
                    if frozen {
                        client.pause_container(new_ttrpc_ctx(timeout), &req.into()).await
                    } else {
                        client.resume_container(new_ttrpc_ctx(timeout), &req.into()).await
                    }
                }).await.map_err(|_| checkpoint_deadline())??;
                Ok(response.into())
            }
            #[instrument(skip(req))]
            $(async fn $name(&self, req: $req) -> Result<$resp> {
                let r = req.into();
                let (client, mut timeout, _) = self.get_agent_client().await.context("get client")?;

                // update new timeout
                if let Some(v) = $new_timeout {
                    timeout = v;
                }

                let resp = client.$name(new_ttrpc_ctx(timeout * MILLISECOND_TO_NANOSECOND), &r).await?;
                Ok(resp.into())
            })*
        }
    };
}

impl_agent!(
    create_container | crate::CreateContainerRequest | crate::Empty | None,
    start_container | crate::ContainerID | crate::Empty | None,
    remove_container | crate::RemoveContainerRequest | crate::Empty | None,
    exec_process | crate::ExecProcessRequest | crate::Empty | None,
    signal_process | crate::SignalProcessRequest | crate::Empty | None,
    wait_process | crate::WaitProcessRequest | crate::WaitProcessResponse | Some(0),
    update_container | crate::UpdateContainerRequest | crate::Empty | None,
    stats_container | crate::ContainerID | crate::StatsContainerResponse | None,
    pause_container | crate::ContainerID | crate::Empty | None,
    resume_container | crate::ContainerID | crate::Empty | None,
    write_stdin | crate::WriteStreamRequest | crate::WriteStreamResponse | Some(0),
    read_stdout | crate::ReadStreamRequest | crate::ReadStreamResponse | Some(0),
    read_stderr | crate::ReadStreamRequest | crate::ReadStreamResponse | Some(0),
    close_stdin | crate::CloseStdinRequest | crate::Empty | None,
    tty_win_resize | crate::TtyWinResizeRequest | crate::Empty | None,
    update_interface | crate::UpdateInterfaceRequest | crate::Interface | None,
    update_routes | crate::UpdateRoutesRequest | crate::Routes | None,
    add_arp_neighbors | crate::AddArpNeighborRequest | crate::Empty | None,
    list_interfaces | crate::Empty | crate::Interfaces | None,
    list_routes | crate::Empty | crate::Routes | None,
    create_sandbox | crate::CreateSandboxRequest | crate::Empty | None,
    destroy_sandbox | crate::Empty | crate::Empty | None,
    reseed_random_dev | crate::ReseedRandomDevRequest | crate::Empty | None,
    set_guest_date_time | crate::SetGuestDateTimeRequest | crate::Empty | None,
    copy_file | crate::CopyFileRequest | crate::Empty | None,
    get_oom_event | crate::Empty | crate::OomEventResponse | Some(0),
    get_ip_tables | crate::GetIPTablesRequest | crate::GetIPTablesResponse | None,
    set_ip_tables | crate::SetIPTablesRequest | crate::SetIPTablesResponse | None,
    get_volume_stats | crate::VolumeStatsRequest | crate::VolumeStatsResponse | None,
    resize_volume | crate::ResizeVolumeRequest | crate::Empty | None,
    online_cpu_mem | crate::OnlineCPUMemRequest | crate::Empty | None,
    get_metrics | crate::Empty | crate::MetricsResponse | None,
    get_guest_details | crate::GetGuestDetailsRequest | crate::GuestDetailsResponse | None,
    add_swap | crate::AddSwapRequest | crate::Empty | None,
    add_swap_path | crate::AddSwapPathRequest | crate::Empty | None,
    set_policy | crate::SetPolicyRequest | crate::Empty | None,
    get_diagnostic_data | crate::GetDiagnosticDataRequest | crate::GetDiagnosticDataResponse | None
);

#[cfg(all(test, target_os = "linux"))]
mod checkpoint_tests {
    use super::*;
    use protocols::{agent, agent_ttrpc_async, empty};
    use std::os::{
        fd::IntoRawFd,
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixListener, UnixStream},
    };
    use std::sync::Arc;
    use ttrpc::asynchronous::{Client, Server, TtrpcContext};

    #[derive(Default)]
    struct FreezerAgent {
        calls: tokio::sync::Mutex<Vec<(String, bool, i64)>>,
        sync_calls: tokio::sync::Mutex<Vec<i64>>,
    }

    #[async_trait]
    impl agent_ttrpc_async::AgentService for FreezerAgent {
        async fn sync_filesystem(
            &self,
            context: &TtrpcContext,
            _request: agent::SyncFilesystemRequest,
        ) -> ttrpc::Result<empty::Empty> {
            self.sync_calls.lock().await.push(context.timeout_nano);
            Ok(empty::Empty::new())
        }
        async fn pause_container(
            &self,
            context: &TtrpcContext,
            request: agent::PauseContainerRequest,
        ) -> ttrpc::Result<empty::Empty> {
            self.calls
                .lock()
                .await
                .push((request.container_id, true, context.timeout_nano));
            Ok(empty::Empty::new())
        }

        async fn resume_container(
            &self,
            context: &TtrpcContext,
            request: agent::ResumeContainerRequest,
        ) -> ttrpc::Result<empty::Empty> {
            self.calls.lock().await.push((
                request.container_id.clone(),
                false,
                context.timeout_nano,
            ));
            if request.container_id == "lost" {
                return Err(ttrpc::Error::RpcStatus(ttrpc::get_status(
                    ttrpc::Code::DEADLINE_EXCEEDED,
                    "lost reply",
                )));
            }
            Ok(empty::Empty::new())
        }
    }

    #[tokio::test]
    async fn checkpoint_freezer_uses_existing_agent_rpc_with_operation_budget() {
        let address =
            SocketAddr::from_abstract_name(format!("kata-checkpoint-agent-{}", std::process::id()))
                .unwrap();
        let listener = UnixListener::bind_addr(&address).unwrap();
        listener.set_nonblocking(true).unwrap();
        let service = Arc::new(FreezerAgent::default());
        // Transfer the owned listening socket to the server.
        let mut server = unsafe { Server::new().add_unix_listener(listener.into_raw_fd()) }
            .unwrap()
            .register_service(agent_ttrpc_async::create_agent_service(service.clone()));
        server.start().await.unwrap();
        let stream = UnixStream::connect_addr(&address).unwrap();
        stream.set_nonblocking(true).unwrap();
        let stream = tokio::net::UnixStream::from_std(stream).unwrap();
        let agent = KataAgent::new(AgentConfig::default());
        agent.inner.write().await.client = Some(Client::new(stream.into()));

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        agent
            .freeze_container(crate::ContainerID::new("main"), true, deadline)
            .await
            .unwrap();
        agent
            .freeze_container(crate::ContainerID::new("main"), false, deadline)
            .await
            .unwrap();
        let error = agent
            .freeze_container(crate::ContainerID::new("lost"), false, deadline)
            .await
            .err()
            .expect("Agent deadline was discarded");
        assert!(
            matches!(error.downcast_ref::<ttrpc::Error>(), Some(ttrpc::Error::RpcStatus(status)) if status.code() == ttrpc::Code::DEADLINE_EXCEEDED)
        );
        // An exhausted operation must not submit an Agent request, even if the
        // transport and configured ordinary-request timeout remain available.
        assert!(agent
            .freeze_container(
                crate::ContainerID::new("expired"),
                true,
                tokio::time::Instant::now()
            )
            .await
            .is_err());
        agent.sync_filesystem(deadline).await.unwrap();
        assert!(agent
            .sync_filesystem(tokio::time::Instant::now())
            .await
            .is_err());
        let sync_calls = service.sync_calls.lock().await;
        assert_eq!(sync_calls.len(), 1);
        assert!(sync_calls[0] > 0 && sync_calls[0] <= 5_000_000_000);
        drop(sync_calls);
        let calls = service.calls.lock().await;
        assert_eq!(calls.len(), 3);
        assert_eq!((&calls[0].0, calls[0].1), (&"main".to_string(), true));
        assert_eq!((&calls[1].0, calls[1].1), (&"main".to_string(), false));
        assert!(calls
            .iter()
            .all(|(_, _, timeout)| *timeout > 0 && *timeout <= 5_000_000_000));
        drop(calls);
        server.shutdown().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn checkpoint_freezer_and_sync_deadlines_cover_backpressured_request_queue() {
        use nix::libc;
        use std::{
            future::Future,
            os::fd::AsRawFd,
            pin::Pin,
            task::{Context, Waker},
        };
        let (stream, peer) = UnixStream::pair().unwrap();
        let limit: libc::c_int = 1024;
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&limit as *const libc::c_int).cast(),
                    std::mem::size_of_val(&limit) as libc::socklen_t,
                )
            },
            0
        );
        stream.set_nonblocking(true).unwrap();
        let stream = tokio::net::UnixStream::from_std(stream).unwrap();
        let agent = KataAgent::new(AgentConfig::default());
        agent.inner.write().await.client = Some(Client::new(stream.into()));
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        let mut pending: Vec<Pin<Box<dyn Future<Output = Result<crate::Empty>> + '_>>> = Vec::new();
        // Poll without yielding so the bounded transport queue fills before
        // its writer can drain. Disable the cooperative poll budget here so
        // every request reaches transport send before the clock advances.
        // The peer never reads from its small socket.
        for _ in 0..256 {
            pending.push(Box::pin(tokio::task::unconstrained(
                agent.sync_filesystem(deadline),
            )));
        }
        pending.push(Box::pin(tokio::task::unconstrained(
            agent.freeze_container(crate::ContainerID::new("main"), true, deadline),
        )));
        let mut context = Context::from_waker(Waker::noop());
        for request in &mut pending {
            assert!(request.as_mut().poll(&mut context).is_pending());
        }
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        // advance() does not guarantee the timer driver has processed every
        // expired sleep. Await under a second virtual deadline, allowing that
        // driver turn while still detecting a request stuck in transport send.
        tokio::time::timeout_at(deadline + std::time::Duration::from_secs(3), async {
            for (index, request) in pending.iter_mut().enumerate() {
                let Err(error) = request.await else { panic!("Agent request unexpectedly succeeded") };
                if index >= 255 {
                    assert!(matches!(error.downcast_ref::<ttrpc::Error>(), Some(ttrpc::Error::RpcStatus(status))
                        if status.code() == ttrpc::Code::DEADLINE_EXCEEDED));
                }
            }
        }).await.expect("Agent request remained queued after the operation deadline");
        drop(pending);
        drop(peer);
    }
}
