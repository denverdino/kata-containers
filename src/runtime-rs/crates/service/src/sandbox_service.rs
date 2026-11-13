// Copyright (c) 2019-2025 Alibaba Cloud
// Copyright (c) 2019-2025 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::{
    convert::{TryFrom, TryInto},
    sync::Arc,
};

use async_trait::async_trait;
use common::error::Error as CommonError;
use common::snapshot::operation_deadline;
use common::types::{SandboxRequest, SandboxResponse};
use containerd_shim_protos::{sandbox_api, sandbox_async};
use runtimes::RuntimeHandlerManager;
use ttrpc::{self, r#async::TtrpcContext};

fn map_runtime_error(err: anyhow::Error) -> ttrpc::Error {
    let code = match err.downcast_ref::<CommonError>() {
        Some(CommonError::InvalidSandboxOperation(_)) => ttrpc::Code::INVALID_ARGUMENT,
        Some(CommonError::SandboxOperationNotFound(_)) => ttrpc::Code::NOT_FOUND,
        Some(CommonError::SandboxOperationPrecondition(_)) => ttrpc::Code::FAILED_PRECONDITION,
        Some(CommonError::SandboxOperationUnsupported(_)) => ttrpc::Code::UNIMPLEMENTED,
        Some(CommonError::SandboxOperationDeadline(_)) => ttrpc::Code::DEADLINE_EXCEEDED,
        _ => ttrpc::Code::INTERNAL,
    };
    ttrpc::Error::RpcStatus(ttrpc::get_status(
        code,
        format!("failed to handle sandbox message: {err:#}"),
    ))
}

pub(crate) struct SandboxService {
    handler: Arc<RuntimeHandlerManager>,
}

impl SandboxService {
    pub(crate) fn new(handler: Arc<RuntimeHandlerManager>) -> Self {
        Self { handler }
    }

    async fn handler_message<TtrpcReq, TtrpcResp>(
        &self,
        ctx: &TtrpcContext,
        req: TtrpcReq,
    ) -> ttrpc::Result<TtrpcResp>
    where
        SandboxRequest: TryFrom<TtrpcReq>,
        <SandboxRequest as TryFrom<TtrpcReq>>::Error: std::fmt::Debug,
        TtrpcResp: TryFrom<SandboxResponse>,
        <TtrpcResp as TryFrom<SandboxResponse>>::Error: std::fmt::Debug,
    {
        let admitted = tokio::time::Instant::now();
        let mut r = req.try_into().map_err(|err| {
            ttrpc::Error::RpcStatus(ttrpc::get_status(
                ttrpc::Code::INVALID_ARGUMENT,
                format!("failed to translate sandbox request: {err:?}"),
            ))
        })?;
        let transactional = match &mut r {
            SandboxRequest::CheckpointSandbox(request) => {
                request.operation_deadline = Some(
                    operation_deadline(admitted, ctx.timeout_nano).map_err(map_runtime_error)?,
                );
                true
            }
            SandboxRequest::RestoreSandbox(request) => {
                request.operation_deadline = Some(
                    operation_deadline(admitted, ctx.timeout_nano).map_err(map_runtime_error)?,
                );
                true
            }
            _ => false,
        };
        let logger = sl!().new(o!("stream id" =>  ctx.mh.stream_id));
        debug!(logger, "====> sandbox service {:?}", &r);
        let response = if transactional {
            // Transport cancellation must not discard a transaction's cleanup.
            let handler = self.handler.clone();
            tokio::spawn(async move { handler.handler_sandbox_message(r).await })
                .await
                .map_err(|error| {
                    ttrpc::Error::Others(format!("sandbox operation worker failed: {error}"))
                })?
        } else {
            self.handler.handler_sandbox_message(r).await
        };
        let resp = response.map_err(map_runtime_error)?;
        debug!(logger, "<==== sandbox service {:?}", &resp);
        resp.try_into()
            .map_err(|err| ttrpc::Error::Others(format!("failed to translate to shim {err:?}")))
    }
}

macro_rules! impl_service {
    ($($name: tt | $req: ty | $resp: ty),*) => {
        #[async_trait]
        impl sandbox_async::Sandbox for SandboxService {
            $(async fn $name(&self, ctx: &TtrpcContext, req: $req) -> ttrpc::Result<$resp> {
                self.handler_message(ctx, req).await
            })*
        }
    };
}

impl_service!(
    create_sandbox | sandbox_api::CreateSandboxRequest | sandbox_api::CreateSandboxResponse,
    start_sandbox | sandbox_api::StartSandboxRequest | sandbox_api::StartSandboxResponse,
    platform | sandbox_api::PlatformRequest | sandbox_api::PlatformResponse,
    stop_sandbox | sandbox_api::StopSandboxRequest | sandbox_api::StopSandboxResponse,
    wait_sandbox | sandbox_api::WaitSandboxRequest | sandbox_api::WaitSandboxResponse,
    sandbox_status | sandbox_api::SandboxStatusRequest | sandbox_api::SandboxStatusResponse,
    ping_sandbox | sandbox_api::PingRequest | sandbox_api::PingResponse,
    shutdown_sandbox | sandbox_api::ShutdownSandboxRequest | sandbox_api::ShutdownSandboxResponse,
    checkpoint_sandbox
        | sandbox_api::CheckpointSandboxRequest
        | sandbox_api::CheckpointSandboxResponse,
    restore_sandbox | sandbox_api::RestoreSandboxRequest | sandbox_api::RestoreSandboxResponse
);

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use containerd_shim_protos::sandbox_async::SandboxClient;
    use protobuf::Message;
    use ttrpc::asynchronous::{Client, Server};

    fn assert_code(error: ttrpc::Error, expected: ttrpc::Code) {
        let ttrpc::Error::RpcStatus(status) = error else {
            panic!("expected RPC status: {:?}", error)
        };
        assert_eq!(status.code(), expected, "{status:?}");
    }

    #[test]
    fn snapshot_errors_keep_typed_status_through_context() {
        for (error, code) in [
            (
                CommonError::InvalidSandboxOperation("invalid".into()),
                ttrpc::Code::INVALID_ARGUMENT,
            ),
            (
                CommonError::SandboxOperationNotFound("absent".into()),
                ttrpc::Code::NOT_FOUND,
            ),
            (
                CommonError::SandboxOperationPrecondition("conflict".into()),
                ttrpc::Code::FAILED_PRECONDITION,
            ),
            (
                CommonError::SandboxOperationUnsupported("profile".into()),
                ttrpc::Code::UNIMPLEMENTED,
            ),
            (
                CommonError::SandboxOperationDeadline("expired".into()),
                ttrpc::Code::DEADLINE_EXCEEDED,
            ),
        ] {
            assert_code(
                map_runtime_error(anyhow::Error::new(error).context("manager")),
                code,
            );
        }
    }

    #[tokio::test]
    async fn snapshot_rpc_rejects_before_creating_runtime_or_artifacts() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let address = format!("unix://{}", directory.path().join("sandbox.sock").display());
        let (sender, _receiver) = tokio::sync::mpsc::channel(8);
        let manager = Arc::new(RuntimeHandlerManager::new("sandbox", sender).unwrap());
        let mut server =
            Server::new()
                .bind(&address)
                .unwrap()
                .register_service(sandbox_async::create_sandbox(Arc::new(
                    SandboxService::new(manager),
                )));
        server.start().await.unwrap();
        let client = SandboxClient::new(Client::connect(&address).await.unwrap());
        let candidate = directory.path().join("candidate");
        let mut checkpoint = sandbox_api::CheckpointSandboxRequest {
            sandbox_id: "sandbox".into(),
            output_path: candidate.display().to_string(),
            tasks: vec![sandbox_api::SandboxCheckpointTask {
                checkpoint_key: "main".into(),
                task_id: "task-main".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let error = client
            .checkpoint_sandbox(ttrpc::context::Context::default(), &checkpoint)
            .await
            .unwrap_err();
        assert_code(error, ttrpc::Code::UNIMPLEMENTED);
        assert!(!candidate.exists());

        checkpoint.options.insert(
            format!("{}unknown", common::snapshot::SNAPSHOT_OPTION_PREFIX),
            "true".into(),
        );
        let error = client
            .checkpoint_sandbox(ttrpc::context::Context::default(), &checkpoint)
            .await
            .unwrap_err();
        assert_code(error, ttrpc::Code::INVALID_ARGUMENT);

        // A terminal retry succeeds over the actual transport without a runtime
        // or the original plan file, and must not create a second candidate.
        checkpoint.options.clear();
        let plan = directory.path().join("storage.json");
        std::fs::write(&plan, br#"{
            "version": 1, "activation_id": "activation-1", "fidelity": "memory",
            "resources": [{"id":"rootfs-main", "kind":"rootfs", "policy":"private", "tasks":["task-main"]}]
        }"#).unwrap();
        checkpoint.options.insert(
            common::snapshot::OPERATION_ID_OPTION.into(),
            "operation-1".into(),
        );
        checkpoint.options.insert(
            common::snapshot::STORAGE_PLAN_OPTION.into(),
            plan.display().to_string(),
        );
        {
            use common::snapshot::operation::{
                OperationIdentity, OperationJournal, Outcome, Phase,
            };
            let SandboxRequest::CheckpointSandbox(request) =
                SandboxRequest::try_from(checkpoint.clone()).unwrap()
            else {
                unreachable!()
            };
            let mut journal = OperationJournal::open(directory.path(), "sandbox").unwrap();
            journal
                .admit(
                    OperationIdentity::checkpoint(&request).unwrap(),
                    &plan,
                    &["task-main".into()],
                    1,
                )
                .unwrap();
            for phase in [Phase::Capturing, Phase::Sealed, Phase::Finishing]
                .iter()
                .copied()
            {
                journal.advance("operation-1", phase, None, None).unwrap();
            }
            journal
                .advance(
                    "operation-1",
                    Phase::Completed,
                    Some(Outcome::Resumed),
                    None,
                )
                .unwrap();
        }
        std::fs::remove_file(plan).unwrap();
        client
            .checkpoint_sandbox(ttrpc::context::Context::default(), &checkpoint)
            .await
            .unwrap();
        assert!(!candidate.exists());

        let mut restore = sandbox_api::RestoreSandboxRequest {
            sandbox_id: "sandbox".into(),
            bundle_path: directory.path().join("sandbox").display().to_string(),
            checkpoint_path: candidate.display().to_string(),
            sandbox_options: Some(protobuf::well_known_types::any::Any {
                type_url: "runtime.v1.PodSandboxConfig".into(),
                value: protocols::api::PodSandboxConfig::new()
                    .write_to_bytes()
                    .unwrap(),
                ..Default::default()
            })
            .into(),
            tasks: vec![sandbox_api::SandboxRestoreTask {
                checkpoint_key: "main".into(),
                task_id: "task-main".into(),
                bundle: directory.path().join("task").display().to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let error = client
            .restore_sandbox(ttrpc::context::Context::default(), &restore)
            .await
            .unwrap_err();
        assert_code(error, ttrpc::Code::UNIMPLEMENTED);
        assert!(!candidate.exists());
        restore
            .options
            .insert(common::RESTORE_PHASE_OPTION.into(), "unknown".into());
        let error = client
            .restore_sandbox(ttrpc::context::Context::default(), &restore)
            .await
            .unwrap_err();
        assert_code(error, ttrpc::Code::INVALID_ARGUMENT);
        drop(client);
        server.shutdown().await.unwrap();
    }
}
