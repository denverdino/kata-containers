// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{anyhow, Context, Result};
use common::{
    config::load_config,
    message::{Action, Message},
    types::{
        ContainerProcess, PlatformInfo, ProcessType, SandboxConfig, SandboxRequest,
        SandboxResponse, SandboxStatusInfo, StartSandboxInfo, TaskRequest, TaskResponse,
        DEFAULT_SHM_SIZE,
    },
    RuntimeHandler, RuntimeInstance, Sandbox, SandboxNetworkEnv,
};

use containerd_shim_protos::events::task::{TaskCreate, TaskDelete, TaskStart};
use hypervisor::utils::{
    authorize_rootless_device, create_dir_all_with_inherit_owner, create_vmm_user,
    remove_dir_all_if_exists, remove_vmm_user, vmm_user_runtime_dir,
};
use kata_sys_util::{mount::get_mount_path, netns::remove_netns, spec::load_oci_spec};
use kata_types::{
    config::{
        default::DEFAULT_GUEST_DNS_FILE, hypervisor::RootlessUser, Hypervisor, TomlConfig,
        KATA_PATH,
    },
    mount::SHM_DEVICE,
    prefix_with_rootless_dir,
    rootless::{is_rootless, rootless_dir, set_rootless},
};
#[cfg(feature = "linux")]
use linux_container::LinuxContainer;
use logging::FILTER_RULE;
use netns_rs::{Env, NetNs};
use nix::{sys::statfs, unistd::User};
use oci_spec::runtime as oci;
use persist::sandbox_persist::Persist;
use resource::{
    cpu_mem::initial_size::InitialSizeManager,
    network::{dan_config_path, generate_netns_name, load_dan_netns},
};
use runtime_spec as spec;
use shim_interface::shim_mgmt::ERR_NO_SHIM_SERVER;
use std::{
    collections::HashMap,
    env,
    ops::Deref,
    os::unix::fs::chown,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};
use tokio::fs;
use tokio::sync::{mpsc::Sender, Mutex, RwLock};
use tracing::instrument;
#[cfg(feature = "virt")]
use virt_container::{
    sandbox::{SandboxRestoreArgs, VirtSandbox},
    sandbox_persist::SandboxState,
    VirtContainer,
};
#[cfg(feature = "wasm")]
use wasm_container::WasmContainer;

use crate::{
    shim_mgmt::server::MgmtServer,
    tracer::{KataTracer, ROOTSPAN},
};

fn convert_string_to_slog_level(string_level: &str) -> slog::Level {
    match string_level {
        "trace" => slog::Level::Trace,
        "debug" => slog::Level::Debug,
        "info" => slog::Level::Info,
        "warn" => slog::Level::Warning,
        "error" => slog::Level::Error,
        "critical" => slog::Level::Critical,
        _ => slog::Level::Info,
    }
}

fn effective_log_level(enable_debug: bool, log_level: &str) -> &str {
    if enable_debug && log_level == "info" {
        "debug"
    } else {
        log_level
    }
}

struct RuntimeHandlerManagerInner {
    id: String,
    msg_sender: Sender<Message>,
    kata_tracer: Arc<Mutex<KataTracer>>,
    runtime_instance: Option<Arc<RuntimeInstance>>,
    operation_gate: Arc<common::snapshot::operation::OperationGate>,
}

impl std::fmt::Debug for RuntimeHandlerManagerInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeHandlerManagerInner")
            .field("id", &self.id)
            .field("msg_sender", &self.msg_sender)
            .finish()
    }
}

impl RuntimeHandlerManagerInner {
    fn new(id: &str, msg_sender: Sender<Message>) -> Result<Self> {
        let tracer = KataTracer::new();
        Ok(Self {
            id: id.to_string(),
            msg_sender,
            kata_tracer: Arc::new(Mutex::new(tracer)),
            runtime_instance: None,
            operation_gate: Arc::new(common::snapshot::operation::OperationGate::default()),
        })
    }

    #[instrument]
    async fn init_runtime_handler(
        &mut self,
        sandbox_config: SandboxConfig,
        config: Arc<TomlConfig>,
        init_size_manager: InitialSizeManager,
    ) -> Result<()> {
        info!(sl!(), "new runtime handler {}", &config.runtime.name);
        let runtime_handler = match config.runtime.name.as_str() {
            #[cfg(feature = "linux")]
            name if name == LinuxContainer::name() => LinuxContainer::new_handler(),
            #[cfg(feature = "wasm")]
            name if name == WasmContainer::name() => WasmContainer::new_handler(),
            #[cfg(feature = "virt")]
            name if name == VirtContainer::name() || name.is_empty() => {
                VirtContainer::new_handler()
            }
            _ => return Err(anyhow!("Unsupported runtime: {}", config.runtime.name)),
        };
        let runtime_instance = runtime_handler
            .new_instance(
                &self.id,
                self.msg_sender.clone(),
                config.clone(),
                init_size_manager,
                sandbox_config,
            )
            .await
            .context("new runtime instance")?;

        // initilize the trace subscriber
        if config.runtime.enable_tracing {
            let mut tracer = self.kata_tracer.lock().await;
            if let Err(e) = tracer.trace_setup(
                &self.id,
                &config.runtime.jaeger_endpoint,
                &config.runtime.jaeger_user,
                &config.runtime.jaeger_password,
            ) {
                warn!(sl!(), "failed to setup tracing, {:?}", e);
            }
        }

        let instance = Arc::new(runtime_instance);
        self.runtime_instance = Some(instance.clone());

        Ok(())
    }

    #[instrument]
    async fn try_init(
        &mut self,
        mut sandbox_config: SandboxConfig,
        spec: Option<&oci::Spec>,
        options: &Option<Vec<u8>>,
    ) -> Result<()> {
        if self.runtime_instance.is_some() {
            return Ok(());
        }
        init_runtime_handlers()?;

        let mut config =
            load_config(&sandbox_config.annotations, options).context("load config")?;

        let hypervisor_name = &config.runtime.hypervisor_name;
        let hypervisor = config
            .hypervisor
            .get_mut(hypervisor_name)
            .ok_or_else(|| anyhow!("hypervisor {} not found in config", hypervisor_name))?;

        set_rootless(hypervisor.security_info.rootless);
        let mut rootless_setup_guard = if is_rootless() {
            Some(
                configure_non_root_hypervisor(hypervisor)
                    .context("configure non-root hypervisor")?,
            )
        } else {
            None
        };

        if is_rootless() {
            // When kata-runtime is invoked as rootless by podman with net=none,
            // the initially created netns (bind-mounted under /var/run/netns) requires root privileges.
            // This makes it inaccessible to non-root users. We need to create a non-root accessible
            // netns and replace the original network namespace path in the config.
            if sandbox_config.network_env.network_created {
                discard_created_netns(&mut sandbox_config.network_env)?;
                let ns_name = generate_netns_name();
                let rootless_raw_netns = NetNs::new_with_env(ns_name, RootlessEnv)?;
                let path = Some(
                    PathBuf::from(rootless_raw_netns.path())
                        .display()
                        .to_string(),
                );
                sandbox_config.network_env.netns = path;
            }
        }

        // Sandbox sizing information *may* be provided in two scenarios:
        //   1. The upper layer runtime (ie, containerd or crio) provide sandbox sizing information as an annotation
        //	in the 'sandbox container's' spec. This would typically be a scenario where as part of a create sandbox
        //	request the upper layer runtime receives this information as part of a pod, and makes it available to us
        //	for sizing purposes.
        //   2. If this is not a sandbox infrastructure container, but instead a standalone single container (analogous to "docker run..."),
        //	then the container spec itself will contain appropriate sizing information for the entire sandbox (since it is
        //	a single container.

        let mut initial_size_manager = if let Some(spec) = spec {
            InitialSizeManager::new(spec).context("failed to construct static resource manager")?
        } else {
            InitialSizeManager::new_from(&sandbox_config.annotations)
                .context("failed to construct static resource manager")?
        };

        // For CRI sandboxes, sizing annotations are carried in PodSandboxConfig
        // and may be absent from the OCI sandbox spec. Fill any missing sizing
        // values from sandbox annotations before applying static sizing.
        initial_size_manager
            .supplement_from_annotations(&sandbox_config.annotations)
            .context("failed to supplement static resource manager from annotations")?;

        initial_size_manager
            .setup_config(&mut config)
            .context("failed to setup static resource mgmt config")?;

        update_component_log_level(&config);

        let dan_path = dan_config_path(&config, &self.id);
        if config.runtime.disable_new_netns {
            set_sandbox_netns(&mut sandbox_config.network_env, None)?;
        } else if dan_path.exists() {
            // The VMM must open TAP devices in the same namespace in which
            // DAN discovered them. An absent DAN netns retains host placement.
            let netns = load_dan_netns(&dan_path).await?;
            set_sandbox_netns(&mut sandbox_config.network_env, netns)?;
        }

        self.init_runtime_handler(sandbox_config, Arc::new(config), initial_size_manager)
            .await
            .context("init runtime handler")?;

        // Rootless resource ownership now passes to the runtime instance and
        // its normal teardown paths.
        if let Some(guard) = rootless_setup_guard.as_mut() {
            guard.disarm();
        }

        // the sandbox creation can reach here only once and the sandbox is created
        // so we can safely create the shim management socket right now
        // the unwrap here is safe because the runtime handler is correctly created
        let shim_mgmt_svr = MgmtServer::new(
            &self.id,
            self.runtime_instance.as_ref().unwrap().sandbox.clone(),
            self.operation_gate.clone(),
        )
        .context(ERR_NO_SHIM_SERVER)?;

        tokio::task::spawn(Arc::new(shim_mgmt_svr).run());
        info!(sl!(), "shim management http server starts");

        Ok(())
    }

    fn get_runtime_instance(&self) -> Option<Arc<RuntimeInstance>> {
        self.runtime_instance.clone()
    }

    fn get_kata_tracer(&self) -> Arc<Mutex<KataTracer>> {
        self.kata_tracer.clone()
    }
}

pub struct RuntimeHandlerManager {
    id: String,
    inner: Arc<RwLock<RuntimeHandlerManagerInner>>,
    operation_gate: Arc<common::snapshot::operation::OperationGate>,
    journal_io: Arc<tokio::sync::Semaphore>,
}

// todo: a more detailed impl for fmt::Debug
impl std::fmt::Debug for RuntimeHandlerManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeHandlerManager").finish()
    }
}

impl RuntimeHandlerManager {
    pub fn new(id: &str, msg_sender: Sender<Message>) -> Result<Self> {
        let inner = RuntimeHandlerManagerInner::new(id, msg_sender)?;
        Ok(Self {
            id: id.to_owned(),
            operation_gate: inner.operation_gate.clone(),
            inner: Arc::new(RwLock::new(inner)),
            journal_io: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }

    pub async fn cleanup(&self) -> Result<()> {
        let inner = self.inner.read().await;
        let sender = inner.msg_sender.clone();
        let sandbox_state = persist::from_disk::<SandboxState>(&inner.id)
            .context("failed to load the sandbox state")?;

        // After the shim disconnects, containerd invokes the shim binary's `delete`
        // subcommand in a separate process. This path bypasses try_init(), so register
        // the config plugins here before loading the sandbox configuration.
        init_runtime_handlers()?;

        let config = if let Ok(spec) = load_oci_spec() {
            let annotations = spec.annotations().clone().unwrap_or_default();
            load_config(&annotations, &None).context("load config")?
        } else {
            TomlConfig::default()
        };

        let sandbox_args = SandboxRestoreArgs {
            sid: inner.id.clone(),
            toml_config: config,
            sender,
        };
        match sandbox_state.sandbox_type.clone() {
            #[cfg(feature = "linux")]
            name if name == LinuxContainer::name() => {
                // TODO :support linux container (https://github.com/kata-containers/kata-containers/issues/4905)
                return Ok(());
            }
            #[cfg(feature = "wasm")]
            name if name == WasmContainer::name() => {
                // TODO :support wasm container (https://github.com/kata-containers/kata-containers/issues/4906)
                return Ok(());
            }
            #[cfg(feature = "virt")]
            name if name == VirtContainer::name() => {
                if sandbox_args.toml_config.runtime.keep_abnormal {
                    info!(sl!(), "skip cleanup for keep_abnormal");
                    return Ok(());
                }
                let sandbox = VirtSandbox::restore(sandbox_args, sandbox_state)
                    .await
                    .context("failed to restore the sandbox")?;
                sandbox
                    .confirm_restored_vmm_exit()
                    .await
                    .context("failed to stop the restored VMM")?;
                sandbox
                    .cleanup()
                    .await
                    .context("failed to cleanup the resource")?;
            }
            _ => {
                return Ok(());
            }
        }

        Ok(())
    }

    async fn get_runtime_instance(&self) -> Result<Arc<RuntimeInstance>> {
        let inner = self.inner.read().await;
        inner
            .get_runtime_instance()
            .ok_or_else(|| anyhow!("runtime not ready"))
    }

    async fn get_kata_tracer(&self) -> Result<Arc<Mutex<KataTracer>>> {
        let inner = self.inner.read().await;
        Ok(inner.get_kata_tracer())
    }

    //init the sandbox for the normal task api
    #[instrument]
    async fn task_init_runtime_instance(
        &self,
        spec: &mut oci::Spec,
        state: &spec::State,
        options: &Option<Vec<u8>>,
    ) -> Result<()> {
        let mut inner: tokio::sync::RwLockWriteGuard<'_, RuntimeHandlerManagerInner> =
            self.inner.write().await;

        // return if runtime instance has init
        if inner.runtime_instance.is_some() {
            return Ok(());
        }

        let mut dns: Vec<String> = vec![];

        let spec_mounts = spec.mounts().clone().unwrap_or_default();
        for m in &spec_mounts {
            if get_mount_path(&Some(m.destination().clone())) == DEFAULT_GUEST_DNS_FILE {
                let contents = fs::read_to_string(&Path::new(&get_mount_path(m.source()))).await?;
                dns = contents.split('\n').map(|e| e.to_string()).collect();
            }
        }

        let mut network_created = false;
        let mut netns = None;
        if let Some(linux) = &spec.linux() {
            let linux_namespaces = linux.namespaces().clone().unwrap_or_default();
            for ns in &linux_namespaces {
                if ns.typ() != oci::LinuxNamespaceType::Network {
                    continue;
                }
                // get netns path from oci spec
                if ns.path().is_some() {
                    netns = ns.path().clone().map(|p| p.display().to_string());
                }
                // if we get empty netns from oci spec, we need to create netns for the VM
                else {
                    let ns_name = generate_netns_name();
                    let raw_netns = NetNs::new(ns_name)?;
                    let path = Some(PathBuf::from(raw_netns.path()).display().to_string());
                    netns = path;
                    network_created = true;
                }
                break;
            }
        }

        // When the OCI spec contains a network namespace with path `/proc/0/ns/net`,
        // it means the task PID was not yet known at spec generation time (PID 0 is a
        // placeholder).  containerd populates the netns path before the shim returns
        // a real PID via the Connect RPC.  Treat this as "no netns provided" so the
        // rescan mechanism can discover the correct namespace later.
        if netns.as_deref() == Some("/proc/0/ns/net") {
            netns = None;
        }
        // Docker 26+ may not publish the network namespace in `linux.namespaces` at create; use
        // `libnetwork-setkey` hook args (see Go `DockerNetnsPath` and #9340).
        if netns.is_none() {
            if let Some(p) = kata_sys_util::oci_docker::docker_netns_path(spec) {
                netns = Some(p);
            }
        }

        // A nerdctl network namespace to let nerdctl know which namespace to use when calling the
        // selected CNI plugin.
        if let Some(netns_path) = &netns {
            if spec.annotations_mut().is_none() {
                spec.set_annotations(Some(HashMap::new()));
            }
            if let Some(annotations) = spec.annotations_mut().as_mut() {
                annotations.insert("nerdctl/network-namespace".to_string(), netns_path.clone());
            }
        }

        let network_env = SandboxNetworkEnv {
            netns,
            network_created,
        };

        let shm_size = get_shm_size(spec)?;

        let sandbox_config = SandboxConfig {
            sandbox_id: inner.id.clone(),
            dns,
            hostname: spec.hostname().clone().unwrap_or_default(),
            network_env,
            annotations: spec.annotations().clone().unwrap_or_default(),
            hooks: spec.hooks().clone(),
            state: state.clone(),
            shm_size,
        };

        inner.try_init(sandbox_config, Some(spec), options).await
    }

    //init the sandbox for the sandbox api
    #[instrument]
    async fn sandbox_init_runtime_instance(
        &self,
        sandbox_config: SandboxConfig,
        options: &Option<Vec<u8>>,
    ) -> Result<()> {
        let mut inner = self.inner.write().await;
        inner.try_init(sandbox_config, None, options).await
    }

    #[instrument(parent = &*(ROOTSPAN))]
    pub async fn handler_sandbox_message(&self, req: SandboxRequest) -> Result<SandboxResponse> {
        if matches!(
            &req,
            SandboxRequest::CheckpointSandbox(_) | SandboxRequest::RestoreSandbox(_)
        ) {
            return self.handler_snapshot_request(req).await;
        }
        if let SandboxRequest::CreateSandbox(sandbox_config) = req {
            let config = sandbox_config.deref().clone();
            self.operation_gate
                .run(async {
                    self.sandbox_init_runtime_instance(config, &None)
                        .await
                        .context("init sandboxed runtime")?;
                    Ok(SandboxResponse::CreateSandbox)
                })
                .await
        } else {
            self.handler_sandbox_request(req)
                .await
                .context("handler request")
        }
    }

    async fn handler_snapshot_request(&self, req: SandboxRequest) -> Result<SandboxResponse> {
        use common::{error::Error, snapshot::operation_deadline};
        let (sandbox_id, deadline) = match &req {
            SandboxRequest::CheckpointSandbox(checkpoint) => {
                if !checkpoint.is_result_query()? {
                    checkpoint.validate()?;
                }
                (&checkpoint.sandbox_id, checkpoint.operation_deadline)
            }
            SandboxRequest::RestoreSandbox(restore) => {
                restore.validate()?;
                (
                    &restore.sandbox_config.sandbox_id,
                    restore.operation_deadline,
                )
            }
            _ => unreachable!(),
        };
        let deadline = match deadline {
            Some(deadline) => deadline,
            None => operation_deadline(tokio::time::Instant::now(), 0)?,
        };
        if sandbox_id != &self.id {
            return Err(Error::SandboxOperationPrecondition(
                "sandbox ID does not match this shim".into(),
            )
            .into());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(
                Error::SandboxOperationDeadline("before runtime initialization".into()).into(),
            );
        }
        if let Some(response) = self.replay_snapshot_result(&req, deadline).await? {
            return Ok(response);
        }
        if let SandboxRequest::RestoreSandbox(restore) = &req {
            let options = restore.validate()?;
            let initialized = tokio::time::timeout_at(deadline, self.inner.read())
                .await?
                .runtime_instance
                .is_some();
            if !initialized && options.operation_id.is_some() && options.storage_plan.is_some() {
                let task = restore
                    .tasks
                    .first()
                    .context("restore requires a task inventory")?;
                let runtime_options = if task.options.is_empty() {
                    None
                } else {
                    anyhow::ensure!(
                        task.options_type_url == "type.googleapis.com/runtimeoptions.v1.Options",
                        "unsupported restore runtime options type"
                    );
                    <protocols::runtimeoptions::Options as protobuf::Message>::parse_from_bytes(
                        &task.options,
                    )
                    .context("invalid restore runtime options")?;
                    Some(task.options.clone())
                };
                let inner = self.inner.clone();
                let config = restore.sandbox_config.clone();
                let initialization = async move {
                    let mut inner = tokio::time::timeout_at(deadline, inner.write()).await?;
                    tokio::time::timeout_at(deadline, inner.try_init(config, None, &runtime_options))
                        .await??;
                    inner
                        .get_runtime_instance()
                        .and_then(|runtime| runtime.checkpoint_restore.clone())
                        .ok_or_else(|| Error::SandboxOperationUnsupported(
                            "checkpoint/restore transaction is not installed for this profile".into(),
                        ).into())
                };
                return crate::snapshot::restore(
                    initialization,
                    self.operation_gate.clone(),
                    self.journal_io.clone(),
                    *restore.clone(),
                    deadline,
                ).await;
            }
        }
        let inner = tokio::time::timeout_at(deadline, self.inner.read())
            .await
            .map_err(|_| {
                Error::SandboxOperationDeadline("waiting for runtime initialization".into())
            })?;
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::SandboxOperationDeadline(
                "after waiting for runtime initialization".into(),
            )
            .into());
        }
        if sandbox_id != &inner.id {
            return Err(Error::SandboxOperationPrecondition(
                "sandbox ID does not match this shim".into(),
            )
            .into());
        }
        let checkpoint_runtime = inner
            .get_runtime_instance()
            .and_then(|runtime| runtime.checkpoint_restore.clone());
        drop(inner);
        match (req, checkpoint_runtime) {
            (SandboxRequest::CheckpointSandbox(request), Some(runtime)) => {
                crate::snapshot::checkpoint(
                    runtime,
                    self.operation_gate.clone(),
                    self.journal_io.clone(),
                    request,
                    deadline,
                )
                .await
            }
            (SandboxRequest::RestoreSandbox(request), Some(runtime)) => {
                crate::snapshot::restore(
                    std::future::ready(Ok(runtime)),
                    self.operation_gate.clone(),
                    self.journal_io.clone(),
                    *request,
                    deadline,
                )
                .await
            }
            _ => Err(Error::SandboxOperationUnsupported(
                "checkpoint/restore transaction is not installed for this profile".into(),
            )
            .into()),
        }
    }

    async fn replay_snapshot_result(
        &self,
        req: &SandboxRequest,
        deadline: tokio::time::Instant,
    ) -> Result<Option<SandboxResponse>> {
        use common::snapshot::operation::{
            OperationIdentity, OperationJournal, OperationKind, Outcome, Phase,
        };
        use common::snapshot::{OPERATION_ID_OPTION, STORAGE_PLAN_OPTION};
        let query = match req {
            SandboxRequest::CheckpointSandbox(request) => request.is_result_query()?,
            _ => false,
        };
        let (identity, plan_path, mut task_ids, prepare) = match req {
            SandboxRequest::CheckpointSandbox(request) => {
                if !request.options.contains_key(OPERATION_ID_OPTION) {
                    return Ok(None);
                }
                let Some(plan) = request.options.get(STORAGE_PLAN_OPTION) else {
                    return Ok(None);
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
                    return Ok(None);
                }
                let Some(plan) = request.options.get(STORAGE_PLAN_OPTION) else {
                    return Ok(None);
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
        let inner = self.inner.clone();
        let handle = tokio::runtime::Handle::current();
        let permit = tokio::time::timeout_at(deadline, self.journal_io.clone().acquire_owned())
            .await
            .map_err(|_| {
                common::error::Error::SandboxOperationDeadline(
                    "waiting for terminal-result reader".into(),
                )
            })?
            .context("terminal-result reader is closed")?;
        let gate = self.operation_gate.clone();
        let replay = tokio::task::spawn_blocking(move || -> Result<Option<SandboxResponse>> {
            let _permit = permit;
            let input_root = plan_path.parent().context("storage plan has no parent")?;
            let missing = || {
                if query {
                    Err(common::error::Error::SandboxOperationNotFound(
                        identity.operation_id.clone(),
                    )
                    .into())
                } else {
                    Ok(None)
                }
            };
            let Some(journal) = OperationJournal::open_existing(input_root, &identity.sandbox_id)?
            else {
                return missing();
            };
            let Some(record) = journal.get(&identity.operation_id)? else {
                return missing();
            };
            let matches = if query {
                record.identity.sandbox_id == identity.sandbox_id
                    && record.identity.kind == OperationKind::Suspend
                    && record.identity.request.get("output_path")
                        == identity.request.get("output_path")
            } else {
                record.identity == identity && record.task_ids == task_ids
            };
            if !matches || record.plan_path != plan_path {
                return Err(common::error::Error::SandboxOperationPrecondition(
                    "operation ID was reused with different inputs".into(),
                )
                .into());
            }
            if record.phase != Phase::Completed {
                if query {
                    return Err(common::error::Error::SandboxOperationPrecondition(
                        "capture result is not complete".into(),
                    )
                    .into());
                }
                return Ok(None);
            }
            if record.identity.kind == OperationKind::Restore
                && record.outcome == Some(Outcome::Activated)
            {
                let runtime = inner
                    .try_read()
                    .context("runtime is initializing; retry activated acknowledgment")?
                    .get_runtime_instance()
                    .and_then(|runtime| runtime.checkpoint_restore.clone());
                if let Some(runtime) = runtime {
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
            match (record.identity.kind, record.outcome) {
                (OperationKind::Checkpoint, Some(Outcome::Resumed))
                | (OperationKind::Suspend, Some(Outcome::Released)) => {
                    Ok(Some(SandboxResponse::CheckpointSandbox))
                }
                (OperationKind::Restore, Some(Outcome::Activated)) => {
                    if prepare {
                        return Err(common::error::Error::SandboxOperationPrecondition(
                            "restore already completed; prepare cannot be repeated".into(),
                        )
                        .into());
                    }
                    Ok(Some(SandboxResponse::RestoreSandbox(
                        record
                            .restore_result
                            .context("terminal restore result is missing")?,
                    )))
                }
                (_, Some(Outcome::FailedRunning | Outcome::FailedReleased | Outcome::Rejected)) => {
                    Err(common::error::Error::SandboxOperationPrecondition(
                        record
                            .error
                            .unwrap_or_else(|| "the operation failed".into()),
                    )
                    .into())
                }
                _ => Err(anyhow!("invalid terminal operation result")),
            }
        });
        tokio::time::timeout_at(deadline, replay)
            .await
            .map_err(|_| {
                common::error::Error::SandboxOperationDeadline("reading terminal result".into())
            })?
            .context("terminal-result reader failed")?
    }

    #[instrument(parent = &*(ROOTSPAN))]
    pub async fn handler_task_message(&self, req: TaskRequest) -> Result<TaskResponse> {
        if matches!(&req, TaskRequest::CreateContainer(_)) {
            self.operation_gate
                .run(self.dispatch_task_message(req))
                .await
        } else {
            self.dispatch_task_message(req).await
        }
    }

    async fn dispatch_task_message(&self, req: TaskRequest) -> Result<TaskResponse> {
        if let TaskRequest::CreateContainer(container_config) = req {
            // get oci spec
            let bundler_path = format!(
                "{}/{}",
                container_config.bundle,
                spec::OCI_SPEC_CONFIG_FILE_NAME
            );
            let mut spec = oci::Spec::load(&bundler_path).context("load spec")?;
            let state = spec::State {
                version: spec.version().clone(),
                id: container_config.container_id.to_string(),
                status: spec::ContainerState::Creating,
                pid: 0,
                bundle: container_config.bundle.clone(),
                annotations: spec.annotations().clone().unwrap_or_default(),
            };

            self.task_init_runtime_instance(&mut spec, &state, &container_config.options)
                .await
                .context("try init runtime instance")?;
            let instance = self
                .get_runtime_instance()
                .await
                .context("get runtime instance")?;

            instance
                .sandbox
                .start()
                .await
                .context("start sandbox in task handler")?;

            let bundle = container_config.bundle.clone();
            let container_id = container_config.container_id.clone();
            let shim_pid = instance
                .container_manager
                .create_container(container_config, spec)
                .await
                .context("create container")?;

            let container_manager = instance.container_manager.clone();
            let process_id =
                ContainerProcess::new(&container_id, "").context("create container process")?;
            let pid = shim_pid.pid;
            tokio::spawn(async move {
                let result = instance
                    .sandbox
                    .wait_process(container_manager, process_id, pid)
                    .await;
                if let Err(e) = result {
                    error!(sl!(), "sandbox wait process error: {:?}", e);
                }
            });

            let msg_sender = self.inner.read().await.msg_sender.clone();
            let event = TaskCreate {
                container_id,
                bundle,
                pid,
                ..Default::default()
            };
            let msg = Message::new(Action::Event(Arc::new(event)));
            msg_sender
                .send(msg)
                .await
                .context("send task create event")?;

            Ok(TaskResponse::CreateContainer(shim_pid))
        } else {
            // A teardown RPC must still make the shim daemon exit even when
            // the runtime instance was never (fully) created -- e.g. after a
            // failed CreateContainer.  In that case containerd's follow-up
            // Shutdown would otherwise hit `get_runtime_instance()`, fail with
            // "runtime not ready", and the service loop would never receive
            // `Action::Shutdown`.  Because the shim ignores SIGTERM the daemon
            // would then be left running and orphaned by containerd.
            if let TaskRequest::ShutdownContainer(_) = &req {
                if self.get_runtime_instance().await.is_err() {
                    return self
                        .operation_gate
                        .teardown(async {
                            warn!(
                                sl!(),
                                "shutdown requested but runtime instance is not ready; \
                         forcing shim exit to avoid an orphaned shim process"
                            );
                            let sender = self.inner.read().await.msg_sender.clone();
                            sender
                                .send(Message::new(Action::Shutdown))
                                .await
                                .context("send shutdown message")?;
                            Ok(TaskResponse::ShutdownContainer)
                        })
                        .await;
                }
            }

            self.handler_task_request(req)
                .await
                .context("handler TaskRequest")
        }
    }

    pub async fn handler_sandbox_request(&self, req: SandboxRequest) -> Result<SandboxResponse> {
        match &req {
            SandboxRequest::CreateSandbox(_) | SandboxRequest::StartSandbox(_) => {
                self.operation_gate
                    .run(self.dispatch_sandbox_request(req))
                    .await
            }
            SandboxRequest::StopSandbox(_) | SandboxRequest::ShutdownSandbox(_) => {
                self.operation_gate
                    .teardown(self.dispatch_sandbox_request(req))
                    .await
            }
            _ => self.dispatch_sandbox_request(req).await,
        }
    }

    async fn dispatch_sandbox_request(&self, req: SandboxRequest) -> Result<SandboxResponse> {
        let instance = self
            .get_runtime_instance()
            .await
            .context("get runtime instance")?;
        let sandbox = instance.sandbox.clone();

        match req {
            SandboxRequest::CreateSandbox(req) => Err(anyhow!("Unreachable request {:?}", req)),
            SandboxRequest::StartSandbox(_) => {
                sandbox
                    .start()
                    .await
                    .context("start sandbox in sandbox handler")?;
                Ok(SandboxResponse::StartSandbox(StartSandboxInfo {
                    pid: std::process::id(),
                    create_time: Some(SystemTime::now()),
                }))
            }
            SandboxRequest::Platform(_) => Ok(SandboxResponse::Platform(PlatformInfo {
                os: std::env::consts::OS.to_string(),
                architecture: std::env::consts::ARCH.to_string(),
            })),
            SandboxRequest::StopSandbox(_) => {
                sandbox.stop().await.context("stop sandbox")?;

                Ok(SandboxResponse::StopSandbox)
            }
            SandboxRequest::WaitSandbox(_) => {
                let exit_info = sandbox.wait().await.context("wait sandbox")?;

                Ok(SandboxResponse::WaitSandbox(exit_info))
            }
            SandboxRequest::SandboxStatus(req) => {
                let mut status = sandbox.status().await?;
                if req.verbose {
                    status
                        .info
                        .insert(common::snapshot::SUPPORTED_STATUS.into(), "false".into());
                    let operation = self.operation_gate.status();
                    if let Some(id) = operation.operation_id {
                        status.info.insert(
                            format!("{}operation-id", common::snapshot::SNAPSHOT_OPTION_PREFIX),
                            id,
                        );
                    }
                    if let Some(phase) = operation.phase {
                        status.info.insert(
                            format!("{}phase", common::snapshot::SNAPSHOT_OPTION_PREFIX),
                            serde_json::to_value(phase)?.as_str().unwrap().to_owned(),
                        );
                    }
                }

                Ok(SandboxResponse::SandboxStatus(SandboxStatusInfo {
                    sandbox_id: status.sandbox_id,
                    pid: status.pid,
                    state: status.state,
                    info: if req.verbose {
                        status.info
                    } else {
                        HashMap::new()
                    },
                    extra: if req.verbose { status.extra } else { None },
                    created_at: status.created_at,
                    exited_at: None,
                }))
            }
            SandboxRequest::Ping(_) => Ok(SandboxResponse::Ping),
            SandboxRequest::ShutdownSandbox(_) => {
                sandbox.shutdown().await.context("shutdown sandbox")?;

                Ok(SandboxResponse::ShutdownSandbox)
            }
            SandboxRequest::CheckpointSandbox(_) | SandboxRequest::RestoreSandbox(_) => {
                Err(anyhow!(common::error::Error::SandboxOperationUnsupported(
                    "checkpoint/restore runtime is not installed".into()
                )))
            }
        }
    }

    #[instrument(parent = &(*ROOTSPAN))]
    pub async fn handler_task_request(&self, req: TaskRequest) -> Result<TaskResponse> {
        match req {
            TaskRequest::WaitProcess(_)
            | TaskRequest::StateProcess(_)
            | TaskRequest::StatsContainer(_)
            | TaskRequest::Pid
            | TaskRequest::ConnectContainer(_) => self.dispatch_task_request(req).await,
            TaskRequest::ShutdownContainer(shutdown) => {
                let instance = self.get_runtime_instance().await?;
                if !instance
                    .container_manager
                    .need_shutdown_sandbox(&shutdown)
                    .await
                {
                    return Ok(TaskResponse::ShutdownContainer);
                }
                self.operation_gate
                    .teardown(async {
                        instance.sandbox.shutdown().await.context("do shutdown")?;
                        let kata_tracer =
                            self.get_kata_tracer().await.context("get kata tracer")?;
                        kata_tracer.lock().await.trace_end();
                        Ok(TaskResponse::ShutdownContainer)
                    })
                    .await
            }
            _ => {
                self.operation_gate
                    .run(self.dispatch_task_request(req))
                    .await
            }
        }
    }

    async fn dispatch_task_request(&self, req: TaskRequest) -> Result<TaskResponse> {
        let instance = self
            .get_runtime_instance()
            .await
            .context("get runtime instance")?;
        let sandbox = instance.sandbox.clone();
        let cm = instance.container_manager.clone();
        let msg_sender = self.inner.read().await.msg_sender.clone();

        match req {
            TaskRequest::CreateContainer(req) => Err(anyhow!("Unreachable TaskRequest {:?}", req)),
            TaskRequest::CloseProcessIO(process_id) => {
                cm.close_process_io(&process_id).await.context("close io")?;
                Ok(TaskResponse::CloseProcessIO)
            }
            TaskRequest::DeleteProcess(process_id) => {
                let resp = cm.delete_process(&process_id).await.context("do delete")?;
                if process_id.process_type == ProcessType::Container {
                    let event = TaskDelete {
                        id: process_id.container_id().to_string(),
                        pid: resp.pid.pid,
                        exit_status: resp.exit_status as u32,
                        ..Default::default()
                    };
                    let msg = Message::new(Action::Event(Arc::new(event)));
                    msg_sender
                        .send(msg)
                        .await
                        .context("send task delete event")?;
                }

                Ok(TaskResponse::DeleteProcess(resp))
            }
            TaskRequest::ExecProcess(req) => {
                cm.exec_process(req).await.context("exec")?;
                Ok(TaskResponse::ExecProcess)
            }
            TaskRequest::KillProcess(req) => {
                cm.kill_process(&req).await.context("kill process")?;
                Ok(TaskResponse::KillProcess)
            }
            TaskRequest::ShutdownContainer(_) => unreachable!("shutdown uses its exclusive path"),
            TaskRequest::WaitProcess(process_id) => {
                // Wait returns when the process exits, as the Go runtime does;
                // the VM teardown runs in Sandbox::wait_process. containerd
                // treats the Wait reply as the exit, so for the sandbox
                // container it must not run ahead of TaskExit, which a
                // rootless or passthrough sandbox holds until its teardown.
                let exit_status = cm.wait_process(&process_id).await.context("wait process")?;
                if cm.is_sandbox_container(&process_id).await {
                    sandbox.wait_exit_published().await;
                }
                Ok(TaskResponse::WaitProcess(exit_status))
            }
            TaskRequest::StartProcess(process_id) => {
                // Docker 26+ configures the veth between the Create and Start
                // RPCs.  Rescan now so interfaces are wired before the process
                // starts.  The rescan uses a lightweight netlink probe during
                // polling and only does the expensive endpoint setup once
                // interfaces are detected.
                if process_id.process_type == ProcessType::Container {
                    if let Err(e) = sandbox.rescan_network().await {
                        error!(
                            sl!(),
                            "network rescan failed; container may lack networking: {:?}", e
                        );
                    }
                }

                let shim_pid = cm
                    .start_process(&process_id)
                    .await
                    .context("start process")?;

                let pid = shim_pid.pid;
                let process_type = process_id.process_type;
                let container_id = process_id.container_id().to_string();
                // CreateContainer already spawned the container's waiter. A
                // second one would publish TaskExit twice, and for the sandbox
                // container it queues behind the first waiter's teardown and
                // then fails to find the deleted container.
                if process_type == ProcessType::Exec {
                    tokio::spawn(async move {
                        let result = sandbox.wait_process(cm, process_id, pid).await;
                        if let Err(e) = result {
                            error!(sl!(), "sandbox wait process error: {:?}", e);
                        }
                    });
                }

                if process_type == ProcessType::Container {
                    let event = TaskStart {
                        container_id,
                        pid,
                        ..Default::default()
                    };
                    let msg = Message::new(Action::Event(Arc::new(event)));
                    msg_sender
                        .send(msg)
                        .await
                        .context("send task start event")?;
                }

                Ok(TaskResponse::StartProcess(shim_pid))
            }

            TaskRequest::StateProcess(process_id) => {
                let state = cm
                    .state_process(&process_id)
                    .await
                    .context("state process")?;
                Ok(TaskResponse::StateProcess(state))
            }
            TaskRequest::PauseContainer(container_id) => {
                cm.pause_container(&container_id)
                    .await
                    .context("pause container")?;
                Ok(TaskResponse::PauseContainer)
            }
            TaskRequest::ResumeContainer(container_id) => {
                cm.resume_container(&container_id)
                    .await
                    .context("resume container")?;
                Ok(TaskResponse::ResumeContainer)
            }
            TaskRequest::ResizeProcessPTY(req) => {
                cm.resize_process_pty(&req).await.context("resize pty")?;
                Ok(TaskResponse::ResizeProcessPTY)
            }
            TaskRequest::StatsContainer(container_id) => {
                let stats = cm
                    .stats_container(&container_id)
                    .await
                    .context("stats container")?;
                Ok(TaskResponse::StatsContainer(stats))
            }
            TaskRequest::UpdateContainer(req) => {
                cm.update_container(req).await.context("update container")?;
                Ok(TaskResponse::UpdateContainer)
            }
            TaskRequest::Pid => Ok(TaskResponse::Pid(cm.pid().await.context("pid")?)),
            TaskRequest::ConnectContainer(container_id) => Ok(TaskResponse::ConnectContainer(
                cm.connect_container(&container_id)
                    .await
                    .context("connect")?,
            )),
        }
    }
}

// Remove before replacing the path: no other owner can clean up the old namespace.
fn set_sandbox_netns(network_env: &mut SandboxNetworkEnv, netns: Option<String>) -> Result<()> {
    if network_env.netns != netns {
        discard_created_netns(network_env)?;
        network_env.netns = netns;
        network_env.network_created = false;
    }
    Ok(())
}

fn discard_created_netns(network_env: &mut SandboxNetworkEnv) -> Result<()> {
    if network_env.network_created {
        if let Some(path) = network_env.netns.as_deref() {
            remove_netns(Path::new(path)).context("remove unused network namespace")?;
            network_env.netns = None;
        }
    }
    Ok(())
}

// RootlessEnv implements netns_rs::Env trait to provide the rootless directory path
// for creating network namespace in rootless mode.
#[derive(Copy, Clone, Default, Debug)]
pub struct RootlessEnv;

impl Env for RootlessEnv {
    fn persist_dir(&self) -> PathBuf {
        PathBuf::from(rootless_dir()).join("netns")
    }

    fn init(&self) -> netns_rs::Result<()> {
        let persist_dir = self.persist_dir();
        create_dir_all_with_inherit_owner(&persist_dir, 0o750)
            .map_err(netns_rs::Error::CreateNsDirError)?;
        Ok(())
    }
}

fn init_runtime_handlers() -> Result<()> {
    #[cfg(feature = "linux")]
    LinuxContainer::init().context("init linux container")?;
    #[cfg(feature = "wasm")]
    WasmContainer::init().context("init wasm container")?;
    #[cfg(feature = "virt")]
    VirtContainer::init().context("init virt container")?;
    Ok(())
}

// this update the log_level of three component: agent, hypervisor, runtime
// according to the settings read from configuration file
fn update_component_log_level(config: &TomlConfig) {
    // Retrieve the log-levels set in configuration file, modify the FILTER_RULE accordingly
    let default_level = "info";
    let agent_level = if let Some(agent_config) = config.agent.get(&config.runtime.agent_name) {
        effective_log_level(agent_config.debug, &agent_config.log_level)
    } else {
        default_level
    };
    let hypervisor_level =
        if let Some(hypervisor_config) = config.hypervisor.get(&config.runtime.hypervisor_name) {
            effective_log_level(
                hypervisor_config.debug_info.enable_debug,
                &hypervisor_config.debug_info.log_level,
            )
        } else {
            default_level
        };
    let runtime_level = effective_log_level(config.runtime.debug, &config.runtime.log_level);

    // Update FILTER_RULE to apply changes
    FILTER_RULE.rcu(|inner| {
        let mut updated_inner = HashMap::new();
        updated_inner.clone_from(inner);
        updated_inner.insert(
            "runtimes".to_string(),
            convert_string_to_slog_level(runtime_level),
        );
        updated_inner.insert(
            "agent".to_string(),
            convert_string_to_slog_level(agent_level),
        );
        updated_inner.insert(
            "hypervisor".to_string(),
            convert_string_to_slog_level(hypervisor_level),
        );
        updated_inner
    });
}

fn get_shm_size(spec: &oci::Spec) -> Result<u64> {
    let mut shm_size = DEFAULT_SHM_SIZE;

    if let Some(mounts) = spec.mounts() {
        for m in mounts {
            if m.destination().as_path() != Path::new(SHM_DEVICE) {
                continue;
            }

            if m.typ().eq(&Some("bind".to_string()))
                && !m.source().eq(&Some(PathBuf::from(SHM_DEVICE)))
            {
                if let Some(src) = m.source() {
                    let statfs = statfs::statfs(src)?;
                    shm_size = statfs.blocks() * statfs.block_size() as u64;
                }
            }
        }
    }

    Ok(shm_size)
}

struct RootlessSetupGuard {
    user_name: Option<String>,
    user_tmp_dir: Option<PathBuf>,
    armed: bool,
}

impl RootlessSetupGuard {
    fn new(user_name: String) -> Self {
        Self {
            user_name: Some(user_name),
            user_tmp_dir: None,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RootlessSetupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }

        if let Some(path) = self.user_tmp_dir.as_ref() {
            if let Err(err) = remove_dir_all_if_exists(path) {
                warn!(
                    sl!(),
                    "failed to remove rootless runtime directory {}: {}",
                    path.display(),
                    err
                );
            }
        }

        if let Some(user_name) = self.user_name.as_ref() {
            if let Err(err) = remove_vmm_user(user_name) {
                warn!(
                    sl!(),
                    "failed to remove rootless user {}: {}", user_name, err
                );
            }
        }
    }
}

fn configure_non_root_hypervisor(config: &mut Hypervisor) -> Result<RootlessSetupGuard> {
    let vmm_user_name = create_vmm_user().context("failed to create vmm user")?;
    let mut guard = RootlessSetupGuard::new(vmm_user_name.clone());

    let user = User::from_name(&vmm_user_name)?.ok_or_else(|| {
        anyhow!(
            "failed to get user by name {}, user not found",
            vmm_user_name
        )
    })?;

    let uid = user.uid.as_raw();
    let gid = user.gid.as_raw();

    let user_tmp_dir = vmm_user_runtime_dir(uid);
    guard.user_tmp_dir = Some(user_tmp_dir.clone());

    std::fs::create_dir_all(&user_tmp_dir)
        .with_context(|| format!("create user tmp dir {}", user_tmp_dir.display()))?;
    chown(&user_tmp_dir, Some(uid), Some(gid))
        .with_context(|| format!("chown user tmp dir {}", user_tmp_dir.display()))?;
    info!(
        sl!(),
        "chown user tmp dir {} to uid {}, gid {}",
        user_tmp_dir.display(),
        uid,
        gid
    );

    env::set_var("XDG_RUNTIME_DIR", user_tmp_dir);

    // Establish the rootless runtime hierarchy before VMM and resource setup so
    // newly created directories inherit the temporary VMM user's ownership.
    let runtime_root = PathBuf::from(prefix_with_rootless_dir(KATA_PATH));
    create_dir_all_with_inherit_owner(&runtime_root, 0o750)
        .with_context(|| format!("create rootless runtime root {}", runtime_root.display()))?;

    // Update the rootless dir prefix for guest_swap_path
    config.memory_info.guest_swap_path = prefix_with_rootless_dir("/run/kata-containers/swap");

    let mut rootless_vmm_credentials = RootlessUser {
        uid,
        gid,
        groups: Vec::new(),
        user_name: vmm_user_name,
    };
    // The VMM opens /dev/kvm after dropping credentials. QEMU inherits vhost
    // network and vsock FDs at exec; Cloud Hypervisor receives network tap FDs
    // over its API.
    authorize_rootless_device(Path::new("/dev/kvm"), &mut rootless_vmm_credentials, 0o6)?;

    config.security_info.rootless_user = Some(rootless_vmm_credentials);

    Ok(guard)
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::types::ShutdownRequest;
    use protobuf::Message as ProtobufMessage;
    use rstest::rstest;
    use tokio::sync::mpsc::channel;

    fn snapshot_request(output: &Path) -> SandboxRequest {
        SandboxRequest::CheckpointSandbox(common::types::CheckpointSandboxRequest {
            sandbox_id: "sandbox".into(),
            output_path: output.display().to_string(),
            tasks: vec![common::types::SandboxCheckpointTask {
                checkpoint_key: "main".into(),
                task_id: "task-main".into(),
                rootfs_device_id: None,
            }],
            options: HashMap::new(),
            operation_deadline: None,
        })
    }

    fn operation_plan(root: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("storage.json");
        std::fs::write(&path, serde_json::to_vec(&serde_json::json!({
            "version": 1, "activation_id": "activation-1", "fidelity": "memory",
            "resources": [{"id":"main-rootfs", "kind":"rootfs", "policy":"private", "tasks":["task-main"]}]
        })).unwrap()).unwrap();
        path
    }

    #[tokio::test]
    async fn test_snapshot_terminal_replay_precedes_runtime_initialization() {
        use common::snapshot::{
            operation::{OperationIdentity, OperationJournal, Outcome, Phase},
            OPERATION_ID_OPTION, STORAGE_PLAN_OPTION,
        };
        let root = tempfile::tempdir().unwrap();
        let plan = operation_plan(root.path());
        let mut request = snapshot_request(&root.path().join("candidate"));
        let SandboxRequest::CheckpointSandbox(checkpoint) = &mut request else {
            unreachable!()
        };
        checkpoint
            .options
            .insert(OPERATION_ID_OPTION.into(), "checkpoint-1".into());
        checkpoint.options.insert(
            STORAGE_PLAN_OPTION.into(),
            plan.to_string_lossy().into_owned(),
        );
        checkpoint.operation_deadline =
            Some(tokio::time::Instant::now() + std::time::Duration::from_secs(5));
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        journal
            .admit(
                OperationIdentity::checkpoint(checkpoint).unwrap(),
                &plan,
                &["task-main".into()],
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
        drop(journal);
        std::fs::remove_file(&plan).unwrap();
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        let initialization = manager.inner.write().await;
        let response = manager
            .handler_sandbox_message(request.clone())
            .await
            .unwrap();
        assert!(matches!(response, SandboxResponse::CheckpointSandbox));
        assert!(initialization.runtime_instance.is_none());
        drop(initialization);
        assert!(!root.path().join("candidate").exists());
        let SandboxRequest::CheckpointSandbox(checkpoint) = &mut request else {
            unreachable!()
        };
        checkpoint.output_path = root.path().join("other").to_string_lossy().into_owned();
        let error = manager.handler_sandbox_message(request).await.unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(common::error::Error::SandboxOperationPrecondition(_))
        ));
    }

    #[tokio::test]
    async fn test_snapshot_restore_replays_complete_without_repeating_prepare() {
        use common::snapshot::{
            operation::{OperationIdentity, OperationJournal, Outcome, Phase},
            OPERATION_ID_OPTION, STORAGE_PLAN_OPTION,
        };
        use common::types::{
            RestoreSandboxInfo, RestoreSandboxRequest, RestoredSandboxTask, SandboxRestoreTask,
        };
        let root = tempfile::tempdir().unwrap();
        let plan = operation_plan(root.path());
        let mut request = RestoreSandboxRequest {
            sandbox_config: SandboxConfig { sandbox_id: "sandbox".into(), hostname: "actor".into(), dns: vec![],
                network_env: SandboxNetworkEnv::default(), annotations: HashMap::new(), hooks: None, shm_size: 65536,
                state: serde_json::from_value(serde_json::json!({"id":"sandbox", "status":"creating", "bundle":"/private/sandbox"})).unwrap() },
            checkpoint_path: root.path().join("checkpoint").to_string_lossy().into_owned(),
            options: HashMap::from([(OPERATION_ID_OPTION.into(), "restore-1".into()),
                (STORAGE_PLAN_OPTION.into(), plan.to_string_lossy().into_owned()),
                (common::RESTORE_PHASE_OPTION.into(), common::RESTORE_PHASE_PREPARE.into())]),
            tasks: vec![SandboxRestoreTask { checkpoint_key: "main".into(), task_id: "task-main".into(),
                bundle: "/private/main".into(), terminal: false, stdin: None, stdout: None, stderr: None,
                options_type_url: String::new(), options: vec![] }], operation_deadline: None,
        };
        let result = RestoreSandboxInfo {
            pid: 42,
            created_at: SystemTime::now(),
            spec_type_url: String::new(),
            spec: vec![],
            tasks: vec![RestoredSandboxTask {
                checkpoint_key: "main".into(),
                task_id: "task-main".into(),
                rootfs_device_id: "rootfs-main".into(),
            }],
        };
        let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
        journal
            .admit(
                OperationIdentity::restore(&request).unwrap(),
                &plan,
                &["task-main".into()],
                12345,
            )
            .unwrap();
        journal
            .prepare_restore("restore-1", result.clone())
            .unwrap();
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
        std::fs::remove_file(&plan).unwrap();
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        let error = manager
            .handler_sandbox_message(SandboxRequest::RestoreSandbox(Box::new(request.clone())))
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(common::error::Error::SandboxOperationPrecondition(_))
        ));
        request.options.insert(
            common::RESTORE_PHASE_OPTION.into(),
            common::RESTORE_PHASE_COMPLETE.into(),
        );
        let response = manager
            .handler_sandbox_message(SandboxRequest::RestoreSandbox(Box::new(request)))
            .await
            .unwrap();
        let SandboxResponse::RestoreSandbox(restored) = response else {
            panic!("expected restore result")
        };
        assert_eq!(restored, result);
        assert!(manager.inner.read().await.runtime_instance.is_none());
    }

    #[tokio::test]
    async fn test_snapshot_terminal_lookup_keeps_unsupported_admission_read_only() {
        use common::snapshot::{OPERATION_ID_OPTION, STORAGE_PLAN_OPTION};
        let root = tempfile::tempdir().unwrap();
        let plan = operation_plan(root.path());
        let mut request = snapshot_request(&root.path().join("candidate"));
        let SandboxRequest::CheckpointSandbox(checkpoint) = &mut request else {
            unreachable!()
        };
        checkpoint
            .options
            .insert(OPERATION_ID_OPTION.into(), "checkpoint-1".into());
        checkpoint.options.insert(
            STORAGE_PLAN_OPTION.into(),
            plan.to_string_lossy().into_owned(),
        );
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        let error = manager.handler_sandbox_message(request).await.unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(common::error::Error::SandboxOperationUnsupported(_))
        ));
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn test_snapshot_terminal_reader_queue_obeys_deadline() {
        use common::snapshot::{OPERATION_ID_OPTION, STORAGE_PLAN_OPTION};
        let root = tempfile::tempdir().unwrap();
        let plan = operation_plan(root.path());
        let mut request = snapshot_request(&root.path().join("candidate"));
        let SandboxRequest::CheckpointSandbox(checkpoint) = &mut request else {
            unreachable!()
        };
        checkpoint
            .options
            .insert(OPERATION_ID_OPTION.into(), "checkpoint-1".into());
        checkpoint.options.insert(
            STORAGE_PLAN_OPTION.into(),
            plan.to_string_lossy().into_owned(),
        );
        checkpoint.operation_deadline =
            Some(tokio::time::Instant::now() + std::time::Duration::from_secs(1));
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        let active_reader = manager.journal_io.clone().acquire_owned().await.unwrap();
        let mut waiting = Box::pin(manager.handler_sandbox_message(request));
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(waiting.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        let error = waiting.await.unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(common::error::Error::SandboxOperationDeadline(_))
        ));
        assert_eq!(manager.journal_io.available_permits(), 0);
        drop(active_reader);
        assert_eq!(manager.journal_io.available_permits(), 1);
        assert!(!root.path().join(".kata-snapshot-operations").exists());
    }

    #[tokio::test]
    async fn test_snapshot_gate_covers_both_task_entry_points() {
        use common::snapshot::operation::Phase;
        use common::types::{ContainerConfig, ContainerID, KillRequest, UpdateRequest};
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        manager
            .operation_gate
            .begin(
                "operation-1",
                tokio::time::Instant::now() + std::time::Duration::from_secs(10),
            )
            .await
            .unwrap()
            .finish(Some(Phase::Prepared));
        let process = ContainerProcess::new("task", "").unwrap();
        let container = ContainerID::new("task").unwrap();
        let requests = vec![
            TaskRequest::CreateContainer(ContainerConfig {
                container_id: "task".into(),
                bundle: "/does-not-exist".into(),
                rootfs_mounts: vec![],
                terminal: false,
                options: None,
                stdin: None,
                stdout: None,
                stderr: None,
            }),
            TaskRequest::StartProcess(process.clone()),
            TaskRequest::DeleteProcess(process.clone()),
            TaskRequest::CloseProcessIO(process.clone()),
            TaskRequest::KillProcess(KillRequest {
                process,
                signal: 9,
                all: true,
            }),
            TaskRequest::PauseContainer(container.clone()),
            TaskRequest::ResumeContainer(container),
            TaskRequest::UpdateContainer(UpdateRequest {
                container_id: "task".into(),
                value: vec![],
            }),
        ];
        for request in requests {
            for direct in [false, true].iter().copied() {
                let error = if direct {
                    manager.handler_task_request(request.clone()).await
                } else {
                    manager.handler_task_message(request.clone()).await
                }
                .unwrap_err();
                assert!(
                    matches!(
                        error.downcast_ref(),
                        Some(common::error::Error::SandboxOperationPrecondition(_))
                    ),
                    "request {:?}, direct {}: {:?}",
                    request,
                    direct,
                    error
                );
            }
        }
        assert!(manager.inner.read().await.runtime_instance.is_none());
    }

    #[tokio::test]
    async fn test_snapshot_gate_keeps_observers_available() {
        use common::snapshot::operation::Phase;
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        let fence = manager
            .operation_gate
            .begin(
                "operation-1",
                tokio::time::Instant::now() + std::time::Duration::from_secs(10),
            )
            .await
            .unwrap();
        for request in [
            TaskRequest::Pid,
            TaskRequest::WaitProcess(ContainerProcess::new("task", "").unwrap()),
        ]
        .iter()
        {
            let error = manager
                .handler_task_request(request.clone())
                .await
                .unwrap_err();
            assert!(!matches!(
                error.downcast_ref(),
                Some(common::error::Error::SandboxOperationPrecondition(_))
            ));
        }
        assert_eq!(manager.operation_gate.status().phase, Some(Phase::Admitted));
        drop(fence);
    }

    #[tokio::test]
    async fn test_snapshot_teardown_survives_an_interrupted_create() {
        use common::snapshot::operation::Phase;
        let (sender, mut receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        drop(manager.operation_gate.mutation().unwrap());
        assert_eq!(
            manager.operation_gate.status().phase,
            Some(Phase::OutcomeUnknown)
        );
        let result = manager
            .handler_task_message(TaskRequest::ShutdownContainer(ShutdownRequest {
                container_id: "sandbox".into(),
                is_now: true,
            }))
            .await
            .unwrap();
        assert!(matches!(result, TaskResponse::ShutdownContainer));
        assert!(matches!(
            receiver.recv().await.unwrap().action,
            Action::Shutdown
        ));
        assert_eq!(manager.operation_gate.status().phase, Some(Phase::Closing));
    }

    async fn install_task_runtime(
        manager: &RuntimeHandlerManager,
    ) -> tokio::sync::mpsc::UnboundedReceiver<ContainerProcess> {
        let (waiters, receiver) = tokio::sync::mpsc::unbounded_channel();
        manager.inner.write().await.runtime_instance = Some(Arc::new(RuntimeInstance {
            checkpoint_restore: None,
            sandbox: Arc::new(WaiterRecordingSandbox {
                waiters,
                state: "SANDBOX_READY",
            }),
            container_manager: Arc::new(StartingContainerManager),
        }));
        receiver
    }

    #[derive(Default)]
    struct CheckpointScript {
        trace: std::sync::Mutex<Vec<&'static str>>,
        sealed: std::sync::atomic::AtomicBool,
        fail_capture: std::sync::atomic::AtomicBool,
        lose_capture_reply: bool,
        fail_finish: std::sync::atomic::AtomicBool,
        blocked_capture: Option<(tokio::sync::Notify, tokio::sync::Notify)>,
        fail_validation: bool,
        unknown_validation: bool,
        fail_inventory: bool,
        fail_restore_commit: std::sync::atomic::AtomicBool,
    }

    impl CheckpointScript {
        fn record(&self, step: &'static str) {
            self.trace.lock().unwrap().push(step);
        }
        fn steps(&self) -> Vec<&'static str> {
            self.trace.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl common::SandboxCheckpointRestore for CheckpointScript {
        async fn validate_checkpoint_sandbox(
            &self,
            _: &common::types::CheckpointSandboxRequest,
            _: &common::CheckpointContext,
        ) -> Result<()> {
            self.record("validate");
            if self.unknown_validation {
                return Err(common::snapshot::SnapshotOutcomeUnknown(
                    "preflight reply lost".into(),
                )
                .into());
            }
            anyhow::ensure!(!self.fail_validation, "unsupported device profile");
            Ok(())
        }
        async fn checkpoint_sandbox(
            &self,
            _: &common::types::CheckpointSandboxRequest,
            _: &common::CheckpointContext,
        ) -> Result<()> {
            use std::sync::atomic::Ordering::SeqCst;
            self.record("capture");
            if let Some((entered, release)) = &self.blocked_capture {
                entered.notify_one();
                release.notified().await;
            }
            if self.fail_capture.swap(false, SeqCst) {
                self.sealed.store(self.lose_capture_reply, SeqCst);
                anyhow::bail!("capture reply failed");
            }
            self.sealed.store(true, SeqCst);
            Ok(())
        }
        async fn finish_checkpoint_sandbox(
            &self,
            _: &common::types::CheckpointSandboxRequest,
            _: &common::CheckpointContext,
            disposition: common::snapshot::SourceDisposition,
        ) -> Result<()> {
            use common::snapshot::SourceDisposition;
            self.record(match disposition {
                SourceDisposition::Resume => "resume-native",
                SourceDisposition::Release => "release-native",
            });
            if self
                .fail_finish
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                anyhow::bail!("native outcome is unknown");
            }
            Ok(())
        }
        async fn cleanup_sandbox_checkpoint(
            &self,
            _: &common::types::CheckpointSandboxRequest,
            _: &common::CheckpointContext,
        ) -> Result<()> {
            self.record("abort-unsealed");
            anyhow::ensure!(
                !self.sealed.load(std::sync::atomic::Ordering::SeqCst),
                "sealed capture cannot roll back"
            );
            Ok(())
        }
        async fn validate_restore_sandbox(
            &self,
            _: &common::types::RestoreSandboxRequest,
            _: &common::CheckpointContext,
        ) -> Result<()> {
            self.record("validate-restore");
            Ok(())
        }
        async fn prepare_restore_sandbox(
            &self,
            request: &common::types::RestoreSandboxRequest,
            context: &common::CheckpointContext,
        ) -> Result<common::types::RestoreSandboxInfo> {
            if let Some(info) = &context.operation.restore_result {
                return Ok(info.clone());
            }
            self.record("prepare-restore");
            Ok(common::types::RestoreSandboxInfo {
                pid: 42,
                created_at: SystemTime::now(),
                spec_type_url: String::new(),
                spec: vec![],
                tasks: request
                    .tasks
                    .iter()
                    .map(|task| common::types::RestoredSandboxTask {
                        checkpoint_key: task.checkpoint_key.clone(),
                        task_id: task.task_id.clone(),
                        rootfs_device_id: String::new(),
                    })
                    .collect(),
            })
        }
        async fn complete_restore_sandbox(
            &self,
            _: &common::types::RestoreSandboxRequest,
            context: &common::CheckpointContext,
        ) -> Result<common::types::RestoreSandboxInfo> {
            self.record("activate-restore");
            context
                .operation
                .restore_result
                .clone()
                .context("missing prepared result")
        }
        async fn cleanup_restore_sandbox(&self, _: &common::CheckpointContext) -> Result<()> {
            self.record("cleanup-restore");
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl common::ContainerCheckpointRestore for CheckpointScript {
        async fn prepare_checkpoint_tasks(
            &self,
            tasks: &mut [common::types::SandboxCheckpointTask],
            _: &common::CheckpointContext,
        ) -> Result<()> {
            self.record("inventory");
            anyhow::ensure!(!self.fail_inventory, "task was already paused");
            tasks[0].rootfs_device_id = Some("rootfs-main".into());
            Ok(())
        }
        async fn pause_checkpoint_tasks(
            &self,
            _: &[common::types::SandboxCheckpointTask],
            _: &common::CheckpointContext,
        ) -> Result<()> {
            self.record("freeze");
            Ok(())
        }
        async fn resume_checkpoint_tasks(
            &self,
            _: &[common::types::SandboxCheckpointTask],
            _: &common::CheckpointContext,
        ) -> Result<()> {
            self.record("thaw");
            Ok(())
        }
        async fn restore_tasks(
            &self,
            _: &[common::types::SandboxRestoreTask],
            _: &[common::types::RestoredSandboxTask],
            _: &common::CheckpointContext,
        ) -> Result<()> {
            self.record("adopt-restored-tasks");
            Ok(())
        }
        async fn commit_restore_tasks(&self, _: &common::CheckpointContext) -> Result<()> {
            self.record("commit-restored-tasks");
            anyhow::ensure!(
                !self
                    .fail_restore_commit
                    .swap(false, std::sync::atomic::Ordering::SeqCst),
                "lost restore commit reply"
            );
            Ok(())
        }
    }

    async fn checkpoint_manager(script: Arc<CheckpointScript>) -> RuntimeHandlerManager {
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        let (waiters, _receiver) = tokio::sync::mpsc::unbounded_channel();
        manager.inner.write().await.runtime_instance = Some(Arc::new(RuntimeInstance {
            sandbox: Arc::new(WaiterRecordingSandbox {
                waiters,
                state: "SANDBOX_READY",
            }),
            container_manager: Arc::new(StartingContainerManager),
            checkpoint_restore: Some(common::CheckpointRestoreRuntime {
                sandbox: script.clone(),
                container_manager: script,
            }),
        }));
        manager
    }

    fn retryable_checkpoint(root: &Path, intent: &str) -> SandboxRequest {
        let plan = operation_plan(root);
        let mut request = snapshot_request(&root.join("candidate"));
        if let SandboxRequest::CheckpointSandbox(request) = &mut request {
            request.options.insert(
                common::snapshot::OPERATION_ID_OPTION.into(),
                "operation-1".into(),
            );
            request.options.insert(
                common::snapshot::STORAGE_PLAN_OPTION.into(),
                plan.display().to_string(),
            );
            request
                .options
                .insert(common::snapshot::INTENT_OPTION.into(), intent.into());
        }
        request
    }

    #[tokio::test]
    async fn test_snapshot_result_only_never_admits_or_initializes_a_runtime() {
        use common::snapshot::{
            operation::{OperationIdentity, OperationJournal},
            OPERATION_ID_OPTION, RESULT_ONLY_OPTION, STORAGE_PLAN_OPTION,
        };
        for state in ["missing", "pending", "released"] {
            let root = tempfile::tempdir().unwrap();
            let original = retryable_checkpoint(root.path(), "suspend");
            let SandboxRequest::CheckpointSandbox(capture) = &original else {
                unreachable!()
            };
            let script = Arc::new(CheckpointScript::default());
            if state == "released" {
                checkpoint_manager(script.clone())
                    .await
                    .handler_sandbox_message(original.clone())
                    .await
                    .unwrap();
            } else if state == "pending" {
                OperationJournal::open(root.path(), "sandbox")
                    .unwrap()
                    .admit(
                        OperationIdentity::checkpoint(capture).unwrap(),
                        Path::new(&capture.options[STORAGE_PLAN_OPTION]),
                        &capture
                            .tasks
                            .iter()
                            .map(|task| task.task_id.clone())
                            .collect::<Vec<_>>(),
                        1,
                    )
                    .unwrap();
            }
            let query =
                SandboxRequest::CheckpointSandbox(common::types::CheckpointSandboxRequest {
                    sandbox_id: capture.sandbox_id.clone(),
                    output_path: capture.output_path.clone(),
                    options: vec![
                        (RESULT_ONLY_OPTION.into(), "true".into()),
                        (OPERATION_ID_OPTION.into(), "operation-1".into()),
                        (
                            STORAGE_PLAN_OPTION.into(),
                            capture.options[STORAGE_PLAN_OPTION].clone(),
                        ),
                    ]
                    .into_iter()
                    .collect(),
                    tasks: vec![],
                    operation_deadline: None,
                });
            let (sender, _receiver) = channel(8);
            let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
            let before = script.steps();
            let result = manager.handler_sandbox_message(query.clone()).await;
            match state {
                "released" => {
                    result.unwrap();
                    manager
                        .handler_sandbox_message(query.clone())
                        .await
                        .unwrap();
                }
                "missing" => assert!(matches!(
                    result.unwrap_err().downcast_ref::<common::error::Error>(),
                    Some(common::error::Error::SandboxOperationNotFound(_))
                )),
                "pending" => assert!(matches!(
                    result.unwrap_err().downcast_ref::<common::error::Error>(),
                    Some(common::error::Error::SandboxOperationPrecondition(_))
                )),
                _ => unreachable!(),
            }
            assert!(manager.inner.read().await.runtime_instance.is_none());
            assert_eq!(script.steps(), before);
            if state == "missing" {
                assert!(!root.path().join(".kata-snapshot-operations").exists());
            }
            if state == "released" {
                let SandboxRequest::CheckpointSandbox(mut wrong) = query else {
                    unreachable!()
                };
                wrong.output_path.push_str("-different");
                assert!(manager
                    .handler_sandbox_message(SandboxRequest::CheckpointSandbox(wrong))
                    .await
                    .is_err());
            }
        }
    }

    fn retryable_restore(root: &Path) -> common::types::RestoreSandboxRequest {
        use common::snapshot::{OPERATION_ID_OPTION, STORAGE_PLAN_OPTION};
        common::types::RestoreSandboxRequest {
                sandbox_config:SandboxConfig {sandbox_id:"sandbox".into(), hostname:"actor".into(), dns:vec![], network_env:SandboxNetworkEnv::default(),
                    annotations:HashMap::new(), hooks:None, shm_size:65536,
                    state:serde_json::from_value(serde_json::json!({"id":"sandbox","status":"creating","bundle":"/private/sandbox"})).unwrap()},
                checkpoint_path:root.join("checkpoint").display().to_string(),
                options:HashMap::from([(OPERATION_ID_OPTION.into(), "restore-1".into()),(STORAGE_PLAN_OPTION.into(),operation_plan(root).display().to_string()),
                    (common::RESTORE_PHASE_OPTION.into(),common::RESTORE_PHASE_PREPARE.into())]),
                tasks:vec![common::types::SandboxRestoreTask {checkpoint_key:"main".into(),task_id:"task-main".into(),bundle:"/private/main".into(),
                    terminal:false,stdin:None,stdout:None,stderr:None,options_type_url:String::new(),options:vec![]}],
                operation_deadline:None,
            }
    }

    #[tokio::test]
    async fn test_snapshot_restore_initialization_failure_keeps_uncertainty() {
        use common::snapshot::operation::{OperationGate, OperationJournal, Phase};
        for panic in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let request = retryable_restore(root.path());
            let gate = Arc::new(OperationGate::default());
            let result = crate::snapshot::restore(
                async move {
                    assert!(!panic, "runtime initialization panic");
                    Err(anyhow::anyhow!("runtime initialization failed"))
                },
                gate.clone(),
                Arc::new(tokio::sync::Semaphore::new(1)),
                request,
                tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            )
            .await;
            assert!(result
                .unwrap_err()
                .is::<common::snapshot::SnapshotOutcomeUnknown>());
            assert_eq!(gate.status().phase, Some(Phase::OutcomeUnknown));
            assert!(gate.mutation().is_err());
            let journal = OperationJournal::open_existing(root.path(), "sandbox")
                .unwrap()
                .unwrap();
            let record = journal.get("restore-1").unwrap().unwrap();
            assert_eq!(record.phase, Phase::Admitted);
            assert!(record.uncertain && record.outcome.is_none());
        }
    }

    #[tokio::test]
    async fn test_snapshot_restore_initialization_outlives_caller() {
        use common::snapshot::operation::Phase;
        use std::future::Future;
        let root = tempfile::tempdir().unwrap();
        let request = retryable_restore(root.path());
        let manager = checkpoint_manager(Arc::new(CheckpointScript::default())).await;
        let runtime = manager
            .inner
            .read()
            .await
            .get_runtime_instance()
            .unwrap()
            .checkpoint_restore
            .clone()
            .unwrap();
        let (started, initialization) = tokio::sync::oneshot::channel();
        let (release, held) = tokio::sync::oneshot::channel();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut caller = Box::pin(crate::snapshot::restore(
            async move {
                started.send(()).unwrap();
                held.await.unwrap();
                Ok(runtime)
            },
            manager.operation_gate.clone(),
            manager.journal_io.clone(),
            request,
            deadline,
        ));
        std::future::poll_fn(|cx| {
            assert!(caller.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        initialization.await.unwrap();
        drop(caller);
        assert!(manager.operation_gate.mutation().is_err());
        release.send(()).unwrap();
        let fence = manager
            .operation_gate
            .begin("restore-1", deadline)
            .await
            .unwrap();
        assert_eq!(manager.operation_gate.status().phase, Some(Phase::Prepared));
        fence.reject_admission();
    }

    #[tokio::test]
    async fn test_snapshot_restore_admission_failure_joins_initialization() {
        use common::snapshot::operation::Phase;
        for initialization_fails in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let request = retryable_restore(root.path());
            std::fs::write(root.path().join("storage.json"), b"invalid-json").unwrap();
            let manager = checkpoint_manager(Arc::new(CheckpointScript::default())).await;
            let runtime = manager
                .inner
                .read()
                .await
                .get_runtime_instance()
                .unwrap()
                .checkpoint_restore
                .clone()
                .unwrap();
            let result = crate::snapshot::restore(
                async move {
                    tokio::task::yield_now().await;
                    if initialization_fails {
                        anyhow::bail!("initializer failure takes precedence");
                    }
                    Ok(runtime)
                },
                manager.operation_gate.clone(),
                manager.journal_io.clone(),
                request,
                tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            )
            .await
            .unwrap_err();
            if initialization_fails {
                assert!(result.is::<common::snapshot::SnapshotOutcomeUnknown>());
                assert!(format!("{result:#}").contains("initializer failure takes precedence"));
                assert_eq!(
                    manager.operation_gate.status().phase,
                    Some(Phase::OutcomeUnknown)
                );
            } else {
                assert!(result.is::<common::snapshot::operation::AdmissionRejected>());
                assert!(manager.operation_gate.status().phase.is_none());
                manager.operation_gate.mutation().unwrap().finish();
            }
        }
    }

    #[tokio::test]
    async fn test_snapshot_restore_unsupported_initialization_is_rejected() {
        use common::{
            error::Error,
            snapshot::{
                operation::{OperationGate, OperationIdentity, OperationJournal, Outcome, Phase},
                STORAGE_PLAN_OPTION,
            },
        };
        use std::os::unix::fs::DirBuilderExt;
        for state in ["fresh", "prepared", "uncertain", "io-error"] {
            let root = tempfile::tempdir().unwrap();
            let request = retryable_restore(root.path());
            if matches!(state, "prepared" | "uncertain") {
                let mut journal = OperationJournal::open(root.path(), "sandbox").unwrap();
                journal
                    .admit(
                        OperationIdentity::restore(&request).unwrap(),
                        Path::new(&request.options[STORAGE_PLAN_OPTION]),
                        &["task-main".into()],
                        12345,
                    )
                    .unwrap();
                if state == "prepared" {
                    journal
                        .prepare_restore(
                            "restore-1",
                            common::types::RestoreSandboxInfo {
                                pid: 42,
                                created_at: SystemTime::now(),
                                spec_type_url: String::new(),
                                spec: vec![],
                                tasks: vec![common::types::RestoredSandboxTask {
                                    checkpoint_key: "main".into(),
                                    task_id: "task-main".into(),
                                    rootfs_device_id: "rootfs-main".into(),
                                }],
                            },
                        )
                        .unwrap();
                } else {
                    journal
                        .advance("restore-1", Phase::OutcomeUnknown, None, None)
                        .unwrap();
                }
            } else if state == "io-error" {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(root.path().join(".kata-snapshot-operations/sandbox/lock"))
                    .unwrap();
            }
            let gate = Arc::new(OperationGate::default());
            let result = crate::snapshot::restore(
                async {
                    Err(Error::SandboxOperationUnsupported("unsupported profile".into()).into())
                },
                gate.clone(),
                Arc::new(tokio::sync::Semaphore::new(1)),
                request,
                tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            )
            .await
            .unwrap_err();
            if state == "fresh" {
                assert!(matches!(
                    result.downcast_ref::<Error>(),
                    Some(Error::SandboxOperationUnsupported(_))
                ));
                assert!(gate.status().phase.is_none());
                gate.mutation().unwrap().finish();
            } else {
                assert!(result.is::<common::snapshot::SnapshotOutcomeUnknown>());
                assert_eq!(gate.status().phase, Some(Phase::OutcomeUnknown));
                assert!(gate.mutation().is_err());
            }
            if state != "io-error" {
                let journal = OperationJournal::open_existing(root.path(), "sandbox")
                    .unwrap()
                    .unwrap();
                let record = journal.get("restore-1").unwrap().unwrap();
                if state == "fresh" {
                    assert_eq!(record.phase, Phase::Completed);
                    assert_eq!(record.outcome, Some(Outcome::Rejected));
                } else {
                    assert!(record.uncertain && record.outcome.is_none());
                    assert_eq!(
                        record.phase,
                        if state == "prepared" {
                            Phase::Prepared
                        } else {
                            Phase::Admitted
                        }
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn test_snapshot_restore_staged_activation_and_lost_commit_replay() {
        use common::snapshot::operation::{OperationJournal, Outcome, Phase};
        use std::future::Future;
        for lose_commit in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let script = Arc::new(CheckpointScript {
                fail_restore_commit: std::sync::atomic::AtomicBool::new(lose_commit),
                ..Default::default()
            });
            let manager = checkpoint_manager(script.clone()).await;
            let mut request = retryable_restore(root.path());
            let runtime = manager
                .inner
                .read()
                .await
                .get_runtime_instance()
                .unwrap()
                .checkpoint_restore
                .clone()
                .unwrap();
            let mutation = manager.operation_gate.mutation().unwrap();
            let (initialized, mut initialization) = tokio::sync::oneshot::channel();
            let mut preparation = Box::pin(crate::snapshot::restore(
                async move {
                    initialized.send(()).unwrap();
                    Ok(runtime)
                },
                manager.operation_gate.clone(),
                manager.journal_io.clone(),
                request.clone(),
                tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            ));
            std::future::poll_fn(|cx| {
                assert!(preparation.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            assert!(
                matches!(
                    initialization.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                ),
                "runtime initialization must wait for exclusive restore admission"
            );
            mutation.finish();
            preparation.await.unwrap();
            initialization.await.unwrap();

            for _ in 0..2 {
                manager
                    .handler_sandbox_message(SandboxRequest::RestoreSandbox(Box::new(
                        request.clone(),
                    )))
                    .await
                    .unwrap();
                assert_eq!(manager.operation_gate.status().phase, Some(Phase::Prepared));
                assert!(manager.operation_gate.mutation().is_err());
            }
            assert_eq!(
                script.steps(),
                [
                    "validate-restore",
                    "prepare-restore",
                    "adopt-restored-tasks"
                ]
            );
            request.options.insert(
                common::RESTORE_PHASE_OPTION.into(),
                common::RESTORE_PHASE_COMPLETE.into(),
            );
            let completion = manager
                .handler_sandbox_message(SandboxRequest::RestoreSandbox(Box::new(request.clone())))
                .await;
            assert_eq!(completion.is_err(), lose_commit);
            let journal = OperationJournal::open(root.path(), "sandbox").unwrap();
            assert_eq!(
                journal.get("restore-1").unwrap().unwrap().outcome,
                Some(Outcome::Activated)
            );
            drop(journal);
            if lose_commit {
                manager
                    .handler_sandbox_message(SandboxRequest::RestoreSandbox(Box::new(request)))
                    .await
                    .unwrap();
            }
            manager.operation_gate.mutation().unwrap().finish();
            let steps = script.steps();
            assert_eq!(
                steps
                    .iter()
                    .filter(|step| **step == "prepare-restore")
                    .count(),
                1
            );
            assert_eq!(
                steps
                    .iter()
                    .filter(|step| **step == "activate-restore")
                    .count(),
                1
            );
            assert_eq!(steps.iter().filter(|step| **step == "thaw").count(), 1);
            assert_eq!(
                steps
                    .iter()
                    .filter(|step| **step == "commit-restored-tasks")
                    .count(),
                if lose_commit { 2 } else { 1 }
            );
        }
    }

    #[tokio::test]
    async fn test_snapshot_executor_waits_for_journal_io_before_changing_gate() {
        use common::snapshot::operation::GateStatus;
        let root = tempfile::tempdir().unwrap();
        let script = Arc::new(CheckpointScript::default());
        let manager = checkpoint_manager(script.clone()).await;
        let SandboxRequest::CheckpointSandbox(request) =
            retryable_checkpoint(root.path(), "suspend")
        else {
            unreachable!()
        };
        let runtime = manager
            .inner
            .read()
            .await
            .get_runtime_instance()
            .unwrap()
            .checkpoint_restore
            .clone()
            .unwrap();
        let reader = manager.journal_io.clone().acquire_owned().await.unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        let executor = crate::snapshot::checkpoint(
            runtime,
            manager.operation_gate.clone(),
            manager.journal_io.clone(),
            request,
            deadline,
        );
        tokio::pin!(executor);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(executor.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(manager.operation_gate.status(), GateStatus::default());
        manager.operation_gate.mutation().unwrap().finish();
        drop(reader);
        executor.await.unwrap();
        assert_eq!(
            script.steps(),
            [
                "validate",
                "inventory",
                "freeze",
                "capture",
                "release-native"
            ]
        );
    }

    #[tokio::test]
    async fn test_snapshot_terminal_acknowledgment_keeps_current_sandbox_and_other_fences() {
        use common::snapshot::operation::Phase;
        let root = tempfile::tempdir().unwrap();
        let source = checkpoint_manager(Arc::new(CheckpointScript::default())).await;
        let request = retryable_checkpoint(root.path(), "checkpoint");
        source
            .handler_sandbox_message(request.clone())
            .await
            .unwrap();
        for provenance in [
            "same-operation",
            "other-operation",
            "ordinary-mutation",
            "closing",
        ]
        .iter()
        .copied()
        {
            let manager = checkpoint_manager(Arc::new(CheckpointScript::default())).await;
            let (waiters, _receiver) = tokio::sync::mpsc::unbounded_channel();
            {
                let mut inner = manager.inner.write().await;
                let mut runtime = inner.runtime_instance.as_deref().unwrap().clone();
                runtime.sandbox = Arc::new(WaiterRecordingSandbox {
                    waiters,
                    state: "SANDBOX_NOTREADY",
                });
                inner.runtime_instance = Some(Arc::new(runtime));
            }
            match provenance {
                "ordinary-mutation" => drop(manager.operation_gate.mutation().unwrap()),
                "closing" => manager
                    .operation_gate
                    .teardown(async { Ok(()) })
                    .await
                    .unwrap(),
                _ => {
                    let id = if provenance == "same-operation" {
                        "operation-1"
                    } else {
                        "operation-2"
                    };
                    drop(
                        manager
                            .operation_gate
                            .begin(
                                id,
                                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                            )
                            .await
                            .unwrap(),
                    );
                }
            }
            let before = manager.operation_gate.status();
            manager
                .handler_sandbox_message(request.clone())
                .await
                .unwrap();
            if provenance == "same-operation" {
                assert!(manager.operation_gate.status().phase.is_none());
            } else {
                assert_eq!(manager.operation_gate.status(), before);
                assert!(manager.operation_gate.mutation().is_err());
            }
            let SandboxResponse::SandboxStatus(status) = manager
                .handler_sandbox_message(SandboxRequest::SandboxStatus(
                    common::types::SandboxStatusRequest {
                        sandbox_id: "sandbox".into(),
                        verbose: true,
                    },
                ))
                .await
                .unwrap()
            else {
                unreachable!()
            };
            assert_eq!(status.state, "SANDBOX_NOTREADY");
            assert_ne!(
                manager.operation_gate.status().phase,
                Some(Phase::Capturing)
            );
        }
    }

    #[tokio::test]
    async fn test_snapshot_preflight_unknown_retains_fence_and_cannot_start_new_capture() {
        use common::snapshot::operation::{OperationJournal, Phase};
        let root = tempfile::tempdir().unwrap();
        let script = Arc::new(CheckpointScript {
            unknown_validation: true,
            ..Default::default()
        });
        let manager = checkpoint_manager(script.clone()).await;
        let request = retryable_checkpoint(root.path(), "suspend");
        assert!(manager
            .handler_sandbox_message(request.clone())
            .await
            .is_err());
        assert_eq!(
            manager.operation_gate.status().phase,
            Some(Phase::OutcomeUnknown)
        );
        assert!(manager.operation_gate.mutation().is_err());
        let record = OperationJournal::open_existing(root.path(), "sandbox")
            .unwrap()
            .unwrap()
            .get("operation-1")
            .unwrap()
            .unwrap();
        assert_eq!(record.phase, Phase::Admitted);
        assert!(record.uncertain);
        assert!(record.outcome.is_none());
        assert!(manager.handler_sandbox_message(request).await.is_err());
        assert_eq!(script.steps(), vec!["validate"]);
        assert_eq!(
            manager.operation_gate.status().phase,
            Some(Phase::OutcomeUnknown)
        );
    }

    #[tokio::test]
    async fn test_snapshot_transaction_preflight_rejection_preserves_task_states() {
        use common::snapshot::operation::{GateStatus, OperationJournal, Outcome};
        for stage in ["plan", "validate", "inventory"].iter().copied() {
            let root = tempfile::tempdir().unwrap();
            let script = Arc::new(CheckpointScript {
                fail_validation: stage == "validate",
                fail_inventory: stage == "inventory",
                ..Default::default()
            });
            let manager = checkpoint_manager(script.clone()).await;
            let request = retryable_checkpoint(root.path(), "suspend");
            if stage == "plan" {
                std::fs::write(root.path().join("storage.json"), b"invalid-json").unwrap();
            }
            assert!(manager
                .handler_sandbox_message(request.clone())
                .await
                .is_err());
            assert_eq!(manager.operation_gate.status(), GateStatus::default());
            manager.operation_gate.mutation().unwrap().finish();
            let expected = match stage {
                "plan" => vec![],
                "validate" => vec!["validate"],
                _ => vec!["validate", "inventory"],
            };
            assert_eq!(script.steps(), expected);
            if stage != "plan" {
                assert_eq!(
                    OperationJournal::open_existing(root.path(), "sandbox")
                        .unwrap()
                        .unwrap()
                        .get("operation-1")
                        .unwrap()
                        .unwrap()
                        .outcome,
                    Some(Outcome::Rejected)
                );
                assert!(manager.handler_sandbox_message(request).await.is_err());
                assert_eq!(script.steps(), expected);
                // A request that passed lookup before the first admission was
                // published reaches this branch after waiting for its fence.
                let request = retryable_checkpoint(root.path(), "suspend");
                let SandboxRequest::CheckpointSandbox(request) = request else {
                    unreachable!()
                };
                let runtime = manager
                    .inner
                    .read()
                    .await
                    .get_runtime_instance()
                    .unwrap()
                    .checkpoint_restore
                    .clone()
                    .unwrap();
                assert!(crate::snapshot::checkpoint(
                    runtime,
                    manager.operation_gate.clone(),
                    manager.journal_io.clone(),
                    request,
                    tokio::time::Instant::now() + std::time::Duration::from_secs(60)
                )
                .await
                .is_err());
                assert_eq!(manager.operation_gate.status(), GateStatus::default());
                assert_eq!(script.steps(), expected);
            } else {
                operation_plan(root.path());
                manager.handler_sandbox_message(request).await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn test_snapshot_historical_replay_waits_without_changing_later_suspend() {
        use common::snapshot::operation::Phase;
        let root = tempfile::tempdir().unwrap();
        let first = Arc::new(CheckpointScript::default());
        let manager = Arc::new(checkpoint_manager(first.clone()).await);
        let historical = retryable_checkpoint(root.path(), "checkpoint");
        manager
            .handler_sandbox_message(historical.clone())
            .await
            .unwrap();
        let second = Arc::new(CheckpointScript {
            blocked_capture: Some(Default::default()),
            ..Default::default()
        });
        {
            let mut inner = manager.inner.write().await;
            let mut runtime = inner.runtime_instance.as_deref().unwrap().clone();
            runtime.checkpoint_restore = Some(common::CheckpointRestoreRuntime {
                sandbox: second.clone(),
                container_manager: second.clone(),
            });
            inner.runtime_instance = Some(Arc::new(runtime));
        }
        let mut request = retryable_checkpoint(root.path(), "suspend");
        if let SandboxRequest::CheckpointSandbox(request) = &mut request {
            request.options.insert(
                common::snapshot::OPERATION_ID_OPTION.into(),
                "operation-2".into(),
            );
            request.output_path = root.path().join("candidate-2").display().to_string();
        }
        let suspend = {
            let manager = manager.clone();
            tokio::spawn(async move { manager.handler_sandbox_message(request).await })
        };
        let (entered, release) = second.blocked_capture.as_ref().unwrap();
        entered.notified().await;
        let replay = manager.handler_sandbox_message(historical);
        tokio::pin!(replay);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(replay.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(manager.journal_io.available_permits(), 0);
        release.notify_one();
        suspend.await.unwrap().unwrap();
        replay.await.unwrap();
        assert_eq!(
            manager.operation_gate.status().operation_id.as_deref(),
            Some("operation-2")
        );
        assert_eq!(
            manager.operation_gate.status().phase,
            Some(Phase::Completed)
        );
        assert!(manager.operation_gate.mutation().is_err());
        assert_eq!(
            first.steps(),
            [
                "validate",
                "inventory",
                "freeze",
                "capture",
                "resume-native",
                "thaw"
            ]
        );
        assert_eq!(
            second.steps(),
            [
                "validate",
                "inventory",
                "freeze",
                "capture",
                "release-native"
            ]
        );
    }

    #[tokio::test]
    async fn test_snapshot_transaction_binds_resume_or_release_before_effects() {
        use common::snapshot::operation::{OperationJournal, Outcome};
        for intent in ["checkpoint", "suspend"].iter().copied() {
            let root = tempfile::tempdir().unwrap();
            let script = Arc::new(CheckpointScript::default());
            let manager = checkpoint_manager(script.clone()).await;
            let request = retryable_checkpoint(root.path(), intent);
            manager
                .handler_sandbox_message(request.clone())
                .await
                .unwrap();
            let mut expected = vec!["validate", "inventory", "freeze", "capture"];
            let outcome = if intent == "checkpoint" {
                expected.extend(["resume-native", "thaw"].iter().copied());
                manager.operation_gate.mutation().unwrap().finish();
                Outcome::Resumed
            } else {
                expected.push("release-native");
                assert!(manager.operation_gate.mutation().is_err());
                Outcome::Released
            };
            assert_eq!(script.steps(), expected);
            assert_eq!(
                OperationJournal::open_existing(root.path(), "sandbox")
                    .unwrap()
                    .unwrap()
                    .get("operation-1")
                    .unwrap()
                    .unwrap()
                    .outcome,
                Some(outcome)
            );
            std::fs::remove_file(root.path().join("storage.json")).unwrap();
            // Model a durable terminal result followed by interruption before
            // the executor released its transaction fence.
            let fence = manager
                .operation_gate
                .begin(
                    "operation-1",
                    tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                )
                .await
                .unwrap();
            drop(fence);
            manager
                .handler_sandbox_message(request.clone())
                .await
                .unwrap();
            assert_eq!(
                manager.operation_gate.status().phase,
                if intent == "checkpoint" {
                    None
                } else {
                    Some(common::snapshot::operation::Phase::Completed)
                }
            );
            assert_eq!(script.steps(), expected);
            let mut conflicting = request;
            if let SandboxRequest::CheckpointSandbox(request) = &mut conflicting {
                request.options.insert(
                    common::snapshot::INTENT_OPTION.into(),
                    if intent == "checkpoint" {
                        "suspend"
                    } else {
                        "checkpoint"
                    }
                    .into(),
                );
            }
            assert!(manager.handler_sandbox_message(conflicting).await.is_err());
            assert_eq!(script.steps(), expected);
        }
    }

    #[tokio::test]
    async fn test_snapshot_transaction_lost_capture_reply_cannot_resume_sealed_suspend() {
        for lost_reply in [false, true].iter().copied() {
            let root = tempfile::tempdir().unwrap();
            let script = Arc::new(CheckpointScript {
                fail_capture: true.into(),
                lose_capture_reply: lost_reply,
                ..Default::default()
            });
            let manager = checkpoint_manager(script.clone()).await;
            let request = retryable_checkpoint(root.path(), "suspend");
            assert!(manager
                .handler_sandbox_message(request.clone())
                .await
                .is_err());
            if lost_reply {
                assert!(manager.operation_gate.mutation().is_err());
                manager.handler_sandbox_message(request).await.unwrap();
                assert_eq!(
                    script.steps(),
                    [
                        "validate",
                        "inventory",
                        "freeze",
                        "capture",
                        "abort-unsealed",
                        "inventory",
                        "freeze",
                        "capture",
                        "release-native"
                    ]
                );
            } else {
                manager.operation_gate.mutation().unwrap().finish();
                let before = script.steps();
                assert_eq!(
                    before,
                    [
                        "validate",
                        "inventory",
                        "freeze",
                        "capture",
                        "abort-unsealed",
                        "thaw"
                    ]
                );
                assert!(manager.handler_sandbox_message(request).await.is_err());
                assert_eq!(script.steps(), before);
            }
        }
    }

    #[tokio::test]
    async fn test_snapshot_transaction_finish_retry_does_not_recapture_or_change_intent() {
        use common::snapshot::operation::{OperationJournal, Outcome};
        for intent in ["checkpoint", "suspend"] {
            let root = tempfile::tempdir().unwrap();
            let script = Arc::new(CheckpointScript {
                fail_finish: true.into(),
                ..Default::default()
            });
            let manager = checkpoint_manager(script.clone()).await;
            let request = retryable_checkpoint(root.path(), intent);
            assert!(manager
                .handler_sandbox_message(request.clone())
                .await
                .is_err());
            assert!(manager.operation_gate.mutation().is_err());
            manager.handler_sandbox_message(request).await.unwrap();
            let mut expected = vec!["validate", "inventory", "freeze", "capture"];
            let outcome = if intent == "checkpoint" {
                expected.extend(["resume-native", "resume-native", "thaw"]);
                manager.operation_gate.mutation().unwrap().finish();
                Outcome::Resumed
            } else {
                expected.extend(["release-native", "release-native"]);
                assert!(manager.operation_gate.mutation().is_err());
                Outcome::Released
            };
            assert_eq!(script.steps(), expected);
            assert_eq!(
                OperationJournal::open_existing(root.path(), "sandbox")
                    .unwrap()
                    .unwrap()
                    .get("operation-1")
                    .unwrap()
                    .unwrap()
                    .outcome,
                Some(outcome)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_snapshot_transaction_deadline_retains_inflight_native_fence() {
        let root = tempfile::tempdir().unwrap();
        let script = Arc::new(CheckpointScript {
            blocked_capture: Some(Default::default()),
            ..Default::default()
        });
        let manager = Arc::new(checkpoint_manager(script.clone()).await);
        let mut request = retryable_checkpoint(root.path(), "suspend");
        if let SandboxRequest::CheckpointSandbox(request) = &mut request {
            request.operation_deadline =
                Some(tokio::time::Instant::now() + std::time::Duration::from_secs(1));
        }
        let call = {
            let manager = manager.clone();
            let request = request.clone();
            tokio::spawn(async move { manager.handler_sandbox_message(request).await })
        };
        let (entered, release) = script.blocked_capture.as_ref().unwrap();
        entered.notified().await;
        assert_eq!(
            manager.operation_gate.status().phase,
            Some(common::snapshot::operation::Phase::Capturing)
        );
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        assert!(call.await.unwrap().is_err());
        assert!(manager.operation_gate.mutation().is_err());
        assert_eq!(manager.journal_io.available_permits(), 0);
        release.notify_one();
        if let SandboxRequest::CheckpointSandbox(request) = &mut request {
            request.operation_deadline = None;
        }
        // Reconciliation waits for the same worker and its durable terminal result.
        manager.handler_sandbox_message(request).await.unwrap();
        assert_eq!(
            script.steps(),
            [
                "validate",
                "inventory",
                "freeze",
                "capture",
                "release-native"
            ]
        );
    }

    #[tokio::test]
    async fn test_snapshot_known_task_errors_do_not_block_other_task_cleanup() {
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        let _waiters = install_task_runtime(&manager).await;
        let process = ContainerProcess::new("missing", "").unwrap();
        assert!(manager
            .handler_task_message(TaskRequest::DeleteProcess(process.clone()))
            .await
            .is_err());
        assert!(manager
            .handler_task_message(TaskRequest::KillProcess(common::types::KillRequest {
                process,
                signal: 1,
                all: true,
            }))
            .await
            .is_err());
        let response = manager
            .handler_task_message(TaskRequest::KillProcess(common::types::KillRequest {
                process: ContainerProcess::new("running", "").unwrap(),
                signal: 9,
                all: true,
            }))
            .await
            .unwrap();
        assert!(matches!(response, TaskResponse::KillProcess));
        assert!(manager.operation_gate.status().phase.is_none());
    }

    #[tokio::test]
    async fn test_snapshot_noop_sidecar_shutdown_keeps_the_current_phase() {
        use common::snapshot::operation::Phase;
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        let _waiters = install_task_runtime(&manager).await;
        let request = TaskRequest::ShutdownContainer(ShutdownRequest {
            container_id: "sidecar".into(),
            is_now: false,
        });
        manager.handler_task_message(request.clone()).await.unwrap();
        assert!(manager.operation_gate.status().phase.is_none());
        manager
            .operation_gate
            .begin(
                "prepare",
                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .finish(Some(Phase::Prepared));
        manager.handler_task_message(request).await.unwrap();
        assert_eq!(manager.operation_gate.status().phase, Some(Phase::Prepared));
    }

    #[tokio::test(start_paused = true)]
    async fn test_snapshot_status_and_wait_do_not_block_capture() {
        use common::types::SandboxStatusRequest;
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        let _waiters = install_task_runtime(&manager).await;
        let wait = manager.handler_task_request(TaskRequest::WaitProcess(
            ContainerProcess::new("running", "").unwrap(),
        ));
        tokio::pin!(wait);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(wait.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        let fence = manager
            .operation_gate
            .begin(
                "capture",
                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
            )
            .await
            .unwrap();
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            manager.handler_sandbox_message(SandboxRequest::SandboxStatus(SandboxStatusRequest {
                sandbox_id: "sandbox".into(),
                verbose: true,
            })),
        )
        .await
        .unwrap()
        .unwrap();
        let SandboxResponse::SandboxStatus(status) = status else {
            panic!("expected status")
        };
        assert_eq!(
            status
                .info
                .get(common::snapshot::OPERATION_ID_OPTION)
                .map(String::as_str),
            Some("capture")
        );
        drop(fence);
    }

    #[tokio::test]
    async fn test_snapshot_gate_blocks_competing_sandbox_mutations() {
        use common::types::{SandboxID, StopSandboxRequest};
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        let fence = manager
            .operation_gate
            .begin(
                "capture",
                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
            )
            .await
            .unwrap();
        let id = SandboxID {
            sandbox_id: "sandbox".into(),
        };
        for request in [
            SandboxRequest::StartSandbox(id.clone()),
            SandboxRequest::ShutdownSandbox(id),
            SandboxRequest::StopSandbox(StopSandboxRequest {
                sandbox_id: "sandbox".into(),
                timeout_secs: 1,
            }),
        ]
        .iter()
        {
            for direct in [false, true].iter().copied() {
                let error = if direct {
                    manager.handler_sandbox_request(request.clone()).await
                } else {
                    manager.handler_sandbox_message(request.clone()).await
                }
                .unwrap_err();
                assert!(matches!(
                    error.downcast_ref(),
                    Some(common::error::Error::SandboxOperationPrecondition(_))
                ));
            }
        }
        drop(fence);
    }

    #[tokio::test]
    async fn test_snapshot_management_validation_keeps_task_cleanup_available() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        let _waiters = install_task_runtime(&manager).await;
        let sandbox = manager
            .get_runtime_instance()
            .await
            .unwrap()
            .sandbox
            .clone();
        let gate = manager.operation_gate.clone();
        let (server, mut client) = tokio::io::duplex(4096);
        let serve = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    hyper_util::rt::TokioIo::new(server),
                    hyper::service::service_fn(|request| {
                        crate::shim_mgmt::handlers::handler_mux(
                            sandbox.clone(),
                            gate.clone(),
                            request,
                        )
                    }),
                )
                .await
        });
        let path = shim_interface::shim_mgmt::DIRECT_VOLUME_RESIZE_URL;
        client.write_all(format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\nConnection: close\r\n\r\ninvalid!").as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let error = serve.await.unwrap().unwrap_err();
        assert!(format!("{:?}", error).contains("deserialize resizeRequest"));
        manager
            .handler_task_message(TaskRequest::KillProcess(common::types::KillRequest {
                process: ContainerProcess::new("running", "").unwrap(),
                signal: 9,
                all: true,
            }))
            .await
            .unwrap();
        assert!(manager.operation_gate.status().phase.is_none());
    }

    #[tokio::test]
    async fn test_snapshot_unsupported_has_no_artifacts() {
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("sandbox", sender).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("candidate");
        let error = manager
            .handler_sandbox_message(snapshot_request(&output))
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(common::error::Error::SandboxOperationUnsupported(_))
        ));
        assert!(!output.exists());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn test_snapshot_deadline_covers_runtime_lock_wait() {
        let (sender, _receiver) = channel(8);
        let manager = Arc::new(RuntimeHandlerManager::new("sandbox", sender).unwrap());
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("candidate");
        let mut request = snapshot_request(&output);
        if let SandboxRequest::CheckpointSandbox(request) = &mut request {
            request.operation_deadline =
                Some(tokio::time::Instant::now() + std::time::Duration::from_secs(1));
        }
        let guard = manager.inner.write().await;
        let operation = manager.handler_sandbox_message(request);
        tokio::pin!(operation);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(operation.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        let error = operation.await.unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(common::error::Error::SandboxOperationDeadline(_))
        ));
        assert!(!output.exists());
        drop(guard);
    }

    #[tokio::test]
    async fn test_snapshot_rejects_wrong_sandbox() {
        let (sender, _receiver) = channel(8);
        let manager = RuntimeHandlerManager::new("other-sandbox", sender).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let error = manager
            .handler_sandbox_message(snapshot_request(&directory.path().join("candidate")))
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(common::error::Error::SandboxOperationPrecondition(_))
        ));
    }

    #[rstest]
    #[case::armed_guard_removes_runtime_dir(false, false)]
    #[case::disarmed_guard_keeps_runtime_dir(true, true)]
    fn test_rootless_setup_guard_runtime_dir(
        #[case] disarm_guard: bool,
        #[case] runtime_dir_survives: bool,
    ) {
        let parent = tempfile::tempdir().unwrap();
        let runtime_dir = parent.path().join("runtime");
        std::fs::create_dir_all(&runtime_dir).unwrap();

        let mut guard = RootlessSetupGuard {
            user_name: None,
            user_tmp_dir: Some(runtime_dir.clone()),
            armed: true,
        };
        if disarm_guard {
            guard.disarm();
        }
        drop(guard);

        assert_eq!(runtime_dir.exists(), runtime_dir_survives);
    }

    #[test]
    fn test_discard_created_netns_keeps_path_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().display().to_string();

        let mut network_env = SandboxNetworkEnv {
            netns: Some(path.clone()),
            network_created: true,
        };
        assert!(discard_created_netns(&mut network_env).is_err());
        assert_eq!(network_env.netns, Some(path.clone()));

        let mut network_env = SandboxNetworkEnv {
            netns: Some(path.clone()),
            network_created: false,
        };
        discard_created_netns(&mut network_env).unwrap();
        assert_eq!(network_env.netns, Some(path));
        assert!(dir.path().exists());
    }

    #[rstest]
    #[case::host(None)]
    #[case::explicit_dan(Some("/run/netns/dan"))]
    fn test_set_sandbox_netns_retains_caller_namespace(#[case] target: Option<&str>) {
        let caller_namespace = tempfile::tempdir().unwrap();
        let mut environment = SandboxNetworkEnv {
            netns: Some(caller_namespace.path().display().to_string()),
            network_created: false,
        };
        set_sandbox_netns(&mut environment, target.map(String::from)).unwrap();
        assert_eq!(environment.netns.as_deref(), target);
        assert!(!environment.network_created);
        assert!(caller_namespace.path().exists());
    }

    #[test]
    fn test_set_sandbox_netns_keeps_matching_owned_namespace() {
        let namespace = tempfile::tempdir().unwrap();
        let target = Some(namespace.path().display().to_string());
        let mut environment = SandboxNetworkEnv {
            netns: target.clone(),
            network_created: true,
        };
        set_sandbox_netns(&mut environment, target.clone()).unwrap();
        assert_eq!(environment.netns, target);
        assert!(environment.network_created);
        assert!(namespace.path().exists());
    }

    // A ShutdownContainer RPC that arrives before any runtime instance was
    // created (e.g. after a failed CreateContainer) must still drive the shim
    // daemon to exit, otherwise the process is orphaned.  Verify it returns
    // ShutdownContainer and emits Action::Shutdown on the service channel.
    #[tokio::test]
    async fn test_shutdown_without_runtime_instance_forces_exit() {
        let (sender, mut receiver) = channel::<Message>(8);
        let manager = RuntimeHandlerManager::new("test-sid", sender).unwrap();

        let resp = manager
            .handler_task_message(TaskRequest::ShutdownContainer(ShutdownRequest {
                container_id: "test-sid".to_string(),
                is_now: true,
            }))
            .await
            .expect("shutdown should succeed even without a runtime instance");

        assert!(matches!(resp, TaskResponse::ShutdownContainer));

        let msg = receiver
            .try_recv()
            .expect("an Action::Shutdown message must be sent to stop the daemon");
        assert!(matches!(msg.action, Action::Shutdown));
    }

    // Records every process a waiter is spawned for.
    struct WaiterRecordingSandbox {
        waiters: tokio::sync::mpsc::UnboundedSender<ContainerProcess>,
        state: &'static str,
    }

    #[async_trait::async_trait]
    impl Sandbox for WaiterRecordingSandbox {
        async fn start(&self) -> Result<()> {
            unimplemented!()
        }
        async fn start_template(&self) -> Result<()> {
            unimplemented!()
        }
        async fn stop(&self) -> Result<()> {
            unimplemented!()
        }
        async fn cleanup(&self) -> Result<()> {
            unimplemented!()
        }
        async fn shutdown(&self) -> Result<()> {
            unimplemented!()
        }
        async fn status(&self) -> Result<common::types::SandboxStatus> {
            Ok(common::types::SandboxStatus {
                sandbox_id: "sandbox".into(),
                pid: 42,
                state: self.state.into(),
                info: HashMap::new(),
                extra: None,
                created_at: None,
            })
        }
        async fn wait(&self) -> Result<common::types::SandboxExitInfo> {
            unimplemented!()
        }
        async fn set_iptables(&self, _is_ipv6: bool, _data: Vec<u8>) -> Result<Vec<u8>> {
            unimplemented!()
        }
        async fn get_iptables(&self, _is_ipv6: bool) -> Result<Vec<u8>> {
            unimplemented!()
        }
        async fn direct_volume_stats(&self, _volume_path: &str) -> Result<String> {
            unimplemented!()
        }
        async fn direct_volume_resize(&self, _req: agent::ResizeVolumeRequest) -> Result<()> {
            unimplemented!()
        }
        async fn agent_sock(&self) -> Result<String> {
            unimplemented!()
        }
        async fn wait_process(
            &self,
            _cm: Arc<dyn common::ContainerManager>,
            process_id: ContainerProcess,
            _shim_pid: u32,
        ) -> Result<()> {
            self.waiters.send(process_id).unwrap();
            Ok(())
        }
        async fn wait_exit_published(&self) {}
        async fn rescan_network(&self) -> Result<()> {
            Ok(())
        }
        async fn agent_metrics(&self) -> Result<String> {
            unimplemented!()
        }
        async fn hypervisor_metrics(&self) -> Result<String> {
            unimplemented!()
        }
        async fn set_policy(&self, _policy: &str) -> Result<()> {
            unimplemented!()
        }
    }

    struct StartingContainerManager;

    #[async_trait::async_trait]
    impl common::ContainerManager for StartingContainerManager {
        async fn create_container(
            &self,
            _config: common::types::ContainerConfig,
            _spec: oci::Spec,
        ) -> Result<common::types::PID> {
            unimplemented!()
        }
        async fn pause_container(&self, _id: &common::types::ContainerID) -> Result<()> {
            unimplemented!()
        }
        async fn resume_container(&self, _id: &common::types::ContainerID) -> Result<()> {
            unimplemented!()
        }
        async fn stats_container(
            &self,
            _id: &common::types::ContainerID,
        ) -> Result<common::types::StatsInfo> {
            unimplemented!()
        }
        async fn update_container(&self, _req: common::types::UpdateRequest) -> Result<()> {
            unimplemented!()
        }
        async fn connect_container(
            &self,
            _id: &common::types::ContainerID,
        ) -> Result<common::types::PID> {
            unimplemented!()
        }
        async fn close_process_io(&self, _process_id: &ContainerProcess) -> Result<()> {
            unimplemented!()
        }
        async fn delete_process(
            &self,
            process_id: &ContainerProcess,
        ) -> Result<common::types::ProcessStateInfo> {
            Err(common::error::Error::ProcessNotFound(process_id.clone()).into())
        }
        async fn exec_process(&self, _req: common::types::ExecProcessRequest) -> Result<()> {
            unimplemented!()
        }
        async fn kill_process(&self, req: &common::types::KillRequest) -> Result<()> {
            if req.process.container_id() == "missing" {
                return Err(common::error::Error::ContainerNotFound("missing".into()).into());
            }
            Ok(())
        }
        async fn resize_process_pty(&self, _req: &common::types::ResizePTYRequest) -> Result<()> {
            unimplemented!()
        }
        async fn start_process(
            &self,
            _process_id: &ContainerProcess,
        ) -> Result<common::types::PID> {
            Ok(common::types::PID::new(42))
        }
        async fn state_process(
            &self,
            _process_id: &ContainerProcess,
        ) -> Result<common::types::ProcessStateInfo> {
            unimplemented!()
        }
        async fn wait_process(
            &self,
            _process_id: &ContainerProcess,
        ) -> Result<common::types::ProcessExitStatus> {
            std::future::pending().await
        }
        async fn pid(&self) -> Result<common::types::PID> {
            unimplemented!()
        }
        async fn need_shutdown_sandbox(&self, req: &ShutdownRequest) -> bool {
            req.is_now || req.container_id == "sandbox"
        }
        async fn is_sandbox_container(&self, _process_id: &ContainerProcess) -> bool {
            false
        }
    }

    // CreateContainer already spawns the waiter for a container, so a second
    // one from StartProcess would publish TaskExit twice, and for the sandbox
    // container fail to find it once DeleteProcess has removed it. Execs never
    // go through CreateContainer and rely on the StartProcess waiter.
    #[rstest]
    #[case::container_has_no_second_waiter("", false)]
    #[case::exec_gets_its_waiter("exec-1", true)]
    #[tokio::test]
    async fn test_start_process_spawns_waiter_only_for_exec(
        #[case] exec_id: &str,
        #[case] waiter_expected: bool,
    ) {
        let (sender, _receiver) = channel::<Message>(8);
        let manager = RuntimeHandlerManager::new("test-sid", sender).unwrap();
        let (waiters_tx, mut waiters_rx) = tokio::sync::mpsc::unbounded_channel();
        manager.inner.write().await.runtime_instance = Some(Arc::new(RuntimeInstance {
            checkpoint_restore: None,
            sandbox: Arc::new(WaiterRecordingSandbox {
                waiters: waiters_tx,
                state: "SANDBOX_READY",
            }),
            container_manager: Arc::new(StartingContainerManager),
        }));

        let process_id = ContainerProcess::new("test-cid", exec_id).unwrap();
        let resp = manager
            .handler_task_request(TaskRequest::StartProcess(process_id))
            .await
            .unwrap();
        assert!(matches!(resp, TaskResponse::StartProcess(pid) if pid.pid == 42));

        let waiter = tokio::time::timeout(std::time::Duration::from_millis(500), waiters_rx.recv())
            .await
            .ok()
            .flatten();
        match (waiter, waiter_expected) {
            (Some(waited), true) => assert_eq!(waited.exec_id(), exec_id),
            (None, false) => {}
            (waited, _) => panic!(
                "exec id {:?}: expected a waiter: {}, got {:?}",
                exec_id, waiter_expected, waited
            ),
        }
    }

    #[test]
    fn test_effective_log_level() {
        assert_eq!(effective_log_level(false, "info"), "info");
        assert_eq!(effective_log_level(false, "debug"), "debug");
        assert_eq!(effective_log_level(true, "info"), "debug");
        assert_eq!(effective_log_level(true, "trace"), "trace");
        assert_eq!(effective_log_level(true, "warn"), "warn");
    }

    #[test]
    fn test_load_config_in_fresh_process() {
        let tmpdir = tempfile::tempdir().unwrap();
        let path = tmpdir.path().join("configuration.toml");
        std::fs::write(
            &path,
            "[hypervisor.qemu]\npath = \"/bin/sh\"\nkernel = \"/bin/sh\"\nimage = \"/bin/sh\"\n\
             [agent.kata]\n[runtime]\nname = \"virt_container\"\nhypervisor_name = \"qemu\"\n\
             agent_name = \"kata\"\n",
        )
        .unwrap();
        let options = protocols::runtimeoptions::Options {
            config_path: path.to_string_lossy().to_string(),
            ..Default::default()
        };
        let options = Some(options.write_to_bytes().unwrap());

        init_runtime_handlers().unwrap();
        let config = load_config(&HashMap::new(), &options).unwrap();
        assert_eq!(config.runtime.hypervisor_name, "qemu");
    }
}
