// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

//! Qualification helper for a booted guest. Production lifecycle operations
//! keep Agent ownership in the shim's sandbox and container manager.

use agent::{
    kata::KataAgent, Agent, AgentManager, GetGuestDetailsRequest, AGENT_FEATURE_FILESYSTEM_SYNC,
    AGENT_FEATURE_SANDBOX_FREEZER,
};
use anyhow::{ensure, Context, Result};
use kata_types::config::Agent as AgentConfig;
use std::{path::Path, time::Duration};
use tokio::time::{timeout_at, Instant};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut arguments = std::env::args().skip(1);
    ensure!(
        arguments.next().as_deref() == Some("--agent-address"),
        "usage: snapshot-probe --agent-address hvsock://ABSOLUTE_SOCKET [--verify-frozen|--thaw] SANDBOX_ID TASK_ID..."
    );
    let address = arguments.next().context("missing Agent address")?;
    let socket = address
        .strip_prefix("hvsock://")
        .context("qualification requires a hybrid-vsock Agent address")?;
    ensure!(
        Path::new(socket).is_absolute(),
        "Agent socket must be absolute"
    );
    let first = arguments
        .next()
        .context("missing probe mode or sandbox ID")?;
    let verify_only = first == "--verify-frozen";
    let thaw_only = first == "--thaw";
    let sandbox_id = if verify_only || thaw_only {
        arguments.next().context("missing sandbox ID")?
    } else {
        first
    };
    kata_sys_util::validate::verify_id(&sandbox_id)?;
    let tasks: Vec<_> = arguments.collect();
    ensure!(!tasks.is_empty(), "probe needs a nonempty task inventory");
    for task in &tasks {
        kata_sys_util::validate::verify_id(task)?;
    }
    let agent = KataAgent::new(AgentConfig::default());
    let deadline = Instant::now() + Duration::from_secs(30);
    timeout_at(deadline, agent.start(&address))
        .await
        .context("Agent connection deadline")??;
    let details = timeout_at(
        deadline,
        agent.get_guest_details(GetGuestDetailsRequest::default()),
    )
    .await
    .context("Guest details deadline")??;
    let features = details
        .agent_details
        .context("missing Guest Agent details")?
        .extra_features;
    for feature in [AGENT_FEATURE_SANDBOX_FREEZER, AGENT_FEATURE_FILESYSTEM_SYNC] {
        ensure!(
            features.iter().any(|item| item == feature),
            "missing Guest feature {feature}"
        );
    }
    if verify_only {
        agent.verify_sandbox_frozen(tasks.clone(), deadline).await?;
        agent.stop().await;
        println!(
            "{}",
            serde_json::json!({"tasks":tasks,"observed_frozen":true,"readonly":true})
        );
        return Ok(());
    }
    if thaw_only {
        agent.freeze_sandbox(tasks.clone(), false, deadline).await?;
        agent.stop().await;
        println!(
            "{}",
            serde_json::json!({"tasks":tasks,"source_thawed":true})
        );
        return Ok(());
    }
    let result = async {
        agent.freeze_sandbox(tasks.clone(), true, deadline).await?;
        agent.sync_filesystem(deadline).await?;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let cleanup_deadline = Instant::now() + Duration::from_secs(20);
    let cleanup = agent
        .freeze_sandbox(tasks.clone(), false, cleanup_deadline)
        .await;
    agent.stop().await;
    cleanup.context("probe Sandbox thaw was not confirmed")?;
    result?;
    println!(
        "{}",
        serde_json::json!({"tasks": tasks, "freezer_completion": true,
        "filesystem_sync": true, "source_thawed": true})
    );
    Ok(())
}
