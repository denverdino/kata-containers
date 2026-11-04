// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

//! Qualification helper for a booted guest. Production lifecycle operations
//! keep Agent ownership in the shim's sandbox and container manager.

use agent::{
    kata::KataAgent, Agent, AgentManager, ContainerID, GetGuestDetailsRequest,
    AGENT_FEATURE_FILESYSTEM_SYNC, AGENT_FEATURE_FREEZER_COMPLETION,
};
use anyhow::{ensure, Context, Result};
use kata_types::config::Agent as AgentConfig;
use std::time::Duration;
use tokio::time::{timeout_at, Instant};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut arguments = std::env::args().skip(1);
    let first = arguments
        .next()
        .context("usage: snapshot-probe [--verify-frozen|--thaw] SANDBOX_ID TASK_ID...")?;
    let verify_only = first == "--verify-frozen";
    let thaw_only = first == "--thaw";
    let sandbox_id = if verify_only || thaw_only {
        arguments.next().context("missing sandbox ID")?
    } else {
        first
    };
    kata_sys_util::validate::verify_id(&sandbox_id)?;
    let address = format!(
        "hvsock://{}",
        hypervisor::utils::get_hvsock_path(&sandbox_id)
    );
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
    for feature in [
        AGENT_FEATURE_FREEZER_COMPLETION,
        AGENT_FEATURE_FILESYSTEM_SYNC,
    ] {
        ensure!(
            features.iter().any(|item| item == feature),
            "missing Guest feature {feature}"
        );
    }
    if verify_only {
        for task in &tasks {
            agent
                .verify_container_frozen(ContainerID::new(task), deadline)
                .await?;
        }
        agent.stop().await;
        println!(
            "{}",
            serde_json::json!({"tasks":tasks,"observed_frozen":true,"readonly":true})
        );
        return Ok(());
    }
    if thaw_only {
        for task in &tasks {
            agent
                .freeze_container(ContainerID::new(task), false, deadline)
                .await?;
        }
        agent.stop().await;
        println!(
            "{}",
            serde_json::json!({"tasks":tasks,"source_thawed":true})
        );
        return Ok(());
    }
    let mut attempted = Vec::new();
    let result = async {
        for task in &tasks {
            // Include a lost freezer reply in cleanup; its guest effect may
            // have completed even though this request did not return success.
            attempted.push(task);
            agent
                .freeze_container(ContainerID::new(task), true, deadline)
                .await?;
        }
        agent.sync_filesystem(deadline).await?;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let cleanup_deadline = Instant::now() + Duration::from_secs(20);
    let mut cleanup_errors = Vec::new();
    for task in attempted.into_iter().rev() {
        if let Err(error) = agent
            .freeze_container(ContainerID::new(task), false, cleanup_deadline)
            .await
        {
            cleanup_errors.push(format!("{task}: {error:#}"));
        }
    }
    agent.stop().await;
    ensure!(
        cleanup_errors.is_empty(),
        "probe thaw was not confirmed: {}",
        cleanup_errors.join("; ")
    );
    result?;
    println!(
        "{}",
        serde_json::json!({"tasks": tasks, "freezer_completion": true,
        "filesystem_sync": true, "source_thawed": true})
    );
    Ok(())
}
