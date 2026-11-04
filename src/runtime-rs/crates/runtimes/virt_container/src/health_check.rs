// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
// SPDX-License-Identifier: Apache-2.0

use std::{sync::Arc, time::Duration};

use agent::Agent;
use anyhow::{ensure, Context, Result};
use tokio::{
    sync::Mutex,
    task::JoinHandle,
    time::{timeout_at, Instant},
};
use tokio_util::sync::CancellationToken;

const HEALTH_CHECK_TIMER_INTERVAL: u64 = 30;
const VERSION_CHECK_THRESHOLD: u64 = 10;

struct Monitor {
    stop: CancellationToken,
    job: JoinHandle<()>,
}

pub struct HealthCheck {
    pub keep_alive: bool,
    keep_abnormal: bool,
    monitor: Mutex<Option<Monitor>>,
}

impl HealthCheck {
    pub fn new(keep_alive: bool, keep_abnormal: bool) -> Self {
        Self {
            keep_alive,
            keep_abnormal,
            monitor: Mutex::new(None),
        }
    }

    pub async fn start(&self, id: &str, agent: Arc<dyn Agent>) -> Result<()> {
        if !self.keep_alive {
            return Ok(());
        }
        let mut monitor = self.monitor.lock().await;
        if let Some(running) = monitor.as_ref() {
            ensure!(
                !running.stop.is_cancelled(),
                "health monitor is still stopping"
            );
            return Ok(());
        }
        let id = id.to_owned();
        let stop = CancellationToken::new();
        let stopping = stop.clone();
        let keep_abnormal = self.keep_abnormal;
        let job = tokio::spawn(async move {
            let mut versions = 0;
            loop {
                tokio::select! {
                    biased;
                    _ = stopping.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(HEALTH_CHECK_TIMER_INTERVAL)) => {}
                }
                let result = tokio::select! {
                    biased;
                    _ = stopping.cancelled() => break,
                    result = agent.check(agent::CheckRequest::new("")) => result,
                };
                if let Err(error) = result {
                    if stopping.is_cancelled() {
                        break;
                    }
                    error!(sl!(), "failed to check {} agent health: {}", id, error);
                    if !keep_abnormal {
                        std::process::exit(1);
                    }
                    continue;
                }
                versions += 1;
                if versions == VERSION_CHECK_THRESHOLD {
                    versions = 0;
                    tokio::select! {
                        biased;
                        _ = stopping.cancelled() => break,
                        result = agent.version(agent::CheckRequest::new("")) => {
                            if let Ok(version) = result { info!(sl!(), "agent {}", version.agent_version); }
                        }
                    }
                }
            }
        });
        *monitor = Some(Monitor { stop, job });
        Ok(())
    }

    /// Retain the job on timeout so retries cannot start a second monitor while
    /// the old one can still observe an expected Agent disconnect.
    pub async fn quiesce(&self, deadline: Instant) -> Result<()> {
        let mut monitor = timeout_at(deadline, self.monitor.lock())
            .await
            .context("waiting for health monitor ownership")?;
        if let Some(running) = monitor.as_mut() {
            running.stop.cancel();
            let joined = timeout_at(deadline, &mut running.job)
                .await
                .context("joining health monitor")?;
            *monitor = None;
            joined.context("health monitor failed")?;
        }
        Ok(())
    }

    pub async fn stop(&self) {
        if let Err(error) = self.quiesce(Instant::now() + Duration::from_secs(20)).await {
            error!(sl!(), "health monitor stop was not confirmed: {:#}", error);
        }
    }
}
