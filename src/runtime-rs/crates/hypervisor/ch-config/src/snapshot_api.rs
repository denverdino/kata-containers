// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

//! Deadline-bound requests use their own connection and retain passed files
//! until the blocking HTTP exchange has stopped, including after cancellation.

use std::{fs::File, net::Shutdown, os::fd::AsRawFd, path::Path, sync::Arc, time::Instant};

use anyhow::{anyhow, Context, Result};
use api_client::simple_api_full_command_with_fds_and_response;

pub async fn request(
    socket: &Path,
    method: &'static str,
    endpoint: &'static str,
    body: Option<String>,
    files: Vec<Arc<File>>,
    deadline: Instant,
) -> Result<Option<String>> {
    let end = tokio::time::Instant::from_std(deadline);
    let stream = tokio::time::timeout_at(end, tokio::net::UnixStream::connect(socket))
        .await
        .context("Cloud Hypervisor API connect deadline expired")??;
    let mut stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .context("Cloud Hypervisor API deadline expired")?;
    stream.set_read_timeout(Some(remaining))?;
    stream.set_write_timeout(Some(remaining))?;
    let cancellation = stream.try_clone()?;
    let mut job = tokio::task::spawn_blocking(move || {
        let fds: Vec<_> = files.iter().map(|file| file.as_raw_fd()).collect();
        simple_api_full_command_with_fds_and_response(
            &mut stream,
            method,
            endpoint,
            body.as_deref(),
            &fds,
        )
        .map_err(|error| anyhow!(error))
    });
    match tokio::time::timeout_at(end, &mut job).await {
        Ok(result) => result.context("Cloud Hypervisor API request task failed")?,
        Err(error) => {
            // Closing the connection also interrupts a backend that keeps
            // extending an individual read timeout with partial responses.
            let disconnected = cancellation.shutdown(Shutdown::Both);
            let _cancelled_response = job
                .await
                .context("join cancelled Cloud Hypervisor API request")?;
            disconnected.context("cancel Cloud Hypervisor API connection")?;
            Err(error).context("Cloud Hypervisor API response deadline expired")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        os::unix::net::UnixListener,
        time::Duration,
    };

    fn read_headers(stream: &mut std::os::unix::net::UnixStream) -> Vec<u8> {
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 4096);
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            header.push(byte[0]);
        }
        header
    }

    #[tokio::test]
    async fn snapshot_api_uses_an_independent_connection() {
        let directory = std::env::temp_dir().join(format!("kata-ch-api-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let socket = directory.join("api.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            for endpoint in ["vm.pause", "vm.resume"] {
                let (mut stream, _) = listener.accept().unwrap();
                assert!(String::from_utf8_lossy(&read_headers(&mut stream)).contains(endpoint));
                stream
                    .write_all(b"HTTP/1.1 204\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
            }
        });
        for endpoint in ["vm.pause", "vm.resume"] {
            request(
                &socket,
                "PUT",
                endpoint,
                None,
                vec![],
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
        }
        server.join().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn snapshot_api_deadline_closes_the_connection() {
        let directory =
            std::env::temp_dir().join(format!("kata-ch-api-timeout-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let socket = directory.join("api.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut bytes = [0; 4096];
            assert!(!read_headers(&mut stream).is_empty());
            // No HTTP response: the request deadline must disconnect and join
            // its blocking client instead of leaving another reader behind.
            assert_eq!(stream.read(&mut bytes).unwrap(), 0);
        });
        assert!(request(
            &socket,
            "PUT",
            "vm.pause",
            None,
            vec![],
            Instant::now() + Duration::from_millis(100)
        )
        .await
        .is_err());
        server.join().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }
}
