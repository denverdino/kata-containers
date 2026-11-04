// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//

use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};

use anyhow::{Context, Result};
use tokio::{
    fs::File,
    io::{AsyncRead, AsyncWrite},
    net::unix::pipe,
};
use url::Url;

use super::binary_io::{self, BinaryLogger};

fn open_fifo_write(path: &str) -> Result<Box<dyn AsyncWrite + Send + Unpin>> {
    let std_file = std::fs::OpenOptions::new()
        .write(true)
        // It's not for non-block openning FIFO but for non-block stream which
        // will be add into tokio runtime.
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open fifo for write: {path}"))?;

    let meta = std_file.metadata()?;
    if meta.file_type().is_fifo() {
        // Reactor-backed FIFO IO closes synchronously on cancellation. A
        // blocking tokio::fs job can otherwise keep the retiring shim alive.
        Ok(Box::new(pipe::Sender::from_file(std_file)?))
    } else {
        Ok(Box::new(File::from_std(std_file)))
    }
}

pub struct ShimIo {
    pub stdin: Option<Box<dyn AsyncRead + Send + Unpin>>,
    pub stdout: Option<Box<dyn AsyncWrite + Send + Unpin>>,
    pub stderr: Option<Box<dyn AsyncWrite + Send + Unpin>>,
    pub(crate) binary_logger: Option<BinaryLogger>,
}

impl ShimIo {
    pub async fn new(
        stdin: &Option<String>,
        stdout: &Option<String>,
        stderr: &Option<String>,
        container_id: &str,
        namespace: &str,
    ) -> Result<Self> {
        info!(
            sl!(),
            "new shim io stdin {:?} stdout {:?} stderr {:?}", stdin, stdout, stderr
        );

        let stdin_fd: Option<Box<dyn AsyncRead + Send + Unpin>> = if let Some(stdin) = stdin {
            info!(sl!(), "open stdin {:?}", &stdin);

            // Since we had opened the stdin as write mode in the Process::new function,
            // thus it wouldn't be blocked to open it as read mode.
            match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&stdin)
            {
                Ok(file) => Some(Box::new(pipe::Receiver::from_file(file)?)),
                Err(err) => {
                    error!(sl!(), "failed to open {} error {:?}", &stdin, err);
                    None
                }
            }
        } else {
            None
        };

        let get_url = |url: &Option<String>| -> Option<Url> {
            info!(sl!(), "get url for {:?}", url);

            match url {
                None => None,
                Some(out) => match Url::parse(out.as_str()) {
                    Err(url::ParseError::RelativeUrlWithoutBase) => {
                        Url::parse(&format!("fifo://{}", out)).ok()
                    }
                    Err(err) => {
                        warn!(sl!(), "unable to parse stdout uri: {}", err);
                        None
                    }
                    Ok(u) => Some(u),
                },
            }
        };

        let stdout_url = get_url(stdout);
        if let Some(uri) = stdout_url.as_ref().filter(|uri| uri.scheme() == "binary") {
            let binary = binary_io::open(uri, container_id, namespace)
                .await
                .context("open binary logger")?;
            return Ok(Self {
                stdin: stdin_fd,
                stdout: Some(binary.stdout),
                stderr: Some(binary.stderr),
                binary_logger: Some(binary.logger),
            });
        }
        let get_fd = |url: &Option<Url>| -> Option<Box<dyn AsyncWrite + Send + Unpin>> {
            info!(sl!(), "get fd for {:?}", &url);
            if let Some(url) = url {
                if url.scheme() == "fifo" {
                    let path = url.path();
                    match open_fifo_write(path) {
                        Ok(f) => return Some(f),
                        Err(err) => error!(sl!(), "failed to open fifo {} error {:?}", path, err),
                    }
                } else {
                    warn!(sl!(), "unsupported io scheme {}", url.scheme());
                }
            }
            None
        };

        let stdout_url = get_url(stdout);
        let stderr_url = get_url(stderr);

        Ok(Self {
            stdin: stdin_fd,
            stdout: get_fd(&stdout_url),
            stderr: get_fd(&stderr_url),
            binary_logger: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn references(metadata: &std::fs::Metadata) -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| std::fs::metadata(entry.ok()?.path()).ok())
            .filter(|other| metadata.dev() == other.dev() && metadata.ino() == other.ino())
            .count()
    }

    #[tokio::test]
    async fn checkpoint_fifo_cancellation_closes_pending_descriptors() {
        for output in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("io");
            nix::unistd::mkfifo(
                &path,
                nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
            )
            .unwrap();
            let keeper = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&path)
                .unwrap();
            let metadata = keeper.metadata().unwrap();
            let baseline = references(&metadata);
            if output {
                let buffer = [1u8; 4096];
                loop {
                    let n = unsafe {
                        libc::write(keeper.as_raw_fd(), buffer.as_ptr().cast(), buffer.len())
                    };
                    if n < 0 {
                        assert_eq!(
                            std::io::Error::last_os_error().kind(),
                            std::io::ErrorKind::WouldBlock
                        );
                        break;
                    }
                }
                let mut writer = open_fifo_write(path.to_str().unwrap()).unwrap();
                {
                    let pending = writer.write_all(b"blocked");
                    tokio::pin!(pending);
                    std::future::poll_fn(|cx| {
                        assert!(std::future::Future::poll(pending.as_mut(), cx).is_pending());
                        std::task::Poll::Ready(())
                    })
                    .await;
                }
                drop(writer);
            } else {
                let path = Some(path.display().to_string());
                let mut io = ShimIo::new(&path, &None, &None, "task", "namespace")
                    .await
                    .unwrap();
                let mut buffer = [0u8; 1];
                {
                    let pending = io.stdin.as_mut().unwrap().read(&mut buffer);
                    tokio::pin!(pending);
                    std::future::poll_fn(|cx| {
                        assert!(std::future::Future::poll(pending.as_mut(), cx).is_pending());
                        std::task::Poll::Ready(())
                    })
                    .await;
                }
                drop(io);
            }
            assert_eq!(
                references(&metadata),
                baseline,
                "retired FIFO retained a descriptor"
            );
        }
    }
}
