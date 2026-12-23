//! Run one command in a disposable, locked-down Docker container.
//!
//! Per run: create a container from the project image, bind-mount the worktree at the
//! same path (read-only unless the project allows writes), no network, all
//! capabilities dropped, `no-new-privileges`, pids/memory/cpu limits, a timeout, env =
//! requested secrets only. Output is streamed back; the container is always removed.
//!
//! Docker API calls used: containers create/start/wait/logs/json(inspect)/delete, and
//! images/create (pull) only when the image is missing.

use bollard::Docker;
use bollard::container::LogOutput;
use bollard::errors::Error as DockerError;
use bollard::models::{ContainerCreateBody, HostConfig};
use bollard::query_parameters::{
    CreateImageOptionsBuilder, ListContainersOptionsBuilder, LogsOptionsBuilder,
    RemoveContainerOptionsBuilder,
};
use futures_util::StreamExt;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::mpsc;

pub struct RunSpec {
    pub image: String,
    pub argv: Vec<String>,
    /// `NAME=value` pairs. Note: Docker receives these as plain strings, so values
    /// also live briefly in the Docker daemon's container config.
    pub env: Vec<String>,
    /// Worktree root, bind-mounted at the same path.
    pub mount: PathBuf,
    pub writable: bool,
    pub workdir: PathBuf,
    /// `uid:gid` to run as (the worktree owner), or None for the image default.
    pub user: Option<String>,
    pub timeout: Duration,
    pub memory_bytes: i64,
    pub nano_cpus: i64,
    pub pids: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Output {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    Code(i64),
    TimedOut,
    /// The receiver went away (client disconnected); the container was killed.
    Cancelled,
}

#[derive(Debug)]
pub struct SandboxError(pub String);

impl std::fmt::Display for SandboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SandboxError {}

fn err(ctx: &str) -> impl Fn(DockerError) -> SandboxError + '_ {
    move |e| SandboxError(format!("docker {ctx}: {e}"))
}

/// Label put on every sandbox container (`vault-broker=1`).
pub const LABEL: &str = "vault-broker=1";

#[derive(Clone)]
pub struct Sandbox {
    docker: Docker,
}

impl Sandbox {
    /// Connect to `host` (`unix:///var/run/docker.sock`, `tcp://docker-proxy:2375`), or
    /// if None to `DOCKER_HOST` / the default local socket. `max_run` must cover the
    /// longest allowed run.
    pub fn connect(host: Option<&str>, max_run: Duration) -> Result<Self, SandboxError> {
        let docker = match host {
            Some(h) => Docker::connect_with_host(h),
            None => Docker::connect_with_defaults(),
        }
        .map_err(err("connect"))?;
        Ok(Sandbox { docker: docker.with_timeout(max_run + Duration::from_secs(120)) })
    }

    pub async fn ping(&self) -> Result<(), SandboxError> {
        self.docker.ping().await.map(|_| ()).map_err(err("ping"))
    }

    /// Remove sandbox containers left behind by a previous broker process (e.g. after a
    /// crash). Assumes one broker per Docker daemon. Returns how many were removed.
    pub async fn remove_stale(&self) -> Result<usize, SandboxError> {
        let filters = HashMap::from([("label", vec![LABEL])]);
        let opts = ListContainersOptionsBuilder::default().all(true).filters(&filters).build();
        let list = self.docker.list_containers(Some(opts)).await.map_err(err("list"))?;
        for c in &list {
            if let Some(id) = &c.id {
                let rm = RemoveContainerOptionsBuilder::default().force(true).v(true).build();
                self.docker.remove_container(id, Some(rm)).await.map_err(err("remove"))?;
            }
        }
        Ok(list.len())
    }

    /// Run `spec`, streaming output into `tx`. Always removes the container.
    pub async fn run(&self, spec: RunSpec, tx: mpsc::Sender<Output>) -> Result<Exit, SandboxError> {
        let id = self.create(&spec).await?;
        let result = self.start_and_wait(&id, &spec, tx).await;
        let rm = RemoveContainerOptionsBuilder::default().force(true).v(true).build();
        let removed = self.docker.remove_container(&id, Some(rm)).await;
        let exit = result?;
        removed.map_err(err("remove"))?;
        Ok(exit)
    }

    async fn create(&self, spec: &RunSpec) -> Result<String, SandboxError> {
        let Some((entry, args)) = spec.argv.split_first() else {
            return Err(SandboxError("empty argv".into()));
        };
        let mount = spec.mount.to_str().ok_or(SandboxError("non-UTF-8 path".into()))?;
        let mode = if spec.writable { "rw" } else { "ro" };
        let body = ContainerCreateBody {
            image: Some(spec.image.clone()),
            entrypoint: Some(vec![entry.clone()]),
            cmd: Some(args.to_vec()),
            env: Some(spec.env.clone()),
            working_dir: spec.workdir.to_str().map(String::from),
            user: spec.user.clone(),
            network_disabled: Some(true),
            labels: Some(HashMap::from([("vault-broker".to_string(), "1".to_string())])),
            host_config: Some(HostConfig {
                binds: Some(vec![format!("{mount}:{mount}:{mode}")]),
                network_mode: Some("none".into()),
                cap_drop: Some(vec!["ALL".into()]),
                security_opt: Some(vec!["no-new-privileges:true".into()]),
                privileged: Some(false),
                init: Some(true),
                pids_limit: Some(spec.pids),
                memory: Some(spec.memory_bytes),
                memory_swap: Some(spec.memory_bytes),
                nano_cpus: Some(spec.nano_cpus),
                ..Default::default()
            }),
            ..Default::default()
        };
        let create = || self.docker.create_container(None, body.clone());
        match create().await {
            Ok(r) => Ok(r.id),
            Err(DockerError::DockerResponseServerError { status_code: 404, .. }) => {
                let opts = CreateImageOptionsBuilder::default().from_image(&spec.image).build();
                let mut pull = self.docker.create_image(Some(opts), None, None);
                while let Some(r) = pull.next().await {
                    r.map_err(err("pull"))?;
                }
                Ok(create().await.map_err(err("create"))?.id)
            }
            Err(e) => Err(err("create")(e)),
        }
    }

    async fn start_and_wait(
        &self,
        id: &str,
        spec: &RunSpec,
        tx: mpsc::Sender<Output>,
    ) -> Result<Exit, SandboxError> {
        self.docker.start_container(id, None).await.map_err(err("start"))?;

        let opts = LogsOptionsBuilder::default().follow(true).stdout(true).stderr(true).build();
        let mut logs = self.docker.logs(id, Some(opts));
        let log_tx = tx.clone();
        let pump = tokio::spawn(async move {
            while let Some(Ok(chunk)) = logs.next().await {
                let out = match chunk {
                    LogOutput::StdOut { message } | LogOutput::Console { message } => {
                        Output::Stdout(message.to_vec())
                    }
                    LogOutput::StdErr { message } => Output::Stderr(message.to_vec()),
                    LogOutput::StdIn { .. } => continue,
                };
                if log_tx.send(out).await.is_err() {
                    break;
                }
            }
        });

        let mut wait = self.docker.wait_container(id, None);
        let exit = tokio::select! {
            r = wait.next() => match r {
                Some(Ok(w)) => Exit::Code(w.status_code),
                Some(Err(DockerError::DockerContainerWaitError { code, .. })) => Exit::Code(code),
                Some(Err(e)) => return Err(err("wait")(e)),
                None => return Err(SandboxError("docker wait: no response".into())),
            },
            _ = tokio::time::sleep(spec.timeout) => Exit::TimedOut,
            _ = tx.closed() => Exit::Cancelled,
        };
        if matches!(exit, Exit::Code(_)) {
            // Let the log stream drain after a normal exit.
            let _ = tokio::time::timeout(Duration::from_secs(10), pump).await;
        } else {
            pump.abort();
        }
        Ok(exit)
    }
}
