//! HTTP API.
//!
//! - `GET  /healthz`
//! - `GET  /v1/secrets?cwd=/abs/path` → secrets visible to the caller in the project of `cwd`
//! - `POST /v1/exec {cwd, argv, env: {VAR: SECRET_NAME}, timeout}` → NDJSON stream:
//!   `{"stdout":"<base64>"}` / `{"stderr":"<base64>"}` lines (already redacted), then one
//!   final `{"exit_code":N,"timed_out":bool,"truncated":bool,"duration_ms":N}` or
//!   `{"error":"..."}` line. Policy denials are a 403 with `{"error": "<reason>"}`.

use crate::agents::AgentStore;
use audit::{AuditLog, Record};
use axum::body::Body;
use axum::extract::connect_info::{ConnectInfo, Connected};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use backends::Registry;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use policy::Policy;
use sandbox::{Exit, Output, RunSpec, Sandbox};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

pub struct App {
    pub policy: Policy,
    pub agents: AgentStore,
    pub backends: Registry,
    pub sandbox: Sandbox,
    pub audit: AuditLog,
}

/// Peer address: Some(ip) over TCP, None over a unix socket.
#[derive(Clone, Copy, Debug)]
pub struct Peer(pub Option<IpAddr>);

impl Connected<axum::serve::IncomingStream<'_, tokio::net::TcpListener>> for Peer {
    fn connect_info(s: axum::serve::IncomingStream<'_, tokio::net::TcpListener>) -> Self {
        Peer(Some(s.remote_addr().ip()))
    }
}

impl Connected<axum::serve::IncomingStream<'_, tokio::net::UnixListener>> for Peer {
    fn connect_info(_: axum::serve::IncomingStream<'_, tokio::net::UnixListener>) -> Self {
        Peer(None)
    }
}

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/v1/secrets", get(list))
        .route("/v1/exec", post(exec))
        .with_state(app)
}

impl App {
    /// Authenticate the bearer token and check the agent's network binding.
    async fn auth(&self, headers: &HeaderMap, peer: Peer) -> Result<String, ApiError> {
        let unauthorized = || ApiError(StatusCode::UNAUTHORIZED, "missing or invalid token".into());
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(unauthorized)?;
        let agent = self
            .agents
            .verify(token.trim())
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("agent store: {e}")))?
            .ok_or_else(unauthorized)?;
        self.policy
            .check_agent(&agent, peer.0)
            .map_err(|d| ApiError(StatusCode::FORBIDDEN, d.0))?;
        Ok(agent)
    }

    fn write_audit(&self, r: &Record) {
        if let Err(e) = self.audit.write(r) {
            tracing::error!("audit write failed: {e}");
        }
    }
}

#[derive(Deserialize)]
struct ListQuery {
    cwd: PathBuf,
}

async fn list(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Result<Response, ApiError> {
    let agent = app.auth(&headers, peer).await?;
    let mut rec = Record {
        time: audit::now(),
        action: "list".into(),
        agent: agent.clone(),
        peer: peer.0.map(|p| p.to_string()),
        cwd: Some(q.cwd.display().to_string()),
        ..Default::default()
    };
    let project = match app.policy.resolve_project(&q.cwd) {
        Ok((p, _)) => p,
        Err(d) => {
            rec.decision = "deny".into();
            rec.reason = Some(d.0.clone());
            app.write_audit(&rec);
            return Err(ApiError(StatusCode::FORBIDDEN, d.0));
        }
    };
    let secrets: Vec<_> = app
        .policy
        .visible_secrets(&agent, &project)
        .map(|(name, s)| json!({ "name": name, "description": s.description, "commands": s.commands }))
        .collect();
    rec.project = Some(project.clone());
    rec.decision = "allow".into();
    app.write_audit(&rec);
    Ok(Json(json!({ "agent": agent, "project": project, "secrets": secrets })).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecReq {
    cwd: PathBuf,
    argv: Vec<String>,
    /// Environment variable name → policy secret name.
    #[serde(default)]
    env: BTreeMap<String, String>,
    /// Seconds; capped by `limits.max_timeout_secs`.
    timeout: Option<u64>,
}

fn valid_env_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

async fn exec(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(req): Json<ExecReq>,
) -> Result<Response, ApiError> {
    let started = Instant::now();
    let agent = app.auth(&headers, peer).await?;
    let mut rec = Record {
        time: audit::now(),
        action: "exec".into(),
        agent: agent.clone(),
        peer: peer.0.map(|p| p.to_string()),
        cwd: Some(req.cwd.display().to_string()),
        secrets: req.env.values().cloned().collect(),
        command: req.argv.clone(),
        ..Default::default()
    };
    let deny = |rec: &mut Record, status: StatusCode, decision: &str, msg: String| {
        rec.decision = decision.into();
        rec.reason = Some(msg.clone());
        rec.duration_ms = audit::ms(started.elapsed());
        app.write_audit(rec);
        ApiError(status, msg)
    };

    if let Some(bad) = req.env.keys().find(|k| !valid_env_name(k)) {
        return Err(deny(
            &mut rec,
            StatusCode::BAD_REQUEST,
            "deny",
            format!("invalid env name '{bad}'"),
        ));
    }
    let (project, worktree) = match app.policy.resolve_project(&req.cwd) {
        Ok(v) => v,
        Err(d) => return Err(deny(&mut rec, StatusCode::FORBIDDEN, "deny", d.0)),
    };
    rec.project = Some(project.clone());
    let names: Vec<&str> = req.env.values().map(String::as_str).collect();
    if let Err(d) = app.policy.decide(&agent, &project, &names, &req.argv) {
        return Err(deny(&mut rec, StatusCode::FORBIDDEN, "deny", d.0));
    }

    // Resolve values (blocking backends run off the async runtime).
    let mut env = Vec::new();
    let mut values = Vec::new();
    for (var, name) in &req.env {
        let source = app.policy.secrets[name].source.clone();
        let app2 = app.clone();
        let v = tokio::task::spawn_blocking(move || app2.backends.get(&source))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r.map_err(|e| e.0));
        match v {
            Ok(v) => {
                env.push(format!("{var}={}", v.as_str()));
                values.push(v);
            }
            Err(e) => {
                let msg = format!("secret '{name}' could not be resolved: {e}");
                return Err(deny(&mut rec, StatusCode::BAD_GATEWAY, "error", msg));
            }
        }
    }
    let redactor = redact::Redactor::new(values.iter().map(|v| v.as_bytes()));
    drop(values);

    let limits = &app.policy.limits;
    let proj = &app.policy.projects[&project];
    let timeout =
        req.timeout.unwrap_or(limits.default_timeout_secs).clamp(1, limits.max_timeout_secs);
    let spec = RunSpec {
        image: proj.image.clone().unwrap_or_else(|| policy::DEFAULT_IMAGE.into()),
        argv: req.argv.clone(),
        env,
        mount: worktree.clone(),
        writable: proj.writable,
        workdir: std::fs::canonicalize(&req.cwd).unwrap_or(req.cwd.clone()),
        user: owner(&worktree),
        timeout: Duration::from_secs(timeout),
        memory_bytes: limits.memory_mb * 1024 * 1024,
        nano_cpus: (limits.cpus * 1e9) as i64,
        pids: limits.pids,
    };
    rec.decision = "allow".into();
    tracing::info!(agent, project, argv = ?req.argv, "exec");

    let (client_tx, mut client_rx) = mpsc::channel::<Vec<u8>>(64);
    let max_output = limits.max_output_bytes;
    tokio::spawn(async move {
        let final_line = run(&app, spec, redactor, max_output, &client_tx, &mut rec, started).await;
        rec.duration_ms = audit::ms(started.elapsed());
        app.write_audit(&rec);
        let _ = client_tx.send(final_line).await;
    });

    let body = futures_util::stream::poll_fn(move |cx| {
        client_rx.poll_recv(cx).map(|o| o.map(Ok::<_, Infallible>))
    });
    Ok(([(header::CONTENT_TYPE, "application/x-ndjson")], Body::from_stream(body)).into_response())
}

/// Run in the sandbox, forwarding redacted, size-capped output. Returns the final line.
async fn run(
    app: &App,
    spec: RunSpec,
    redactor: redact::Redactor,
    max_output: usize,
    client: &mpsc::Sender<Vec<u8>>,
    rec: &mut Record,
    started: Instant,
) -> Vec<u8> {
    let (tx, mut rx) = mpsc::channel(64);
    let run = app.sandbox.run(spec, tx);
    tokio::pin!(run);
    let (mut out, mut err) = (redactor.stream(), redactor.stream());
    let mut emitted = 0usize;
    let mut truncated = false;

    let result = loop {
        tokio::select! {
            biased;
            Some(o) = rx.recv() => {
                let (key, data) = redact_one(o, &mut out, &mut err);
                if !send(client, key, &data, max_output, &mut emitted, &mut truncated).await {
                    rx.close(); // client gone: the sandbox sees this and kills the container
                }
            }
            _ = client.closed(), if !rx.is_closed() => rx.close(),
            r = &mut run => break r,
        }
    };
    while let Ok(o) = rx.try_recv() {
        let (key, data) = redact_one(o, &mut out, &mut err);
        send(client, key, &data, max_output, &mut emitted, &mut truncated).await;
    }
    send(client, "stdout", &out.finish(), max_output, &mut emitted, &mut truncated).await;
    send(client, "stderr", &err.finish(), max_output, &mut emitted, &mut truncated).await;

    let line = match result {
        Ok(exit) => {
            let (code, timed_out) = match exit {
                Exit::Code(c) => (c, false),
                Exit::TimedOut => (124, true),
                Exit::Cancelled => (130, false),
            };
            rec.exit_code = Some(code);
            if timed_out {
                rec.reason = Some("timed out".into());
            }
            json!({ "exit_code": code, "timed_out": timed_out, "truncated": truncated,
                    "duration_ms": audit::ms(started.elapsed()) })
        }
        Err(e) => {
            rec.decision = "error".into();
            rec.reason = Some(e.0.clone());
            tracing::error!("sandbox: {e}");
            json!({ "error": format!("sandbox: {e}") })
        }
    };
    let mut line = serde_json::to_vec(&line).unwrap_or_default();
    line.push(b'\n');
    line
}

fn redact_one(
    o: Output,
    out: &mut redact::RedactStream,
    err: &mut redact::RedactStream,
) -> (&'static str, Zeroizing<Vec<u8>>) {
    match o {
        Output::Stdout(d) => ("stdout", Zeroizing::new(out.push(&Zeroizing::new(d)))),
        Output::Stderr(d) => ("stderr", Zeroizing::new(err.push(&Zeroizing::new(d)))),
    }
}

/// Send one output line, honouring the output cap. Returns false if the client is gone.
async fn send(
    client: &mpsc::Sender<Vec<u8>>,
    key: &str,
    data: &[u8],
    max: usize,
    emitted: &mut usize,
    truncated: &mut bool,
) -> bool {
    let room = max.saturating_sub(*emitted);
    if data.len() > room {
        *truncated = true;
    }
    let data = &data[..data.len().min(room)];
    if data.is_empty() {
        return !client.is_closed();
    }
    *emitted += data.len();
    let mut line = serde_json::to_vec(&json!({ key: B64.encode(data) })).unwrap_or_default();
    line.push(b'\n');
    client.send(line).await.is_ok()
}

/// `uid:gid` of the worktree owner, so files written in the sandbox keep that owner.
fn owner(p: &std::path::Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(p).ok().map(|m| format!("{}:{}", m.uid(), m.gid()))
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        None
    }
}

#[cfg(test)]
mod tests;
