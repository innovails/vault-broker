//! `vault-broker`: lets AI agents use secrets without seeing them.

mod agents;
mod server;

use agents::AgentStore;
use backends::{BwBackend, BwConfig, MemoryBackend, Registry};
use clap::{Parser, Subcommand};
use policy::Policy;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(version, about = "Let AI agents use secrets without seeing them")]
struct Cli {
    /// State directory (agent token hashes, audit log, bw CLI data).
    #[arg(
        long,
        env = "VAULT_BROKER_STATE_DIR",
        default_value = "/var/lib/vault-broker",
        global = true
    )]
    state_dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the broker.
    Serve(ServeArgs),
    /// Validate a policy file and exit.
    Check {
        #[arg(long, env = "VAULT_BROKER_POLICY", default_value = "/etc/vault-broker/policy.yaml")]
        policy: PathBuf,
    },
    /// Manage agent identities.
    #[command(subcommand)]
    Agent(AgentCmd),
    /// Query the audit log.
    Audit {
        #[arg(long)]
        agent: Option<String>,
        /// Duration ago ("2h", "7d") or RFC 3339 time.
        #[arg(long)]
        since: Option<String>,
    },
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Create an agent; prints its token once.
    Add {
        name: String,
    },
    /// Delete an agent (revokes its token).
    Remove {
        name: String,
    },
    List,
}

#[derive(clap::Args)]
struct ServeArgs {
    #[arg(long, env = "VAULT_BROKER_POLICY", default_value = "/etc/vault-broker/policy.yaml")]
    policy: PathBuf,
    /// `unix:/path.sock` or `tcp:HOST:PORT`.
    #[arg(
        long,
        env = "VAULT_BROKER_LISTEN",
        default_value = "unix:/run/vault-broker/vault-broker.sock"
    )]
    listen: String,
    /// Permissions of the unix socket (octal).
    #[arg(long, env = "VAULT_BROKER_SOCKET_MODE", default_value = "660")]
    socket_mode: String,
    /// Enable the `file://` backend with this YAML map of name: value (tests/dev only).
    #[arg(long, env = "VAULT_BROKER_SECRETS_FILE")]
    secrets_file: Option<PathBuf>,
    /// Enable the `bw://` backend (Bitwarden/Vaultwarden CLI; needs BW_CLIENTID,
    /// BW_CLIENTSECRET, BW_PASSWORD, optional BW_SERVER, or their *_FILE variants).
    #[arg(long, env = "VAULT_BROKER_BW")]
    bw: bool,
    #[arg(long, env = "VAULT_BROKER_BW_BIN", default_value = "bw")]
    bw_bin: PathBuf,
    /// How long fetched secret values stay cached in memory, in seconds.
    #[arg(long, env = "VAULT_BROKER_BW_TTL", default_value_t = 300)]
    bw_ttl: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vault-broker: {e}");
            ExitCode::FAILURE
        }
    }
}

fn ensure_state_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

async fn run(cli: Cli) -> Result<(), String> {
    let store = AgentStore::new(&cli.state_dir);
    match cli.cmd {
        Cmd::Check { policy } => {
            let p = Policy::load(&policy)?;
            println!(
                "ok: {} agents, {} projects, {} secrets",
                p.agents.len(),
                p.projects.len(),
                p.secrets.len()
            );
        }
        Cmd::Agent(AgentCmd::Add { name }) => {
            ensure_state_dir(&cli.state_dir)?;
            let token = store.add(&name).map_err(|e| e.to_string())?;
            eprintln!(
                "Created agent '{name}'. Its token is shown only once; give it to the agent as VAULT_BROKER_TOKEN:"
            );
            println!("{token}");
        }
        Cmd::Agent(AgentCmd::Remove { name }) => {
            if !store.remove(&name).map_err(|e| e.to_string())? {
                return Err(format!("no agent '{name}'"));
            }
            eprintln!("Removed agent '{name}'.");
        }
        Cmd::Agent(AgentCmd::List) => {
            for (name, created) in store.list().map_err(|e| e.to_string())? {
                println!("{name}\t{created}");
            }
        }
        Cmd::Audit { agent, since } => {
            let since = since.as_deref().map(audit::parse_since).transpose()?;
            let path = cli.state_dir.join("audit.jsonl");
            let recs = audit::query(&path, agent.as_deref(), since)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            for r in recs {
                println!("{}", serde_json::to_string(&r).unwrap_or_default());
            }
        }
        Cmd::Serve(args) => serve(&cli.state_dir, store, args).await?,
    }
    Ok(())
}

async fn serve(state_dir: &Path, agents: AgentStore, a: ServeArgs) -> Result<(), String> {
    let policy = Policy::load(&a.policy)?;
    ensure_state_dir(state_dir)?;

    let mut backends = Registry::default();
    if let Some(f) = &a.secrets_file {
        backends.add("file", Box::new(MemoryBackend::from_file(f).map_err(|e| e.0)?));
    }
    if a.bw {
        let cfg = BwConfig {
            bin: a.bw_bin.clone(),
            data_dir: state_dir.join("bw"),
            ttl: Duration::from_secs(a.bw_ttl),
        };
        backends.add("bw", Box::new(BwBackend::from_env(cfg).map_err(|e| e.0)?));
    }
    for (name, s) in &policy.secrets {
        if !backends.has_scheme(&s.source) {
            return Err(format!(
                "secrets.{name}.source '{}': no backend enabled for this scheme (use --bw or --secrets-file)",
                s.source
            ));
        }
    }

    let sandbox =
        sandbox::Sandbox::connect(None, Duration::from_secs(policy.limits.max_timeout_secs))
            .map_err(|e| e.0)?;
    sandbox
        .ping()
        .await
        .map_err(|e| format!("{e} (is DOCKER_HOST / the Docker socket reachable?)"))?;
    let removed = sandbox.remove_stale().await.map_err(|e| e.0)?;
    if removed > 0 {
        tracing::warn!("removed {removed} leftover sandbox containers");
    }

    let audit = audit::AuditLog::open(&state_dir.join("audit.jsonl"))
        .map_err(|e| format!("audit log: {e}"))?;
    let app = Arc::new(server::App { policy, agents, backends, sandbox, audit });
    let router = server::router(app);
    let shutdown = async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("signal handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    };

    if let Some(path) = a.listen.strip_prefix("unix:") {
        let _ = std::fs::remove_file(path);
        if let Some(dir) = Path::new(path).parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let l = tokio::net::UnixListener::bind(path).map_err(|e| format!("{path}: {e}"))?;
        let mode = u32::from_str_radix(&a.socket_mode, 8).map_err(|_| "invalid --socket-mode")?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("{path}: {e}"))?;
        tracing::info!("listening on unix:{path}");
        axum::serve(l, router.into_make_service_with_connect_info::<server::Peer>())
            .with_graceful_shutdown(shutdown)
            .await
            .map_err(|e| e.to_string())
    } else if let Some(addr) = a.listen.strip_prefix("tcp:") {
        let l = tokio::net::TcpListener::bind(addr).await.map_err(|e| format!("{addr}: {e}"))?;
        tracing::info!("listening on tcp:{}", l.local_addr().map_err(|e| e.to_string())?);
        axum::serve(l, router.into_make_service_with_connect_info::<server::Peer>())
            .with_graceful_shutdown(shutdown)
            .await
            .map_err(|e| e.to_string())
    } else {
        Err(format!("--listen must be unix:/path or tcp:host:port, got '{}'", a.listen))
    }
}
