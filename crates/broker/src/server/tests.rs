//! API tests without Docker: auth, policy denials, listing, and the streamed error
//! path of /v1/exec (the Docker host is unreachable on purpose). The real sandbox is
//! covered by the Docker end-to-end test in CI.

use super::*;
use std::path::Path;
use std::process::Command;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Env {
    _tmp: tempfile::TempDir,
    addr: std::net::SocketAddr,
    repo: PathBuf,
    token: String,
    state: PathBuf,
}

async fn setup() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path().canonicalize().unwrap();
    let repo = t.join("app");
    let out = Command::new("git").args(["init", "-q"]).arg(&repo).output().unwrap();
    assert!(out.status.success());
    let policy = Policy::parse(&format!(
        r#"
agents:
  pi: {{ projects: [app] }}
  bound: {{ projects: [app], cidrs: ["10.0.0.0/8"] }}
projects:
  app: {{ root: {}/.git }}
secrets:
  TOKEN: {{ source: "file://tok", projects: [app], commands: ["echo *"], description: "test token" }}
  MISSING: {{ source: "file://nope", projects: [app], commands: ["*"] }}
"#,
        repo.display()
    ))
    .unwrap();
    let state = t.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let agents = AgentStore::new(&state);
    let token = agents.add("pi").unwrap();
    agents.add("bound").unwrap();
    let mut mem = backends::MemoryBackend::default();
    mem.insert("tok", "super-secret-value-123");
    let mut reg = Registry::default();
    reg.add("file", Box::new(mem));
    let app = Arc::new(App {
        policy,
        agents,
        backends: reg,
        sandbox: Sandbox::connect(Some("tcp://127.0.0.1:1"), Duration::from_secs(5)).unwrap(),
        audit: AuditLog::open(&state.join("audit.jsonl")).unwrap(),
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(l, router(app).into_make_service_with_connect_info::<Peer>()).await.unwrap();
    });
    Env { _tmp: tmp, addr, repo, token, state }
}

/// Raw HTTP/1.0, like vault-exec. Returns (status, body).
async fn http(e: &Env, method: &str, path: &str, token: &str, body: &str) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(e.addr).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.0\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = String::new();
    s.read_to_string(&mut buf).await.unwrap();
    let (head, body) = buf.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!(!head.to_ascii_lowercase().contains("transfer-encoding: chunked"), "{head}");
    (status, body.to_string())
}

fn exec_body(cwd: &std::path::Path, argv: &[&str], env: &[(&str, &str)]) -> String {
    let env: serde_json::Map<String, serde_json::Value> =
        env.iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
    json!({ "cwd": cwd, "argv": argv, "env": env }).to_string()
}

#[tokio::test]
async fn api() {
    let e = setup().await;
    let tok = e.token.as_str();

    assert_eq!(http(&e, "GET", "/healthz", "", "").await, (200, "ok\n".into()));

    // auth
    let list = format!("/v1/secrets?cwd={}", e.repo.display());
    assert_eq!(http(&e, "GET", &list, "", "").await.0, 401);
    assert_eq!(http(&e, "GET", &list, "vb_wrong", "").await.0, 401);

    // listing
    let (st, body) = http(&e, "GET", &list, tok, "").await;
    assert_eq!(st, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["project"], "app");
    assert_eq!(v["secrets"][0]["name"], "MISSING");
    assert_eq!(v["secrets"][1]["name"], "TOKEN");
    assert_eq!(v["secrets"][1]["description"], "test token");
    assert!(!body.contains("super-secret"));

    // denials, with reasons
    let deny = |b: &str| serde_json::from_str::<serde_json::Value>(b).unwrap()["error"].to_string();
    let (st, b) =
        http(&e, "POST", "/v1/exec", tok, &exec_body(&e.repo, &["cat", "x"], &[("T", "TOKEN")]))
            .await;
    assert_eq!(st, 403);
    assert!(deny(&b).contains("not allowed with secret 'TOKEN'"), "{b}");
    let (st, b) =
        http(&e, "POST", "/v1/exec", tok, &exec_body(Path::new("/"), &["echo"], &[])).await;
    assert_eq!(st, 403);
    assert!(deny(&b).contains("not inside a git worktree"), "{b}");
    let (st, _) =
        http(&e, "POST", "/v1/exec", tok, &exec_body(&e.repo, &["echo"], &[("1BAD", "TOKEN")]))
            .await;
    assert_eq!(st, 400);
    let (st, b) =
        http(&e, "POST", "/v1/exec", tok, &exec_body(&e.repo, &["echo"], &[("M", "MISSING")]))
            .await;
    assert_eq!(st, 502);
    assert!(deny(&b).contains("could not be resolved"), "{b}");

    // CIDR-bound agent over 127.0.0.1 is refused
    let bound = AgentStore::new(&e.state);
    bound.remove("bound").unwrap();
    let bound_tok = bound.add("bound").unwrap();
    assert_eq!(http(&e, "GET", &list, &bound_tok, "").await.0, 403);

    // allowed: streamed NDJSON; Docker is unreachable so the final line is an error
    let (st, b) =
        http(&e, "POST", "/v1/exec", tok, &exec_body(&e.repo, &["echo", "hi"], &[("T", "TOKEN")]))
            .await;
    assert_eq!(st, 200, "{b}");
    let last: serde_json::Value = serde_json::from_str(b.lines().last().unwrap()).unwrap();
    assert!(last["error"].as_str().unwrap().contains("docker"), "{b}");

    // audit: one line per request, never the value
    let audit = std::fs::read_to_string(e.state.join("audit.jsonl")).unwrap();
    assert!(!audit.contains("super-secret"));
    let recs = audit::query(&e.state.join("audit.jsonl"), Some("pi"), None).unwrap();
    let decisions: Vec<&str> = recs.iter().map(|r| r.decision.as_str()).collect();
    assert_eq!(decisions, ["allow", "deny", "deny", "deny", "error", "error"]);
    assert_eq!(recs[1].secrets, ["TOKEN"]);
    assert_eq!(recs[1].project.as_deref(), Some("app"));
    assert_eq!(recs[5].command, ["echo", "hi"]);
}
