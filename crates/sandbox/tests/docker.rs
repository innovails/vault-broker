//! Real Docker tests. Run with `VAULT_BROKER_DOCKER_TESTS=1 cargo test -p sandbox`
//! (CI does). Skipped otherwise.

use sandbox::{Exit, Output, RunSpec, Sandbox};
use std::path::Path;
use std::time::Duration;
use tokio::sync::mpsc;

fn enabled() -> bool {
    let on = std::env::var_os("VAULT_BROKER_DOCKER_TESTS").is_some();
    if !on {
        eprintln!("skipped: set VAULT_BROKER_DOCKER_TESTS=1 to run Docker tests");
    }
    on
}

fn spec(dir: &Path, script: &str) -> RunSpec {
    RunSpec {
        image: "debian:stable-slim".into(),
        argv: vec!["sh".into(), "-c".into(), script.into()],
        env: vec!["MY_SECRET=value-from-broker".into()],
        mount: dir.to_path_buf(),
        writable: false,
        workdir: dir.to_path_buf(),
        user: Some("1234:1234".into()),
        timeout: Duration::from_secs(60),
        memory_bytes: 256 * 1024 * 1024,
        nano_cpus: 500_000_000,
        pids: 64,
    }
}

async fn run(s: &Sandbox, spec: RunSpec) -> (Exit, String, String) {
    let (tx, mut rx) = mpsc::channel(64);
    let collect = tokio::spawn(async move {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        while let Some(o) = rx.recv().await {
            match o {
                Output::Stdout(d) => out.extend(d),
                Output::Stderr(d) => err.extend(d),
            }
        }
        (String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned())
    });
    let exit = s.run(spec, tx).await.unwrap();
    let (out, err) = collect.await.unwrap();
    (exit, out, err)
}

#[tokio::test]
async fn hardened_sandbox() {
    if !enabled() {
        return;
    }
    let s = Sandbox::connect(None, Duration::from_secs(120)).unwrap();
    s.ping().await.unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let chmod = |m| std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(m));
    chmod(0o755).unwrap();
    std::fs::write(dir.join("hello.txt"), "from the worktree\n").unwrap();

    let script = r#"
echo "env=$MY_SECRET"
echo "pwd=$(pwd)"
cat hello.txt
echo "uid=$(id -u):$(id -g)"
echo "net=$(ls /sys/class/net | tr '\n' ' ')"
grep -E '^(CapEff|CapBnd|NoNewPrivs)' /proc/self/status
touch newfile 2>/dev/null && echo "write=yes" || echo "write=no"
echo to-stderr >&2
exit 7
"#;
    let (exit, out, err) = run(&s, spec(&dir, script)).await;
    println!("{out}{err}");
    assert_eq!(exit, Exit::Code(7));
    assert!(out.contains("env=value-from-broker"), "{out}");
    assert!(out.contains(&format!("pwd={}", dir.display())), "{out}");
    assert!(out.contains("from the worktree"), "{out}");
    assert!(out.contains("uid=1234:1234"), "{out}");
    assert!(out.contains("net=lo \n") || out.contains("net=lo\n"), "only loopback: {out}");
    assert!(out.contains("CapEff:\t0000000000000000"), "{out}");
    assert!(out.contains("CapBnd:\t0000000000000000"), "{out}");
    assert!(out.contains("NoNewPrivs:\t1"), "{out}");
    assert!(out.contains("write=no"), "read-only mount: {out}");
    assert_eq!(err, "to-stderr\n");

    // writable mount
    let mut w = spec(&dir, "touch newfile && echo ok");
    w.writable = true;
    w.user = None; // root without capabilities; dir is owned by the test user
    chmod(0o777).unwrap();
    let (exit, out, _) = run(&s, w).await;
    assert_eq!((exit, out.as_str()), (Exit::Code(0), "ok\n"));
    assert!(dir.join("newfile").exists());

    // timeout kills the container
    let mut t = spec(&dir, "sleep 30");
    t.timeout = Duration::from_secs(2);
    let started = std::time::Instant::now();
    let (exit, _, _) = run(&s, t).await;
    assert_eq!(exit, Exit::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(20));

    // nothing left behind
    assert_eq!(s.remove_stale().await.unwrap(), 0);
}
