use super::*;
use std::process::Command;

const POLICY: &str = r#"
agents:
  pi: { projects: [app] }
  devin: { projects: [app, other], cidrs: ["10.0.0.0/8", "fd00::/8"] }
projects:
  app: { root: /srv/repos/app.git, image: "node:22-slim" }
  other: { root: /srv/repos/other.git }
secrets:
  NPM_TOKEN:
    source: bw://npm#token
    projects: [app]
    commands: ["npm publish*", "npm whoami"]
    description: npm publish token
  DEVIN_ONLY:
    source: file://x
    projects: [app]
    agents: [devin]
    commands: ["*"]
  OTHER_KEY:
    source: file://y
    projects: [other]
    commands: ["make deploy"]
"#;

fn policy() -> Policy {
    Policy::parse(POLICY).unwrap()
}

fn argv(s: &str) -> Vec<String> {
    s.split(' ').map(String::from).collect()
}

#[test]
fn parses_with_defaults() {
    let p = policy();
    assert_eq!(p.secrets["NPM_TOKEN"].network, Network::None);
    assert!(!p.projects["app"].writable);
    assert_eq!(p.limits.default_timeout_secs, 300);
}

#[test]
fn validation_errors() {
    let bad = [
        ("agents: {a: {projects: [nope]}}\nprojects: {}", "unknown project 'nope'"),
        ("agents: {}\nprojects: {p: {root: rel/path}}", "absolute"),
        ("agents: {}\nprojects: {}\nextra: 1", "unknown field"),
        (
            "agents: {}\nprojects: {p: {root: /r}}\nsecrets: {S: {source: bw://x, projects: [p], commands: []}}",
            "commands",
        ),
        (
            "agents: {}\nprojects: {p: {root: /r}}\nsecrets: {S: {source: x, projects: [p], commands: [a]}}",
            "scheme",
        ),
        (
            "agents: {}\nprojects: {p: {root: /r}}\nsecrets: {S: {source: bw://x, projects: [p], commands: [a], network: host}}",
            "network",
        ),
        (
            "agents: {}\nprojects: {p: {root: /r}}\nsecrets: {S: {source: bw://x, projects: [p], agents: [ghost], commands: [a]}}",
            "unknown agent 'ghost'",
        ),
        ("agents: {a: {projects: [], cidrs: [10.0.0.0/33]}}\nprojects: {}", "invalid CIDR"),
        ("agents: {}\nprojects: {}\nlimits: {default_timeout_secs: 0}", "timeout"),
    ];
    for (yaml, want) in bad {
        let err = Policy::parse(yaml).unwrap_err();
        assert!(err.contains(want), "{yaml:?}: {err}");
    }
}

#[test]
fn decisions() {
    let p = policy();
    assert_eq!(p.decide("pi", "app", &["NPM_TOKEN"], &argv("npm publish --access public")), Ok(()));
    assert_eq!(p.decide("pi", "app", &["NPM_TOKEN"], &argv("npm whoami")), Ok(()));
    assert_eq!(p.decide("pi", "app", &[], &argv("ls")), Ok(()));

    let deny = |r: Result<(), Deny>| r.unwrap_err().0;
    assert!(deny(p.decide("ghost", "app", &[], &argv("ls"))).contains("not listed"));
    assert!(deny(p.decide("pi", "other", &[], &argv("ls"))).contains("not allowed in project"));
    assert!(deny(p.decide("pi", "app", &["NOPE"], &argv("ls"))).contains("unknown secret"));
    assert!(
        deny(p.decide("devin", "other", &["NPM_TOKEN"], &argv("npm publish")))
            .contains("not available in project 'other'")
    );
    assert!(
        deny(p.decide("pi", "app", &["DEVIN_ONLY"], &argv("ls")))
            .contains("not available to agent 'pi'")
    );
    let msg = deny(p.decide("pi", "app", &["NPM_TOKEN"], &argv("sh -c npm publish")));
    assert!(msg.contains("not allowed with secret 'NPM_TOKEN'"), "{msg}");
    assert!(
        deny(p.decide("pi", "app", &["NPM_TOKEN"], &argv("npm whoami x"))).contains("not allowed")
    );
    assert!(deny(p.decide("pi", "app", &[], &[])).contains("empty command"));
    assert_eq!(
        p.decide("devin", "app", &["DEVIN_ONLY", "NPM_TOKEN"], &argv("npm publish")),
        Ok(())
    );
}

#[test]
fn visible_secrets() {
    let p = policy();
    let names = |a, pr| p.visible_secrets(a, pr).map(|(n, _)| n.clone()).collect::<Vec<_>>();
    assert_eq!(names("pi", "app"), ["NPM_TOKEN"]);
    assert_eq!(names("devin", "app"), ["DEVIN_ONLY", "NPM_TOKEN"]);
    assert_eq!(names("devin", "other"), ["OTHER_KEY"]);
    assert!(names("pi", "other").is_empty());
    assert!(names("ghost", "app").is_empty());
}

#[test]
fn cidr_binding() {
    let p = policy();
    let ip = |s: &str| Some(s.parse().unwrap());
    assert!(p.check_agent("pi", None).is_ok());
    assert!(p.check_agent("pi", ip("1.2.3.4")).is_ok());
    assert!(p.check_agent("devin", ip("10.1.2.3")).is_ok());
    assert!(p.check_agent("devin", ip("::ffff:10.1.2.3")).is_ok());
    assert!(p.check_agent("devin", ip("fd12::1")).is_ok());
    assert!(p.check_agent("devin", ip("11.0.0.1")).is_err());
    assert!(p.check_agent("devin", None).is_err());
    assert!(p.check_agent("ghost", None).is_err());
}

#[test]
fn globs() {
    assert!(glob_match("*", ""));
    assert!(glob_match("npm publish*", "npm publish"));
    assert!(glob_match("npm publish*", "npm publish --tag next"));
    assert!(glob_match("cargo ? x", "cargo b x"));
    assert!(glob_match("a*b*c", "a--b--b--c"));
    assert!(!glob_match("npm publish", "npm publish --x"));
    assert!(!glob_match("npm publish*", "xnpm publish"));
    assert!(!glob_match("a*b", "a--c"));
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git").args(args).current_dir(dir).output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn resolves_worktrees_to_projects() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path().canonicalize().unwrap();
    git(&t, &["init", "-q", "--bare", "app.git"]);
    git(&t, &["init", "-q", "--bare", "other.git"]);
    git(&t, &["init", "-q", "clone"]);
    // Empty commit in each bare repo so we can add worktrees.
    for repo in ["app.git", "other.git"] {
        let out = Command::new("git")
            .args([
                "-C",
                repo,
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit-tree",
                "-m",
                "i",
            ])
            .arg("4b825dc642cb6eb9a060e54bf8d69288fbee4904")
            .current_dir(&t)
            .output()
            .unwrap();
        let sha = String::from_utf8(out.stdout).unwrap();
        git(&t, &["-C", repo, "update-ref", "refs/heads/main", sha.trim()]);
    }
    git(&t, &["-C", "app.git", "worktree", "add", "-q", "../wt-app", "main"]);
    git(&t, &["-C", "other.git", "worktree", "add", "-q", "../wt-other", "main"]);
    std::fs::create_dir_all(t.join("wt-app/sub/dir")).unwrap();
    std::fs::create_dir_all(t.join("plain")).unwrap();

    let yaml = format!(
        "agents: {{}}\nprojects:\n  app: {{root: {0}/app.git}}\n  other: {{root: {0}/other.git}}\n  cl: {{root: {0}/clone/.git}}\n",
        t.display()
    );
    let p = Policy::parse(&yaml).unwrap();
    let proj = |d: &str| p.resolve_project(&t.join(d));

    assert_eq!(proj("wt-app").unwrap(), ("app".into(), t.join("wt-app")));
    assert_eq!(proj("wt-app/sub/dir").unwrap(), ("app".into(), t.join("wt-app")));
    assert_eq!(proj("wt-other").unwrap().0, "other");
    assert_eq!(proj("clone").unwrap(), ("cl".into(), t.join("clone")));
    assert!(proj("plain").is_err());
    assert!(p.resolve_project(Path::new("relative")).is_err());

    // Spoof: point wt-app's .git at the other project's worktree gitdir.
    let other_gitdir = std::fs::read_to_string(t.join("wt-other/.git")).unwrap();
    std::fs::write(t.join("wt-app/.git"), other_gitdir).unwrap();
    let err = proj("wt-app").unwrap_err().0;
    assert!(err.contains("does not link back"), "{err}");

    // A repo that is not in the policy.
    git(&t, &["init", "-q", "stranger"]);
    assert!(proj("stranger").unwrap_err().0.contains("not a project"));
}
