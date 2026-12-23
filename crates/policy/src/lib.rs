//! `policy.yaml`: schema, validation, access decisions, and mapping a working
//! directory (a git worktree) to the project it belongs to.
//!
//! See the "Policy reference" section of the README for the documented schema.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const DEFAULT_IMAGE: &str = "debian:stable-slim";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub agents: BTreeMap<String, Agent>,
    pub projects: BTreeMap<String, Project>,
    #[serde(default)]
    pub secrets: BTreeMap<String, Secret>,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    pub projects: Vec<String>,
    /// Optional source address binding ("10.0.0.0/8", "192.168.1.5", "fd00::/8").
    /// When set, requests over a unix socket (no peer IP) are denied.
    #[serde(default)]
    pub cidrs: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    /// Git common dir of the project: a bare repo (`/projects/repos/o/r.git`) or the
    /// `.git` directory of a normal clone. Worktrees are mapped to it.
    pub root: PathBuf,
    /// Sandbox image. Default: `debian:stable-slim`.
    pub image: Option<String>,
    /// Mount the worktree read-write in the sandbox. Default: read-only.
    #[serde(default)]
    pub writable: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secret {
    /// `bw://<item name or id>[#field]` or `file://<key>`.
    pub source: String,
    pub projects: Vec<String>,
    /// If set, only these agents may use the secret.
    pub agents: Option<Vec<String>>,
    /// Globs matched against the command line (argv joined by single spaces).
    /// `*` matches any run of characters (including spaces), `?` exactly one.
    pub commands: Vec<String>,
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Default, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// No network at all. The only mode in stage 1.
    #[default]
    None,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub default_timeout_secs: u64,
    pub max_timeout_secs: u64,
    pub memory_mb: i64,
    pub cpus: f64,
    pub pids: i64,
    /// Cap on redacted output returned per request (stdout + stderr).
    pub max_output_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            default_timeout_secs: 300,
            max_timeout_secs: 3600,
            memory_mb: 2048,
            cpus: 2.0,
            pids: 512,
            max_output_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Why a request was refused. The message is returned to the agent and audited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deny(pub String);

impl fmt::Display for Deny {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Deny {}

macro_rules! deny {
    ($($t:tt)*) => { Err(Deny(format!($($t)*))) };
}

impl Policy {
    pub fn load(path: &Path) -> Result<Policy, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Policy::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Policy, String> {
        let p: Policy = serde_norway::from_str(text).map_err(|e| e.to_string())?;
        p.validate()?;
        Ok(p)
    }

    fn validate(&self) -> Result<(), String> {
        let project = |ctx: &str, name: &str| {
            if self.projects.contains_key(name) {
                Ok(())
            } else {
                Err(format!("{ctx}: unknown project '{name}'"))
            }
        };
        for (name, a) in &self.agents {
            for p in &a.projects {
                project(&format!("agents.{name}.projects"), p)?;
            }
            for c in &a.cidrs {
                Cidr::parse(c).ok_or(format!("agents.{name}.cidrs: invalid CIDR '{c}'"))?;
            }
        }
        for (name, p) in &self.projects {
            if !p.root.is_absolute() {
                return Err(format!("projects.{name}.root must be an absolute path"));
            }
            if p.image.as_deref() == Some("") {
                return Err(format!("projects.{name}.image must not be empty"));
            }
        }
        for (name, s) in &self.secrets {
            let ctx = format!("secrets.{name}");
            if !valid_name(name) {
                return Err(format!("{ctx}: name must match [A-Za-z_][A-Za-z0-9_.-]*"));
            }
            if !s.source.contains("://") {
                return Err(format!("{ctx}.source: expected <scheme>://..., got '{}'", s.source));
            }
            if s.projects.is_empty() {
                return Err(format!("{ctx}.projects must not be empty"));
            }
            for p in &s.projects {
                project(&format!("{ctx}.projects"), p)?;
            }
            for a in s.agents.iter().flatten() {
                if !self.agents.contains_key(a) {
                    return Err(format!("{ctx}.agents: unknown agent '{a}'"));
                }
            }
            if s.commands.is_empty() || s.commands.iter().any(|c| c.trim().is_empty()) {
                return Err(format!("{ctx}.commands must list at least one non-empty glob"));
            }
        }
        let l = &self.limits;
        if l.default_timeout_secs == 0 || l.default_timeout_secs > l.max_timeout_secs {
            return Err("limits: need 0 < default_timeout_secs <= max_timeout_secs".into());
        }
        if l.memory_mb <= 0 || l.cpus <= 0.0 || l.pids <= 0 || l.max_output_bytes == 0 {
            return Err("limits: memory_mb, cpus, pids and max_output_bytes must be > 0".into());
        }
        Ok(())
    }

    /// Is `agent` known and allowed to connect from `peer` (None = unix socket)?
    pub fn check_agent(&self, agent: &str, peer: Option<IpAddr>) -> Result<&Agent, Deny> {
        let Some(a) = self.agents.get(agent) else {
            return deny!("agent '{agent}' is not listed in the policy");
        };
        if a.cidrs.is_empty() {
            return Ok(a);
        }
        match peer {
            Some(ip) if a.cidrs.iter().filter_map(|c| Cidr::parse(c)).any(|c| c.contains(ip)) => {
                Ok(a)
            }
            Some(ip) => deny!("agent '{agent}' is not allowed to connect from {ip}"),
            None => deny!("agent '{agent}' is bound to a network address; unix socket not allowed"),
        }
    }

    /// Full decision for an exec request. `secrets` are policy secret names.
    pub fn decide(
        &self,
        agent: &str,
        project: &str,
        secrets: &[&str],
        argv: &[String],
    ) -> Result<(), Deny> {
        let Some(a) = self.agents.get(agent) else {
            return deny!("agent '{agent}' is not listed in the policy");
        };
        if !a.projects.iter().any(|p| p == project) {
            return deny!("agent '{agent}' is not allowed in project '{project}'");
        }
        if argv.is_empty() || argv[0].is_empty() {
            return deny!("empty command");
        }
        let cmdline = argv.join(" ");
        for name in secrets {
            let Some(s) = self.secrets.get(*name) else {
                return deny!("unknown secret '{name}'");
            };
            if !s.projects.iter().any(|p| p == project) {
                return deny!("secret '{name}' is not available in project '{project}'");
            }
            if let Some(agents) = &s.agents {
                if !agents.iter().any(|x| x == agent) {
                    return deny!("secret '{name}' is not available to agent '{agent}'");
                }
            }
            if !s.commands.iter().any(|g| glob_match(g, &cmdline)) {
                return deny!(
                    "command '{cmdline}' is not allowed with secret '{name}' (allowed: {})",
                    s.commands.join(", ")
                );
            }
        }
        Ok(())
    }

    /// Secrets `agent` may use in `project` (name, secret).
    pub fn visible_secrets<'a>(
        &'a self,
        agent: &'a str,
        project: &'a str,
    ) -> impl Iterator<Item = (&'a String, &'a Secret)> + 'a {
        let agent_ok =
            self.agents.get(agent).is_some_and(|a| a.projects.iter().any(|p| p == project));
        self.secrets.iter().filter(move |(_, s)| {
            agent_ok
                && s.projects.iter().any(|p| p == project)
                && s.agents.as_ref().is_none_or(|a| a.iter().any(|x| x == agent))
        })
    }

    /// Map a working directory to (project name, worktree root).
    ///
    /// The worktree's git common dir is resolved the way `git rev-parse
    /// --git-common-dir` does (`.git` file -> gitdir -> commondir) and compared to the
    /// project roots. The gitdir's back-link (`<gitdir>/gitdir`) must point at this
    /// worktree, so editing the `.git` file alone cannot claim another project.
    pub fn resolve_project(&self, cwd: &Path) -> Result<(String, PathBuf), Deny> {
        let (worktree, common) = git_common_dir(cwd)?;
        for (name, p) in &self.projects {
            let root = std::fs::canonicalize(&p.root).unwrap_or_else(|_| p.root.clone());
            if root == common {
                return Ok((name.clone(), worktree));
            }
        }
        deny!(
            "working directory {} belongs to git repo {}, which is not a project in the policy",
            cwd.display(),
            common.display()
        )
    }
}

fn valid_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || "_.-".contains(x))
}

/// Returns (worktree root, canonical git common dir) for `cwd`.
pub fn git_common_dir(cwd: &Path) -> Result<(PathBuf, PathBuf), Deny> {
    if !cwd.is_absolute() {
        return deny!("cwd must be an absolute path");
    }
    let cwd =
        std::fs::canonicalize(cwd).map_err(|e| Deny(format!("cwd {}: {e}", cwd.display())))?;
    let canon =
        |p: &Path| std::fs::canonicalize(p).map_err(|e| Deny(format!("{}: {e}", p.display())));
    let mut dir = cwd.as_path();
    loop {
        let dotgit = dir.join(".git");
        if dotgit.is_dir() {
            let common = match std::fs::read_to_string(dotgit.join("commondir")) {
                Ok(c) => canon(&dotgit.join(c.trim()))?,
                Err(_) => canon(&dotgit)?,
            };
            return Ok((dir.to_path_buf(), common));
        }
        if dotgit.is_file() {
            let text = std::fs::read_to_string(&dotgit).map_err(|e| Deny(e.to_string()))?;
            let Some(gitdir) = text.trim().strip_prefix("gitdir:") else {
                return deny!("{}: not a gitdir link", dotgit.display());
            };
            let gitdir = canon(&dir.join(gitdir.trim()))?;
            let back = std::fs::read_to_string(gitdir.join("gitdir")).unwrap_or_default();
            let back = back.trim();
            if back.is_empty() || canon(&gitdir.join(back)).ok() != Some(canon(&dotgit)?) {
                return deny!(
                    "{} does not link back to {}; refusing to trust it",
                    gitdir.display(),
                    dotgit.display()
                );
            }
            let common = match std::fs::read_to_string(gitdir.join("commondir")) {
                Ok(c) => canon(&gitdir.join(c.trim()))?,
                Err(_) => gitdir,
            };
            return Ok((dir.to_path_buf(), common));
        }
        match dir.parent() {
            Some(p) => dir = p,
            None => return deny!("{} is not inside a git worktree", cwd.display()),
        }
    }
}

/// Glob with `*` (any run, including empty) and `?` (one char). No other syntax.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

struct Cidr {
    net: IpAddr,
    len: u32,
}

impl Cidr {
    fn parse(s: &str) -> Option<Cidr> {
        let (ip, len) = match s.split_once('/') {
            Some((ip, len)) => (ip.parse::<IpAddr>().ok()?, len.parse::<u32>().ok()?),
            None => {
                let ip = s.parse::<IpAddr>().ok()?;
                (ip, if ip.is_ipv4() { 32 } else { 128 })
            }
        };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        (len <= max).then_some(Cidr { net: ip, len })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let mask = |bits: u32, len: u32| if len == 0 { 0 } else { u128::MAX << (bits - len) };
        match (self.net, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let m = mask(32, self.len) as u32;
                u32::from(n) & m == u32::from(i) & m
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let m = mask(128, self.len);
                u128::from(n) & m == u128::from(i) & m
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests;
