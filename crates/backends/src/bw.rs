//! Bitwarden / Vaultwarden through the official `bw` CLI, logged in with an
//! organization machine account / personal API key (`bw login --apikey`).
//!
//! Credentials come from the environment or from files (`<VAR>_FILE`, Docker-secrets
//! style): `BW_CLIENTID`, `BW_CLIENTSECRET`, `BW_PASSWORD`, optional `BW_SERVER`.
//! The CLI runs with a cleared environment and its own data dir. The session key and
//! fetched values stay in memory (zeroized on drop); values are cached for `ttl`.

use crate::{BackendError, SecretBackend, SecretValue};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub struct BwConfig {
    /// Path to the `bw` binary.
    pub bin: PathBuf,
    /// `BITWARDENCLI_APPDATA_DIR` for the CLI (keeps its state out of $HOME).
    pub data_dir: PathBuf,
    pub ttl: Duration,
}

pub struct BwBackend {
    cfg: BwConfig,
    creds: Creds,
    state: Mutex<State>,
}

struct Creds {
    client_id: Zeroizing<String>,
    client_secret: Zeroizing<String>,
    password: Zeroizing<String>,
    server: Option<String>,
}

#[derive(Default)]
struct State {
    session: Option<Zeroizing<String>>,
    last_sync: Option<Instant>,
    cache: HashMap<String, (Instant, SecretValue)>,
}

/// Read `VAR` or the file named by `VAR_FILE`.
fn cred(var: &str) -> Option<Zeroizing<String>> {
    if let Ok(v) = std::env::var(var) {
        return Some(Zeroizing::new(v));
    }
    let path = std::env::var(format!("{var}_FILE")).ok()?;
    let v = Zeroizing::new(std::fs::read_to_string(path).ok()?);
    Some(Zeroizing::new(v.trim().to_string()))
}

impl BwBackend {
    /// Build from environment. Fails if a required credential is missing.
    pub fn from_env(cfg: BwConfig) -> Result<Self, BackendError> {
        let need = |v: &str| {
            cred(v).ok_or_else(|| BackendError(format!("bw backend: {v} or {v}_FILE is not set")))
        };
        let creds = Creds {
            client_id: need("BW_CLIENTID")?,
            client_secret: need("BW_CLIENTSECRET")?,
            password: need("BW_PASSWORD")?,
            server: cred("BW_SERVER").map(|s| s.to_string()),
        };
        std::fs::create_dir_all(&cfg.data_dir)
            .map_err(|e| BackendError(format!("{}: {e}", cfg.data_dir.display())))?;
        Ok(BwBackend { cfg, creds, state: Mutex::new(State::default()) })
    }

    /// Run `bw args...`; returns stdout. Never logs stdout (it may hold values).
    fn bw(&self, args: &[&str], session: Option<&str>) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        let mut c = Command::new(&self.cfg.bin);
        c.args(args)
            .env_clear()
            .env("BITWARDENCLI_APPDATA_DIR", &self.cfg.data_dir)
            .env("HOME", &self.cfg.data_dir)
            .env("BW_NOINTERACTION", "true")
            .env("BW_CLIENTID", &*self.creds.client_id)
            .env("BW_CLIENTSECRET", &*self.creds.client_secret)
            .env("BW_PASSWORD", &*self.creds.password)
            .stdin(Stdio::null());
        for var in ["PATH", "NODE_EXTRA_CA_CERTS", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE"] {
            if let Some(v) = std::env::var_os(var) {
                c.env(var, v);
            }
        }
        if let Some(s) = session {
            c.env("BW_SESSION", s);
        }
        let out = c
            .output()
            .map_err(|e| BackendError(format!("cannot run {}: {e}", self.cfg.bin.display())))?;
        let stdout = Zeroizing::new(out.stdout);
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let err: String = err.trim().chars().take(300).collect();
            return Err(BackendError(format!("bw {}: {err}", args[0])));
        }
        Ok(stdout)
    }

    /// Log in and unlock if needed; returns the session key.
    fn session(&self, st: &mut State) -> Result<Zeroizing<String>, BackendError> {
        if let Some(s) = &st.session {
            return Ok(s.clone());
        }
        #[derive(Deserialize)]
        struct Status {
            status: String,
        }
        let status: Status = serde_json::from_slice(&self.bw(&["status"], None)?)
            .map_err(|e| BackendError(format!("bw status: {e}")))?;
        if status.status == "unauthenticated" {
            if let Some(server) = &self.creds.server {
                self.bw(&["config", "server", server], None)?;
            }
            self.bw(&["login", "--apikey"], None)?;
        }
        let out = self.bw(&["unlock", "--passwordenv", "BW_PASSWORD", "--raw"], None)?;
        let s = Zeroizing::new(String::from_utf8_lossy(&out).trim().to_string());
        if s.is_empty() {
            return Err(BackendError("bw unlock returned no session".into()));
        }
        st.session = Some(s.clone());
        Ok(s)
    }

    /// Run with a session; on failure drop the session and retry once.
    fn with_session(
        &self,
        st: &mut State,
        args: &[&str],
    ) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        let s = self.session(st)?;
        match self.bw(args, Some(&s)) {
            Ok(o) => Ok(o),
            Err(_) => {
                st.session = None;
                let s = self.session(st)?;
                self.bw(args, Some(&s))
            }
        }
    }

    fn maybe_sync(&self, st: &mut State) -> Result<(), BackendError> {
        if st.last_sync.is_none_or(|t| t.elapsed() >= self.cfg.ttl) {
            self.with_session(st, &["sync"])?;
            st.last_sync = Some(Instant::now());
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Item {
    login: Option<Login>,
    notes: Option<Zeroizing<String>>,
    #[serde(default)]
    fields: Vec<Field>,
}

#[derive(Deserialize)]
struct Login {
    username: Option<Zeroizing<String>>,
    password: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct Field {
    name: Option<String>,
    value: Option<Zeroizing<String>>,
}

impl SecretBackend for BwBackend {
    fn list(&self) -> Result<Vec<String>, BackendError> {
        #[derive(Deserialize)]
        struct Named {
            name: String,
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.maybe_sync(&mut st)?;
        let out = self.with_session(&mut st, &["list", "items"])?;
        let items: Vec<Named> = serde_json::from_slice(&out)
            .map_err(|e| BackendError(format!("bw list items: {e}")))?;
        Ok(items.into_iter().map(|i| i.name).collect())
    }

    /// `name` is `<item name or id>[#field]`. Field: `password` (default),
    /// `username`, `notes`, or the name of a custom field.
    fn get(&self, name: &str) -> Result<SecretValue, BackendError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((t, v)) = st.cache.get(name) {
            if t.elapsed() < self.cfg.ttl {
                return Ok(v.clone());
            }
        }
        st.cache.retain(|_, (t, _)| t.elapsed() < self.cfg.ttl);
        let (item_ref, field) = name.split_once('#').unwrap_or((name, "password"));
        self.maybe_sync(&mut st)?;
        let out = self.with_session(&mut st, &["get", "item", item_ref])?;
        let item: Item = serde_json::from_slice(&out)
            .map_err(|_| BackendError(format!("bw get item '{item_ref}': unexpected output")))?;
        let login = item.login.as_ref();
        let value = match field {
            "password" => login.and_then(|l| l.password.clone()),
            "username" => login.and_then(|l| l.username.clone()),
            "notes" => item.notes.clone(),
            f => item
                .fields
                .iter()
                .find(|x| x.name.as_deref() == Some(f))
                .and_then(|x| x.value.clone()),
        }
        .ok_or_else(|| BackendError(format!("bw item '{item_ref}' has no field '{field}'")))?;
        st.cache.insert(name.to_string(), (Instant::now(), value.clone()));
        Ok(value)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A fake `bw` that logs each call and serves one item.
    const FAKE_BW: &str = r#"#!/bin/sh
echo "$1 $2 session=${BW_SESSION:-none} pw=${BW_PASSWORD:+set} id=${BW_CLIENTID:+set}" >> "$BITWARDENCLI_APPDATA_DIR/calls"
case "$1" in
  status) if [ -f "$BITWARDENCLI_APPDATA_DIR/loggedin" ]; then echo '{"status":"locked"}'; else echo '{"status":"unauthenticated"}'; fi ;;
  config) ;;
  login) touch "$BITWARDENCLI_APPDATA_DIR/loggedin" ;;
  unlock) printf 'sess-123\n' ;;
  sync) ;;
  list) echo '[{"name":"npm","login":{"password":"pw"}},{"name":"db"}]' ;;
  get)
    if [ "$3" = "npm" ]; then
      echo '{"name":"npm","notes":"note-val","login":{"username":"bot","password":"npm-secret-pw"},"fields":[{"name":"token","value":"npm-token-val"}]}'
    else
      echo "Not found." >&2; exit 1
    fi ;;
  *) exit 2 ;;
esac
"#;

    #[test]
    fn fake_bw_flow() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bw");
        std::fs::write(&bin, FAKE_BW).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let data = dir.path().join("data");
        // SAFETY: test-only, single-threaded use of these variables.
        unsafe {
            std::env::set_var("BW_CLIENTID", "user.id");
            std::env::set_var("BW_CLIENTSECRET", "client-secret");
            std::env::set_var("BW_PASSWORD", "master-pw");
            std::env::set_var("BW_SERVER", "https://vault.example");
        }
        let b = BwBackend::from_env(BwConfig {
            bin,
            data_dir: data.clone(),
            ttl: Duration::from_secs(60),
        })
        .unwrap();

        assert_eq!(b.get("npm").unwrap().as_str(), "npm-secret-pw");
        assert_eq!(b.get("npm#password").unwrap().as_str(), "npm-secret-pw");
        assert_eq!(b.get("npm#username").unwrap().as_str(), "bot");
        assert_eq!(b.get("npm#notes").unwrap().as_str(), "note-val");
        assert_eq!(b.get("npm#token").unwrap().as_str(), "npm-token-val");
        assert!(b.get("npm#nope").unwrap_err().0.contains("no field 'nope'"));
        assert!(b.get("missing").unwrap_err().0.contains("Not found"));
        // cached: no new `get item npm` call
        assert_eq!(b.get("npm#token").unwrap().as_str(), "npm-token-val");
        assert_eq!(b.list().unwrap(), ["npm", "db"]);

        let calls = std::fs::read_to_string(data.join("calls")).unwrap();
        let lines: Vec<&str> = calls.lines().collect();
        assert_eq!(lines[0], "status  session=none pw=set id=set");
        assert_eq!(lines[1], "config server session=none pw=set id=set");
        assert_eq!(lines[2], "login --apikey session=none pw=set id=set");
        assert_eq!(lines[3], "unlock --passwordenv session=none pw=set id=set");
        assert_eq!(lines[4], "sync  session=sess-123 pw=set id=set");
        let gets = lines.iter().filter(|l| l.starts_with("get item")).count();
        // npm, npm#password, npm#username, npm#notes, npm#token, npm#nope, missing x2 (retry)
        assert_eq!(gets, 8, "{calls}");
        assert!(
            lines.iter().filter(|l| l.starts_with("get")).all(|l| l.contains("session=sess-123"))
        );
    }
}
