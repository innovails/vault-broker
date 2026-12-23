//! Agent identities: random 256-bit bearer tokens; only a salted SHA-256 hash is stored.
//! (A 256-bit random token can't be brute-forced, so a slow password hash adds nothing.)

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const TOKEN_PREFIX: &str = "vb_";

#[derive(Serialize, Deserialize)]
struct Entry {
    salt: String,
    hash: String,
    created: String,
}

pub struct AgentStore {
    path: PathBuf,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn random_hex(n: usize) -> io::Result<String> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(hex(&b))
}

fn hash(salt: &str, token: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(token.as_bytes());
    hex(&h.finalize())
}

pub fn valid_agent_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

impl AgentStore {
    pub fn new(state_dir: &Path) -> Self {
        AgentStore { path: state_dir.join("agents.json") }
    }

    fn load(&self) -> io::Result<BTreeMap<String, Entry>> {
        match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b).map_err(io::Error::other),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(e),
        }
    }

    fn save(&self, m: &BTreeMap<String, Entry>) -> io::Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(m)?)?;
        f.sync_all()?;
        std::fs::rename(tmp, &self.path)
    }

    /// Create an agent and return its token (shown once, never stored).
    pub fn add(&self, name: &str) -> io::Result<String> {
        if !valid_agent_name(name) {
            return Err(io::Error::other("agent name must be 1-64 chars of [A-Za-z0-9_.-]"));
        }
        let mut m = self.load()?;
        if m.contains_key(name) {
            return Err(io::Error::other(format!(
                "agent '{name}' already exists (remove it first to rotate its token)"
            )));
        }
        let token = format!("{TOKEN_PREFIX}{}", random_hex(32)?);
        let salt = random_hex(16)?;
        let entry = Entry { hash: hash(&salt, &token), salt, created: audit::now() };
        m.insert(name.to_string(), entry);
        self.save(&m)?;
        Ok(token)
    }

    pub fn remove(&self, name: &str) -> io::Result<bool> {
        let mut m = self.load()?;
        let found = m.remove(name).is_some();
        if found {
            self.save(&m)?;
        }
        Ok(found)
    }

    pub fn list(&self) -> io::Result<Vec<(String, String)>> {
        Ok(self.load()?.into_iter().map(|(n, e)| (n, e.created)).collect())
    }

    /// Agent name for a token. Re-reads the file so `agent add/remove` apply at once.
    pub fn verify(&self, token: &str) -> io::Result<Option<String>> {
        if !token.starts_with(TOKEN_PREFIX) {
            return Ok(None);
        }
        // Comparing digests of a 256-bit secret: timing reveals nothing useful.
        Ok(self.load()?.into_iter().find(|(_, e)| hash(&e.salt, token) == e.hash).map(|(n, _)| n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_verify_remove() {
        let dir = tempfile::tempdir().unwrap();
        let s = AgentStore::new(dir.path());
        let t1 = s.add("pi").unwrap();
        let t2 = s.add("devin").unwrap();
        assert!(t1.starts_with(TOKEN_PREFIX) && t1.len() == TOKEN_PREFIX.len() + 64);
        assert_ne!(t1, t2);
        assert!(s.add("pi").is_err());
        assert!(s.add("bad name").is_err());
        assert_eq!(s.verify(&t1).unwrap().as_deref(), Some("pi"));
        assert_eq!(s.verify(&t2).unwrap().as_deref(), Some("devin"));
        assert_eq!(s.verify("vb_nope").unwrap(), None);
        assert_eq!(s.verify("").unwrap(), None);

        let stored = std::fs::read_to_string(dir.path().join("agents.json")).unwrap();
        assert!(!stored.contains(&t1[TOKEN_PREFIX.len()..]), "token must not be stored");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode =
                std::fs::metadata(dir.path().join("agents.json")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        assert!(s.remove("pi").unwrap());
        assert!(!s.remove("pi").unwrap());
        assert_eq!(s.verify(&t1).unwrap(), None);
        assert_eq!(s.list().unwrap().len(), 1);
    }
}
