//! Secret backends. A secret source in the policy is `<scheme>://<reference>`; the
//! backend registered for `<scheme>` resolves `<reference>` to a value.
//!
//! Values are held in [`Zeroizing`] buffers and wiped when dropped. Error messages
//! never contain values.

use std::collections::HashMap;
use std::fmt;
use zeroize::Zeroizing;

mod bw;
pub use bw::{BwBackend, BwConfig};

pub type SecretValue = Zeroizing<String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendError(pub String);

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BackendError {}

pub trait SecretBackend: Send + Sync {
    /// References this backend can resolve (names only).
    fn list(&self) -> Result<Vec<String>, BackendError>;
    /// Resolve one reference (the part after `<scheme>://`).
    fn get(&self, name: &str) -> Result<SecretValue, BackendError>;
}

/// Backends by scheme.
#[derive(Default)]
pub struct Registry(HashMap<String, Box<dyn SecretBackend>>);

impl Registry {
    pub fn add(&mut self, scheme: &str, b: Box<dyn SecretBackend>) {
        self.0.insert(scheme.to_string(), b);
    }

    pub fn has_scheme(&self, source: &str) -> bool {
        source.split_once("://").is_some_and(|(s, _)| self.0.contains_key(s))
    }

    /// Resolve a full source such as `bw://item#field`.
    pub fn get(&self, source: &str) -> Result<SecretValue, BackendError> {
        let (scheme, name) = source
            .split_once("://")
            .ok_or_else(|| BackendError(format!("invalid source '{source}'")))?;
        let b = self
            .0
            .get(scheme)
            .ok_or_else(|| BackendError(format!("no backend configured for '{scheme}://'")))?;
        b.get(name)
    }
}

/// In-memory backend; also what the `file` backend loads into.
#[derive(Default)]
pub struct MemoryBackend(HashMap<String, SecretValue>);

impl MemoryBackend {
    pub fn insert(&mut self, name: &str, value: &str) {
        self.0.insert(name.to_string(), Zeroizing::new(value.to_string()));
    }

    /// Load a flat YAML/JSON map `name: value` (the `file://` backend). For tests and
    /// simple setups only: values sit in a plain file on disk.
    pub fn from_file(path: &std::path::Path) -> Result<Self, BackendError> {
        let text = Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| BackendError(format!("{}: {e}", path.display())))?,
        );
        let map: HashMap<String, SecretValue> = serde_norway::from_str(&text).map_err(|_| {
            BackendError(format!("{}: expected a map of name: value", path.display()))
        })?;
        Ok(MemoryBackend(map))
    }
}

impl SecretBackend for MemoryBackend {
    fn list(&self) -> Result<Vec<String>, BackendError> {
        let mut v: Vec<String> = self.0.keys().cloned().collect();
        v.sort();
        Ok(v)
    }

    fn get(&self, name: &str) -> Result<SecretValue, BackendError> {
        self.0.get(name).cloned().ok_or_else(|| BackendError(format!("secret '{name}' not found")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_and_file_backend() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("secrets.yaml");
        std::fs::write(&f, "A: alpha-value\nB: \"beta: value\"\n").unwrap();
        let mut r = Registry::default();
        r.add("file", Box::new(MemoryBackend::from_file(&f).unwrap()));
        assert_eq!(r.get("file://A").unwrap().as_str(), "alpha-value");
        assert_eq!(r.get("file://B").unwrap().as_str(), "beta: value");
        assert!(r.get("file://C").unwrap_err().0.contains("not found"));
        assert!(r.get("bw://x").unwrap_err().0.contains("no backend"));
        assert!(r.get("nonsense").is_err());
        assert!(r.has_scheme("file://x") && !r.has_scheme("bw://x"));

        std::fs::write(&f, "- not a map").unwrap();
        let err = MemoryBackend::from_file(&f).err().unwrap();
        assert!(!err.0.contains("not a map"), "must not echo file contents");
    }
}
