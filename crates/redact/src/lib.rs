//! Streaming-safe redaction of secret values from process output.
//!
//! For every secret the redactor builds a set of patterns: the raw value plus common
//! encodings (hex lower/upper, URL-encoding, standard and URL-safe base64 at all three
//! byte alignments so the value is also found inside a larger base64 blob such as an
//! HTTP Basic credential). Any occurrence of a pattern **or of any substring of a pattern
//! at least [`MIN_PARTIAL`] bytes long** is replaced with [`MASK`].
//!
//! Output arrives in arbitrary chunks, so [`RedactStream`] keeps a sliding tail of at
//! most `max pattern length` bytes that may still be the start of a match, and only
//! releases bytes once they can no longer be part of one.
//!
//! Redaction is a best-effort safety net, not a security boundary: a process that
//! holds a secret can always transform it (reverse, xor, split...) before printing.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Replacement for every redacted span.
pub const MASK: &[u8] = b"***";
/// Any substring of a secret (or of one of its encodings) this long or longer is redacted.
pub const MIN_PARTIAL: usize = 8;

#[derive(Clone)]
pub struct Redactor(Arc<Patterns>);

struct Patterns {
    /// Every pattern, raw value and encodings. Zeroized on drop.
    pats: Vec<Zeroizing<Vec<u8>>>,
    /// Patterns shorter than MIN_PARTIAL: matched exactly only.
    short: Vec<usize>,
    /// hash(8-byte window) -> (pattern index, offset). Keys are hashed with a random
    /// seed so the index itself does not hold copies of secret bytes.
    index: HashMap<u64, Vec<(usize, usize)>>,
    hasher: RandomState,
    max_len: usize,
}

impl Redactor {
    /// Build a redactor for the given secret values. Empty values are ignored.
    pub fn new<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut pats: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        for s in secrets {
            for v in variants(s.as_ref()) {
                if !v.is_empty() && !pats.iter().any(|p| **p == *v) {
                    pats.push(v);
                }
            }
        }
        let hasher = RandomState::new();
        let mut index: HashMap<u64, Vec<(usize, usize)>> = HashMap::new();
        let mut short = Vec::new();
        for (pi, p) in pats.iter().enumerate() {
            if p.len() < MIN_PARTIAL {
                short.push(pi);
                continue;
            }
            for off in 0..=p.len() - MIN_PARTIAL {
                let key = hasher.hash_one(&p[off..off + MIN_PARTIAL]);
                index.entry(key).or_default().push((pi, off));
            }
        }
        let max_len = pats.iter().map(|p| p.len()).max().unwrap_or(0);
        Redactor(Arc::new(Patterns { pats, short, index, hasher, max_len }))
    }

    /// Start redacting one output stream (e.g. stdout).
    pub fn stream(&self) -> RedactStream {
        RedactStream { r: self.0.clone(), pending: Zeroizing::new(Vec::new()) }
    }

    /// Redact a complete buffer.
    pub fn redact(&self, data: &[u8]) -> Vec<u8> {
        let mut s = self.stream();
        let mut out = s.push(data);
        out.extend(s.finish());
        out
    }
}

impl Patterns {
    /// Length of the longest redactable match starting at `buf[i]`, or 0.
    fn match_at(&self, buf: &[u8], i: usize) -> usize {
        let rest = &buf[i..];
        let mut best = 0;
        for &pi in &self.short {
            if rest.starts_with(&self.pats[pi]) {
                best = best.max(self.pats[pi].len());
            }
        }
        if rest.len() >= MIN_PARTIAL {
            let key = self.hasher.hash_one(&rest[..MIN_PARTIAL]);
            for &(pi, off) in self.index.get(&key).into_iter().flatten() {
                let n = common_prefix(rest, &self.pats[pi][off..]);
                if n >= MIN_PARTIAL {
                    best = best.max(n);
                }
            }
        }
        best
    }

    /// Redact `buf[..]`, scanning only match starts before `limit`.
    /// Returns (output, index of first unscanned byte).
    fn scan(&self, buf: &[u8], limit: usize) -> (Vec<u8>, usize) {
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;
        while i < limit {
            match self.match_at(buf, i) {
                0 => {
                    out.push(buf[i]);
                    i += 1;
                }
                n => {
                    out.extend_from_slice(MASK);
                    i += n;
                }
            }
        }
        (out, i)
    }
}

fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

/// Redaction state for one stream. Holds back at most `max pattern length` bytes.
pub struct RedactStream {
    r: Arc<Patterns>,
    pending: Zeroizing<Vec<u8>>,
}

impl RedactStream {
    /// Feed a chunk; returns the bytes that are safe to emit now.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut buf = Zeroizing::new(std::mem::take(&mut *self.pending));
        buf.extend_from_slice(chunk);
        // A match starting before `limit` is fully visible (no pattern is longer than
        // max_len), so it can be decided now. Later starts wait for more data.
        let limit = buf.len().saturating_sub(self.r.max_len);
        let (out, consumed) = self.r.scan(&buf, limit);
        if consumed < buf.len() {
            self.pending.extend_from_slice(&buf[consumed..]);
        }
        out
    }

    /// End of stream: flush the held-back tail.
    pub fn finish(mut self) -> Vec<u8> {
        let buf = std::mem::take(&mut self.pending);
        self.r.scan(&buf, buf.len()).0
    }
}

/// The raw value and its common encodings.
fn variants(s: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut v = vec![Zeroizing::new(s.to_vec())];
    // Derived forms of very short values would mostly produce false positives.
    if s.len() < 4 {
        return v;
    }
    let hex: String = s.iter().map(|b| format!("{b:02x}")).collect();
    v.push(Zeroizing::new(hex.to_uppercase().into_bytes()));
    v.push(Zeroizing::new(hex.into_bytes()));
    let url = url_encode(s);
    v.push(Zeroizing::new(url.to_lowercase().into_bytes()));
    v.push(Zeroizing::new(url.into_bytes()));
    for engine in [STANDARD, URL_SAFE] {
        // Full standalone encoding, with padding.
        v.push(Zeroizing::new(engine.encode(s).into_bytes()));
        // The value inside a larger blob starts at byte offset 0, 1 or 2 of a 3-byte
        // group. Prefix k dummy bytes, then drop the characters that depend on them
        // (0, 2 or 3) and the trailing ones that depend on what follows.
        for (k, lead) in [(0usize, 0usize), (1, 2), (2, 3)] {
            let mut input = Zeroizing::new(vec![0u8; k]);
            input.extend_from_slice(s);
            let enc = Zeroizing::new(engine.encode(&*input).into_bytes());
            let full = (k + s.len()) / 3 * 4; // chars fully determined by input bytes
            if full > lead {
                v.push(Zeroizing::new(enc[lead..full].to_vec()));
            }
        }
    }
    v.retain(|p| p.len() >= MIN_PARTIAL || **p == *s);
    v
}

fn url_encode(s: &[u8]) -> String {
    s.iter()
        .map(|&b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "s3cr3t-T0ken/with+chars=";

    fn r() -> Redactor {
        Redactor::new([SECRET])
    }

    fn red(r: &Redactor, s: &str) -> String {
        String::from_utf8(r.redact(s.as_bytes())).unwrap()
    }

    /// Feed `input` split at every possible pair of positions and byte by byte;
    /// the result must always equal the one-shot result.
    fn assert_split_invariant(r: &Redactor, input: &[u8]) {
        let whole = r.redact(input);
        for a in 0..=input.len() {
            for b in a..=input.len() {
                let mut s = r.stream();
                let mut out = s.push(&input[..a]);
                out.extend(s.push(&input[a..b]));
                out.extend(s.push(&input[b..]));
                out.extend(s.finish());
                assert_eq!(out, whole, "split at {a},{b}");
            }
        }
        let mut s = r.stream();
        let mut out = Vec::new();
        for byte in input {
            out.extend(s.push(&[*byte]));
        }
        out.extend(s.finish());
        assert_eq!(out, whole, "byte by byte");
    }

    #[test]
    fn raw_value() {
        assert_eq!(red(&r(), &format!("token={SECRET}\n")), "token=***\n");
        assert_eq!(red(&r(), &format!("{SECRET}{SECRET}")), "******");
    }

    #[test]
    fn leaves_other_text_alone() {
        let text = "hello world, nothing to see here: s3cr3 T0ken 12345678\n";
        assert_eq!(red(&r(), text), text);
        assert_eq!(red(&Redactor::new(Vec::<&str>::new()), text), text);
        assert_eq!(red(&Redactor::new([""]), text), text);
    }

    #[test]
    fn encodings() {
        let r = r();
        let s = SECRET.as_bytes();
        let hex: String = s.iter().map(|b| format!("{b:02x}")).collect();
        for enc in [
            STANDARD.encode(s),
            URL_SAFE.encode(s),
            STANDARD.encode(s).trim_end_matches('=').to_string(),
            hex.clone(),
            hex.to_uppercase(),
            url_encode(s),
            url_encode(s).to_lowercase(),
        ] {
            let out = red(&r, &format!("<{enc}>"));
            assert_eq!(out, "<***>", "variant {enc}");
        }
    }

    #[test]
    fn base64_inside_larger_blob_any_alignment() {
        let r = r();
        for prefix in ["", "u", "us", "user:", "admin:"] {
            for engine in [STANDARD, URL_SAFE] {
                let blob = engine.encode(format!("{prefix}{SECRET}"));
                let out = red(&r, &format!("Authorization: Basic {blob}"));
                // Only a few boundary characters (< MIN_PARTIAL) may survive.
                let kept = out.trim_start_matches("Authorization: Basic ");
                assert!(kept.contains("***"), "prefix {prefix:?}: {out}");
                assert!(kept.replace("***", "").len() < 2 * MIN_PARTIAL, "{out}");
            }
        }
    }

    #[test]
    fn partial_substrings() {
        let r = r();
        // >= 8 chars of the secret: redacted
        assert_eq!(red(&r, "x s3cr3t-T0 y"), "x *** y");
        assert_eq!(red(&r, "x ith+chars= y"), "x *** y");
        // < 8 chars: kept
        assert_eq!(red(&r, "x s3cr3t- y"), "x s3cr3t- y");
    }

    #[test]
    fn short_secret_exact_only() {
        let r = Redactor::new(["pin1"]);
        assert_eq!(red(&r, "the pin is pin1."), "the pin is ***.");
        assert_eq!(red(&r, "pin"), "pin");
    }

    #[test]
    fn multiple_secrets() {
        let r = Redactor::new(["first-secret-value", "SECOND_secret_value_2"]);
        assert_eq!(red(&r, "a=first-secret-value b=SECOND_secret_value_2"), "a=*** b=***");
    }

    #[test]
    fn chunk_boundaries() {
        let r = r();
        let b64 = STANDARD.encode(SECRET);
        let input = format!("start {SECRET} mid {b64} part s3cr3t-T0ke end{SECRET}");
        assert_split_invariant(&r, input.as_bytes());
        let out = String::from_utf8(r.redact(input.as_bytes())).unwrap();
        assert_eq!(out, "start *** mid *** part *** end***");
    }

    #[test]
    fn chunk_boundaries_short_secret() {
        let r = Redactor::new(["abc"]);
        assert_split_invariant(&r, b"xxabcxxabcabc");
    }

    #[test]
    fn non_utf8_passthrough() {
        let r = r();
        let mut input = vec![0xff, 0xfe, 0x00];
        input.extend_from_slice(SECRET.as_bytes());
        input.push(0x80);
        assert_eq!(r.redact(&input), [&[0xff, 0xfe, 0x00][..], MASK, &[0x80]].concat());
    }

    #[test]
    fn pending_is_bounded() {
        let r = r();
        let max = r.0.max_len;
        let mut s = r.stream();
        let mut emitted = 0;
        for _ in 0..1000 {
            emitted += s.push(b"0123456789").len();
            assert!(s.pending.len() <= max);
        }
        emitted += s.finish().len();
        assert_eq!(emitted, 10_000);
    }
}
