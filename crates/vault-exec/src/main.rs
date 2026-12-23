//! `vault-exec`: ask vault-broker to run a command with secrets injected.
//!
//! ```text
//! vault-exec --list
//! vault-exec [--timeout SECS] --env VAR=SECRET [--env VAR2=SECRET2 ...] -- cmd args...
//! ```
//!
//! Reads `VAULT_BROKER_URL` (`unix:///run/vault-broker/vault-broker.sock` or
//! `http://host:port`) and `VAULT_BROKER_TOKEN` (or `VAULT_BROKER_TOKEN_FILE`).
//! The working directory sent to the broker is `$PWD`. The exit code of the remote
//! command is passed through; broker errors and denials exit with 125.
//!
//! Deliberately dependency-light: a minimal HTTP/1.0 client over a unix or TCP socket
//! (HTTP/1.0 makes the server close-delimit the streamed body: no chunked decoding).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::ExitCode;

const USAGE: &str = "usage:
  vault-exec --list
  vault-exec [--timeout SECS] --env VAR=SECRET [--env ...] -- cmd [args...]

  --env VAR=SECRET   expose policy secret SECRET as $VAR (--env NAME means NAME=NAME)
env: VAULT_BROKER_URL (unix:///path.sock | http://host:port), VAULT_BROKER_TOKEN[_FILE]";

/// Exit code for broker errors and policy denials.
const BROKER_ERR: u8 = 125;

#[derive(Debug, PartialEq)]
enum Args {
    List,
    Exec { env: Vec<(String, String)>, timeout: Option<u64>, argv: Vec<String> },
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let (mut env, mut timeout, mut list) = (Vec::new(), None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--list" => list = true,
            "--env" | "-e" => {
                let v = it.next().ok_or("--env needs VAR=SECRET")?;
                let (var, secret) = v.split_once('=').unwrap_or((v, v));
                env.push((var.to_string(), secret.to_string()));
            }
            "--timeout" => {
                let v = it.next().ok_or("--timeout needs seconds")?;
                timeout = Some(v.parse().map_err(|_| format!("invalid --timeout '{v}'"))?);
            }
            "--" => {
                let argv: Vec<String> = it.cloned().collect();
                if argv.is_empty() {
                    return Err("missing command after --".into());
                }
                return Ok(Args::Exec { env, timeout, argv });
            }
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    if list { Ok(Args::List) } else { Err("missing -- cmd".into()) }
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

fn connect(url: &str) -> Result<Box<dyn Stream>, String> {
    if let Some(path) = url.strip_prefix("unix://").or_else(|| url.strip_prefix("unix:")) {
        #[cfg(unix)]
        return std::os::unix::net::UnixStream::connect(path)
            .map(|s| Box::new(s) as Box<dyn Stream>)
            .map_err(|e| format!("{path}: {e}"));
        #[cfg(not(unix))]
        return Err(format!("unix sockets are not supported here: {path}"));
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let hostport = rest.split('/').next().unwrap_or(rest);
        return std::net::TcpStream::connect(hostport)
            .map(|s| Box::new(s) as Box<dyn Stream>)
            .map_err(|e| format!("{hostport}: {e}"));
    }
    Err(format!("VAULT_BROKER_URL must be unix:///path or http://host:port, got '{url}'"))
}

/// Send a request; return (status, body reader positioned after the headers).
fn request(
    url: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, BufReader<Box<dyn Stream>>), String> {
    let mut s = connect(url)?;
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.0\r\nHost: vault-broker\r\nAuthorization: Bearer {token}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).map_err(|e| format!("send: {e}"))?;
    let mut r = BufReader::new(s);
    let mut status_line = String::new();
    r.read_line(&mut status_line).map_err(|e| format!("read: {e}"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("bad response from broker: {status_line:?}"))?;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).map_err(|e| format!("read: {e}"))? == 0 || h == "\r\n" {
            break;
        }
    }
    Ok((status, r))
}

fn error_of(r: &mut impl Read) -> String {
    let mut b = String::new();
    let _ = r.read_to_string(&mut b);
    serde_json::from_str::<Value>(&b)
        .ok()
        .and_then(|v| v["error"].as_str().map(String::from))
        .unwrap_or(b)
}

/// Consume the NDJSON exec stream; returns the remote exit code.
fn pump(r: impl BufRead, out: &mut impl Write, err: &mut impl Write) -> Result<i64, String> {
    for line in r.lines() {
        let line = line.map_err(|e| format!("read: {e}"))?;
        if line.is_empty() {
            continue;
        }
        let v: Value =
            serde_json::from_str(&line).map_err(|e| format!("bad line from broker: {e}"))?;
        let decode = |s: &Value| B64.decode(s.as_str().unwrap_or_default()).unwrap_or_default();
        if let Some(d) = v.get("stdout") {
            out.write_all(&decode(d)).and_then(|_| out.flush()).map_err(|e| e.to_string())?;
        } else if let Some(d) = v.get("stderr") {
            err.write_all(&decode(d)).and_then(|_| err.flush()).map_err(|e| e.to_string())?;
        } else if let Some(e) = v.get("error") {
            return Err(e.as_str().unwrap_or("unknown error").to_string());
        } else if let Some(code) = v.get("exit_code").and_then(Value::as_i64) {
            if v["truncated"] == true {
                let _ = writeln!(err, "vault-exec: output truncated by the broker");
            }
            if v["timed_out"] == true {
                let _ = writeln!(err, "vault-exec: command timed out");
            }
            return Ok(code);
        }
    }
    Err("connection closed before the command finished".into())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&args) {
        Ok(a) => a,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("vault-exec: {e}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(args) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            eprintln!("vault-exec: {e}");
            ExitCode::from(BROKER_ERR)
        }
    }
}

fn run(args: Args) -> Result<i64, String> {
    let url = std::env::var("VAULT_BROKER_URL").map_err(|_| "VAULT_BROKER_URL is not set")?;
    let token = match std::env::var("VAULT_BROKER_TOKEN") {
        Ok(t) => t,
        Err(_) => {
            let f = std::env::var("VAULT_BROKER_TOKEN_FILE")
                .map_err(|_| "VAULT_BROKER_TOKEN or VAULT_BROKER_TOKEN_FILE is not set")?;
            std::fs::read_to_string(&f).map_err(|e| format!("{f}: {e}"))?.trim().to_string()
        }
    };
    let cwd = std::env::var("PWD")
        .ok()
        .filter(|p| p.starts_with('/'))
        .or_else(|| std::env::current_dir().ok().map(|p| p.display().to_string()))
        .ok_or("cannot determine the working directory")?;

    match args {
        Args::List => {
            let path = format!("/v1/secrets?cwd={}", url_encode(&cwd));
            let (status, mut r) = request(&url, &token, "GET", &path, None)?;
            if status != 200 {
                return Err(error_of(&mut r));
            }
            let v: Value = serde_json::from_reader(r).map_err(|e| format!("bad response: {e}"))?;
            println!("project: {}", v["project"].as_str().unwrap_or("?"));
            for s in v["secrets"].as_array().into_iter().flatten() {
                let cmds: Vec<&str> = s["commands"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                println!(
                    "{}\t{}\t[{}]",
                    s["name"].as_str().unwrap_or("?"),
                    s["description"].as_str().unwrap_or(""),
                    cmds.join(", ")
                );
            }
            Ok(0)
        }
        Args::Exec { env, timeout, argv } => {
            let env: serde_json::Map<String, Value> =
                env.into_iter().map(|(k, v)| (k, Value::String(v))).collect();
            let body = json!({ "cwd": cwd, "argv": argv, "env": env, "timeout": timeout });
            let (status, mut r) = request(&url, &token, "POST", "/v1/exec", Some(&body))?;
            if status != 200 {
                return Err(error_of(&mut r));
            }
            pump(r, &mut std::io::stdout().lock(), &mut std::io::stderr().lock())
        }
    }
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn args() {
        assert_eq!(parse_args(&s(&["--list"])), Ok(Args::List));
        assert_eq!(
            parse_args(&s(&[
                "--env",
                "A=B",
                "-e",
                "C",
                "--timeout",
                "9",
                "--",
                "npm",
                "--env",
                "x"
            ])),
            Ok(Args::Exec {
                env: vec![("A".into(), "B".into()), ("C".into(), "C".into())],
                timeout: Some(9),
                argv: s(&["npm", "--env", "x"]),
            })
        );
        assert!(parse_args(&s(&["--env", "A=B"])).is_err());
        assert!(parse_args(&s(&["--"])).is_err());
        assert!(parse_args(&s(&["--timeout", "x", "--", "ls"])).is_err());
    }

    #[test]
    fn pump_stream() {
        let body = format!(
            "{}\n{}\n{}\n",
            json!({"stdout": B64.encode("hello ***\n")}),
            json!({"stderr": B64.encode("warn\n")}),
            json!({"exit_code": 3, "timed_out": false, "truncated": true})
        );
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(pump(body.as_bytes(), &mut out, &mut err), Ok(3));
        assert_eq!(out, b"hello ***\n");
        assert_eq!(
            String::from_utf8_lossy(&err),
            "warn\nvault-exec: output truncated by the broker\n"
        );

        let e = pump(format!("{}\n", json!({"error": "boom"})).as_bytes(), &mut out, &mut err);
        assert_eq!(e, Err("boom".into()));
        assert!(pump(&b""[..], &mut out, &mut err).is_err());
    }

    #[test]
    fn encodes_cwd() {
        assert_eq!(url_encode("/a b/c&d"), "/a%20b/c%26d");
    }
}
