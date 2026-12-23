<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-dark.svg">
    <img src="assets/brand/lockup-light.svg" alt="vault-broker" width="460">
  </picture>
</p>

<h3 align="center">Let AI agents <em>use</em> secrets without ever <em>seeing</em> them.</h3>
<p align="center">Policy-checked, sandboxed command execution with output redaction and an audit trail — for Pi, Devin, Claude Code and any agent that can run a command.</p>

<p align="center">
  <a href="#quickstart-docker-compose"><b>Quickstart</b></a> ·
  <a href="#threat-model">Threat model</a> ·
  <a href="#using-it-from-an-agent">Agents</a> ·
  <a href="#policy-reference">Policy</a> ·
  <a href="#backends">Backends</a> ·
  <a href="#http-api">API</a> ·
  <a href="#known-gaps-and-roadmap">Roadmap</a>
</p>

<p align="center">
  <a href="https://github.com/innovails/vault-broker/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/innovails/vault-broker/ci.yml?branch=main&label=CI" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/innovails/vault-broker?color=818cf8" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/rust-stable-dea584?logo=rust&logoColor=white" alt="Rust">
  <img src="https://img.shields.io/badge/status-stage%201%20(MVP)-5eead4" alt="Status: stage 1">
  <img src="https://img.shields.io/badge/backend-Bitwarden%20%7C%20Vaultwarden-175ddc?logo=bitwarden&logoColor=white" alt="Bitwarden / Vaultwarden">
</p>

---

## How it works

An agent only knows secret **names**. It asks the broker: *"run this command, in my working directory, with `NPM_TOKEN`
in the environment"*. The broker checks the policy, runs the command in a disposable, network-less Docker container,
injects the values into that process only, returns the output with every secret value (and its common encodings)
replaced by `***`, passes the exit code through, and writes an audit record — never a value.

| | |
| --- | --- |
| 🔑 **Per-agent identity** | 256-bit tokens, stored hashed, revocable, optionally bound to CIDRs |
| 📜 **Explicit policy** | agent ∧ project ∧ secret ∧ command glob — the project is derived from the git worktree, not chosen by the agent |
| 📦 **Disposable sandbox** | one container per command: no network, `cap-drop ALL`, no-new-privileges, read-only worktree, limits |
| 🫥 **Redaction** | raw value, base64 (std/url, every alignment), hex, URL-encoding and ≥ 8-char fragments — also across chunk boundaries |
| 🧾 **Audit trail** | every allowed or denied request as one JSONL line, never a value |
| 🔌 **Backends** | Bitwarden / Vaultwarden via the `bw` CLI today; more to come |

<details open>
<summary><b>Request flow</b></summary>

```
 agent (Pi, Devin, Claude Code, …)            vault-broker                         Docker
 ──────────────────────────────────          ───────────────────────────          ─────────────────────
 vault-exec --env T=NPM_TOKEN -- npm test ─▶ token → agent
   (cwd = its git worktree)                  cwd  → git worktree → project
                                             policy: agent ∧ project ∧ secret ∧ command glob
                                             value ← Bitwarden / Vaultwarden (bw CLI)
                                             create container ─────────────────▶ image of the project
                                                                                 worktree bind-mounted (ro)
                                                                                 network none, cap-drop ALL,
                                                                                 no-new-privileges, limits
 stdout/stderr with *** ◀──── redact ◀────── output stream ◀──────────────────── env = requested secrets
 exit code             ◀──────────────────── exit code, audit line, container removed
```

</details>

> **Status: stage 1 (MVP).** See [Known gaps and roadmap](#known-gaps-and-roadmap).

## Threat model

**What it protects against**

- Secret values entering an agent's context window, transcripts, logs, or memory: the
  agent never receives them, and output is redacted (raw value, base64 std/url at every
  byte alignment, hex lower/upper, URL-encoding, and any ≥ 8-char substring, also across
  output chunk boundaries).
- Agents using secrets outside their remit: every request is checked against an explicit
  policy (which agent, which project, which secret, which command). The project is
  derived by the broker from the git worktree of the working directory; the agent cannot
  choose it.
- Secrets leaving the machine from the sandboxed command: stage 1 sandboxes have no
  network at all.
- Secrets persisting in the workspace: the worktree is mounted read-only unless the
  project opts in with `writable: true`.
- Lack of accountability: every request (allowed or denied) is appended to a JSONL audit
  log with agent, project, cwd, secret names, command, decision, exit code and duration.
- Stolen agent tokens: tokens are 256-bit random, stored only as salted SHA-256 hashes,
  revocable, optionally bound to source CIDRs.

<details>
<summary><b>What it does not protect against (non-goals)</b></summary>


- **A malicious agent that controls the code it runs.** The command glob limits *which
  program* starts, but programs read files the agent can edit (`package.json` scripts,
  `Makefile`, test code). Such code can transform the secret (reverse, xor, split it into
  short pieces) before printing it, and redaction cannot recognise that. Redaction is a
  safety net for accidents, not a security boundary. Use narrow globs, give secrets to
  as few projects/agents as possible, prefer scoped/short-lived credentials, and review
  the audit log.
- **Anyone with access to the Docker daemon or the broker host.** Values are passed to
  Docker as container environment variables, so they are visible (e.g. `docker inspect`)
  while the container exists. Agents must not have Docker access. Docker access is root
  on the host.
- **Agents that can write other projects' git metadata.** Project mapping follows the
  worktree's `.git` link to the repository's common dir and checks the back-link, so
  editing a `.git` file is not enough — but an agent with write access to another
  project's bare repository could register a worktree there. Use filesystem permissions.
- **Network attackers between agent and broker.** There is no TLS. Use the unix socket,
  or TCP only on a trusted private network (and `cidrs`).
- **Compromise of the secret store or the broker itself.** The broker holds the vault
  credentials and the values it fetched (in memory, zeroized on drop, cached for a TTL).
- Side channels such as timing or exit codes chosen by the program.

</details>

## Quickstart (docker compose)

Requirements: a Docker host, a Bitwarden or Vaultwarden account for the broker
(an API key: `client_id`, `client_secret`, plus the master password to unlock), and agents
whose worktrees live at the same paths on the host and in their containers (the default
compose file assumes `/projects`).

```sh
git clone https://github.com/innovails/vault-broker && cd vault-broker
cp examples/policy.yaml policy.yaml            # edit: agents, projects, secrets
mkdir -p secrets && chmod 700 secrets
printf %s 'user.xxxxxxxx' > secrets/bw_clientid   # never commit these
printf %s '...'           > secrets/bw_clientsecret
printf %s '...'           > secrets/bw_password
$EDITOR docker-compose.yml                      # BW_SERVER, /projects mount
docker compose up -d --build
docker compose run --rm vault-broker agent add pi   # prints the token ONCE
```

Then give the agent the socket and the token:

```sh
docker run … \
  -v /run/vault-broker:/run/vault-broker \
  -e VAULT_BROKER_URL=unix:///run/vault-broker/vault-broker.sock \
  -e VAULT_BROKER_TOKEN=vb_… \
  -v /path/to/vault-exec:/usr/local/bin/vault-exec:ro  your-agent-image
```

`vault-exec` is a small static binary (no runtime dependencies) (CI builds an
`x86_64-unknown-linux-musl` artifact), so it can be copied into any agent image.

### The Docker socket

The broker talks to the Docker Engine API (`DOCKER_HOST`, default local socket). Access
to the Docker API is equivalent to root on the host, so do not mount
`/var/run/docker.sock` into the broker directly. Put
[tecnativa/docker-socket-proxy](https://github.com/Tecnativa/docker-socket-proxy) in
front of it (as in `docker-compose.yml`) with only `CONTAINERS=1` and `POST=1` (plus
`IMAGES=1` if missing images should be pulled automatically), on an internal network.

Calls the broker makes: `GET /_ping`, `POST /containers/create`, `POST
/containers/{id}/start`, `GET /containers/{id}/json`, `GET /containers/{id}/logs`,
`POST /containers/{id}/wait`, `DELETE /containers/{id}`, `GET /containers/json`
(startup cleanup of leftovers labelled `vault-broker=1`), `POST /images/create` (pull
on demand). The proxy narrows the API surface; it is defence in depth, not a boundary —
whoever can create containers can create privileged ones.

### Without compose

```sh
cargo build --release
export VAULT_BROKER_STATE_DIR=/var/lib/vault-broker
vault-broker check --policy policy.yaml
vault-broker agent add pi
BW_CLIENTID=… BW_CLIENTSECRET=… BW_PASSWORD=… BW_SERVER=https://vault.example.com \
  vault-broker serve --policy policy.yaml --bw --listen unix:/run/vault-broker/vault-broker.sock
```

`vault-broker serve` options (all also as env vars): `--policy` (`VAULT_BROKER_POLICY`),
`--listen unix:/path | tcp:host:port` (`VAULT_BROKER_LISTEN`), `--socket-mode 660`,
`--bw` + `--bw-bin` + `--bw-ttl 300` (`VAULT_BROKER_BW*`), `--secrets-file` (enables
`file://`, for tests/dev), `--state-dir` (`VAULT_BROKER_STATE_DIR`). The broker refuses
to start if the policy is invalid, a secret's backend is not enabled, or Docker is
unreachable. Policy changes apply on restart; `agent add/remove` apply immediately.

## Using it from an agent

```sh
vault-exec --list                                   # secrets visible here (names only)
vault-exec --env JWT_SECRET=JWT_TEST_SECRET -- npm test
vault-exec --timeout 600 --env KEY=RELEASE_SIGNING_KEY -- ./scripts/sign-release.sh dist/app.tar.gz
```

- `--env VAR=SECRET` exposes policy secret `SECRET` as `$VAR` (`--env NAME` = `NAME=NAME`).
- The working directory is `$PWD`; it must be inside a git worktree of a policy project.
- The remote exit code is passed through (124 = timed out); denials and broker errors
  exit with 125 and print the reason.
- Configuration: `VAULT_BROKER_URL` (`unix:///path.sock` or `http://host:port`),
  `VAULT_BROKER_TOKEN` or `VAULT_BROKER_TOKEN_FILE`.

### Pi

Mount the socket and `vault-exec` into the Pi container, set `VAULT_BROKER_URL` and
`VAULT_BROKER_TOKEN`, and add to `AGENTS.md`:

```markdown
## Secrets
You never get secret values. To run a command that needs one, use vault-broker:
`vault-exec --list` shows the secrets available in the current project;
`vault-exec --env VAR=SECRET_NAME -- <command>` runs <command> in a sandbox (no network,
worktree read-only) with $VAR set. Output is redacted (`***`). Do not try to print,
encode or exfiltrate secret values; every request is audited.
```

### Devin

Same as Pi: in the Devin machine/container, install `vault-exec`, expose the broker
(unix socket, or `http://broker-host:port` with the agent bound by `cidrs`), store the
token as a Devin secret named `VAULT_BROKER_TOKEN`, and put the snippet above into the
repository's `AGENTS.md` / Devin knowledge.

### Claude Code

Put the snippet above into `CLAUDE.md`, and let Claude run `vault-exec` without
prompting in `.claude/settings.json`:

```json
{
  "env": { "VAULT_BROKER_URL": "unix:///run/vault-broker/vault-broker.sock" },
  "permissions": { "allow": ["Bash(vault-exec:*)"] }
}
```

Provide `VAULT_BROKER_TOKEN` (or `VAULT_BROKER_TOKEN_FILE`) through the environment that
launches Claude Code rather than committing it.

## Policy reference

<details>
<summary>Full <code>policy.yaml</code> schema</summary>

`policy.yaml` is validated at startup (`vault-broker check --policy …` validates
offline). Unknown fields are errors.

```yaml
agents:
  <agent-name>:                 # must also exist as a token: vault-broker agent add <name>
    projects: [<project>, …]    # projects this agent may work in
    cidrs: ["10.0.0.0/8", …]    # optional: allowed source addresses (TCP only;
                                # an agent with cidrs is refused over the unix socket)

projects:
  <project-name>:
    root: /projects/repos/<owner>/<repo>.git   # git common dir: bare repo or <clone>/.git
    image: node:22-bookworm-slim               # optional, default debian:stable-slim
    writable: false                            # optional: mount the worktree read-write

secrets:
  <SECRET_NAME>:                # [A-Za-z_][A-Za-z0-9_.-]*
    source: bw://<item name or id>[#field]     # or file://<key> with --secrets-file
    projects: [<project>, …]    # required, non-empty
    agents: [<agent>, …]        # optional: further restrict to these agents
    commands: ["<glob>", …]     # required: allowed command lines
    network: none               # stage 1: the only (and default) value
    description: "…"            # shown to agents by vault-exec --list

limits:                         # optional, defaults shown
  default_timeout_secs: 300
  max_timeout_secs: 3600
  memory_mb: 2048
  cpus: 2.0
  pids: 512
  max_output_bytes: 4194304     # redacted stdout+stderr returned per request
```

**Decision.** A request is allowed iff the agent is in the policy and lists the project,
and for every requested secret: the secret lists the project, the agent (if `agents` is
set), and the command line matches one of its `commands` globs. Otherwise it is denied
with a reason, e.g. `command 'cat /etc/passwd' is not allowed with secret 'NPM_TOKEN'
(allowed: npm publish*)`.

**Command globs** match `argv` joined with single spaces. `*` matches any run of
characters *including spaces*, `?` one character; nothing else is special. The command
is executed directly (no shell), so `npm publish*` does not allow `sh -c …`. Allowing
`sh -c *` or `*` allows anything.

**Project derivation.** The broker resolves `cwd` like `git rev-parse --git-common-dir`:
walk up to the directory containing `.git`; if `.git` is a file (`gitdir: …`), follow it,
require the gitdir's `gitdir` back-link to point at this worktree, then follow
`commondir`. The canonical common dir must equal a project's `root`. The sandbox mounts
that worktree root at the same path and starts the command in `cwd`. The broker must see
worktrees at the same paths as the Docker host.

</details>

## Backends

<details>
<summary>Supported secret stores</summary>

| scheme | enable with | reference |
|---|---|---|
| `bw://` | `--bw` | `<item name or id>[#field]`; field = `password` (default), `username`, `notes`, or a custom field name |
| `file://` | `--secrets-file f.yaml` | key in a flat YAML map `name: value` (tests/dev only: plain text on disk) |

The `bw` backend runs the official Bitwarden CLI with a cleared environment and its own
data dir (`<state-dir>/bw`): `bw config server $BW_SERVER` (if set), `bw login --apikey`,
`bw unlock --passwordenv BW_PASSWORD`, `bw sync`, `bw get item …`. Credentials come from
`BW_CLIENTID`, `BW_CLIENTSECRET`, `BW_PASSWORD`, `BW_SERVER` or their `*_FILE` variants.
Fetched values are cached in memory for `--bw-ttl` seconds and zeroized when dropped.
Works with Vaultwarden and Bitwarden; use a dedicated account/organization collection
that only holds what agents may use.

</details>

## HTTP API

<details>
<summary>Endpoints</summary>

All `/v1` endpoints need `Authorization: Bearer <agent token>`.

- `GET /healthz` → `ok`
- `GET /v1/secrets?cwd=/abs/path` → `{"agent","project","secrets":[{"name","description","commands"}]}`
- `POST /v1/exec` with `{"cwd": "/abs/path", "argv": ["npm","test"], "env": {"VAR": "SECRET_NAME"}, "timeout": 600}`
  → `200 application/x-ndjson` stream of `{"stdout":"<base64>"}` / `{"stderr":"<base64>"}`
  lines (already redacted) and a final `{"exit_code":0,"timed_out":false,"truncated":false,"duration_ms":1234}`
  or `{"error":"…"}`. Denials: `403 {"error":"<reason>"}`; bad token: `401`; backend
  failure: `502`.

If the client disconnects, the sandbox container is killed and removed.

</details>

## Audit log

<details>
<summary>Format and querying</summary>

`<state-dir>/audit.jsonl`, mode 0600, one JSON object per request:
`time, action (exec|list), agent, peer, project, cwd, secrets (names), command, decision
(allow|deny|error), reason, exit_code, duration_ms`.

```sh
vault-broker audit --agent pi --since 24h      # or --since 2026-01-31T00:00:00Z
```

</details>

## Known gaps and roadmap

Stage 1 deliberately leaves out:

- Network for sandboxes (egress proxy with per-secret host allowlist) — so publishing or
  deploying with a secret is not possible yet.
- Human approval for sensitive secrets, an MCP server, the native Bitwarden SDK.
- TLS on the TCP listener; policy hot-reload (restart to apply).
- The worktree is mounted alone; git commands that need the repository's object store
  do not work inside the sandbox.
- The broker container runs as root; published images/releases (build from source for now).

## License

MIT — see [LICENSE](LICENSE).
