#!/usr/bin/env bash
# End-to-end test with a real Docker daemon: broker + vault-exec + sandbox.
# Usage: cargo build && tests/e2e.sh   (needs docker, git; uses target/debug binaries)
set -euo pipefail

BIN="${BIN:-$PWD/target/debug}"
WORK="$(mktemp -d)"
WORK="$(cd "$WORK" && pwd -P)"
chmod 755 "$WORK"
SECRET="e2e-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
fail() { echo "FAIL: $*" >&2; exit 1; }
cleanup() { [ -n "${BROKER_PID:-}" ] && kill "$BROKER_PID" 2>/dev/null || true; }
trap cleanup EXIT

# A project: bare repo + task worktree, like /projects/repos/<o>/<r>.git + /projects/tasks/<id>.
git init -q --bare "$WORK/repos/app.git"
git -C "$WORK/repos/app.git" -c user.name=e2e -c user.email=e2e@example.com \
  commit-tree -m init 4b825dc642cb6eb9a060e54bf8d69288fbee4904 > "$WORK/sha"
git -C "$WORK/repos/app.git" update-ref refs/heads/main "$(cat "$WORK/sha")"
git -C "$WORK/repos/app.git" worktree add -q "$WORK/tasks/t1" main
git init -q "$WORK/elsewhere"
chmod -R a+rX "$WORK"

cat > "$WORK/policy.yaml" <<EOF
agents:
  e2e: { projects: [app] }
projects:
  app: { root: $WORK/repos/app.git }
secrets:
  TOKEN:
    source: file://token
    projects: [app]
    commands: ["sh -c *", "printenv T"]
    description: e2e token
EOF
printf 'token: "%s"\n' "$SECRET" > "$WORK/secrets.yaml"

export VAULT_BROKER_STATE_DIR="$WORK/state"
"$BIN/vault-broker" check --policy "$WORK/policy.yaml"
TOKEN="$("$BIN/vault-broker" agent add e2e)"
"$BIN/vault-broker" serve --policy "$WORK/policy.yaml" --secrets-file "$WORK/secrets.yaml" \
  --listen "unix:$WORK/broker.sock" > "$WORK/broker.log" 2>&1 &
BROKER_PID=$!
for _ in $(seq 50); do [ -S "$WORK/broker.sock" ] && break; sleep 0.2; done
[ -S "$WORK/broker.sock" ] || { cat "$WORK/broker.log"; fail "broker did not start"; }

export VAULT_BROKER_URL="unix://$WORK/broker.sock" VAULT_BROKER_TOKEN="$TOKEN"
cd "$WORK/tasks/t1"
export PWD="$WORK/tasks/t1"
VE="$BIN/vault-exec"

echo "--- list"
"$VE" --list | tee "$WORK/out"
grep -q "^TOKEN	e2e token" "$WORK/out" || fail "list"

echo "--- secret is usable but redacted (raw, base64, hex, partial)"
set +e
"$VE" --env T=TOKEN -- sh -c 'echo "raw=$T"; printf %s "$T" | base64; printf %s "$T" | od -An -tx1 | tr -d " \n"; echo; echo "part=$(printf %s "$T" | cut -c3-14)"; test -n "$T" && echo len=${#T}' > "$WORK/out" 2>&1
code=$?
set -e
cat "$WORK/out"
[ "$code" = 0 ] || fail "exit code $code"
grep -q "raw=\*\*\*" "$WORK/out" || fail "raw not redacted"
grep -q "part=\*\*\*" "$WORK/out" || fail "partial not redacted"
grep -q "len=${#SECRET}" "$WORK/out" || fail "secret not injected"
HEX="$(printf %s "$SECRET" | od -An -tx1 | tr -d ' \n')"
if grep -q -e "$SECRET" -e "$(printf %s "$SECRET" | base64)" -e "$HEX" "$WORK/out"; then fail "secret leaked"; fi

echo "--- exit code passthrough"
set +e; "$VE" --env T=TOKEN -- sh -c 'exit 7'; code=$?; set -e
[ "$code" = 7 ] || fail "expected 7, got $code"

echo "--- no network"
"$VE" --env T=TOKEN -- sh -c 'ls /sys/class/net' | tee "$WORK/out"
[ "$(cat "$WORK/out")" = "lo" ] || fail "network interfaces: $(cat "$WORK/out")"

echo "--- worktree mounted read-only by default"
set +e; "$VE" --env T=TOKEN -- sh -c 'touch x'; code=$?; set -e
[ "$code" != 0 ] || fail "worktree was writable"

echo "--- timeout"
set +e; "$VE" --timeout 2 --env T=TOKEN -- sh -c 'sleep 30'; code=$?; set -e
[ "$code" = 124 ] || fail "expected 124, got $code"

echo "--- policy denial (command not allowed)"
set +e; "$VE" --env T=TOKEN -- cat /etc/hostname 2> "$WORK/err"; code=$?; set -e
cat "$WORK/err"
[ "$code" = 125 ] || fail "expected 125, got $code"
grep -q "not allowed with secret 'TOKEN'" "$WORK/err" || fail "deny reason"

echo "--- project is derived from cwd, not chosen by the agent"
cd "$WORK/elsewhere"
set +e; PWD="$WORK/elsewhere" "$VE" --env T=TOKEN -- printenv T 2> "$WORK/err"; code=$?; set -e
cat "$WORK/err"
[ "$code" = 125 ] || fail "expected 125 outside a project, got $code"

echo "--- bad token"
set +e; VAULT_BROKER_TOKEN=vb_bad "$VE" --list 2> "$WORK/err"; code=$?; set -e
[ "$code" = 125 ] && grep -q "invalid token" "$WORK/err" || fail "bad token accepted"

echo "--- client disconnect kills the sandbox"
cd "$WORK/tasks/t1"
"$VE" --env T=TOKEN -- sh -c 'sleep 60' & VPID=$!
for _ in $(seq 30); do [ -n "$(docker ps -q --filter label=vault-broker=1)" ] && break; sleep 0.5; done
[ -n "$(docker ps -q --filter label=vault-broker=1)" ] || fail "sandbox not running"
kill "$VPID"
for _ in $(seq 30); do [ -z "$(docker ps -aq --filter label=vault-broker=1)" ] && break; sleep 1; done
[ -z "$(docker ps -aq --filter label=vault-broker=1)" ] || fail "sandbox survived client disconnect"

echo "--- audit"
"$BIN/vault-broker" audit --agent e2e --since 1h | tee "$WORK/audit"
[ "$(grep -c '"action":"exec"' "$WORK/audit")" -ge 7 ] || fail "audit records"
grep -q '"decision":"deny"' "$WORK/audit" || fail "audit deny"
if grep -q "$SECRET" "$WORK/state/audit.jsonl" "$WORK/broker.log"; then fail "secret in audit/log"; fi

echo "--- no sandbox containers left"
left="$(docker ps -aq --filter label=vault-broker=1)"
[ -z "$left" ] || fail "leftover containers: $left"

echo "E2E OK"
