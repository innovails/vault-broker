# Security policy

vault-broker handles credentials, so security reports get priority.

## Reporting a vulnerability

**Do not open a public issue.** Use GitHub's private vulnerability reporting:
<https://github.com/innovails/vault-broker/security/advisories/new>.

Please include the version/commit, your configuration (redact real secrets!), and steps
to reproduce. We aim to acknowledge reports within 3 working days and to ship a fix or
mitigation for confirmed issues as fast as their severity requires. We will credit you
in the advisory unless you prefer otherwise.

## Scope

In scope: anything that lets an agent (or anyone without the operator's privileges)
obtain a secret value, use a secret outside what the policy allows, bypass the audit
log, or escape the sandbox configuration the broker requests — for example a redaction
bypass for the documented encodings, a policy decision bug, project-mapping spoofing,
token handling flaws, or secrets reaching logs/audit records.

Known limitations that are **not** vulnerabilities by themselves are listed under
"Threat model" in the [README](README.md#threat-model) (for example: a process that
is allowed to use a secret can transform it before printing; whoever controls the
Docker daemon controls the broker's sandboxes).

## Supported versions

Pre-1.0: only the latest release / `main` receives fixes.

## Handling secrets in this repository

Never commit real secrets, tokens or `.env` files. Tests use generated dummy values.
