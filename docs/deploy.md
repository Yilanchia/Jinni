# Production deployment

Only `jinni-ui` publishes host port `127.0.0.1:8080` (via `jinni-edge`);
`egress-gateway` is attached strictly to `jinni-internal` (`internal: true`)
and does not publish any host port. Container listeners use 0.0.0.0 so Docker
port forwarding works; the workbench still requires Host 127.0.0.1 and its
same-origin X-Jinni-Action header. Open http://127.0.0.1:8080, not localhost.
Do not expose the UI port through a public reverse proxy. The gateway API
is reachable only inside `jinni-internal` at `http://egress-gateway:8787`.

Both services run as UID/GID 10001, with read-only root filesystems, dropped
capabilities, no privilege escalation, and a bounded temporary filesystem.
Only data is writable. The UI cannot read the vault. The gateway mounts vault
read-only: provision/rotate credentials outside the running services.

## Prepare and start (PowerShell)

```powershell
$env:UV_LINK_MODE = "copy"
New-Item -ItemType Directory -Force data,vault,deploy
Copy-Item examples/scope.example.toml deploy/scope.toml  # or create an explicit authorized scope
# Provision vault/sessions.json and vault/key using jinni vault set.
# Use the exact output paths above, not inline credentials or committed files.
docker compose -f docker-compose.prod.yml config --quiet
docker compose -f docker-compose.prod.yml up -d --build
```

Review deploy/scope.toml before starting; it uses top-level
allowed_hosts, excluded_hosts and allowed_ports. Use an explicit narrow allowlist.
The vault must already contain a valid SessionVault store and key. Empty
placeholder files will not work. Grant UID 10001 write access to data and read
access to vault on Linux; on Docker Desktop check bind-mount sharing and host ACLs.
Keep vault and deployment configuration outside version control. Back up data
and vault separately while services are stopped, or use SQLite's backup API for
consistent online backups. Protect the vault key backup as a credential.

```powershell
docker compose -f docker-compose.prod.yml logs --tail 100
docker compose -f docker-compose.prod.yml down
# Bind-mounted data and vault survive down; restore both before restarting.
```

## Network boundary

`egress-gateway` connects solely to `jinni-internal` (`internal: true`), so
Docker provides no default external route and host ports cannot bypass isolation.
The gateway startup isolation self-test is retained. Public targets, public
webhooks and cloud LLM endpoints are therefore unreachable in this baseline.
`jinni-ui` (without Vault access) joins both `jinni-internal` and `jinni-edge`
only to bind host loopback `127.0.0.1:8080`.
A deployment requiring external targets needs an operator-reviewed allowlisted
route or relay reachable on the isolated network and compatible with startup checks.
Do not add a general external network or disable the self-test on `egress-gateway`.
Container-to-container `gateway_url` is `http://egress-gateway:8787` (run patrol
against the containerized gateway with `docker compose -f docker-compose.prod.yml exec jinni-ui jinni patrol ...`).
No automatic scheduler is installed.

Reference: https://docs.docker.com/reference/compose-file/networks/

## Incremental patrol

```powershell
$env:UV_LINK_MODE = "copy"
uv run jinni patrol TASK recon.jsonl --data-dir data
uv run jinni patrol TASK bundle.js --kind js --origin https://target.example --data-dir data
uv run jinni patrol TASK recon.jsonl --config jinni.toml --execute --auth authorization.toml --webhook-config webhooks.toml
```

Without --execute, patrol only imports and computes a graph delta. Empty deltas
return immediately with zero LLM, target HTTP and notification calls, including
when --execute is supplied. Authorization is required with --execute. Nonempty
execution delegates to run_authorized_trial, preserving its authorization,
evaluation threshold, budget and gateway checks. Only newly created or changed
findings from this run can trigger notifications. A delivery failure is reported
as an error; patrol does not roll back completed work or retry a webhook. Reimport
of the same snapshot will not retry delivery. Also, a snapshot first imported
without --execute is consumed: use the existing trial command to execute that
pending delta, rather than expecting an unchanged patrol import to execute it.

Use a separate webhooks.toml (runtime jinni.toml has its own strict schema):

```toml
[webhook]
provider = "feishu" # generic, dingtalk, telegram also supported
# Prefer JINNI_WEBHOOK_URL in the process environment for secret webhook URLs.
timeout = 5.0
```

All fields have JINNI_WEBHOOK_<UPPERCASE_FIELD> environment overrides.
For Telegram set provider=telegram, chat_id (or JINNI_WEBHOOK_CHAT_ID), and
JINNI_TELEGRAM_TOKEN. token_env can name an alternative environment variable.
Telegram uses the fixed https://api.telegram.org Bot API endpoint; do not set url.
Other providers require HTTPS url. No Authorization or Cookie headers are sent.
Configure bots for plain text webhook messages; signed-request bot modes are not
implemented. Provider-level errors and redirects fail delivery. HTTP operations
use a maximum five-second timeout per network phase, with no redirects, retries
or environment proxies. Alerts contain only finding ID, status and vulnerability
class, never raw evidence, free text, target URLs or transport credentials.
Every serialized payload is checked by assert_no_credentials before POST;
credential matches fail closed with CredentialLeakError.
