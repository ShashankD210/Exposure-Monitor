# Exposure Monitor

An OSINT watchlist for leaked credentials, exposed infrastructure, and domain/IP reputation. It ships with an authenticated Python dashboard/backend, a standalone demo HTML view, and a Python 3 CLI.

It does **not** crawl the dark web directly (that needs Tor-routed infrastructure). Instead, it monitors the same underlying signal through legitimate APIs.

## Components

| File | Description |
|------|-------------|
| `exposure-monitor.html` | Dashboard frontend (use with authenticated `server.py`; standalone use is demo/offline only) |
| `exposure-monitor` | Python CLI for local/automated checks |
| `exposure-monitor-README.md` | Detailed CLI documentation |
| `README.md` | Project overview and quick reference |

## Data sources

| Source | Covers | Needs |
|--------|--------|-------|
| Have I Been Pwned | Email / domain breach lookups | Free-tier API key (domain search requires DNS verification) |
| Shodan | Exposed hosts/services on a domain or IP | API key (paid search credits) |
| VirusTotal | Domain / IP reputation (malicious/suspicious flags) | Free-tier API key |

Without any keys configured, checks run in **demo mode** with clearly labeled sample findings.

## Target types

| Type | Example | Checks |
|------|---------|--------|
| `email` | `you@company.com` | HIBP breach lookup |
| `domain` | `company.com` | HIBP domain search, Shodan host scan, VirusTotal domain lookup |
| `url` | `https://example.com/page` | Extracts hostname, then runs domain checks |
| `ip` | `1.1.1.1` | Shodan IP scan, VirusTotal IP lookup |

## Quick start

### HTML dashboard

Use the authenticated backend for dashboard access. Copy `.env.example` to `.env`, set `EXPOSURE_PASSWORD` to a random value of at least 16 characters, configure provider keys, then run `python server.py` (or Docker Compose below). Open `http://127.0.0.1:8899`. API credentials are never entered into the browser. The standalone HTML is for demo/offline viewing only. Use **Download JSON** to export a single target's findings, or **Download Report** to export the full watchlist report as JSON.

### CLI

```bash
chmod +x exposure-monitor
./exposure-monitor --help

# optional: put it on your PATH
sudo cp exposure-monitor /usr/local/bin/

# one-time: store API keys (kept in ~/.config/exposure-monitor/, mode 600)
./exposure-monitor configure

# build your watchlist
./exposure-monitor add email you@company.com
./exposure-monitor add domain company.com
./exposure-monitor add url https://company.com/page
./exposure-monitor add ip 1.1.1.1
./exposure-monitor list

# run checks
./exposure-monitor check --all
./exposure-monitor check you@company.com

# review without re-checking
./exposure-monitor report
./exposure-monitor report --json > report.json

# remove a target
./exposure-monitor remove you@company.com
```

## Commands

### `add <type> <value>`

Add a target to the watchlist. Types: `email`, `domain`, `url`, `ip`.

Validates the target for its selected type and prevents duplicates (case-insensitive).

### `remove <value>`

Remove a target from the watchlist by value.

### `list`

Show all targets with their last-known status: unchecked, clear, or number of findings.

### `check [value] [--all] [--exit-code]`

Run a live or demo check:
- `check <target>` — check a specific target
- `check --all` — check every target on the watchlist
- `--exit-code` — exit 1 if any high-severity finding is found (useful for cron/CI)

### `report [--json]`

Print the last known findings without re-checking:
- `report` — human-readable text output
- `report --json` — machine-readable JSON output

### `configure`

Interactively set API keys for HIBP, Shodan, and VirusTotal. Keys are stored in `~/.config/exposure-monitor/config.json` with mode 600.

### `watch [--interval MINUTES]`

Loop checks on all targets at the specified interval (default: 60 minutes). Runs in the foreground; pair with systemd/cron for production scheduling.

### `serve` (deprecated and disabled)

The legacy CLI dashboard server is disabled because it did not enforce authentication. Use the authenticated backend instead:

```bash
cp .env.example .env
# Set EXPOSURE_PASSWORD (at least 16 characters) and any provider keys.
python server.py
```


## Dashboard integration

The authenticated dashboard and CLI share the same transactional SQLite database (`watchlist.sqlite3`) in the configured data directory. On first access, the application imports an existing `watchlist.json` atomically and retains that JSON file as an untouched recovery snapshot. Both CLI and server use the same storage module; the SQLite database uses WAL journaling, full synchronous commits, a busy timeout, and owner-only permissions. When served via `python server.py`:

- The dashboard loads targets from `GET /api/watchlist`
- Adding/removing targets or running checks in the dashboard saves back via `POST /api/watchlist`
- CLI commands read and write the same SQLite database, so changes appear in both interfaces immediately when both processes use the same `EXPOSURE_DATA_DIR`. The CLI honors this variable for watchlist storage while keeping API-key configuration in the user's config directory.

When opened directly as a file (`exposure-monitor.html`), the dashboard runs in standalone mode with in-memory data.

## Automation

**Cron** — non-zero exit code on any high-severity finding:

```cron
0 8 * * * /usr/local/bin/exposure-monitor check --all --exit-code || mail -s "Exposure alert" you@company.com
```

**Foreground loop** (container / tmux):

```bash
./exposure-monitor watch --interval 120
```

**Dashboard server** (authenticated; run behind a TLS reverse proxy for remote use):

```bash
python server.py
```

**systemd timer** (recommended for production) — create a oneshot service running `exposure-monitor check --all --exit-code` and a `.timer` unit on your preferred schedule.

## Suggested next steps

- **Slack/webhook alerts**: set `ALERT_WEBHOOK_URL` in the server environment; alerts are sent for high-severity findings.
- **Multiple recipients**: keep separate watchlists per team by pointing `XDG_CONFIG_HOME` at different directories.
- **Commercial paste feeds**: if your org has access to Recorded Future, Flashpoint, or Intel 471, add a `check_*` function following the existing pattern.
- **Rate limits**: HIBP's free tier is capped; Shodan search burns query credits per call — space out `--all` runs accordingly.

## Secure backend and deployment

Run the dashboard through server.py (not by opening the HTML file directly). Provider API keys are read by the server from environment variables and are not stored in browser localStorage. The server requires HTTP Basic authentication and refuses to start without EXPOSURE_PASSWORD.

Docker: copy .env.example to .env, set a long unique password and provider credentials, then run `docker compose up --build -d`. Compose binds the app to localhost by default. For an internet-facing deployment with a DNS name pointing to this host and inbound TCP ports 80/443 available, set `EXPOSURE_DOMAIN=monitor.example.com` in `.env` and run `docker compose --profile https up --build -d`; Caddy obtains and renews certificates automatically. Do not publish the app port directly. The HTTPS profile requires the domain to resolve to this host and the relevant ports to be reachable.

Health monitoring: `/healthz` reports liveness plus non-sensitive storage/scheduler status; `/readyz` returns HTTP 200 only when the application data directory exists, is writable, and the watchlist file (if present) is valid JSON with the expected list/object structure (otherwise HTTP 503). A missing watchlist is treated as a new empty installation; a corrupt or unreadable existing watchlist is never silently treated as empty, and writes fail closed so operators can restore a known-good backup without overwriting the damaged file. Docker uses `/readyz` for its healthcheck. `scheduler_last_success` is an epoch timestamp and remains null until the first scheduled scan completes. The health snapshot also reports `scheduler_healthy`, heartbeat age, and the stale threshold (the larger of five minutes or twice the configured scan interval); a stale or not-yet-started scheduler is visible without making storage readiness fail or triggering a container restart loop. When recurring scans are disabled, scheduler health is reported as healthy/not applicable. Server features: authenticated server-side provider proxy; JSONL audit and historical scan records at /api/audit and /api/history; optional Slack-compatible JSON webhook and SMTP alerts (STARTTLS enabled by default); optional recurring scans using EXPOSURE_INTERVAL_MINUTES. High-severity notifications are deduplicated by target, channel, and finding fingerprint; a changed finding can trigger a new alert. Deduplication state is persisted in `alert_state.json`. Failed webhook/email deliveries are retained in the private `alert_queue.json` outbox, retried with exponential backoff (30 seconds up to one hour), and moved to `dead` after eight failures; queue processing runs on each new notification, scheduler cycle, and an independent background retry worker (including when recurring scans are disabled). Set `ALERT_RETRY_POLL_SECONDS` to tune its polling interval (1–300 seconds; default 15); invalid values fail startup with a clear configuration error. The retry worker is signalled and joined during normal server shutdown, allowing an in-flight delivery (bounded by its 10-second network timeout) to finish. The outbox preserves all pending deliveries (up to a 5,000-pending-entry safety limit), prunes completed history when needed, and is included in the application data backup. At pending capacity, new alert enqueue attempts are logged and audited rather than silently evicting older pending deliveries. Watchlist updates are stored transactionally in SQLite with WAL journaling and a cross-process busy timeout; audit/history writes remain JSONL and are protected by the server's in-process lock. The scheduler merges completed scan results into the latest watchlist so concurrent dashboard edits are not overwritten. The scheduler is still intended for a single server instance; use external scheduling and centralized immutable logs for multi-instance/compliance deployments.

Run tests with: python -m unittest discover -s tests -v


## Environment and operational hardening

- Set a unique password of at least 16 characters in `EXPOSURE_PASSWORD`; do not commit `.env`.
- Keep the server bound to localhost unless it is behind a TLS-terminating reverse proxy.
- The legacy `exposure-monitor serve` command is disabled because it did not enforce dashboard authentication. Use `python server.py`.
- POST requests reject cross-origin Origin headers. Browser requests should be same-origin.
- All dashboard HTTP methods, including `HEAD`, require authentication; failed Basic-auth attempts are throttled per client IP (five failures per 60 seconds).
- Responses include anti-framing, MIME-sniffing, referrer, permissions, and Content Security Policy headers; authenticated content is marked `no-store`.
- Watchlist IDs are deterministic across restarts. Keep one server instance per data directory; use external coordination before running multiple replicas.
- The CLI remains available for local use and stores its API keys with owner-only file permissions.
- Back up the data directory containing `watchlist.sqlite3` (including its WAL state), the retained legacy `watchlist.json` recovery snapshot, audit trail, scan history, and `alert_state.json` (notification deduplication state). Use `./scripts/backup-data.sh` to create a mode-600 archive under the ignored `backups/` directory. Restore with `./scripts/restore-data.sh backups/<archive>.tar.gz`; the script stops the app, validates and restores only recognized state files, then starts the app again. Store backups off-host and test restores regularly. These scripts cover application state, not Caddy's separate certificate volume.
- Docker Compose runs with a read-only container root, dropped Linux capabilities, no-new-privileges, a bounded PID count, and rotated container logs. The persistent `/data` volume remains writable. The server emits timestamped structured operational events to container stdout; request logs include client, status, and byte count but omit URLs and credentials.
- SMTP uses STARTTLS by default, including for relays that do not require SMTP authentication. Compose explicitly forwards `SMTP_STARTTLS` into the application container. Set `SMTP_STARTTLS=false` only for a trusted local relay; SMTP authentication is refused when STARTTLS is disabled.
- Login-throttle tracking is capped to prevent unbounded memory growth from many distinct source IPs.


### Optional HTTPS reverse proxy

The default Compose profile keeps the dashboard bound to localhost. To expose it safely over HTTPS, configure a DNS A/AAAA record for the host, allow inbound TCP 80 and 443 (and optionally UDP 443 for HTTP/3), set `EXPOSURE_DOMAIN` in `.env`, then run:

```bash
docker compose --profile https up --build -d
```

Caddy terminates TLS and proxies to the internal application service; the application port remains unpublished beyond localhost. Certificate issuance requires a publicly resolvable domain and reachable validation ports. Keep the Caddy data volume backed up because it stores certificate state.

For scheduled encrypted S3 backups, Prometheus/Alertmanager deployment, external uptime checks, and staging restore drills, see [monitoring/README.md](monitoring/README.md). The host-side systemd timer and S3 uploader are opt-in and require operator-provisioned AWS IAM, bucket, KMS, and age-recipient configuration.\n\nThe repository's GitHub CodeQL default setup is enabled. Do not also enable an advanced CodeQL workflow in `.github/workflows`, as GitHub rejects uploads from advanced configuration while default setup is active. CI separately validates Compose and builds the Docker image.

### Backup and restore

Run from the directory containing `docker-compose.yml`:

```bash
./scripts/backup-data.sh
./scripts/restore-data.sh backups/exposure-monitor-YYYYMMDDTHHMMSSZ.tar.gz
```

Backups contain `watchlist.sqlite3` and its SQLite sidecars when present, the retained `watchlist.json` migration snapshot, `audit.jsonl`, `history.jsonl`, and `alert_state.json`. The archive is written with owner-only permissions. The backup command writes to a private temporary file, validates the completed archive in a disposable container (including JSON and JSONL content checks), and only then atomically publishes the final archive; failed backups leave no apparently complete archive behind. Existing timestamped archives are never overwritten. An invalid archive causes a non-zero exit. Backup briefly stops the application to take a consistent snapshot and then restarts it. Restore stops the application first and accepts only those exact regular-file names; it rejects path traversal, links, and oversized members. Copy archives to encrypted off-host storage and retain multiple generations. This application-state backup does not include Caddy's `caddy-data` certificate volume; back that volume up separately if you use the HTTPS profile. Test restore procedures on a staging deployment before relying on them in production.
\n\nThe GitHub Actions workflow also runs on a weekly schedule and supports manual dispatch, keeping the backup/restore safety tests exercised even when there are no code changes. This scheduled test uses synthetic test data; it does not access or verify a production host's backup directory. The backup command performs the real archive verification immediately after each backup.\n

### Operational metrics

The authenticated `GET /metrics` endpoint exposes Prometheus text-format aggregate metrics for storage readiness, scheduler health, last successful scan timestamp, and alert outbox counts (pending/sent/dead). It intentionally omits target names, alert destinations, credentials, and finding content. Scrape it over the trusted local network using HTTP Basic authentication; do not publish the endpoint directly to the internet. Example:

```bash
curl --fail --user "$EXPOSURE_USERNAME:$EXPOSURE_PASSWORD" http://127.0.0.1:8899/metrics
```

A Prometheus server can scrape the endpoint with a dedicated read-only monitoring credential. Alert on `exposure_monitor_ready == 0`, `exposure_monitor_scheduler_healthy == 0` when recurring scans are enabled, and sustained non-zero `exposure_monitor_alert_queue_entries{state="dead"}`. Metrics are process-local and do not replace external uptime checks of `/healthz` and `/readyz`.

### Prometheus scrape and alerting example

A starter Prometheus configuration and alert rules are provided under `monitoring/`. Copy `monitoring/prometheus.yml.example` to your Prometheus configuration directory, update the target to an address reachable by Prometheus, and provide the same dashboard credentials through the Prometheus process environment. Start Prometheus with configuration environment expansion enabled (for example, `--config.expand-env`); do not commit credentials or put them in the YAML file. The scrape account should be dedicated and read-only where your deployment supports separate credentials. The sample rules alert when the metrics target is down, storage readiness fails, an enabled scheduler becomes unhealthy, or dead alert deliveries persist. Route notifications through your own Alertmanager receiver. Keep port 8899 private and allow access only from the monitoring network. This is a configuration template; it does not provision Prometheus, Alertmanager, credentials, or external notification delivery.

### Encrypted backups and external uptime checks

For encrypted backup archives, install the [age](https://age-encryption.org/) utility on the host running the backup scripts and set `AGE_RECIPIENT` to a recipient public key before running `./scripts/backup-data.sh`. The resulting `.tar.gz.age` file is encrypted before it is written to disk; the script decrypts it to a pipe for archive verification without leaving a plaintext archive behind. Keep the corresponding private identity offline or in a secrets manager. To restore an encrypted archive, set `AGE_IDENTITY` to the readable private identity file and run `./scripts/restore-data.sh backups/<archive>.tar.gz.age`; the restore script verifies the decrypted archive before stopping the application. Existing unencrypted `.tar.gz` archives remain supported. If `AGE_RECIPIENT` is not set, the backup script warns and creates a mode-600 unencrypted archive for backward compatibility. Protect and move archives to encrypted off-host storage using your organization's approved transfer/storage process; this repository does not upload backups to a cloud account.

For independent uptime checks, run `monitoring/uptime-check.sh` from a separate trusted monitoring host with `BASE_URL` set to the externally reachable HTTPS origin. It checks both `/healthz` and `/readyz` and exits non-zero on any non-200 response, making it suitable for cron or an external synthetic-monitoring agent. These endpoints intentionally do not require dashboard credentials and expose only operational status. Restrict network access to the monitoring host where possible. This script does not provision a monitoring service or send notifications by itself.

### Caddy TLS state backups

If the HTTPS profile is enabled, Caddy stores certificates and configuration in the separate `caddy-data` and `caddy-config` Docker volumes. These are not included in the application-state archive. Back them up separately while the HTTPS profile is running:

```bash
# Optional but recommended: set AGE_RECIPIENT to an age public key first.
./scripts/backup-caddy-data.sh
```

The script briefly stops Caddy for a consistent snapshot, archives both mounted volumes, validates every archive member using the application’s Python verifier (rejecting traversal paths, links, special files, duplicates, and oversized content), and atomically publishes a mode-600 backup. Set `AGE_RECIPIENT` to encrypt the archive before it reaches disk. Restore with `./scripts/restore-caddy-data.sh backups/<caddy-archive>.tar.gz.age` after setting `AGE_IDENTITY` to the corresponding private identity file; unencrypted `.tar.gz` archives are also accepted. Restore verifies the archive before stopping Caddy. Keep both application and Caddy backups in encrypted off-host storage and periodically test them on staging. Only restore archives produced by a trusted backup process.

