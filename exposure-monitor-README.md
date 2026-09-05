# Exposure Monitor (CLI)

An OSINT watchlist for leaked credentials, exposed infrastructure, and
domain reputation — the CLI counterpart to the HTML dashboard.

It does not crawl the dark web directly (that needs Tor-routed
infrastructure). It monitors the same underlying signal through
legitimate APIs instead.

## Install

No dependencies beyond Python 3.7+ (standard library only).

```bash
chmod +x exposure-monitor
./exposure-monitor --help

# optional: put it on your PATH
sudo cp exposure-monitor /usr/local/bin/
```

## Data sources

| Source | Covers | Needs |
|---|---|---|
| Have I Been Pwned | Email breach lookups | Free-tier API key |
| Have I Been Pwned | Domain breach lookups | Paid tier + domain verified via DNS TXT record |
| Shodan | Exposed hosts/services on a domain | API key (paid credits for search) |
| VirusTotal | Domain reputation (malicious/suspicious flags) | Free-tier API key |

Without any keys configured, checks run in **demo mode** with clearly
labeled sample findings, so you can try the workflow risk-free.

## Usage

```bash
# one-time: store API keys (kept in ~/.config/exposure-monitor/, mode 600)
./exposure-monitor configure

# build your watchlist
./exposure-monitor add email you@company.com
./exposure-monitor add domain company.com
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

## Automation

**Cron**, with a non-zero exit code on any high-severity finding so you
can alert on failure:

```cron
0 8 * * * /usr/local/bin/exposure-monitor check --all --exit-code || mail -s "Exposure alert" you@company.com
```

**Foreground loop** (useful in a container or tmux session; for a real
daemon, wrap it in a systemd service instead):

```bash
./exposure-monitor watch --interval 120   # check every 2 hours
```

**systemd timer** (recommended over `watch` for production): create a
oneshot service running `exposure-monitor check --all --exit-code` and
a `.timer` unit on your preferred schedule — more resilient than a
long-running loop.

## Suggested next steps

- **Slack/webhook alerts**: pipe `report --json` into a small script
  that posts to a webhook when `severity == "high"`.
- **Multiple recipients**: keep separate watchlists per team by
  pointing `XDG_CONFIG_HOME` at different directories before running.
- **Leak-site paste monitoring**: no compliant free API exists for
  this today; if your org has a commercial feed (e.g. Recorded Future,
  Flashpoint, Intel 471), that's the place to add a `check_*`
  function following the same pattern as the ones already here.
- **Rate limits**: HIBP's free tier is capped and paid tiers apply
  per-request pricing; Shodan search burns query credits per call —
  space out `--all` runs on a watchlist of any size accordingly.
