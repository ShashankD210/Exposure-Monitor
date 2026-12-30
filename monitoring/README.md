# Monitoring and off-host operations

This directory contains deployable Prometheus/Alertmanager configuration templates. The monitoring services are **opt-in** and bind their web UIs to localhost; they are not started by the default application Compose command.

## 1. Daily encrypted off-host backups (AWS S3)

The host-side job uses the existing verified backup scripts, encrypts with age, then uploads using S3 SSE-KMS. The AWS CLI must be configured with an instance/task IAM role or another least-privilege credential source. Do not put AWS keys in this repository.

1. Provision a private S3 bucket and a customer-managed KMS key in your AWS account. Enable bucket versioning and block all public access. Apply a lifecycle policy appropriate to your retention and compliance requirements; this script intentionally does not delete remote backups.
2. Install Docker Compose, age, AWS CLI, and the repository on the Docker host at `/opt/exposure-monitor`. The HTTPS Caddy profile must be running if certificate state is to be included.
3. Create `/etc/exposure-monitor/backup.env` owned by root with mode 600:

```sh
AGE_RECIPIENT=age1replace_with_your_public_recipient
S3_BUCKET=your-private-backup-bucket
S3_PREFIX=exposure-monitor
AWS_KMS_KEY_ID=arn:aws:kms:region:account:key/key-id
```

4. Install and enable the timer:

```sh
sudo install -d -m 700 /etc/exposure-monitor
sudo chmod 600 /etc/exposure-monitor/backup.env
sudo install -m 644 ops/systemd/exposure-monitor-backup.service /etc/systemd/system/
sudo install -m 644 ops/systemd/exposure-monitor-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now exposure-monitor-backup.timer
sudo systemctl start exposure-monitor-backup.service
sudo systemctl status exposure-monitor-backup.service
sudo systemctl list-timers exposure-monitor-backup.timer
```

The job runs daily at 02:20 UTC with up to 10 minutes of randomized delay. It verifies archives locally before upload and encrypts twice (age plus S3 SSE-KMS). It backs up Caddy data/config only when the Caddy service is running. Both backup scripts briefly stop their respective service to take a consistent snapshot, so schedule with that short interruption in mind. Restore drills remain mandatory: use the existing restore scripts on an isolated staging host before relying on the archives.

## 2. Prometheus and Alertmanager

Prepare local configuration files (these are deliberately ignored by Git):

```sh
cp monitoring/prometheus.yml.example monitoring/prometheus.yml
cp monitoring/alertmanager.yml.example monitoring/alertmanager.yml
```

Set the scrape password file to the exact same value as `EXPOSURE_PASSWORD`:

```sh
umask 077
printf '%s' "$EXPOSURE_PASSWORD" > monitoring/prometheus_password.txt
```

Edit `monitoring/prometheus.yml` if the application service or scrape target differs. Edit `monitoring/alertmanager.yml` with the real SMTP relay and notification address. Do not commit any of these generated files. Start the app and monitoring services together from the repository root:

```sh
docker compose -f docker-compose.yml -f monitoring/docker-compose.monitoring.yml --profile monitoring up -d
```

Prometheus UI: `http://127.0.0.1:9090`; Alertmanager UI: `http://127.0.0.1:9093`. Keep these local-only or place them behind a separately authenticated administrative proxy. Prometheus scrapes the app over the Compose network using HTTP Basic authentication. Alertmanager sends grouped alert emails through the configured STARTTLS relay. Validate configuration and send a test alert before relying on notifications.

## 3. External uptime monitoring

Configure an external uptime provider to check the public HTTPS URL `https://YOUR_DOMAIN/readyz` every 1–5 minutes, with a short timeout and at least two consecutive failures before paging. Configure its notification integration (email/Slack/PagerDuty) and test delivery. The repository cannot create an account, select a paid plan, or provision a monitor without provider access. The included `uptime-check.sh` can also run from a separate trusted host; set `BASE_URL` to the public HTTPS origin.

## 4. Staging restore drill

Before production rollout, deploy the same image/configuration to an isolated staging host. Restore the latest application archive using `scripts/restore-data.sh`, and, when HTTPS is enabled, restore the Caddy archive using `scripts/restore-caddy-data.sh`. Verify `/healthz`, `/readyz`, authenticated dashboard access, Prometheus scraping, a test alert, and TLS certificate presentation/renewal. Do not test destructive restore commands against production volumes.

## Operational boundaries

This repository change supplies automation and configuration templates. It does not create an AWS bucket/KMS key, grant IAM permissions, install host systemd units, create an external uptime account, provision SMTP credentials, deploy containers, or execute a real restore drill. Those steps require the operator's infrastructure and credentials.
