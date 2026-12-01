# Project Brahmāstra: Engine A — Production Deployment & DR Runbook

> Target topology: **Hetzner CX22 (2 vCPU, 4 GB RAM, 40 GB NVMe, Ubuntu 24.04 LTS)** with **zero public ports exposed** — operator access exclusively over **Tailscale** and/or **Cloudflare Access (`cloudflared`)**.

---

## 1. Prerequisites & VPS Provisioning (Hetzner CX22)

1. Provision a Hetzner Cloud **CX22** server running **Ubuntu 24.04 LTS** with your SSH public key attached (no root password).
2. Create an unprivileged deploy user and install Docker Engine + Docker Compose plugin:
   ```bash
   ssh root@<VPS_PUBLIC_IP>
   apt-get update && apt-get install -y ca-certificates curl gnupg git openssl age rclone
   install -m 0755 -d /etc/apt/keyrings
   curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
   chmod a+r /etc/apt/keyrings/docker.gpg
   echo \
     "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
     $(. /etc/os-release && echo "$VERSION_CODENAME") stable" > /etc/apt/sources.list.d/docker.list
   apt-get update && apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
   ```

---

## 2. Private Mesh & Zero-Trust Access (Tailscale + Optional Cloudflare Access)

All containers in `docker-compose.prod.yml` bind strictly to `127.0.0.1` (`5432`, `8000`, `3000`). Connect Tailscale **before** enabling UFW so SSH remains reachable over the Tailscale interface (`tailscale0`).

### Option A: Tailscale Private Mesh (Recommended Primary)
```bash
curl -fsSL https://tailscale.com/install.sh | sh
tailscale up --ssh
tailscale ip -4
```
From your operator workstation on the same tailnet, either port-forward loopback cleanly over SSH:
```bash
ssh -N -L 3000:127.0.0.1:3000 -L 8000:127.0.0.1:8000 root@<TAILSCALE_IP>
```
or use Tailscale Serve for HTTPS access confined strictly to your tailnet:
```bash
tailscale serve --bg --https=443 http://127.0.0.1:3000
tailscale serve --bg --https=8443 http://127.0.0.1:8000
```

### Option B: Cloudflare Tunnel + Cloudflare Access JWT
If accessing via Zero Trust domain instead of SSH tunnel:
1. Create a Cloudflare Tunnel (`cloudflared`) routing `app.yourdomain.com -> http://127.0.0.1:3000` and `api.yourdomain.com -> http://127.0.0.1:8000`.
2. Protect both hostnames behind a **Cloudflare Access Application** restricted strictly to your operator email.
3. Set `CLOUDFLARE_ACCESS_AUD` and `CLOUDFLARE_ACCESS_TEAM_DOMAIN` in `.env.production` so FastAPI verifies the `CF-Access-Jwt-Assertion` header alongside operator auth.

---

## 3. Host OS Hardening (UFW, SSH, fail2ban, Unattended Upgrades)

Once `tailscale0` is online (verify via `ip link show tailscale0`), clone the repository to `/opt/brahmastra` and execute the idempotent hardening script:
```bash
git clone <YOUR_PRIVATE_REPO_URL> /opt/brahmastra
cd /opt/brahmastra
chmod +x infra/scripts/*.sh
sudo ./infra/scripts/harden_vps.sh
```

Verify zero public listeners exist on non-loopback interfaces:
```bash
ss -tulpen | grep -v "127.0.0.1"
# External scan from outside the VPS must show zero open TCP ports (all filtered/closed)
```

---

## 4. Generate `.env.production` & Cryptographic Secrets

Create `/opt/brahmastra/.env.production` (`chmod 600`) starting from `.env.example`:
```bash
cp /opt/brahmastra/.env.example /opt/brahmastra/.env.production
chmod 600 /opt/brahmastra/.env.production
```

Generate high-entropy credentials using `openssl rand`:
```bash
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
echo "OPERATOR_SECRET_KEY=$(openssl rand -hex 32)"
echo "BACKUP_ENCRYPTION_KEY=$(openssl rand -base64 32)"
```

Populate `.env.production`:
```dotenv
ENVIRONMENT=production
LOG_LEVEL=INFO

POSTGRES_USER=brahmastra
POSTGRES_PASSWORD=<GENERATED_POSTGRES_PASSWORD>
POSTGRES_DB=brahmastra

OPERATOR_SECRET_KEY=<GENERATED_OPERATOR_SECRET_KEY>
CORS_ORIGINS=["http://127.0.0.1:3000","http://localhost:3000"]
NEXT_PUBLIC_API_URL=http://127.0.0.1:8000/api/v1

# Optional external intelligence, LLM, IMAP, SMTP/Resend & observability
GITHUB_TOKEN=
GEMINI_API_KEY=
ANTHROPIC_API_KEY=
IMAP_HOST=
IMAP_USER=
IMAP_PASSWORD=
RESEND_API_KEY=
RESEND_FROM_EMAIL=
SENTRY_DSN=

# Encrypted off-site backups
BACKUP_ENCRYPTION_KEY=<GENERATED_BACKUP_ENCRYPTION_KEY>
RCLONE_REMOTE=b2:brahmastra-backups
```

---

## 5. Build & Launch the Production Stack

```bash
cd /opt/brahmastra
docker compose --env-file .env.production -f docker-compose.prod.yml up -d --build
```

Startup behavior:
- `postgres` binds strictly to `127.0.0.1:5432` and initializes `uuid-ossp` + `pg_trgm`.
- `backend` runs `alembic upgrade head`, seeds `7 acquisition_channels` + `5 sources` idempotently (`python -m app.db.seed`), and starts `uvicorn` as non-root `appuser`.
- `frontend` serves the standalone Next.js 15 build as non-root `nextjs` on `127.0.0.1:3000`.

### Smoke Checks
```bash
docker compose -f docker-compose.prod.yml ps
curl -fsS -i http://127.0.0.1:8000/api/v1/health
curl -fsS -H "X-Operator-Token: <OPERATOR_SECRET_KEY>" http://127.0.0.1:8000/api/v1/metrics | jq .
```

---

## 6. Encrypted Backups & Offsite Sync (Backblaze B2 / S3)

1. Configure `rclone` remote once (`rclone config`) for Backblaze B2 or S3 (`b2:brahmastra-backups`).
2. Test an immediate backup run:
   ```bash
   set -a && source /opt/brahmastra/.env.production && set +a
   sudo -E COMPOSE_FILE=/opt/brahmastra/docker-compose.prod.yml \
     /opt/brahmastra/infra/scripts/backup_postgres.sh
   ```
3. Schedule nightly encrypted backups at **03:15 UTC** via `/etc/cron.d/brahmastra-backup`:
   ```cron
   15 3 * * * root set -a && . /opt/brahmastra/.env.production && set +a && COMPOSE_FILE=/opt/brahmastra/docker-compose.prod.yml /opt/brahmastra/infra/scripts/backup_postgres.sh >> /var/log/brahmastra-backup.log 2>&1
   ```
   Local backups older than **14 days** are pruned automatically after ciphertext verification and optional `rclone` upload.

---

## 7. Disaster-Recovery Verification Procedure

Always test restore into a **scratch database** before touching live data:

```bash
set -a && source /opt/brahmastra/.env.production && set +a

# 1. Create a temporary verification database
docker compose -f /opt/brahmastra/docker-compose.prod.yml exec -T postgres \
  psql -U "${POSTGRES_USER}" -d postgres -c "DROP DATABASE IF EXISTS brahmastra_dr_test; CREATE DATABASE brahmastra_dr_test;"

# 2. Decrypt and restore the latest encrypted backup into the scratch DB
LATEST_ENC="$(ls -t /var/backups/brahmastra/brahmastra-*.sql.gz.* | head -n 1)"
COMPOSE_FILE=/opt/brahmastra/docker-compose.prod.yml \
  /opt/brahmastra/infra/scripts/restore_postgres.sh "${LATEST_ENC}" brahmastra_dr_test

# 3. Tear down the verification scratch DB once counts are confirmed
docker compose -f /opt/brahmastra/docker-compose.prod.yml exec -T postgres \
  psql -U "${POSTGRES_USER}" -d postgres -c "DROP DATABASE brahmastra_dr_test;"
```
