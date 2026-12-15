# Deploy Clavis permanently on the cloud (VPS + Docker + Caddy)

Result: `https://vault.pawann.space` works from any device/network, 24×7, Mac can stay off.
(The root domain `pawann.space` keeps serving your Vercel portfolio untouched.)
Caddy terminates HTTPS (automatic Let's Encrypt certificate). The Node app container
only listens internally on 8123 and stores everything in a persistent Docker volume.

## Free hosting options (checked Dec 2026)

### Recommended: Oracle Cloud Always Free VM — ₹0, no code changes
The steps below work unchanged on a free Oracle VM (persistent disk included).

1. Sign up at oracle.com/cloud/free. **Home region cannot be changed later** — pick the
   nearest (e.g. Mumbai `ap-mumbai-1` or Hyderabad `ap-hyderabad-1`). Signup asks for a
   card for identity/trial verification; stay within Always Free shapes and set a budget
   alert so you can never be charged accidentally.
2. Create instance: `VM.Standard.A1.Flex`, **2 OCPU / 12 GB** (current free allowance),
   Ubuntu image, public IPv4, save the SSH key.
   If you get "out of host capacity", try another availability domain or retry later.
3. In the VCN security list, allow inbound TCP **22, 80, 443** from `0.0.0.0/0`.
4. Continue with DNS + steps 1–5 below on that VM.
5. Caveats: Oracle may reclaim *idle* Always Free VMs (very low CPU/network/memory for
   7+ days) — keep encrypted backups (see Backups). Free-tier limits can also change
   (the A1 allowance was reduced in 2026), so keep exports.

### Tested but NOT free-safe for this app: Render / Cloud Run free tiers
- **Render Free** web services spin down after 15 min idle and their filesystem is
  ephemeral — `data.json` + `.server-secret` are **lost** on spin-down/redeploy, and
  free Render Postgres expires after 30 days. Demo only, never for a real vault.
- **Google Cloud Run** free tier is real (2M requests/mo class allowances, billing
  account + card required, overage is billed — set budget alerts), but containers are
  ephemeral and may scale out, so the JSON-file DB would need a refactor to an external
  Postgres (e.g. **Neon Free**: 100 CU-hours/project/month, 1 GB storage, 5 GB egress,
  scale-to-zero cold starts) before it can host Clavis safely. Ask for that refactor
  if you prefer the serverless route.

## You need

1. A **domain** (any registrar; a subdomain like `vault.example.com` also works)
2. A small **Ubuntu VPS** (22.04/24.04, 1 CPU / 1 GB RAM is enough) — any provider
3. ~15 minutes

## Steps

### 1. Point DNS at the VPS
Your main domain **pawann.space** (root + `www`) is your portfolio on Vercel —
**do not touch those records.** Clavis runs on a subdomain instead.

In **Namecheap → pawann.space → Advanced DNS**, add one record:

```
Type: A    Host: vault    Value: <VPS public IP>    TTL: Automatic
```

Wait until `dig +short vault.pawann.space` shows the VPS IP.

### 2. Install Docker on the VPS

```bash
ssh ubuntu@<VPS_IP>
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER && newgrp docker
# firewall: only SSH + web
sudo ufw allow 22/tcp && sudo ufw allow 80/tcp && sudo ufw allow 443/tcp && sudo ufw --force enable
```

### 3. Copy the app and set your domain

```bash
# from your Mac, in the parent folder of clavis/
rsync -av --exclude server/data.json --exclude server/.server-secret \
      --exclude server/cert.pem --exclude server/key.pem \
      clavis/ ubuntu@<VPS_IP>:~/clavis/
ssh ubuntu@<VPS_IP>
cd ~/clavis
# Caddyfile is already configured for vault.pawann.space — just verify:
grep -A2 '^vault.pawann.space' Caddyfile
```

### 4. Launch

```bash
docker compose up -d --build
docker compose ps
docker compose logs -f clavis caddy    # Caddy fetches the certificate on first start
```

### 5. Use it

Open `https://vault.pawann.space` on any device → **Create account** (fresh cloud vault).
Your portfolio at `https://pawann.space` is unaffected.

**Migrating existing LAN data (optional):** on the old server, log in →
Settings → Export (encrypted backup). On the cloud, create an account with the
**same email + master password**, log in, then Settings → Import that file.

## Backups (important)

Your data + capsule sealing secret live in the `clavis_data` volume:

```bash
docker run --rm -v clavis_clavis_data:/data -v "$PWD":/backup alpine \
  cp /data/data.json /data/.server-secret /backup/
```

Back up **both files together**, off-server. Losing `.server-secret` makes
sealed time capsules unopenable; losing `data.json` loses the vaults.

## Updates

```bash
rsync -av --exclude server/data.json --exclude server/.server-secret \
      --exclude server/cert.pem --exclude server/key.pem \
      clavis/ ubuntu@<VPS_IP>:~/clavis/
ssh ubuntu@<VPS_IP> 'cd ~/clavis && docker compose up -d --build'
```

## Alternative: Serverless (Cloud Run + Neon) — implemented

The storage refactor is done: set `DATABASE_URL` (Neon/Supabase Postgres) and
`CLAVIS_SERVER_SECRET` (Secret Manager) and the same server runs on Cloud Run
with no local files. Full step-by-step in **[DEPLOY-SERVERLESS.md](DEPLOY-SERVERLESS.md)**.
Render/Railway/Fly free tiers remain unsuitable as-is (ephemeral disks).

## Troubleshooting

- `docker compose logs caddy` — certificate errors usually mean DNS hasn't propagated yet
- `curl -I https://vault.pawann.space` from anywhere should return the app
- Phone shows encryption errors? The page must be the real `https://` domain — LAN IPs and self-signed certs won't give WebCrypto on other networks
