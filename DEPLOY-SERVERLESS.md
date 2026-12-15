# Deploy Clavis on serverless — Cloud Run + Neon Postgres + Secret Manager

Result: `https://vault.pawann.space` on Google Cloud Run (Mumbai region),
data in Neon Postgres (Singapore), secrets in Google Secret Manager.
Your portfolio at `pawann.space` (Vercel) is untouched.

**Security rule for this whole guide: never paste your database URL or the
server secret into chat, screenshots, or git. Use only the Google/Neon consoles
and files on your own Mac (deleted after use).**

## How the pieces map to the code

| Piece | Code/config |
|---|---|
| App container | `Dockerfile` (existing) — `npm ci`, runs `server/server.js` on `$CLAVIS_PORT` |
| Database | `DATABASE_URL` set → `server/storage.js` uses Postgres tables `tijori_users/vaults/shares/legacies/capsules/sessions`; unset → local JSON file (dev/VPS mode unchanged) |
| Capsule secret | `CLAVIS_SERVER_SECRET` env var (from Secret Manager) instead of `.server-secret` file |
| TLS/domain | Cloud Run domain mapping + Namecheap DNS for `vault.pawann.space` |

## 1. Create the Neon database (free, no card)

1. neon.tech → sign up → New project `tijori`, region **Singapore** (`ap-southeast-1`)
2. Copy the **pooled** connection string (contains `-pooler.`), it looks like
   `postgresql://user:pass@ep-....pooler.ap-southeast-1.aws.neon.tech/neondb?sslmode=require`
3. Save it in your password manager. (Local test, optional:
   `DATABASE_URL=... node server/server.js` from `clavis/`)

## 2. Prepare Google Cloud

1. console.cloud.google.com → create/select a project (note its **Project ID** and **project number**)
2. Billing → link a billing account → **Budgets & alerts → create a $1/month budget alert** (email you)
3. Enable APIs: Cloud Run, Cloud Build, Artifact Registry, Secret Manager

## 3. Create the two secrets

On your Mac (terminal):

```bash
# Capsule-sealing secret — generate, never reuse a password here
openssl rand -hex 32 > /tmp/clavis-server-secret.txt

# Database URL — write your Neon pooled string into this file with your editor
# (single line, no quotes, no trailing newline if possible), then:
gcloud secrets create clavis-database-url --replication-policy=automatic --data-file=/path/to/neon-url.txt
gcloud secrets create clavis-server-secret --replication-policy=automatic --data-file=/tmp/clavis-server-secret.txt
rm /tmp/clavis-server-secret.txt /path/to/neon-url.txt

# Let the Cloud Run default service account read ONLY these two secrets
PROJECT_NUMBER=<your project number>
for s in clavis-database-url clavis-server-secret; do
  gcloud secrets add-iam-policy-binding $s \
    --member=serviceAccount:$PROJECT_NUMBER-compute@developer.gserviceaccount.com \
    --role=roles/secretmanager.secretAccessor
done
```

## 4. Build and deploy

```bash
# Artifact Registry repo (one-time)
gcloud artifacts repositories create tijori --repository-format=docker --location=asia-south1

# From the clavis/ folder (.gcloudignore keeps data/secrets out):
gcloud builds submit --tag asia-south1-docker.pkg.dev/<PROJECT_ID>/tijori/tijori:latest .

gcloud run deploy tijori \
  --image asia-south1-docker.pkg.dev/<PROJECT_ID>/tijori/tijori:latest \
  --region asia-south1 --platform managed \
  --port 8123 --memory 512Mi --cpu 1 \
  --min-instances 0 --max-instances 1 --timeout 60 \
  --allow-unauthenticated \
  --set-secrets DATABASE_URL=clavis-database-url:latest,CLAVIS_SERVER_SECRET=clavis-server-secret:latest \
  --set-env-vars CLAVIS_NO_TLS=1
```

Open the `*.run.app` URL shown → Create account (fresh cloud vault, or import
an encrypted backup exported from the home server with the same email/password).

## 5. Attach your domain (Namecheap DNS)

1. Cloud Run console → your service → **Manage custom domains → Create mapping → `vault.pawann.space`**
   Google shows: a **CNAME** target (usually `ghs.googlehosted.com`) and a **TXT** verification record
2. Namecheap → `pawann.space` → Advanced DNS → add exactly those two records for host `vault`
   (don't touch the root/`www` Vercel records)
3. Wait for propagation (`dig vault.pawann.space`), Google then issues the managed certificate

## 6. Backups + restore drill (do this once, then before deploys)

- **Neon:** manual snapshot before every deploy (console → project → Snapshots);
  free plan also keeps ~6h point-in-time history. Scale-to-zero + 100 CU-hours/month
  is plenty for personal use — monitor usage in the Neon console.
- **Export script:** `DATABASE_URL=... node server/export-state.cjs backup.json`
  (treat the file like a password; vault contents inside are still encrypted)
- **Restore drill:** Neon → restore a snapshot/time into a **new branch** → copy that
  branch's connection string → new version of the `clavis-database-url` secret →
  redeploy/rollback the Cloud Run revision → log in and confirm your vault opens.
  Rollback any time: Cloud Run console → Revisions → route traffic to the previous revision.

## Cost guardrails (keep it ₹0)

- Cloud Run: `min-instances=0`, `max-instances=1`, request-based free allowances
  (2M requests/month class limits) — personal use is nowhere near them
- $1 billing budget alert from step 2; check Billing monthly once
- Neon: scale-to-zero is always on in free tier; if compute suspends for the month,
  it resumes next month — data is never deleted by limits

## Troubleshooting

- First load takes ~10s: normal cold start (container + Neon wake). Login PBKDF2 happens on-device after.
- `storage save failed` in logs: check the DATABASE_URL secret version and that the
  service account can read it; Neon project must not be paused/suspended
- Certificate pending: domain mapping verification TXT/CNAME not propagated yet (`dig`)
- Capsule errors after secret rotation: capsules sealed with the old secret can't open —
  backup the old secret version name; Secret Manager keeps old versions, you can pin
  `CLAVIS_SERVER_SECRET=clavis-server-secret:<old-version>` while handling old capsules
