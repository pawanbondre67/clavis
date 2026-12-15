# Deploy Clavis on Vercel (+ Neon Postgres)

Result: `https://vault.pawann.space` served by Vercel (same account as your
portfolio project), API as a Vercel Node.js function, data in Neon Postgres.

**Never paste your database URL or server secret into chat/git/screenshots.
Set them only in the Vercel project Environment Variables.**

## Pieces

| Part | Where |
|---|---|
| Static app (`index.html`, styles, JS) | Vercel project root = `clavis/` |
| API `/api/*` | `api/index.js` function + `vercel.json` rewrite (`/api/:path*` → `/api/index?__clavis_path=:path*`) → `server/server.js` handler (stateless: loads DB from Postgres per request, saves before responding). Note: plain Vercel catch-all files only match one path segment, hence the explicit rewrite. |
| Database | Neon Postgres via `DATABASE_URL` (server resolves `sin1` region in `vercel.json`, next to Neon Singapore) |
| Capsule secret | `CLAVIS_SERVER_SECRET` env var in Vercel settings |

## 1. Neon database (free, no card)

1. neon.tech → New project `tijori`, region **Singapore**
2. Copy the **pooled** connection string (`...pooler.ap-southeast-1.aws.neon.tech...?sslmode=require`)
3. Save it in your password manager

## 2. Create the Vercel project

1. vercel.com → Add New → Project → import your repo
2. **Root Directory: blank / repository root** (the app files, `vercel.json` and `api/` are at the repo root)
3. Framework preset: **Other** (no build command; output is the static root)

## 3. Environment variables (Production)

Settings → Environment Variables, add:

```
DATABASE_URL            = <your Neon pooled connection string>
CLAVIS_SERVER_SECRET    = <output of: openssl rand -hex 32  (run on your Mac, paste here only)>
CLAVIS_NO_TLS           = 1
```

Never reuse an existing password as the server secret. If you rotate it later,
capsules sealed with the old secret cannot open — keep old values until those expire.

## 4. Deploy

Deployments → Deploy. Then test `<your-project>.vercel.app/api/health`
(expected `{"ok":true,...}`), open the site, **Create account**.

## 5. Attach the subdomain (your portfolio stays untouched)

1. Project → Settings → Domains → Add **`vault.pawann.space`**
2. Namecheap → `pawann.space` → Advanced DNS → add the record Vercel shows
   (typically `CNAME  vault  →  cname.vercel-dns.com`)
   Do **not** change the root/`www` records pointing at your portfolio project.
3. Wait for propagation (`dig vault.pawann.space`), Vercel issues HTTPS automatically.

## 6. Migrate existing data (optional)

Home server: log in → Settings → Export (encrypted backup).
Vercel site: create the account with the **same email + master password** → Settings → Import.

## Limits & costs (Hobby, checked Dec 2026)

- Personal/non-commercial use only on Hobby (a paid/team use would need Pro)
- 1M function invocations/mo, 100 GB transfer, function max duration 300s
  (this project sets 60s — requests finish in well under a second + DB wake)
- Neon free: 100 CU-hours/project/mo, 1 GB storage, compute scales to zero
  (first login after idle may take a few seconds while Neon wakes)
- Request/response body limit is 4.5 MB — fine for a personal vault

## Backups & rollback

- Neon: manual snapshot before deploys; ~6h point-in-time history on free
- Export script from your Mac:
  `DATABASE_URL=<pooled-url> node server/export-state.cjs backup.json` (keep private)
- Rollback: Deployments → previous deployment → Promote to Production

## Troubleshooting

- `500` on `/api/health` → check env vars are set for **Production** and redeploy
  (env changes need a new deployment to apply)
- Login fails but health works → Neon pooled URL wrong, or project suspended for
  monthly compute/egress quota (resumes next month; check Neon console)
- Capsule open fails after secret change → old secret rotated; restore the old value
  temporarily (see note in step 3)
- Domain pending → DNS record for `vault` hasn't propagated; `dig vault.pawann.space`
- 404 / Vercel login redirect on the `*.vercel.app` URL → Deployment Protection is on:
  Settings → Deployment Protection → turn **Vercel Authentication** off, or keep it on
  with Standard Protection and use only your production domain `vault.pawann.space`
  (production domains stay public; generated `*.vercel.app` URLs remain gated by design)
