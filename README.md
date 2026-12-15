# Clavis — one-gateway personal vault (Web App, zero-knowledge backend)

One master password opens everything: passwords, bank/UPI details, IDs (Aadhaar/PAN/passport), cards, Wi-Fi, subscriptions, notes — plus family sharing, a server-side legacy hand-over, server-sealed time capsules, expiry reminders and a password generator.

**Style A "Midnight Vault"**, mobile-first: bottom thumb-navigation, sticky search, category chips, FAB add button, 1-column cards and full-screen sheets on phones. Style previews live in `style-previews.html` (A/B/C/D mockups).

## Run it (secure mode — recommended)

```bash
cd clavis
node server/server.js
```

The server listens on `0.0.0.0:8123` and auto-uses HTTPS when `server/cert.pem` + `server/key.pem` exist (a self-signed cert for this Mac's LAN IP is included/generated — regenerate for a new IP with openssl, SAN must include the IP).

- **On this Mac:** http://localhost:8123 (secure context anyway)
- **On your phone (same Wi-Fi):** https://192.168.0.4:8123 — accept the self-signed certificate warning once; strong encryption (WebCrypto) only runs on HTTPS/localhost. Plain HTTP on a LAN IP will block account crypto by design.

Opening `index.html` as a file also works for the **Local demo PIN** mode (device-only, demo-grade cipher).

## Accounts & security architecture (zero-knowledge)

```
Master password (never leaves device)
  └─ PBKDF2-SHA256, 600k rounds + random salt ──► master key
        ├─ SHA256(master key) ..............► login verifier sent to server
        ├─ wraps random vault key (AES-256-GCM) ──► server stores wrapped key only
        └─ wraps ECDH P-256 private key ────► server stores wrapped key + public key
Vault JSON ── AES-256-GCM with vault key ──► server stores ciphertext blob only
```

- **Sync:** login unwraps the vault key on-device, decrypts the server blob, edits re-encrypt + PUT. Server never sees readable data.
- **Family sharing:** owner wraps the vault key for a member via ECDH(owner private, member public) → HKDF → AES-GCM. Member unwraps with their own key and gets a read-only preview of items marked “Shared with family”. Revoking = delete share (already-copied keys can't be recalled — re-share with a rotated vault in a future version).
- **Legacy:** trusted person (must have an account) + inactivity days. Server tracks `lastActive` heartbeat (on unlock / “I’m here”); a claim returns the wrapped key **only after the deadline**. Early claims get 403.
- **Time capsules (server-sealed):** capsule payload encrypted with a random key; the server seals that key (AES-GCM under a persisted server secret in `server/.server-secret`) and releases it only at/after `unlockAt`.
- **Export:** account mode exports an **encrypted** backup (`tijori-encrypted-backup-v1`); Local demo mode still exports plain JSON with a warning.
- **Session:** bearer token (7 days, hashed at rest), auto-lock after 5 min, secrets masked, clipboard auto-clear, CSP + `nosniff` headers, PIN lockout in demo mode.

### Honest limitations of this prototype
- Self-signed cert for LAN phones. Production options: (a) VPS + Docker/Caddy + Let's Encrypt (`DEPLOY.md`, JSON file DB), or (b) **serverless: Cloud Run + Neon Postgres + Secret Manager** (`DEPLOY-SERVERLESS.md`) — set `DATABASE_URL` + `CLAVIS_SERVER_SECRET` and storage switches to Postgres automatically. Still TODO for production: rate-limiting and email recovery flows.
- One active session per user (new login replaces the old token).
- Server secret + data file must be backed up/protected like any server secret; capsules sealed with it can't open if it's lost.
- Forgotten master password = vault unrecoverable (by design). Keep an encrypted export + password copy offline.
- Local demo PIN mode remains XOR-obfuscated for convenience only — don't store real secrets there.

## Tests

```bash
# backend end-to-end (throwaway instance)
CLAVIS_NO_TLS=1 CLAVIS_PORT=8899 CLAVIS_DATA=/tmp/tijori-test.json node server/server.js &
node server/test-integration.cjs http://127.0.0.1:8899   # 21 checks: auth, vault sync, family ECDH share, legacy block, capsule seal/open
```

## Project structure

```
clavis/
├── index.html          # gateway (account + local demo), dashboard, family, capsule/legacy, generator, settings
├── styles.css          # Style A Midnight Vault, mobile app shell (bottom nav, FAB, chips, sheets)
├── crypto-utils.js     # WebCrypto: PBKDF2, AES-256-GCM, ECDH/HKDF sharing (browser + Node testable)
├── app.js              # vault UI/logic, account auth, sync, sharing, legacy claims, capsules
├── style-previews.html # A/B/C/D style mockups used to pick the design
├── api/[...path].js    # Vercel catch-all function → server handler (see DEPLOY-VERCEL.md)
├── vercel.json         # Vercel function config (sin1 region, 60s)
└── server/
    ├── server.js       # Node API + static + optional TLS (storage via storage.js)
    ├── storage.js      # File (JSON) or Postgres (Neon/Supabase) storage — DATABASE_URL switches
    ├── test-integration.cjs
    ├── cert.pem / key.pem   # self-signed LAN cert (regenerate per IP)
    └── data.json / .server-secret  # created at runtime — DO NOT share/commit
```

Frontend: plain HTML/CSS/JS. Backend: Node + `pg` (Postgres mode only; file mode needs no deps).
