/* Clavis backend — zero-knowledge server.
   The server stores ONLY ciphertext: wrapped vault keys, encrypted vault
   blobs, ECDH-wrapped shares, and server-sealed time-capsule keys.
   It never receives master passwords or vault keys in readable form.
   Capsule keys are sealed server-side (AES-GCM, key derived from the
   server secret) and released only after unlockAt.
   Storage: Postgres when DATABASE_URL is set (Cloud Run + Neon, see
   DEPLOY-SERVERLESS.md), otherwise a local JSON file (dev / Docker VPS).
   Capsule secret: CLAVIS_SERVER_SECRET env (Secret Manager) or a file. */
'use strict';
const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { createStorage } = require('./storage');
const ROOT = path.join(__dirname, '..');
const SECRET_FILE = process.env.CLAVIS_SECRET_FILE || path.join(__dirname, '.server-secret');
const PORT = parseInt(process.env.CLAVIS_PORT || process.env.PORT || '8123', 10);
const HOST = process.env.CLAVIS_HOST || '0.0.0.0';
const CERT = process.env.CLAVIS_CERT || path.join(__dirname, 'cert.pem');
const KEY = process.env.CLAVIS_KEY || path.join(__dirname, 'key.pem');
const useTls = process.env.CLAVIS_NO_TLS !== '1' && fs.existsSync(CERT) && fs.existsSync(KEY);

let db = { users: [], vaults: {}, shares: [], legacies: [], capsules: [], sessions: [] };
let storage = null;
let saveTimer = null;
let saveChain = Promise.resolve();
let dbDirty = false;
const IS_SERVERLESS = !!process.env.VERCEL;
function enqueueSave() {
  const run = saveChain.then(async () => {
    if (!storage) return;
    dbDirty = false;
    await storage.save(db);
  });
  saveChain = run.catch((e) => console.error('[clavis] storage save failed:', e.message));
  return saveChain;
}
function saveDb() {
  dbDirty = true;
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => { enqueueSave(); }, 30);
}
// Serverless safety: wait for pending writes before a response completes,
// otherwise the function instance may freeze/terminate mid-save.
async function flushSave() {
  if (saveTimer) { clearTimeout(saveTimer); saveTimer = null; }
  if (!dbDirty) return saveChain;
  return enqueueSave();
}
function wrapResponseFlush(res) {
  const origEnd = res.end.bind(res);
  let flushing = false;
  res.end = (...args) => {
    if (flushing) return origEnd(...args);
    flushing = true;
    flushSave().then(() => origEnd(...args)).catch(() => origEnd(...args));
  };
}
let serverSecret = process.env.CLAVIS_SERVER_SECRET || '';
if (!serverSecret) {
  try {
    fs.mkdirSync(path.dirname(SECRET_FILE), { recursive: true });
    if (!fs.existsSync(SECRET_FILE)) fs.writeFileSync(SECRET_FILE, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
    serverSecret = fs.readFileSync(SECRET_FILE, 'utf8').trim();
  } catch {
    // Read-only/ephemeral filesystem (serverless without env secret):
    // fall back to an instance-local secret. Production MUST set
    // CLAVIS_SERVER_SECRET (Vercel env / Secret Manager) — capsules sealed
    // under an ephemeral secret would not survive instance changes.
    serverSecret = crypto.randomBytes(32).toString('hex');
    console.warn('[clavis] WARNING: no CLAVIS_SERVER_SECRET set and secret file unavailable — using ephemeral secret.');
  }
}
const sealingKey = crypto.scryptSync(serverSecret, 'tijori-capsule-sealing-v1', 32);

const DAY = 86400000;
const nowIso = () => new Date().toISOString();
const uid = () => crypto.randomBytes(9).toString('hex');
const tokenHash = (t) => crypto.createHash('sha256').update(t).digest('hex');
const DUMMY_SALT = Buffer.from('tijori-dummy-salt-32-bytes!!!').toString('base64');

function sealCapsuleKey(keyB64) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', sealingKey, iv);
  const ct = Buffer.concat([c.update(Buffer.from(keyB64, 'base64')), c.final()]);
  return { iv: iv.toString('base64'), ct: ct.toString('base64'), tag: c.getAuthTag().toString('base64') };
}
function unsealCapsuleKey(sealed) {
  const d = crypto.createDecipheriv('aes-256-gcm', sealingKey, Buffer.from(sealed.iv, 'base64'));
  d.setAuthTag(Buffer.from(sealed.tag, 'base64'));
  return Buffer.concat([d.update(Buffer.from(sealed.ct, 'base64')), d.final()]).toString('base64');
}
function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (ch) => { size += ch.length; if (size > 5 * 1024 * 1024) { reject(new Error('too large')); req.destroy(); } chunks.push(ch); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}); } catch { reject(new Error('bad json')); } });
    req.on('error', reject);
  });
}
function authUser(req) {
  const h = req.headers.authorization || '';
  if (!h.startsWith('Bearer ')) return null;
  const hash = tokenHash(h.slice(7));
  const s = db.sessions.find((x) => x.tokenHash === hash);
  if (!s || new Date(s.expiresAt) < new Date()) return null;
  return db.users.find((u) => u.id === s.userId) || null;
}
function makeSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  db.sessions = db.sessions.filter((s) => s.userId !== userId);
  db.sessions.push({ tokenHash: tokenHash(token), userId, expiresAt: new Date(Date.now() + 7 * DAY).toISOString() });
  saveDb();
  return token;
}
const byEmail = (email) => db.users.find((u) => u.email === String(email || '').toLowerCase().trim());
const publicUser = (u) => ({ id: u.id, email: u.email, name: u.name });
function legacyView(l, viewer) {
  const ready = Date.now() >= new Date(l.deadline).getTime();
  const isOwner = viewer.id === l.ownerId;
  const isTrusted = viewer.id === l.trustedId;
  return {
    id: l.id, ownerEmail: byEmail(db.users.find((u) => u.id === l.ownerId)?.email)?.email,
    trustedEmail: byEmail(db.users.find((u) => u.id === l.trustedId)?.email)?.email,
    inactivityDays: l.inactivityDays, lastActive: l.lastActive, deadline: l.deadline, ready,
    message: l.message || '',
    wrappedKey: (ready && isTrusted) ? l.wrappedKey : undefined,
    context: (ready && isTrusted) ? l.context : undefined,
    role: isOwner ? 'owner' : 'trusted',
  };
}

async function api(req, res, url) {
  const p = url.pathname, m = req.method;
  const needBlob = (o) => o && typeof o.iv === 'string' && typeof o.ct === 'string' && o.iv.length < 100 && o.ct.length < 2000000;

  if (p === '/api/health' && m === 'GET') return sendJson(res, 200, { ok: true, tls: useTls, time: nowIso() });

  if (p === '/api/auth/register' && m === 'POST') {
    const b = await readBody(req);
    const email = String(b.email || '').toLowerCase().trim();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return sendJson(res, 400, { error: 'Enter a valid email.' });
    if (byEmail(email)) return sendJson(res, 409, { error: 'An account with this email already exists. Log in instead.' });
    if (!needBlob(b.wrappedVaultKey) || !needBlob(b.wrappedPrivateKey) || typeof b.salt !== 'string' || b.salt.length < 20 || !b.publicKey?.x || !b.publicKey?.y) {
      return sendJson(res, 400, { error: 'Missing encryption fields. Update the app and try again.' });
    }
    const user = {
      id: uid(), name: String(b.name || '').slice(0, 60), email,
      salt: b.salt, iterations: Math.min(2000000, Math.max(50000, parseInt(b.iterations, 10) || 600000)),
      verifier: b.verifier, wrappedVaultKey: b.wrappedVaultKey, wrappedPrivateKey: b.wrappedPrivateKey,
      publicKey: b.publicKey, createdAt: nowIso(),
    };
    db.users.push(user); saveDb();
    return sendJson(res, 201, { token: makeSession(user.id), user: publicUser(user) });
  }

  if (p === '/api/auth/prelogin' && m === 'POST') {
    const b = await readBody(req);
    const u = byEmail(b.email);
    return sendJson(res, 200, { salt: u ? u.salt : DUMMY_SALT, iterations: u ? u.iterations : 600000 });
  }

  if (p === '/api/auth/login' && m === 'POST') {
    const b = await readBody(req);
    const u = byEmail(b.email);
    const ok = u && Buffer.from(String(b.verifier || '')).length === Buffer.from(String(u.verifier)).length &&
      crypto.timingSafeEqual(Buffer.from(String(b.verifier || '')), Buffer.from(String(u.verifier)));
    if (!ok) return sendJson(res, 401, { error: 'Email or master password is incorrect.' });
    return sendJson(res, 200, {
      token: makeSession(u.id), user: publicUser(u), wrappedVaultKey: u.wrappedVaultKey,
      wrappedPrivateKey: u.wrappedPrivateKey, publicKey: u.publicKey, salt: u.salt, iterations: u.iterations,
    });
  }

  const me = authUser(req);
  if (p.startsWith('/api/') && !me) return sendJson(res, 401, { error: 'Please log in again.' });

  if (p === '/api/vault' && m === 'GET') {
    const v = db.vaults[me.id];
    return sendJson(res, 200, v ? { blob: { iv: v.iv, ct: v.ct }, version: v.version, updatedAt: v.updatedAt } : { blob: null, version: 0 });
  }
  if (p === '/api/vault' && m === 'PUT') {
    const b = await readBody(req);
    if (!needBlob(b.blob)) return sendJson(res, 400, { error: 'Invalid vault blob.' });
    const prev = db.vaults[me.id];
    const v = { iv: b.blob.iv, ct: b.blob.ct, version: (prev?.version || 0) + 1, updatedAt: nowIso() };
    db.vaults[me.id] = v; saveDb();
    return sendJson(res, 200, { version: v.version, updatedAt: v.updatedAt });
  }
  if (p === '/api/users/public' && m === 'GET') {
    const u = byEmail(url.searchParams.get('email'));
    if (!u) return sendJson(res, 404, { error: 'No Clavis account with that email yet. They must register first.' });
    return sendJson(res, 200, { publicKey: u.publicKey, name: u.name });
  }

  if (p === '/api/family/shares' && m === 'POST') {
    const b = await readBody(req);
    const member = byEmail(b.memberEmail);
    if (!member) return sendJson(res, 404, { error: 'That person has no Clavis account yet.' });
    if (member.id === me.id) return sendJson(res, 400, { error: 'You cannot share with yourself.' });
    if (!needBlob(b.wrappedKey) || !b.context) return sendJson(res, 400, { error: 'Missing wrapped key.' });
    const share = { id: uid(), ownerId: me.id, memberId: member.id, wrappedKey: b.wrappedKey, context: String(b.context), createdAt: nowIso() };
    db.shares.push(share); saveDb();
    return sendJson(res, 201, { id: share.id });
  }
  if (p === '/api/family/shares' && m === 'GET') {
    const get = (u) => ({ id: u.id, email: u.email, name: u.name });
    const ownerOf = (id) => db.users.find((u) => u.id === id);
    return sendJson(res, 200, {
      incoming: db.shares.filter((s) => s.memberId === me.id).map((s) => ({ id: s.id, owner: get(ownerOf(s.ownerId)), ownerPublicKey: ownerOf(s.ownerId).publicKey, wrappedKey: s.wrappedKey, context: s.context, createdAt: s.createdAt })),
      outgoing: db.shares.filter((s) => s.ownerId === me.id).map((s) => ({ id: s.id, member: get(ownerOf(s.memberId)), createdAt: s.createdAt })),
    });
  }
  if (p.startsWith('/api/family/shares/') && m === 'DELETE') {
    const id = p.split('/').pop();
    const s = db.shares.find((x) => x.id === id && (x.ownerId === me.id || x.memberId === me.id));
    if (!s) return sendJson(res, 404, { error: 'Share not found.' });
    db.shares = db.shares.filter((x) => x.id !== id); saveDb();
    return sendJson(res, 200, { ok: true });
  }
  if (p === '/api/family/shared-vault' && m === 'GET') {
    const owner = byEmail(url.searchParams.get('ownerEmail'));
    const share = owner && db.shares.find((s) => s.ownerId === owner.id && s.memberId === me.id);
    const v = owner && db.vaults[owner.id];
    if (!share || !v) return sendJson(res, 403, { error: 'No active share from that person, or their vault is empty.' });
    return sendJson(res, 200, { blob: { iv: v.iv, ct: v.ct }, version: v.version, updatedAt: v.updatedAt });
  }

  if (p === '/api/legacy' && m === 'POST') {
    const b = await readBody(req);
    const trusted = byEmail(b.trustedEmail);
    if (!trusted) return sendJson(res, 404, { error: 'Your trusted person must have a Clavis account with that email.' });
    if (trusted.id === me.id) return sendJson(res, 400, { error: 'Choose a different trusted person.' });
    if (!needBlob(b.wrappedKey) || !b.context) return sendJson(res, 400, { error: 'Missing wrapped key.' });
    const days = Math.min(3650, Math.max(1, parseInt(b.inactivityDays, 10) || 90));
    const lastActive = nowIso();
    const rec = {
      id: (db.legacies.find((l) => l.ownerId === me.id)?.id) || uid(), ownerId: me.id, trustedId: trusted.id,
      wrappedKey: b.wrappedKey, context: String(b.context), inactivityDays: days,
      message: String(b.message || '').slice(0, 2000), lastActive, deadline: new Date(Date.now() + days * DAY).toISOString(),
    };
    db.legacies = db.legacies.filter((l) => l.ownerId !== me.id); db.legacies.push(rec); saveDb();
    return sendJson(res, 200, legacyView(rec, me));
  }
  if (p === '/api/legacy/mine' && m === 'GET') {
    return sendJson(res, 200, {
      asOwner: db.legacies.filter((l) => l.ownerId === me.id).map((l) => legacyView(l, me)),
      asTrusted: db.legacies.filter((l) => l.trustedId === me.id).map((l) => legacyView(l, me)),
    });
  }
  if (p === '/api/legacy/heartbeat' && m === 'POST') {
    const l = db.legacies.find((x) => x.ownerId === me.id);
    if (!l) return sendJson(res, 404, { error: 'No legacy plan set.' });
    l.lastActive = nowIso(); l.deadline = new Date(Date.now() + l.inactivityDays * DAY).toISOString(); saveDb();
    return sendJson(res, 200, legacyView(l, me));
  }
  if (p === '/api/legacy/claim' && m === 'POST') {
    const b = await readBody(req);
    const owner = byEmail(b.ownerEmail);
    const l = owner && db.legacies.find((x) => x.ownerId === owner.id && x.trustedId === me.id);
    if (!l) return sendJson(res, 403, { error: 'You are not the trusted person for that vault.' });
    if (Date.now() < new Date(l.deadline).getTime()) {
      return sendJson(res, 403, { ready: false, deadline: l.deadline, error: `Not yet — the owner is still within their ${l.inactivityDays}-day window (until ${l.deadline.slice(0, 10)}).` });
    }
    return sendJson(res, 200, { ready: true, wrappedKey: l.wrappedKey, context: l.context, ownerPublicKey: owner.publicKey, message: l.message || '' });
  }
  if (p === '/api/legacy/vault' && m === 'GET') {
    const owner = byEmail(url.searchParams.get('ownerEmail'));
    const l = owner && db.legacies.find((x) => x.ownerId === owner.id && x.trustedId === me.id);
    const v = owner && db.vaults[owner.id];
    if (!l || !v || Date.now() < new Date(l.deadline).getTime()) return sendJson(res, 403, { error: 'Legacy access is not available yet.' });
    return sendJson(res, 200, { blob: { iv: v.iv, ct: v.ct }, version: v.version, updatedAt: v.updatedAt });
  }

  if (p === '/api/capsules' && m === 'POST') {
    const b = await readBody(req);
    if (!b.title || !b.unlockAt || !needBlob(b) || !b.capsuleKey) return sendJson(res, 400, { error: 'Missing capsule fields.' });
    if (isNaN(new Date(b.unlockAt))) return sendJson(res, 400, { error: 'Invalid unlock date.' });
    const cap = {
      id: uid(), ownerId: me.id, title: String(b.title).slice(0, 120), unlockAt: new Date(b.unlockAt).toISOString(),
      iv: b.iv, ct: b.ct, sealedKey: sealCapsuleKey(b.capsuleKey), createdAt: nowIso(),
    };
    db.capsules.push(cap); saveDb();
    return sendJson(res, 201, { id: cap.id, unlockAt: cap.unlockAt });
  }
  if (p === '/api/capsules' && m === 'GET') {
    return sendJson(res, 200, {
      capsules: db.capsules.filter((c) => c.ownerId === me.id).map((c) => ({
        id: c.id, title: c.title, unlockAt: c.unlockAt, createdAt: c.createdAt, ready: Date.now() >= new Date(c.unlockAt).getTime(),
      })),
    });
  }
  const capOpen = p.match(/^\/api\/capsules\/([^/]+)\/open$/);
  if (capOpen && m === 'GET') {
    const c = db.capsules.find((x) => x.id === capOpen[1] && x.ownerId === me.id);
    if (!c) return sendJson(res, 404, { error: 'Capsule not found.' });
    if (Date.now() < new Date(c.unlockAt).getTime()) return sendJson(res, 403, { ready: false, unlockAt: c.unlockAt, error: 'This capsule is still sealed by the server.' });
    return sendJson(res, 200, { capsuleKey: unsealCapsuleKey(c.sealedKey), iv: c.iv, ct: c.ct, title: c.title });
  }
  const capDel = p.match(/^\/api\/capsules\/([^/]+)$/);
  if (capDel && m === 'DELETE') {
    const c = db.capsules.find((x) => x.id === capDel[1] && x.ownerId === me.id);
    if (!c) return sendJson(res, 404, { error: 'Capsule not found.' });
    db.capsules = db.capsules.filter((x) => x.id !== c.id); saveDb();
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { error: 'Not found.' });
}

const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.md': 'text/markdown; charset=utf-8', '.json': 'application/json', '.woff2': 'font/woff2', '.woff': 'font/woff' };
const STATIC_OK = new Set(['/index.html', '/styles.css', '/app.js', '/crypto-utils.js', '/README.md', '/assets/icons/phosphor.css', '/assets/icons/Phosphor.woff2']);
function serveStatic(req, res, url) {
  const file = url.pathname === '/' ? '/index.html' : url.pathname;
  if (!STATIC_OK.has(file)) { res.writeHead(404); return res.end('Not found'); }
  const full = path.join(ROOT, '.' + file);
  if (!full.startsWith(ROOT)) { res.writeHead(403); return res.end('Forbidden'); }
  fs.readFile(full, (e, data) => {
    if (e) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
      'Cache-Control': (file.endsWith('.html') || file.endsWith('.js') || file.endsWith('.css')) ? 'no-cache' : 'max-age=300',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'",
      'Referrer-Policy': 'no-referrer',
    });
    res.end(data);
  });
}

let storageReady = null;
async function ensureStorageForRequest() {
  if (!storageReady) {
    storageReady = (async () => {
      if (!storage) storage = await createStorage();
      db = await storage.load();
    })();
  } else if (IS_SERVERLESS) {
    // Fresh state per invocation: another instance may have written since.
    db = await storage.load();
  }
  await storageReady;
}

const handler = async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    // Vercel rewrite (vercel.json) forwards /api/* to /api/index and carries
    // the original sub-path in __clavis_path — restore the logical pathname.
    const rewritten = url.searchParams.get('__clavis_path');
    if (rewritten) url.pathname = '/api/' + rewritten.replace(/^\/+/, '');
    if (url.pathname.startsWith('/api/')) {
      await ensureStorageForRequest();
      wrapResponseFlush(res);
      await api(req, res, url);
    }
    else if (req.method === 'GET' || req.method === 'HEAD') serveStatic(req, res, url);
    else { res.writeHead(405); res.end('Method not allowed'); }
  } catch (e) {
    if (!res.headersSent) sendJson(res, 500, { error: 'Server error: ' + e.message });
  }
};
const server = useTls
  ? https.createServer({ cert: fs.readFileSync(CERT), key: fs.readFileSync(KEY) }, handler)
  : http.createServer(handler);
async function start() {
  storage = await createStorage();
  db = await storage.load();
  storageReady = Promise.resolve();
  // Graceful shutdown for Docker/PaaS (SIGTERM to PID 1): stop accepting,
  // flush pending writes, close storage, then exit. Force-exit after 5s.
  const shutdown = (sig) => {
    console.log(`[clavis] ${sig} received — shutting down...`);
    server.close(async () => {
      try { await flushSave(); if (storage?.close) await storage.close(); } catch { /* best effort */ }
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
  server.listen(PORT, HOST, () => {
    const where = process.env.DATABASE_URL ? 'Postgres (DATABASE_URL)' : `file (${process.env.CLAVIS_DATA || path.join(__dirname, 'data.json')})`;
    console.log(`Clavis ${useTls ? 'HTTPS' : 'HTTP (no cert — WebCrypto needs HTTPS/localhost)'} on ${HOST}:${PORT} — storage: ${where} · secret: ${process.env.CLAVIS_SERVER_SECRET ? 'env/Secret Manager' : 'file'}`);
  });
}
// Long-running mode only when executed directly (`node server/server.js`).
// On Vercel, the platform imports the exported handler instead — no listen().
if (require.main === module) {
  start().catch((e) => { console.error('Failed to start Clavis:', e); process.exit(1); });
}
module.exports = handler;
module.exports.handler = handler;
