/* Clavis prototype vault.
   Storage: localStorage on THIS device only, protected by a PIN-derived
   XOR cipher. This is demo-grade protection for a prototype — a production
   version must use AES-GCM/WebCrypto with a proper key hierarchy (and
   ideally a server for family/legacy features). See README.md. */
'use strict';

const CATEGORIES = ['Passwords', 'Bank & Money', 'IDs & Documents', 'Cards', 'Social', 'Work', 'Family & Home', 'Notes', 'Subscriptions', 'Health', 'Emergency'];
const META_KEY = 'tijori_meta_v1';
const DATA_KEY = 'tijori_data_v1';
const $ = (id) => document.getElementById(id);

let meta = null;          // { name, salt, pinHash, createdAt }
let data = null;          // { items, contacts, settings }
let sessionPin = '';
let currentCategory = 'All';
let query = '';
let enteredPin = '';
let wrongAttempts = 0;
let lockoutTimer = null;
let autoLockTimer = null;
const shownSecrets = new Set();
const TC = window.ClavisCrypto;
let mode = 'local'; // 'account' (AES-GCM + server sync) | 'local' (demo PIN)
let account = null; // { token, email, name, vaultKeyRaw, privateJwk, publicKeyJwk }
let acctMode = 'login';
let displayName = '';
let persistTimer = null;
let lastSyncErrorAt = 0;
let lastHeartbeatAt = 0;
let incomingShares = [];
let serverCapsules = [];
let legacyServer = null;

/* ---------- tiny hash + cipher (prototype grade) ---------- */
function hashStr(str) {
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0');
}
function pinHash(pin, salt) { return hashStr(salt + ':' + pin + ':' + salt); }
function keyStream(seedHex, len) {
  let x = parseInt(seedHex.slice(0, 8), 16) || 123456789;
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) { x = (Math.imul(x, 1103515245) + 12345) & 0x7fffffff; out[i] = (x >> 8) & 255; }
  return out;
}
function encryptJSON(obj, pin) {
  const plain = encodeURIComponent(JSON.stringify(obj));
  const stream = keyStream(hashStr('tijori:' + pin), plain.length);
  let bin = '';
  for (let i = 0; i < plain.length; i++) bin += String.fromCharCode(plain.charCodeAt(i) ^ stream[i]);
  return btoa(bin);
}
function decryptJSON(payload, pin) {
  const bin = atob(payload);
  const stream = keyStream(hashStr('tijori:' + pin), bin.length);
  let plain = '';
  for (let i = 0; i < bin.length; i++) plain += String.fromCharCode(bin.charCodeAt(i) ^ stream[i]);
  return JSON.parse(decodeURIComponent(plain));
}
function randomSalt() {
  const a = new Uint8Array(8);
  (window.crypto || Math).getRandomValues ? crypto.getRandomValues(a) : null;
  if (!window.crypto || !crypto.getRandomValues) for (let i = 0; i < 8; i++) a[i] = Math.floor(Math.random() * 256);
  return Array.from(a).map((b) => b.toString(16).padStart(2, '0')).join('');
}

/* ---------- storage ---------- */
function saveMeta() { localStorage.setItem(META_KEY, JSON.stringify(meta)); }
function saveData() {
  if (mode === 'account' && account) {
    clearTimeout(persistTimer);
    persistTimer = setTimeout(() => persistAccountVault().catch(() => {}), 350);
    return;
  }
  if (data && sessionPin) localStorage.setItem(DATA_KEY, encryptJSON(data, sessionPin));
}
async function apiFetch(path, { method = 'GET', body = null } = {}, token = account?.token) {
  const r = await fetch(path, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || ('Server error ' + r.status));
  return j;
}
async function persistAccountVault() {
  const acc = account;
  if (!acc || !data) return;
  try {
    const blob = await TC.encryptJSONWithRawKey(acc.vaultKeyRaw, data);
    await apiFetch('/api/vault', { method: 'PUT', body: { blob } }, acc.token);
  } catch (e) {
    const now = Date.now();
    if (now - lastSyncErrorAt > 10000) { lastSyncErrorAt = now; toast('Sync failed: ' + e.message); }
  }
}
function loadMeta() { try { return JSON.parse(localStorage.getItem(META_KEY)); } catch { return null; } }

/* ---------- helpers ---------- */
function esc(s) { return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function uid() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 8); }
function isoDate(d) { return d.toISOString().slice(0, 10); }
function todayStr() { return isoDate(new Date()); }
function addDaysStr(n) { const d = new Date(); d.setDate(d.getDate() + n); return isoDate(d); }
function daysUntil(dateStr) {
  if (!dateStr) return null;
  const a = new Date(dateStr + 'T12:00:00'), b = new Date(todayStr() + 'T12:00:00');
  return Math.round((a - b) / 86400000);
}
function fmtDate(dateStr) {
  if (!dateStr) return '';
  const d = new Date(dateStr + 'T12:00:00');
  return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
}
function isLocked(item) { return !!(item.unlockDate && daysUntil(item.unlockDate) > 0); }
function scorePassword(pw) {
  if (!pw) return 0;
  let s = 0;
  if (pw.length >= 8) s++;
  if (pw.length >= 12) s++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) s++;
  if (/\d/.test(pw)) s++;
  if (/[^A-Za-z0-9]/.test(pw)) s++;
  return Math.min(4, s);
}
function strengthLabel(score) { return ['—', 'Weak', 'Fair', 'Good', 'Strong'][score] || '—'; }
function toast(msg) {
  const t = document.createElement('div');
  t.className = 'toast'; t.textContent = msg;
  $('toastWrap').appendChild(t);
  setTimeout(() => t.remove(), 2800);
}
function generatePassword(len, upper, lower, digits, symbols) {
  let pool = '', sets = [];
  if (upper) { sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ'); }
  if (lower) { sets.push('abcdefghijkmnpqrstuvwxyz'); }
  if (digits) { sets.push('23456789'); }
  if (symbols) { sets.push('!@#$%^&*()-_=+'); }
  if (!sets.length) sets = ['abcdefghijkmnpqrstuvwxyz'];
  pool = sets.join('');
  const rand = (n) => {
    if (window.crypto && crypto.getRandomValues) { const a = new Uint32Array(1); crypto.getRandomValues(a); return a[0] % n; }
    return Math.floor(Math.random() * n);
  };
  const chars = sets.map((s) => s[rand(s.length)]);
  while (chars.length < len) chars.push(pool[rand(pool.length)]);
  for (let i = chars.length - 1; i > 0; i--) { const j = rand(i + 1); [chars[i], chars[j]] = [chars[j], chars[i]]; }
  return chars.join('');
}

/* ---------- seed demo data ---------- */
function seedData() {
  const now = new Date().toISOString();
  const items = [
    { title: 'Gmail', category: 'Passwords', username: 'pawan.demo@gmail.com', secret: 'Demo@Gmail2026!', note: 'mail.google.com — demo password, change me', expiry: '', unlockDate: '', tags: 'email, important', fav: true, shared: true },
    { title: 'HDFC Savings Bank', category: 'Bank & Money', username: 'Account ••••4821', secret: '7392', note: 'NetBanking + UPI PIN (demo)', expiry: addDaysStr(180), unlockDate: '', tags: 'bank, upi', fav: true, shared: false },
    { title: 'Aadhaar Card', category: 'IDs & Documents', username: '•••• •••• 4821', secret: '', note: 'Downloaded PDF kept in Documents folder (demo)', expiry: '', unlockDate: '', tags: 'identity', fav: false, shared: true },
    { title: 'Home Wi-Fi', category: 'Family & Home', username: 'ClavisHome', secret: 'GharKaWifi@5G', note: 'Router password — demo', expiry: '', unlockDate: '', tags: 'home, wifi', fav: true, shared: true },
    { title: 'Netflix', category: 'Subscriptions', username: 'pawan.demo@gmail.com', secret: 'DemoNetflix26', note: 'Family plan, billed monthly (demo)', expiry: addDaysStr(12), unlockDate: '', tags: 'ott', fav: false, shared: false },
    { title: 'Passport', category: 'IDs & Documents', username: 'Passport ••••4821', secret: '', note: 'Renewal appointment + photo copies (demo)', expiry: addDaysStr(20), unlockDate: '', tags: 'travel, identity', fav: false, shared: false },
    { title: 'Office VPN', category: 'Work', username: 'pawan.work', secret: 'DemoVpn!26', note: 'Change every 90 days (demo)', expiry: addDaysStr(9), unlockDate: '', tags: 'work', fav: false, shared: false },
    { title: 'Health Insurance', category: 'Health', username: 'Policy ••••7741', secret: '', note: 'Nominee: Partner (demo)', expiry: addDaysStr(45), unlockDate: '', tags: 'insurance, health', fav: false, shared: true },
    { title: 'Letter to future me', category: 'Notes', username: '', secret: '', note: 'A short letter locked for tomorrow. Edit this capsule, or create your own with a future unlock date. — demo capsule', expiry: '', unlockDate: addDaysStr(1), tags: 'capsule', fav: false, shared: false },
    { title: 'Emergency contacts', category: 'Emergency', username: '+91 ••••• •04821', secret: '', note: 'Brother and family doctor numbers (demo)', expiry: '', unlockDate: '', tags: 'emergency', fav: false, shared: true },
  ].map((it, i) => ({ id: uid() + i, createdAt: now, lastUsedAt: now, ...it }));
  return {
    items,
    contacts: [
      { id: uid() + 'c1', name: 'Priya', relation: 'Partner', phone: '' },
      { id: uid() + 'c2', name: 'Rohan', relation: 'Brother', phone: '' },
    ],
    settings: { trustedName: 'Priya', trustedRelation: 'Partner', inactivityDays: 90, legacyMsg: 'Everything important is in my Clavis. Items marked “Shared with family” are for you.', lastActive: now },
  };
}

/* ---------- auth flow ---------- */
function showAuth() {
  $('appScreen').hidden = true;
  $('authScreen').hidden = false;
  meta = loadMeta();
  if (meta) {
    $('setupPanel').hidden = true;
    $('unlockPanel').hidden = false;
    $('unlockName').textContent = meta.name || 'friend';
  } else {
    $('setupPanel').hidden = false;
    $('unlockPanel').hidden = true;
  }
  enteredPin = ''; renderDots();
}
function renderDots() {
  const dots = $('pinDots').children;
  for (let i = 0; i < dots.length; i++) dots[i].classList.toggle('filled', i < enteredPin.length);
}
function pinKey(k) {
  if (lockoutTimer) return;
  if (k === 'clear') enteredPin = '';
  else if (k === 'back') enteredPin = enteredPin.slice(0, -1);
  else if (enteredPin.length < 4) enteredPin += k;
  $('unlockError').textContent = '';
  renderDots();
  if (enteredPin.length === 4) tryUnlock();
}
function tryUnlock() {
  if (!meta || pinHash(enteredPin, meta.salt) !== meta.pinHash) {
    wrongAttempts++;
    $('unlockError').textContent = 'Wrong PIN. Try again.';
    $('pinDots').classList.add('shake');
    setTimeout(() => $('pinDots').classList.remove('shake'), 500);
    enteredPin = ''; renderDots();
    if (wrongAttempts >= 3) {
      $('unlockError').textContent = 'Too many tries — wait 15 seconds.';
      lockoutTimer = setTimeout(() => { lockoutTimer = null; wrongAttempts = 0; $('unlockError').textContent = ''; }, 15000);
    }
    return;
  }
  sessionPin = enteredPin;
  try {
    data = decryptJSON(localStorage.getItem(DATA_KEY), sessionPin);
  } catch { data = seedData(); }
  if (!data.items) data = seedData();
  wrongAttempts = 0;
  mode = 'local';
  displayName = meta.name;
  document.querySelector('.auth-panel').classList.add('unlocked-pulse');
  setTimeout(() => { document.querySelector('.auth-panel').classList.remove('unlocked-pulse'); showApp(); }, 450);
}
function showApp() {
  $('authScreen').hidden = true;
  $('appScreen').hidden = false;
  $('settingsName').textContent = displayName || meta?.name || account?.name || '—';
  $('legacyTrusted').value = data.settings.trustedName || '';
  $('legacyEmail').value = data.settings.trustedEmail || '';
  $('legacyDays').value = String(data.settings.inactivityDays || 90);
  $('legacyMsg').value = data.settings.legacyMsg || '';
  touchActive(false);
  renderAll();
  resetAutoLock();
  refreshServerFeatures();
}
function lockVault() {
  if (mode === 'account' && account && data) persistAccountVault().catch(() => {});
  else saveData();
  data = null; sessionPin = ''; account = null; mode = 'local';
  shownSecrets.clear(); incomingShares = []; serverCapsules = []; legacyServer = null;
  if (autoLockTimer) clearTimeout(autoLockTimer);
  $('globalSearch').value = ''; query = ''; currentCategory = 'All';
  showAuth();
  toast('Vault locked');
}
function touchActive(save = true) {
  if (!data) return;
  data.settings.lastActive = new Date().toISOString();
  if (save) saveData();
  updateLegacyLabels();
  if (mode === 'account') heartbeatLegacy(true).catch(() => {});
}
function resetAutoLock() {
  if (autoLockTimer) clearTimeout(autoLockTimer);
  autoLockTimer = setTimeout(() => { if (!$('appScreen').hidden) { lockVault(); toast('Auto-locked after 5 minutes'); } }, 5 * 60 * 1000);
}

/* ---------- rendering ---------- */
function renderAll() {
  if (!data) return;
  renderStats(); renderCategories(); renderItems(); renderExpiry(); renderFamily(); renderCapsule(); updateLegacyLabels();
}
function renderStats() {
  $('statTotal').textContent = data.items.length;
  $('statPasswords').textContent = data.items.filter((i) => i.category === 'Passwords').length;
  $('statExpiry').textContent = data.items.filter((i) => { const d = daysUntil(i.expiry); return d !== null && d <= 30; }).length;
  $('statHealth').textContent = data.items.filter((i) => i.secret && scorePassword(i.secret) < 2).length;
  const h = new Date().getHours();
  const greet = h < 12 ? 'Good morning' : h < 17 ? 'Good afternoon' : 'Good evening';
  $('userGreeting').textContent = `${greet}, ${displayName || meta?.name || 'friend'}`;
  $('vaultSubtitle').textContent = `Your vault is unlocked · ${data.items.length} item${data.items.length === 1 ? '' : 's'} safely inside · auto-locks in 5 min`;
}
function renderCategories() {
  const counts = { All: data.items.length };
  CATEGORIES.forEach((c) => counts[c] = data.items.filter((i) => i.category === c).length);
  const html = ['All', ...CATEGORIES].map((c) =>
    `<button type="button" class="cat-btn ${currentCategory === c ? 'is-active' : ''}" data-cat="${esc(c)}"><span>${esc(c)}</span><span class="cat-count">${counts[c] || 0}</span></button>`).join('');
  $('categoryList').innerHTML = html;
  const mc = $('mobileCategoryChips');
  if (mc) mc.innerHTML = html;
}
function expiryBadge(item) {
  const d = daysUntil(item.expiry);
  if (d === null) return '';
  if (d < 0) return `<span class="badge badge-danger">Expired ${fmtDate(item.expiry)}</span>`;
  if (d === 0) return `<span class="badge badge-danger">Expires today</span>`;
  if (d <= 30) return `<span class="badge badge-warn">Expires in ${d}d · ${fmtDate(item.expiry)}</span>`;
  return `<span class="badge">Expires ${fmtDate(item.expiry)}</span>`;
}
function itemCard(item) {
  const locked = isLocked(item);
  const initial = esc((item.title || '?').trim().charAt(0).toUpperCase());
  const shown = shownSecrets.has(item.id);
  let secretHtml = '';
  if (locked) {
    secretHtml = `<div class="secret-row"><span class="secret-val">Locked until ${fmtDate(item.unlockDate)} (${daysUntil(item.unlockDate)}d left)</span></div>`;
  } else if (item.secret) {
    secretHtml = `<div class="secret-row"><span class="secret-val">${shown ? esc(item.secret) : '••••••••••'}</span>
      <button type="button" class="mini-btn" data-action="toggle-secret" data-id="${item.id}">${shown ? 'Hide' : 'Show'}</button>
      <button type="button" class="mini-btn" data-action="copy" data-id="${item.id}">Copy</button></div>`;
  }
  const badges = [`<span class="badge">${esc(item.category)}</span>`,
    ...(item.shared ? ['<span class="badge badge-shared">Shared with family</span>'] : []),
    expiryBadge(item),
    ...(locked ? ['<span class="badge badge-warn">Time capsule</span>'] : [])].join('');
  return `<article class="item-card ${locked ? 'is-locked' : ''}">
    <div class="item-top">
      <span class="avatar">${initial}</span>
      <div><div class="item-title">${esc(item.title)}</div>${item.username ? `<div class="item-user">${esc(item.username)}</div>` : ''}</div>
      <button type="button" class="fav-btn ${item.fav ? 'is-fav' : ''}" data-action="fav" data-id="${item.id}" aria-label="Toggle favourite">${item.fav ? '★' : '☆'}</button>
    </div>
    <div class="badge-row">${badges}</div>
    ${secretHtml}
    ${item.note ? `<p class="item-note">${esc(item.note)}</p>` : ''}
    <div class="item-actions">
      <button type="button" class="mini-btn" data-action="edit" data-id="${item.id}">Edit</button>
      <button type="button" class="mini-btn" data-action="delete" data-id="${item.id}">Delete</button>
    </div>
  </article>`;
}
function filteredItems() {
  const q = query.trim().toLowerCase();
  return data.items
    .filter((i) => currentCategory === 'All' || i.category === currentCategory)
    .filter((i) => !q || [i.title, i.username, i.category, i.note, i.tags].join(' ').toLowerCase().includes(q))
    .sort((a, b) => new Date(b.lastUsedAt || b.createdAt) - new Date(a.lastUsedAt || a.createdAt));
}
function renderItems() {
  const list = filteredItems();
  $('sectionTitle').textContent = currentCategory === 'All' ? 'All items' : currentCategory;
  $('resultCount').textContent = `${list.length} result${list.length === 1 ? '' : 's'}${query ? ` for “${query}”` : ''}`;
  $('itemsGrid').innerHTML = list.map(itemCard).join('');
  $('emptyState').hidden = list.length > 0;
  const favs = data.items.filter((i) => i.fav);
  $('favSection').hidden = favs.length === 0 || (query && currentCategory === 'All' && favs.every((f) => !list.includes(f)));
  $('favGrid').innerHTML = favs.map(itemCard).join('');
}
function renderExpiry() {
  const soon = data.items
    .filter((i) => daysUntil(i.expiry) !== null && daysUntil(i.expiry) <= 30)
    .sort((a, b) => daysUntil(a.expiry) - daysUntil(b.expiry)).slice(0, 5);
  $('expiryList').innerHTML = soon.length
    ? soon.map((i) => { const d = daysUntil(i.expiry); return `<div class="expiry-row"><span><strong>${esc(i.title)}</strong> <span class="muted">· ${esc(i.category)}</span></span><span class="expiry-days ${d < 0 ? 'overdue' : ''}">${d < 0 ? `Overdue by ${-d}d` : d === 0 ? 'Today' : `${d} days left`}</span></div>`; }).join('')
    : '<p class="muted">Nothing expiring in the next 30 days.</p>';
}
function renderFamily() {
  $('contactsList').innerHTML = data.contacts.length
    ? data.contacts.map((c) => `<div class="list-row"><span><span class="list-row-title">${esc(c.name)}</span> <span class="muted">· ${esc(c.relation)}</span>${c.phone ? `<div class="list-row-sub">${esc(c.phone)}</div>` : ''}${c.email ? `<div class="list-row-sub">${esc(c.email)}</div>` : ''}</span><span>${c.email ? `<button type="button" class="mini-btn" data-share-contact="${c.id}">Share vault key</button> ` : ''}<button type="button" class="mini-btn" data-contact-delete="${c.id}">Remove</button></span></div>`).join('')
    : '<p class="muted">No trusted contacts yet. Add family or a close friend.</p>';
  const shared = data.items.filter((i) => i.shared);
  $('sharedCount').textContent = `${shared.length} item${shared.length === 1 ? '' : 's'}`;
  $('sharedList').innerHTML = shared.length
    ? shared.map((i) => `<div class="list-row"><span><span class="list-row-title">${esc(i.title)}</span><div class="list-row-sub">${esc(i.category)}${isLocked(i) ? ' · capsule locked until ' + fmtDate(i.unlockDate) : ''}</div></span></div>`).join('')
    : '<p class="muted">Nothing shared yet. Tick “Shared with family” on any item.</p>';
}
function renderCapsule() {
  const caps = data.items.filter((i) => i.unlockDate).sort((a, b) => a.unlockDate.localeCompare(b.unlockDate));
  $('capsuleList').innerHTML = caps.length
    ? caps.map((i) => `<div class="list-row"><span><span class="list-row-title">${esc(i.title)}</span><div class="list-row-sub">${isLocked(i) ? `Locked until ${fmtDate(i.unlockDate)} · ${daysUntil(i.unlockDate)}d left` : `Unlocked ${fmtDate(i.unlockDate)} — now readable in Dashboard`}</div></span><button type="button" class="mini-btn" data-action="edit" data-id="${i.id}">Edit</button></div>`).join('')
    : '<p class="muted">No capsules yet. Add an item and set a future unlock date.</p>';
}
function legacyInfo() {
  const s = data.settings;
  const last = s.lastActive ? new Date(s.lastActive) : new Date();
  const elapsed = Math.floor((Date.now() - last.getTime()) / 86400000);
  const remaining = Math.max(0, (s.inactivityDays || 90) - elapsed);
  return { ...s, elapsed, remaining, lastDate: last.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }) };
}
function updateLegacyLabels() {
  if (!data) return;
  const L = legacyInfo();
  let text = L.trustedName
    ? `Trusted: ${L.trustedName} · Handover after ${L.inactivityDays} inactive days · Last active ${L.lastDate} · ~${L.remaining}d left (demo)`
    : 'Add a trusted person in Capsule & Legacy.';
  if (legacyServer) {
    const dl = new Date(legacyServer.deadline).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
    text = `Server legacy: trusted ${legacyServer.trustedEmail || 'person'} can claim only after ${dl}. The server holds no readable key data.`;
  }
  $('legacyStatus').textContent = text;
  $('legacyMini').textContent = text;
  $('lastActiveText').textContent = `Last active: ${L.lastDate} · ${L.elapsed} day(s) elapsed in the ${L.inactivityDays}-day window.`;
}

/* ---------- item actions ---------- */
function findItem(id) { return data.items.find((i) => i.id === id); }
function copySecret(text) {
  const done = () => {
    toast('Copied — clipboard will clear in 30 seconds');
    setTimeout(() => { if (navigator.clipboard) navigator.clipboard.writeText('').catch(() => {}); }, 30000);
  };
  if (navigator.clipboard) navigator.clipboard.writeText(text).then(done).catch(() => toast('Copy failed — browser blocked it'));
  else toast('Copy not available in this browser');
}
function handleAction(e) {
  const btn = e.target.closest('[data-action]');
  if (!btn) return;
  const item = findItem(btn.dataset.id);
  if (!item) return;
  const act = btn.dataset.action;
  if (act === 'toggle-secret') { shownSecrets.has(item.id) ? shownSecrets.delete(item.id) : shownSecrets.add(item.id); renderItems(); }
  if (act === 'copy') { item.lastUsedAt = new Date().toISOString(); saveData(); copySecret(item.secret); renderAll(); }
  if (act === 'fav') { item.fav = !item.fav; saveData(); renderAll(); }
  if (act === 'edit') openModal(item);
  if (act === 'delete') {
    if (!confirm(`Delete “${item.title}” from your vault?`)) return;
    data.items = data.items.filter((i) => i.id !== item.id);
    shownSecrets.delete(item.id);
    saveData(); renderAll(); toast('Deleted');
  }
}

/* ---------- modal ---------- */
function openModal(item = null, preset = {}) {
  $('itemForm').reset();
  $('fId').value = item?.id || '';
  $('modalTitle').textContent = item ? 'Edit vault item' : 'Add to vault';
  $('fTitle').value = item?.title || preset.title || '';
  $('fCategory').value = item?.category || preset.category || 'Passwords';
  $('fUsername').value = item?.username || '';
  $('fSecret').value = item?.secret || preset.secret || '';
  $('fNote').value = item?.note || '';
  $('fExpiry').value = item?.expiry || '';
  $('fUnlock').value = item?.unlockDate || preset.unlockDate || '';
  $('fTags').value = item?.tags || '';
  $('fFav').checked = !!item?.fav;
  $('fShared').checked = !!item?.shared;
  $('itemModal').hidden = false;
  setTimeout(() => $('fTitle').focus(), 50);
}
function closeModal() { $('itemModal').hidden = true; }

/* ---------- view switching ---------- */
function switchView(name) {
  document.querySelectorAll('.nav-btn, .mobile-nav-btn').forEach((b) => b.classList.toggle('is-active', b.dataset.view === name));
  document.querySelectorAll('.view').forEach((v) => v.hidden = v.id !== 'view-' + name);
  window.scrollTo({ top: 0 });
  if (name === 'family') refreshIncomingShares();
  if (name === 'capsule') { refreshServerCapsules(); refreshLegacyStatus(); }
}

/* ---------- events ---------- */
function bindEvents() {
  $('setupForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const name = $('setupName').value.trim();
    const p1 = $('setupPin').value, p2 = $('setupPin2').value;
    const err = $('setupError');
    if (!name) { err.textContent = 'Please enter your name.'; return; }
    if (!/^\d{4}$/.test(p1)) { err.textContent = 'PIN must be exactly 4 digits.'; return; }
    if (p1 !== p2) { err.textContent = 'PINs do not match.'; return; }
    const salt = randomSalt();
    meta = { name, salt, pinHash: pinHash(p1, salt), createdAt: new Date().toISOString() };
    sessionPin = p1;
    data = seedData();
    saveMeta(); saveData();
    err.textContent = '';
    toast('Welcome to Clavis — demo items loaded');
    showApp();
  });

  $('keypad').addEventListener('click', (e) => { const b = e.target.closest('.pin-key'); if (b) pinKey(b.dataset.key); });
  document.addEventListener('keydown', (e) => {
    if (!$('appScreen').hidden) { resetAutoLock(); return; }
    if ($('authScreen').hidden || $('unlockPanel').hidden) return;
    if (/^[0-9]$/.test(e.key)) pinKey(e.key);
    if (e.key === 'Backspace') pinKey('back');
  });
  $('forgotBtn').addEventListener('click', () => {
    if (confirm('Reset your vault? This deletes every item on this device. This cannot be undone.')) wipeAndReload();
  });

  $('lockBtn').addEventListener('click', lockVault);
  document.querySelectorAll('[data-view], .nav-btn').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.view)));
  $('categoryList').addEventListener('click', (e) => {
    const b = e.target.closest('[data-cat]'); if (!b) return;
    currentCategory = b.dataset.cat; renderCategories(); renderItems(); switchView('dashboard');
  });
  $('mobileCategoryChips')?.addEventListener('click', (e) => {
    const b = e.target.closest('[data-cat]'); if (!b) return;
    currentCategory = b.dataset.cat; renderCategories(); renderItems();
  });
  $('globalSearch').addEventListener('input', (e) => {
    query = e.target.value;
    if (query) switchView('dashboard');
    renderItems();
  });

  const openAdd = () => openModal();
  $('addBtnTop').addEventListener('click', openAdd);
  $('addBtnMain').addEventListener('click', openAdd);
  $('emptyAddBtn').addEventListener('click', openAdd);
  $('addCapsuleBtn').addEventListener('click', () => openModal(null, { category: 'Notes', unlockDate: addDaysStr(30) }));

  $('itemsGrid').addEventListener('click', handleAction);
  $('favGrid').addEventListener('click', handleAction);
  $('capsuleList').addEventListener('click', handleAction);

  $('closeModalBtn').addEventListener('click', closeModal);
  $('cancelBtn').addEventListener('click', closeModal);
  $('itemModal').addEventListener('click', (e) => { if (e.target === $('itemModal')) closeModal(); });
  $('fGenBtn').addEventListener('click', () => { $('fSecret').value = generatePassword(16, true, true, true, true); toast('Strong password generated'); });
  $('itemForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const id = $('fId').value;
    const existing = id ? findItem(id) : null;
    const item = {
      id: existing?.id || uid(),
      title: $('fTitle').value.trim(),
      category: $('fCategory').value,
      username: $('fUsername').value.trim(),
      secret: $('fSecret').value,
      note: $('fNote').value.trim(),
      expiry: $('fExpiry').value,
      unlockDate: $('fUnlock').value,
      tags: $('fTags').value.trim(),
      fav: $('fFav').checked,
      shared: $('fShared').checked,
      createdAt: existing?.createdAt || new Date().toISOString(),
      lastUsedAt: new Date().toISOString(),
    };
    if (existing) Object.assign(existing, item); else data.items.unshift(item);
    saveData(); closeModal(); renderAll(); switchView('dashboard');
    toast(existing ? 'Item updated' : 'Added to vault');
  });

  $('contactForm').addEventListener('submit', (e) => {
    e.preventDefault();
    data.contacts.push({ id: uid(), name: $('contactName').value.trim(), relation: $('contactRelation').value, phone: $('contactPhone').value.trim(), email: $('contactEmail').value.trim().toLowerCase() });
    saveData(); e.target.reset(); renderFamily(); toast('Contact added');
  });
  $('contactsList').addEventListener('click', (e) => {
    const b = e.target.closest('[data-contact-delete]'); if (!b) return;
    data.contacts = data.contacts.filter((c) => c.id !== b.dataset.contactDelete);
    saveData(); renderFamily(); toast('Contact removed');
  });

  $('legacyForm').addEventListener('submit', (e) => {
    e.preventDefault();
    data.settings.trustedName = $('legacyTrusted').value.trim();
    data.settings.trustedEmail = $('legacyEmail').value.trim().toLowerCase();
    data.settings.trustedRelation = $('legacyTrusted').value.trim() ? data.settings.trustedRelation : '';
    data.settings.inactivityDays = parseInt($('legacyDays').value, 10);
    data.settings.legacyMsg = $('legacyMsg').value;
    saveData(); updateLegacyLabels(); toast('Legacy settings saved');
    saveLegacyToServer().catch((e) => toast(e.message));
  });
  const iamHere = () => { touchActive(true); toast('Timer reset — good to see you'); };
  $('iamHereBtn').addEventListener('click', iamHere);
  $('iamHereBtnSide').addEventListener('click', iamHere);

  $('genLength').addEventListener('input', (e) => $('genLengthVal').textContent = e.target.value);
  $('genBtn').addEventListener('click', () => {
    const pw = generatePassword(parseInt($('genLength').value, 10), $('genUpper').checked, $('genLower').checked, $('genDigits').checked, $('genSymbols').checked);
    $('genOutput').value = pw;
    const s = scorePassword(pw);
    $('genStrengthBar').style.width = (s * 25) + '%';
    $('genStrengthBar').style.background = s <= 1 ? 'var(--danger)' : s === 2 ? 'var(--warn)' : 'var(--accent)';
    $('genStrengthText').textContent = 'Strength: ' + strengthLabel(s);
  });
  $('genCopyBtn').addEventListener('click', () => { if ($('genOutput').value) copySecret($('genOutput').value); });
  $('genSaveBtn').addEventListener('click', () => {
    if (!$('genOutput').value) { toast('Generate a password first'); return; }
    openModal(null, { secret: $('genOutput').value });
  });

  $('changePinForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const cur = $('curPin').value, np = $('newPin').value;
    if (pinHash(cur, meta.salt) !== meta.pinHash) { toast('Current PIN is wrong'); return; }
    if (!/^\d{4}$/.test(np)) { toast('New PIN must be 4 digits'); return; }
    if (np !== $('confirmPin').value) { toast('New PINs do not match'); return; }
    meta.pinHash = pinHash(np, meta.salt);
    sessionPin = np;
    saveMeta(); saveData();
    e.target.reset(); toast('PIN changed');
  });
  $('exportBtn').addEventListener('click', async () => {
    if (mode === 'account' && account) {
      const blob = await TC.encryptJSONWithRawKey(account.vaultKeyRaw, data);
      const dlBlob = new Blob([JSON.stringify({ format: 'tijori-encrypted-backup-v1', email: account.email, blob, exportedAt: new Date().toISOString() }, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(dlBlob); a.download = 'clavis-encrypted-backup.json'; a.click();
      URL.revokeObjectURL(a.href);
      toast('Encrypted backup exported — pair it with your master password');
      return;
    }
    if (!confirm('Export contains READABLE passwords. Only continue if you will keep the file private.')) return;
    const blob = new Blob([JSON.stringify({ exportedAt: new Date().toISOString(), ...data }, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = 'clavis-backup.json'; a.click();
    URL.revokeObjectURL(a.href);
    toast('Vault exported');
  });
  $('importFile').addEventListener('change', (e) => {
    const file = e.target.files[0]; if (!file) return;
    file.text().then(async (text) => {
      try {
        const parsed = JSON.parse(text);
        if (parsed.format === 'tijori-encrypted-backup-v1') {
          if (mode !== 'account') { toast('Log in with your account to import an encrypted backup'); e.target.value = ''; return; }
          if (!confirm('Replace current vault with this encrypted backup?')) { e.target.value = ''; return; }
          data = await TC.decryptJSONWithRawKey(account.vaultKeyRaw, parsed.blob);
          saveData(); renderAll(); toast('Encrypted backup imported');
          e.target.value = '';
          return;
        }
        if (!Array.isArray(parsed.items)) throw new Error('bad');
        if (!confirm('Replace current vault with this file?')) return;
        data = { items: parsed.items, contacts: parsed.contacts || [], settings: { trustedName: '', inactivityDays: 90, legacyMsg: '', lastActive: new Date().toISOString(), ...(parsed.settings || {}) } };
        saveData(); renderAll(); toast('Vault imported');
      } catch { toast('Import failed — invalid file'); }
      e.target.value = '';
    });
  });
  $('resetBtn').addEventListener('click', () => {
    if (confirm('Delete your entire vault on this device? This cannot be undone.')) wipeAndReload();
  });

  // Account tabs + server-backed actions
  $('tabAccount').addEventListener('click', () => {
    $('tabAccount').classList.add('is-active'); $('tabLocal').classList.remove('is-active');
    $('accountPanel').hidden = false; $('localPanel').hidden = true;
  });
  $('tabLocal').addEventListener('click', () => {
    $('tabLocal').classList.add('is-active'); $('tabAccount').classList.remove('is-active');
    $('accountPanel').hidden = true; $('localPanel').hidden = false;
    showAuth();
  });
  $('acctModeLogin').addEventListener('click', () => setAcctMode('login'));
  $('acctModeRegister').addEventListener('click', () => setAcctMode('register'));
  $('accountForm').addEventListener('submit', accountAuth);
  $('addBtnFab')?.addEventListener('click', () => openModal());
  $('contactsList').addEventListener('click', (e) => {
    const b = e.target.closest('[data-share-contact]');
    if (b) shareVaultWithContact(b.dataset.shareContact);
  });
  $('incomingShares').addEventListener('click', (e) => {
    const b = e.target.closest('[data-open-shared]');
    if (b) openSharedVault(b.dataset.openShared);
  });
  $('serverCapsuleForm').addEventListener('submit', createServerCapsule);
  $('serverCapsuleList').addEventListener('click', (e) => {
    const b = e.target.closest('[data-capsule-open]');
    if (b) openServerCapsule(b.dataset.capsuleOpen);
  });
  $('legacyClaimBtn').addEventListener('click', claimLegacy);

  document.addEventListener('pointerdown', () => { if (!$('appScreen').hidden) resetAutoLock(); });
}
function wipeAndReload() {
  localStorage.removeItem(META_KEY);
  localStorage.removeItem(DATA_KEY);
  location.reload();
}

/* ---------- account (zero-knowledge backend) ---------- */
async function checkServerStatus() {
  const el = $('serverStatus'), warn = $('secureWarning');
  if (warn) warn.hidden = !!(TC && TC.available);
  if (!el) return;
  try {
    const r = await fetch('/api/health');
    const j = await r.json();
    if (!r.ok) throw new Error('bad');
    el.textContent = j.tls ? 'Backend connected · HTTPS secure' : 'Backend connected · HTTP (strong encryption needs HTTPS/localhost)';
    el.className = 'server-status ' + (j.tls ? 'ok' : 'bad');
  } catch {
    el.textContent = 'Backend not reachable — start the server, or use Local demo PIN';
    el.className = 'server-status bad';
  }
}
function setAcctMode(m) {
  acctMode = m;
  const reg = m === 'register';
  $('acctNameWrap').hidden = !reg;
  $('acctConfirmWrap').hidden = !reg;
  $('acctHeading').textContent = reg ? 'Create your account' : 'Log in to your vault';
  $('acctSubmit').textContent = reg ? 'Create account & vault' : 'Log in & unlock vault';
  $('acctPassword').autocomplete = reg ? 'new-password' : 'current-password';
  $('acctError').textContent = '';
}
async function accountAuth(e) {
  e.preventDefault();
  const err = $('acctError');
  err.textContent = '';
  if (!TC || !TC.available) { err.textContent = 'WebCrypto blocked here (needs HTTPS/localhost). Use https://192.168.0.4:8123 or the Local demo PIN tab.'; return; }
  const email = $('acctEmail').value.trim().toLowerCase();
  const pw = $('acctPassword').value;
  const btn = $('acctSubmit');
  btn.disabled = true;
  btn.textContent = acctMode === 'register' ? 'Creating encrypted vault…' : 'Deriving key & unlocking…';
  try {
    if (acctMode === 'register') {
      const name = $('acctName').value.trim();
      if (!name) throw new Error('Please enter your name.');
      if (pw.length < 10) throw new Error('Use a longer master password — at least 10 characters (a passphrase sentence is best).');
      if (pw !== $('acctPassword2').value) throw new Error('Master passwords do not match.');
      const salt = TC.b64e(TC.randomBytes(32));
      const iterations = TC.DEFAULT_ITERATIONS;
      const master = await TC.deriveMasterBits(pw, salt, iterations);
      const verifier = await TC.authVerifier(master);
      const vaultKeyRaw = TC.randomBytes(32);
      const wrappedVaultKey = await TC.wrapRawKey(master, vaultKeyRaw);
      const identity = await TC.generateIdentity();
      const wrappedPrivateKey = await TC.wrapPrivateKey(master, identity.privateJwk);
      const res = await apiFetch('/api/auth/register', { method: 'POST', body: { name, email, salt, iterations, verifier, wrappedVaultKey, wrappedPrivateKey, publicKey: identity.publicJwk } });
      account = { token: res.token, email, name, vaultKeyRaw, privateJwk: identity.privateJwk, publicKeyJwk: identity.publicJwk };
      mode = 'account'; displayName = name;
      data = seedData();
      await persistAccountVault();
      toast('Account created — vault encrypted on this device & synced');
    } else {
      const pre = await apiFetch('/api/auth/prelogin', { method: 'POST', body: { email } });
      const master = await TC.deriveMasterBits(pw, pre.salt, pre.iterations);
      const verifier = await TC.authVerifier(master);
      const res = await apiFetch('/api/auth/login', { method: 'POST', body: { email, verifier } });
      const vaultKeyRaw = await TC.unwrapRawKey(master, res.wrappedVaultKey);
      const privateJwk = await TC.unwrapPrivateKey(master, res.wrappedPrivateKey);
      account = { token: res.token, email, name: res.user.name || email, vaultKeyRaw, privateJwk, publicKeyJwk: res.publicKey };
      mode = 'account'; displayName = account.name;
      const vault = await apiFetch('/api/vault');
      if (vault.blob) data = await TC.decryptJSONWithRawKey(vaultKeyRaw, vault.blob);
      else { data = seedData(); await persistAccountVault(); }
      toast('Vault unlocked — decrypted on this device only');
    }
    $('acctPassword').value = ''; $('acctPassword2').value = '';
    showApp();
    heartbeatLegacy(true).catch(() => {});
  } catch (ex) {
    err.textContent = ex.message || 'Login failed. Is the backend running (node server/server.js)?';
  } finally {
    btn.disabled = false;
    btn.textContent = acctMode === 'register' ? 'Create account & vault' : 'Log in & unlock vault';
  }
}
function refreshServerFeatures() {
  if (mode !== 'account') {
    if ($('incomingShares')) $('incomingShares').innerHTML = '';
    return;
  }
  refreshIncomingShares();
  refreshServerCapsules();
  refreshLegacyStatus();
}

/* ---------- family sharing (ECDH-wrapped vault key) ---------- */
async function refreshIncomingShares() {
  const box = $('incomingShares');
  if (!box) return;
  if (mode !== 'account' || !account) { box.innerHTML = '<p class="muted">Log in with an account to receive shares.</p>'; return; }
  try {
    const r = await apiFetch('/api/family/shares');
    incomingShares = r.incoming || [];
    box.innerHTML = incomingShares.length
      ? incomingShares.map((s) => `<div class="list-row"><span><span class="list-row-title">${esc(s.owner.name || s.owner.email)}</span><div class="list-row-sub">Shared ${fmtDate(String(s.createdAt).slice(0, 10))} · read-only preview</div></span><button type="button" class="mini-btn" data-open-shared="${s.id}">Open shared vault</button></div>`).join('')
      : '<p class="muted">No shares sent to you yet.</p>';
  } catch (e) { box.innerHTML = `<p class="muted">${esc(e.message)}</p>`; }
}
async function shareVaultWithContact(contactId) {
  const c = data.contacts.find((x) => x.id === contactId);
  if (!c?.email) { toast('Add their Clavis account email first'); return; }
  if (mode !== 'account' || !account) { toast('Log in with an account first — sharing needs your encrypted vault key'); return; }
  try {
    const pub = await apiFetch(`/api/users/public?email=${encodeURIComponent(c.email)}`);
    const context = 'tijori-share-' + TC.b64e(TC.randomBytes(16));
    const wrappedKey = await TC.wrapVaultKeyFor(account.privateJwk, pub.publicKey, context, account.vaultKeyRaw);
    await apiFetch('/api/family/shares', { method: 'POST', body: { memberEmail: c.email, wrappedKey, context } });
    toast(`Vault key shared with ${c.email} — they can open their Family view`);
  } catch (e) { toast(e.message); }
}
async function openSharedVault(shareId) {
  const s = incomingShares.find((x) => x.id === shareId);
  if (!s || !account) return;
  try {
    const key = await TC.unwrapVaultKeyFrom(account.privateJwk, s.ownerPublicKey, s.context, s.wrappedKey);
    const vault = await apiFetch(`/api/family/shared-vault?ownerEmail=${encodeURIComponent(s.owner.email)}`);
    const sharedData = await TC.decryptJSONWithRawKey(key, vault.blob);
    const items = (sharedData.items || []).filter((i) => i.shared);
    $('sharedVaultPreview').innerHTML = `<div class="preview-box"><h4>${esc(s.owner.name || s.owner.email)} — shared items (${items.length})</h4>${items.map((i) => `<div style="margin-bottom:8px"><strong>${esc(i.title)}</strong> · ${esc(i.category)}${i.username ? ` · ${esc(i.username)}` : ''}${i.secret ? ` · <span class="mono-input">${esc(i.secret)}</span>` : ''}${i.note ? `<div class="muted">${esc(i.note)}</div>` : ''}</div>`).join('') || '<p class="muted">No items marked “Shared with family”.</p>'}</div>`;
  } catch (e) { toast(e.message); }
}

/* ---------- legacy (server timer) ---------- */
async function heartbeatLegacy(force = false) {
  if (mode !== 'account' || !account) return;
  const now = Date.now();
  if (!force && now - lastHeartbeatAt < 60000) return;
  lastHeartbeatAt = now;
  try {
    await apiFetch('/api/legacy/heartbeat', { method: 'POST', body: {} });
    const mine = await apiFetch('/api/legacy/mine');
    legacyServer = (mine.asOwner && mine.asOwner[0]) || null;
    updateLegacyLabels();
  } catch { /* no legacy plan yet, or offline — local timer still shown */ }
}
async function refreshLegacyStatus() {
  if (mode !== 'account' || !account) return;
  try {
    const mine = await apiFetch('/api/legacy/mine');
    legacyServer = (mine.asOwner && mine.asOwner[0]) || null;
    updateLegacyLabels();
  } catch { /* offline */ }
}
async function saveLegacyToServer() {
  if (mode !== 'account' || !account) return;
  const email = (data.settings.trustedEmail || '').trim();
  if (!email) { toast('Add your trusted person’s Clavis email for server hand-over (settings saved locally)'); return; }
  const pub = await apiFetch(`/api/users/public?email=${encodeURIComponent(email)}`);
  const context = 'tijori-legacy-' + TC.b64e(TC.randomBytes(16));
  const wrappedKey = await TC.wrapVaultKeyFor(account.privateJwk, pub.publicKey, context, account.vaultKeyRaw);
  legacyServer = await apiFetch('/api/legacy', { method: 'POST', body: { trustedEmail: email, wrappedKey, context, inactivityDays: data.settings.inactivityDays, message: data.settings.legacyMsg || '' } });
  toast('Legacy hand-over saved on server — claim unlocks only after the deadline');
  updateLegacyLabels();
}
async function claimLegacy() {
  const ownerEmail = $('legacyClaimEmail').value.trim().toLowerCase();
  if (!ownerEmail) { toast('Enter the vault owner’s email'); return; }
  if (mode !== 'account' || !account) { toast('Log in with your own Clavis account first'); return; }
  try {
    const r = await fetch('/api/legacy/claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${account.token}` },
      body: JSON.stringify({ ownerEmail }),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
      $('legacyPreview').innerHTML = `<div class="preview-box">${esc(j.error || 'Emergency access is not available yet.')}</div>`;
      return;
    }
    const key = await TC.unwrapVaultKeyFrom(account.privateJwk, j.ownerPublicKey, j.context, j.wrappedKey);
    const vault = await apiFetch(`/api/legacy/vault?ownerEmail=${encodeURIComponent(ownerEmail)}`);
    const ownerData = await TC.decryptJSONWithRawKey(key, vault.blob);
    const items = ownerData.items || [];
    $('legacyPreview').innerHTML = `<div class="preview-box"><h4>Emergency vault access granted (${items.length} items)</h4>${j.message ? `<p style="margin-bottom:10px">${esc(j.message)}</p>` : ''}${items.map((i) => `<div style="margin-bottom:8px"><strong>${esc(i.title)}</strong> · ${esc(i.category)}${i.username ? ` · ${esc(i.username)}` : ''}${i.secret ? ` · <span class="mono-input">${esc(i.secret)}</span>` : ''}${i.note ? `<div class="muted">${esc(i.note)}</div>` : ''}</div>`).join('')}</div>`;
    toast('Emergency access granted — server deadline had passed');
  } catch (e) { toast(e.message); }
}

/* ---------- server-sealed time capsules ---------- */
async function createServerCapsule(e) {
  e.preventDefault();
  if (mode !== 'account' || !account) { toast('Log in with an account for server-sealed capsules'); return; }
  const when = new Date($('srvCapWhen').value);
  if (isNaN(when) || when <= new Date()) { toast('Choose a future unlock date & time'); return; }
  try {
    const capKey = TC.randomBytes(32);
    const blob = await TC.encryptJSONWithRawKey(capKey, { text: $('srvCapText').value });
    await apiFetch('/api/capsules', { method: 'POST', body: { title: $('srvCapTitle').value.trim(), unlockAt: when.toISOString(), iv: blob.iv, ct: blob.ct, capsuleKey: TC.b64e(capKey) } });
    e.target.reset();
    toast('Capsule sealed on server — key releases only after the unlock time');
    refreshServerCapsules();
  } catch (ex) { toast(ex.message); }
}
async function refreshServerCapsules() {
  const box = $('serverCapsuleList');
  if (!box) return;
  if (mode !== 'account' || !account) { box.innerHTML = '<p class="muted">Log in with an account for server-sealed capsules.</p>'; return; }
  try {
    const r = await apiFetch('/api/capsules');
    serverCapsules = r.capsules || [];
    box.innerHTML = serverCapsules.length
      ? serverCapsules.map((c) => `<div class="list-row"><span><span class="list-row-title">${esc(c.title)}</span><div class="list-row-sub">Unlocks ${esc(new Date(c.unlockAt).toLocaleString())} ${c.ready ? '· ready to open' : '· sealed on server'}</div></span>${c.ready ? `<button type="button" class="mini-btn" data-capsule-open="${c.id}">Open</button>` : ''}</div>`).join('')
      : '<p class="muted">No server capsules yet.</p>';
  } catch (e) { box.innerHTML = `<p class="muted">${esc(e.message)}</p>`; }
}
async function openServerCapsule(id) {
  try {
    const r = await apiFetch(`/api/capsules/${id}/open`);
    const payload = await TC.decryptJSONWithRawKey(TC.b64d(r.capsuleKey), { iv: r.iv, ct: r.ct });
    $('capsuleOpenResult').innerHTML = `<div class="preview-box"><h4>${esc(r.title)}</h4>${esc(payload.text)}</div>`;
  } catch (e) { toast(e.message); }
}

/* ---------- init ---------- */
(function init() {
  $('fCategory').innerHTML = CATEGORIES.map((c) => `<option>${esc(c)}</option>`).join('');
  bindEvents();
  showAuth();
  checkServerStatus();
})();
