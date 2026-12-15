/* Clavis production app.
   Account-based, zero-knowledge: master password derives keys on-device
   (WebCrypto AES-GCM + PBKDF2), vault JSON is encrypted before sync.
   See README.md / DEPLOY-VERCEL.md. */
'use strict';

const CATEGORIES = ['Passwords', 'Bank & Money', 'IDs & Documents', 'Cards', 'Social', 'Work', 'Family & Home', 'Notes', 'Subscriptions', 'Health', 'Emergency'];
/* Category-aware form: core fields stay, labels + extra fields adapt. */
const CATEGORY_ICONS = {
  'All': 'ph-stack', 'Passwords': 'ph-key', 'Bank & Money': 'ph-coins', 'IDs & Documents': 'ph-identification-card',
  'Cards': 'ph-credit-card', 'Social': 'ph-chats-circle', 'Work': 'ph-briefcase', 'Family & Home': 'ph-house',
  'Notes': 'ph-note-pencil', 'Subscriptions': 'ph-repeat', 'Health': 'ph-heart', 'Emergency': 'ph-lifebuoy',
};
const USERNAME_LABELS = {
  'Passwords': 'Email / username', 'Bank & Money': 'Account number', 'IDs & Documents': 'Document number',
  'Cards': 'Card number', 'Social': 'Email / username', 'Work': 'Employee ID / username',
  'Family & Home': 'Account / member name', 'Notes': 'Linked account (optional)',
  'Subscriptions': 'Account email', 'Health': 'Policy number', 'Emergency': 'Phone number',
};
const SECRET_LABELS = {
  'Passwords': 'Password', 'Bank & Money': 'ATM / UPI PIN (optional)', 'IDs & Documents': 'Secret PIN / code (optional)',
  'Cards': 'Card PIN', 'Social': 'Password', 'Work': 'Password', 'Family & Home': 'Password / Wi-Fi key',
  'Notes': 'Secret / hidden text', 'Subscriptions': 'Password', 'Health': 'Member PIN / secret (optional)', 'Emergency': 'Secret code (optional)',
};
const CATEGORY_FIELDS = {
  'Passwords': [{ k: 'url', label: 'Website / URL' }, { k: 'recovery', label: 'Recovery email / phone' }],
  'Bank & Money': [{ k: 'bankName', label: 'Bank name' }, { k: 'holder', label: 'Account holder name' }, { k: 'ifsc', label: 'IFSC' }, { k: 'upi', label: 'UPI ID' }],
  'IDs & Documents': [{ k: 'holder', label: 'Name on document' }, { k: 'issuedOn', label: 'Issued on', type: 'date' }, { k: 'authority', label: 'Issuing authority' }],
  'Cards': [{ k: 'holder', label: 'Cardholder name' }, { k: 'brand', label: 'Brand (Visa/Mastercard/…)' }],
  'Social': [{ k: 'url', label: 'Profile URL' }, { k: 'recovery', label: 'Recovery email / phone' }],
  'Work': [{ k: 'company', label: 'Company' }, { k: 'url', label: 'Login URL' }],
  'Family & Home': [{ k: 'address', label: 'Address' }, { k: 'contact', label: 'Contact person / phone' }],
  'Notes': [],
  'Subscriptions': [{ k: 'plan', label: 'Plan' }, { k: 'amount', label: 'Amount' }, { k: 'nextBilling', label: 'Next billing date', type: 'date' }],
  'Health': [{ k: 'insurer', label: 'Insurance company' }, { k: 'nominee', label: 'Nominee' }],
  'Emergency': [{ k: 'contactName', label: 'Contact name' }, { k: 'relation', label: 'Relation' }],
};
const $ = (id) => document.getElementById(id);

let data = null;          // { items, contacts, settings }
let currentCategory = 'All';
let query = '';
let autoLockTimer = null;
const shownSecrets = new Set();
const TC = window.ClavisCrypto;
let account = null; // { token, email, name, vaultKeyRaw, privateJwk, publicKeyJwk }
let acctMode = 'login';
let displayName = '';
let persistTimer = null;
let lastSyncErrorAt = 0;
let lastHeartbeatAt = 0;
let incomingShares = [];
let serverCapsules = [];
let legacyServer = null;
let extraValues = {};
let extraLabels = {};

/* ---------- storage ---------- */
function saveData() {
  if (!account) return;
  clearTimeout(persistTimer);
  persistTimer = setTimeout(() => persistAccountVault().catch(() => {}), 350);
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

/* ---------- helpers ---------- */
function esc(s) { return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function uid() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 8); }
function isoDate(d) { return d.toISOString().slice(0, 10); }
function todayStr() { return isoDate(new Date()); }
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
function toast(msg, type) {
  const kind = type || (/fail|error|wrong|expired|invalid/i.test(msg) ? 'error' : 'success');
  const icon = kind === 'error' ? 'ph-x-circle' : kind === 'warn' ? 'ph-warning-circle' : 'ph-check-circle';
  const t = document.createElement('div');
  t.className = 'toast toast-' + kind;
  t.setAttribute('role', 'status');
  t.innerHTML = `<i class="ph ${icon} toast-icon"></i><span class="toast-msg">${esc(msg)}</span><button type="button" class="toast-close" aria-label="Dismiss"><i class="ph ph-x"></i></button><span class="toast-progress"></span>`;
  const dismiss = () => { t.classList.add('toast-exit'); setTimeout(() => t.remove(), 220); };
  t.querySelector('.toast-close').addEventListener('click', dismiss);
  $('toastWrap').appendChild(t);
  setTimeout(dismiss, 3200);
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

/* ---------- new empty vault (production: users add their own items) ---------- */
function emptyData() {
  return {
    items: [],
    contacts: [],
    settings: { trustedEmail: '', inactivityDays: 90, legacyMsg: '' },
  };
}

/* ---------- auth flow ---------- */
function showAuth() {
  $('appScreen').hidden = true;
  $('authScreen').hidden = false;
  $('landingScreen').hidden = false;
  $('authPageScreen').hidden = true;
  const wrap = $('deviceUnlockWrap');
  if (wrap) wrap.hidden = !savedRemembered();
}
function showAuthPage(mode) {
  $('landingScreen').hidden = true;
  $('authPageScreen').hidden = false;
  if (mode) setAcctMode(mode);
  const wrap = $('deviceUnlockWrap');
  if (wrap) wrap.hidden = !savedRemembered();
  // No auto-focus: don't pop the mobile keyboard on first open.
}
function showApp() {
  $('authScreen').hidden = true;
  $('appScreen').hidden = false;
  $('settingsName').textContent = displayName || account?.name || '—';
  $('legacyEmail').value = data.settings.trustedEmail || '';
  $('legacyDays').value = String(data.settings.inactivityDays || 90);
  $('legacyMsg').value = data.settings.legacyMsg || '';
  touchActive();
  renderAll();
  resetAutoLock();
  refreshServerFeatures();
}
function lockVault() {
  // Explicit lock must survive a same-tab refresh: block auto-restore on reload.
  try { sessionStorage.setItem('clavis_explicit_lock', '1'); } catch { /* private mode */ }
  if (account && data) persistAccountVault().catch(() => {});
  data = null; account = null;
  shownSecrets.clear(); incomingShares = []; serverCapsules = []; legacyServer = null;
  if (autoLockTimer) clearTimeout(autoLockTimer);
  $('globalSearch').value = ''; query = ''; currentCategory = 'All';
  showAuth();
  toast('Vault locked');
}
function touchActive() {
  if (!data || !account) return;
  heartbeatLegacy(true).catch(() => {});
}
function resetAutoLock() {
  if (autoLockTimer) clearTimeout(autoLockTimer);
  autoLockTimer = setTimeout(() => { if (!$('appScreen').hidden) { lockVault(); toast('Auto-locked after 5 minutes'); } }, 5 * 60 * 1000);
}

/* ---------- rendering ---------- */
function renderAll() {
  if (!data) return;
  renderStats(); renderCategories(); renderItems(); renderExpiry(); renderFamily(); updateLegacyLabels();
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
    `<button type="button" class="cat-btn ${currentCategory === c ? 'is-active' : ''}" data-cat="${esc(c)}"><span class="cat-label"><i class="ph ${CATEGORY_ICONS[c] || 'ph-tag'}"></i>${esc(c)}</span><span class="cat-count">${counts[c] || 0}</span></button>`).join('');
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
  const initial = esc((item.title || '?').trim().charAt(0).toUpperCase());
  const shown = shownSecrets.has(item.id);
  let secretHtml = '';
  if (item.secret) {
    secretHtml = `<div class="secret-row"><span class="secret-val">${shown ? esc(item.secret) : '••••••••••'}</span>
      <button type="button" class="mini-btn" data-action="toggle-secret" data-id="${item.id}">${shown ? '<i class="ph ph-eye-slash"></i> Hide' : '<i class="ph ph-eye"></i> Show'}</button>
      <button type="button" class="mini-btn" data-action="copy" data-id="${item.id}"><i class="ph ph-copy"></i> Copy</button></div>`;
  }
  const badges = [`<span class="badge">${esc(item.category)}</span>`,
    ...(item.shared ? ['<span class="badge badge-shared">Shared with family</span>'] : []),
    expiryBadge(item)].join('');
  return `<article class="item-card">
    <div class="item-top">
      <span class="avatar">${initial}</span>
      <div><div class="item-title">${esc(item.title)}</div>${item.username ? `<div class="item-user">${esc(item.username)}</div>` : ''}</div>
      <button type="button" class="fav-btn ${item.fav ? 'is-fav' : ''}" data-action="fav" data-id="${item.id}" aria-label="Toggle favourite"><i class="ph ph-star"></i></button>
    </div>
    <div class="badge-row">${badges}</div>
    ${secretHtml}
    ${extraHtml(item)}
    ${item.note ? `<p class="item-note">${esc(item.note)}</p>` : ''}
    <div class="item-actions">
      <button type="button" class="mini-btn" data-action="edit" data-id="${item.id}"><i class="ph ph-pencil-simple"></i> Edit</button>
      <button type="button" class="mini-btn" data-action="delete" data-id="${item.id}"><i class="ph ph-trash"></i> Delete</button>
    </div>
  </article>`;
}
function filteredItems() {
  const q = query.trim().toLowerCase();
  return data.items
    .filter((i) => currentCategory === 'All' || i.category === currentCategory)
    .filter((i) => !q || [i.title, i.username, i.category, i.note, i.tags, (i.extra || []).map((e) => e.label + ' ' + e.value).join(' ')].join(' ').toLowerCase().includes(q))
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
    ? data.contacts.map((c) => `<div class="list-row"><span><span class="list-row-title">${esc(c.name)}</span> <span class="muted">· ${esc(c.relation)}</span>${c.phone ? `<div class="list-row-sub">${esc(c.phone)}</div>` : ''}${c.email ? `<div class="list-row-sub">${esc(c.email)}</div>` : ''}</span><span>${c.email ? `<button type="button" class="mini-btn" data-share-contact="${c.id}"><i class="ph ph-users"></i> Share vault key</button> ` : ''}<button type="button" class="mini-btn" data-contact-delete="${c.id}">Remove</button></span></div>`).join('')
    : '<p class="muted">No trusted contacts yet. Add family or a close friend.</p>';
  const shared = data.items.filter((i) => i.shared);
  $('sharedCount').textContent = `${shared.length} item${shared.length === 1 ? '' : 's'}`;
  $('sharedList').innerHTML = shared.length
    ? shared.map((i) => `<div class="list-row"><span><span class="list-row-title">${esc(i.title)}</span><div class="list-row-sub">${esc(i.category)}</div></span></div>`).join('')
    : '<p class="muted">Nothing shared yet. Tick “Shared with family” on any item.</p>';
}
function updateLegacyLabels() {
  if (!data) return;
  let text = 'Set a trusted person’s Clavis email below — the hand-over timer runs on the server.';
  if (legacyServer) {
    const dl = new Date(legacyServer.deadline).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
    text = `Server legacy: trusted ${legacyServer.trustedEmail || 'person'} can claim only after ${dl}. The server holds no readable key data.`;
  }
  $('legacyStatus').textContent = text;
  const mini = $('legacyMini');
  if (mini) mini.textContent = text;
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

function extraText(item) { return (item.extra || []).map((e) => ` · ${esc(e.label)}: ${esc(e.value)}`).join(''); }
function extraHtml(item) { return (item.extra || []).map((e) => `<div class="item-note"><strong>${esc(e.label)}:</strong> ${esc(e.value)}</div>`).join(''); }
function collectExtraValues() {
  document.querySelectorAll('[data-extra-key]').forEach((inp) => {
    extraValues[inp.dataset.extraKey] = inp.value;
    extraLabels[inp.dataset.extraKey] = inp.dataset.extraLabel || inp.dataset.extraKey;
  });
}
function renderExtraFields() {
  const cat = $('fCategory').value;
  $('fUsernameLabel').textContent = USERNAME_LABELS[cat] || 'Username / Account';
  $('fSecretLabel').textContent = SECRET_LABELS[cat] || 'Password / Secret';
  const fields = [...(CATEGORY_FIELDS[cat] || [])];
  const schemaKeys = new Set(fields.map((f) => f.k));
  Object.keys(extraValues).forEach((k) => { if (!schemaKeys.has(k) && extraValues[k]) fields.push({ k, label: extraLabels[k] || k }); });
  $('fExtraFields').innerHTML = fields.map((f) => `<div class="field"><label for="fx-${esc(f.k)}">${esc(f.label)}</label><input id="fx-${esc(f.k)}" data-extra-key="${esc(f.k)}" data-extra-label="${esc(f.label)}" type="${f.type === 'date' ? 'date' : 'text'}" value="${esc(extraValues[f.k] || '')}"></div>`).join('');
}
function collectExtras() {
  collectExtraValues();
  return Object.entries(extraValues)
    .filter(([, v]) => String(v).trim())
    .map(([k, value]) => ({ k, label: extraLabels[k] || k, value: String(value).trim() }));
}

/* ---------- modal ---------- */
function openModal(item = null, preset = {}) {
  $('itemForm').reset();
  $('fId').value = item?.id || '';
  $('modalTitle').textContent = item ? 'Edit vault item' : 'Add to vault';
  $('fTitle').value = item?.title || preset.title || '';
  $('fCategory').value = item?.category || preset.category || 'Passwords';
  extraValues = {}; extraLabels = {};
  (item?.extra || []).forEach((e) => { extraValues[e.k] = e.value || ''; extraLabels[e.k] = e.label || e.k; });
  renderExtraFields();
  $('fUsername').value = item?.username || '';
  $('fSecret').value = item?.secret || preset.secret || '';
  $('fNote').value = item?.note || '';
  $('fExpiry').value = item?.expiry || '';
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
  $('addBtnMain').addEventListener('click', openAdd);
  $('emptyAddBtn').addEventListener('click', openAdd);

  $('itemsGrid').addEventListener('click', handleAction);
  $('favGrid').addEventListener('click', handleAction);

  $('closeModalBtn').addEventListener('click', closeModal);
  $('cancelBtn').addEventListener('click', closeModal);
  $('itemModal').addEventListener('click', (e) => { if (e.target === $('itemModal')) closeModal(); });
  $('fGenBtn').addEventListener('click', () => { $('fSecret').value = generatePassword(16, true, true, true, true); toast('Strong password generated'); });
  $('fCategory').addEventListener('change', () => { collectExtraValues(); renderExtraFields(); });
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
      tags: $('fTags').value.trim(),
      extra: collectExtras(),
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
    data.settings.trustedEmail = $('legacyEmail').value.trim().toLowerCase();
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

  $('exportBtn').addEventListener('click', async () => {
    if (!account) { toast('Log in first'); return; }
    const blob = await TC.encryptJSONWithRawKey(account.vaultKeyRaw, data);
    const dlBlob = new Blob([JSON.stringify({ format: 'tijori-encrypted-backup-v1', email: account.email, blob, exportedAt: new Date().toISOString() }, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(dlBlob); a.download = 'clavis-encrypted-backup.json'; a.click();
    URL.revokeObjectURL(a.href);
    toast('Encrypted backup exported — pair it with your master password');
  });
  $('importFile').addEventListener('change', (e) => {
    const file = e.target.files[0]; if (!file) return;
    file.text().then(async (text) => {
      try {
        const parsed = JSON.parse(text);
        if (parsed.format !== 'tijori-encrypted-backup-v1') throw new Error('bad');
        if (!confirm('Replace current vault with this encrypted backup?')) { e.target.value = ''; return; }
        data = await TC.decryptJSONWithRawKey(account.vaultKeyRaw, parsed.blob);
        saveData(); renderAll(); toast('Encrypted backup imported');
      } catch { toast('Import failed — only encrypted Clavis backups are supported'); }
      e.target.value = '';
    });
  });

  // Server-backed actions
  $('accountForm').addEventListener('submit', accountAuth);
  $('landingLoginBtn')?.addEventListener('click', () => showAuthPage('login'));
  $('landingRegisterBtn')?.addEventListener('click', () => showAuthPage('register'));
  $('backToHomeBtn')?.addEventListener('click', () => {
    $('authPageScreen').hidden = true;
    $('landingScreen').hidden = false;
  });
  $('deviceUnlockBtn')?.addEventListener('click', async () => {
    if (await tryRestoreRemembered()) { showApp(); toast('Device unlocked'); }
    else { $('acctError').textContent = 'Saved session expired — sign in with your master password.'; showAuth(); }
  });
  const forgetDevice = async () => {
    await clearRemembered();
    $('deviceUnlockWrap').hidden = true;
    if (!$('appScreen').hidden) lockVault();
    toast('This device has been forgotten');
  };
  $('forgetDeviceBtn')?.addEventListener('click', forgetDevice);
  $('forgetDeviceBtnSettings')?.addEventListener('click', forgetDevice);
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
/* ---------- account (zero-knowledge backend) ---------- */
/* ---------- remember this device (reload persistence) ----------
   Opt-in via the login checkbox. A non-extractable device key lives in
   IndexedDB; it wraps the vault key + identity private key. The master
   password is never stored. Auto-lock still applies in-page; after a
   reload/lock the user taps "Unlock this device" (or it auto-restores
   once on page load). "Forget this device" wipes all of it. */
const REMEMBER_KEY = 'clavis_remember_v1';
function savedRemembered() { try { return JSON.parse(localStorage.getItem(REMEMBER_KEY)); } catch { return null; } }
function idbOpen() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open('clavis-device', 1);
    r.onupgradeneeded = () => { r.result.createObjectStore('keys'); };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function idbGet(key) {
  const db = await idbOpen();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('keys').objectStore('keys').get(key);
    tx.onsuccess = () => resolve(tx.result);
    tx.onerror = () => reject(tx.error);
  });
}
async function idbSet(key, value) {
  const db = await idbOpen();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('keys', 'readwrite').objectStore('keys').put(value, key);
    tx.onsuccess = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}
async function idbDelete(key) {
  const db = await idbOpen();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('keys', 'readwrite').objectStore('keys').delete(key);
    tx.onsuccess = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}
async function clearRemembered() {
  localStorage.removeItem(REMEMBER_KEY);
  try { await idbDelete('deviceKey'); await idbDelete('wrapped'); } catch { /* already gone */ }
}
async function setupRememberDevice() {
  if (!$('acctRemember')?.checked) { await clearRemembered(); return; }
  let key = await idbGet('deviceKey');
  if (!key) { key = await TC.generateDeviceKey(); await idbSet('deviceKey', key); }
  const wrappedVault = await TC.wrapRawWithKey(key, account.vaultKeyRaw);
  const wrappedPriv = await TC.encryptTextWithKey(key, JSON.stringify(account.privateJwk));
  await idbSet('wrapped', { vault: wrappedVault, priv: wrappedPriv });
  localStorage.setItem(REMEMBER_KEY, JSON.stringify({
    email: account.email, name: account.name, token: account.token, publicKeyJwk: account.publicKeyJwk,
  }));
}
async function tryRestoreRemembered() {
  const saved = savedRemembered();
  if (!saved?.token || !TC?.available) return false;
  try {
    const key = await idbGet('deviceKey');
    const wrapped = await idbGet('wrapped');
    if (!key || !wrapped?.vault || !wrapped?.priv) throw new Error('no device key');
    const vaultKeyRaw = await TC.unwrapRawWithKey(key, wrapped.vault);
    const privateJwk = JSON.parse(await TC.decryptTextWithKey(key, wrapped.priv));
    account = { token: saved.token, email: saved.email, name: saved.name || saved.email, vaultKeyRaw, privateJwk, publicKeyJwk: saved.publicKeyJwk };
    displayName = account.name;
    const vault = await apiFetch('/api/vault');
    data = vault.blob ? await TC.decryptJSONWithRawKey(vaultKeyRaw, vault.blob) : emptyData();
    if (!data.settings) data.settings = emptyData().settings;
    try { sessionStorage.removeItem('clavis_explicit_lock'); } catch { /* ignore */ }
    return true;
  } catch {
    account = null;
    await clearRemembered();
    return false;
  }
}

function setAcctMode(m) {
  acctMode = m;
  const reg = m === 'register';
  $('acctNameWrap').hidden = !reg;
  $('acctConfirmWrap').hidden = !reg;
  $('acctSubmit').innerHTML = reg ? '<i class="ph ph-user-plus"></i> Create account & vault' : '<i class="ph ph-lock"></i> Log in & unlock vault';
  $('acctPassword').autocomplete = reg ? 'new-password' : 'current-password';
  $('acctError').textContent = '';
}
async function accountAuth(e) {
  e.preventDefault();
  const err = $('acctError');
  err.textContent = '';
  if (!TC || !TC.available) { err.textContent = 'Strong encryption needs a secure connection (HTTPS or localhost). Open the deployed https:// address.'; return; }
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
      displayName = name;
      data = emptyData();
      await persistAccountVault();
      await setupRememberDevice().catch(() => {});
      toast('Account created — vault encrypted on this device & synced');
    } else {
      const pre = await apiFetch('/api/auth/prelogin', { method: 'POST', body: { email } });
      const master = await TC.deriveMasterBits(pw, pre.salt, pre.iterations);
      const verifier = await TC.authVerifier(master);
      const res = await apiFetch('/api/auth/login', { method: 'POST', body: { email, verifier } });
      const vaultKeyRaw = await TC.unwrapRawKey(master, res.wrappedVaultKey);
      const privateJwk = await TC.unwrapPrivateKey(master, res.wrappedPrivateKey);
      account = { token: res.token, email, name: res.user.name || email, vaultKeyRaw, privateJwk, publicKeyJwk: res.publicKey };
      displayName = account.name;
      const vault = await apiFetch('/api/vault');
      if (vault.blob) data = await TC.decryptJSONWithRawKey(vaultKeyRaw, vault.blob);
      else { data = emptyData(); await persistAccountVault(); }
      await setupRememberDevice().catch(() => {});
      toast('Vault unlocked — decrypted on this device only');
    }
    $('acctPassword').value = ''; $('acctPassword2').value = '';
    try { sessionStorage.removeItem('clavis_explicit_lock'); } catch { /* ignore */ }
    showApp();
    heartbeatLegacy(true).catch(() => {});
  } catch (ex) {
    err.textContent = ex.message || 'Login failed. Is the backend running (node server/server.js)?';
  } finally {
    btn.disabled = false;
    btn.innerHTML = acctMode === 'register' ? '<i class="ph ph-user-plus"></i> Create account & vault' : '<i class="ph ph-lock"></i> Log in & unlock vault';
  }
}
function refreshServerFeatures() {
  if (!account) {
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
  if (!account) { box.innerHTML = '<p class="muted">Log in with an account to receive shares.</p>'; return; }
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
  if (!account) { toast('Log in with an account first — sharing needs your encrypted vault key'); return; }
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
    $('sharedVaultPreview').innerHTML = `<div class="preview-box"><h4>${esc(s.owner.name || s.owner.email)} — shared items (${items.length})</h4>${items.map((i) => `<div style="margin-bottom:8px"><strong>${esc(i.title)}</strong> · ${esc(i.category)}${i.username ? ` · ${esc(i.username)}` : ''}${i.secret ? ` · <span class="mono-input">${esc(i.secret)}</span>` : ''}${extraText(i)}${i.note ? `<div class="muted">${esc(i.note)}</div>` : ''}</div>`).join('') || '<p class="muted">No items marked “Shared with family”.</p>'}</div>`;
  } catch (e) { toast(e.message); }
}

/* ---------- legacy (server timer) ---------- */
async function heartbeatLegacy(force = false) {
  if (!account) return;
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
  if (!account) return;
  try {
    const mine = await apiFetch('/api/legacy/mine');
    legacyServer = (mine.asOwner && mine.asOwner[0]) || null;
    updateLegacyLabels();
  } catch { /* offline */ }
}
async function saveLegacyToServer() {
  if (!account) return;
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
  if (!account) { toast('Log in with your own Clavis account first'); return; }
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
    $('legacyPreview').innerHTML = `<div class="preview-box"><h4>Emergency vault access granted (${items.length} items)</h4>${j.message ? `<p style="margin-bottom:10px">${esc(j.message)}</p>` : ''}${items.map((i) => `<div style="margin-bottom:8px"><strong>${esc(i.title)}</strong> · ${esc(i.category)}${i.username ? ` · ${esc(i.username)}` : ''}${i.secret ? ` · <span class="mono-input">${esc(i.secret)}</span>` : ''}${extraText(i)}${i.note ? `<div class="muted">${esc(i.note)}</div>` : ''}</div>`).join('')}</div>`;
    toast('Emergency access granted — server deadline had passed');
  } catch (e) { toast(e.message); }
}

/* ---------- server-sealed time capsules ---------- */
async function createServerCapsule(e) {
  e.preventDefault();
  if (!account) { toast('Log in with an account for server-sealed capsules'); return; }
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
  if (!account) { box.innerHTML = '<p class="muted">Log in with an account for server-sealed capsules.</p>'; return; }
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
  // Reload persistence: silently restore a remembered device session once —
  // unless the user explicitly locked the vault in this tab session.
  let explicitlyLocked = false;
  try { explicitlyLocked = sessionStorage.getItem('clavis_explicit_lock') === '1'; } catch { /* ignore */ }
  if (!explicitlyLocked) tryRestoreRemembered().then((ok) => { if (ok) showApp(); });
})();
