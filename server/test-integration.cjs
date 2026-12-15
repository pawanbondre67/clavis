/* End-to-end backend test simulating two browser clients with WebCrypto.
   Run against a throwaway server:
     CLAVIS_NO_TLS=1 CLAVIS_PORT=8899 CLAVIS_DATA=/tmp/tijori-test.json node server.js &
     node test-integration.cjs http://127.0.0.1:8899 */
'use strict';
const TC = require('../crypto-utils.js');
const BASE = process.argv[2] || 'http://127.0.0.1:8899';
let failures = 0;
function check(name, cond) { console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}`); if (!cond) failures++; }
async function api(method, path, body, token) {
  const r = await fetch(BASE + path, {
    method, headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const j = await r.json().catch(() => ({}));
  return { status: r.status, body: j };
}
async function makeUser(name, email, password) {
  const salt = TC.b64e(TC.randomBytes(32));
  const iterations = 50000; // test speed only; app uses 600000
  const master = await TC.deriveMasterBits(password, salt, iterations);
  const verifier = await TC.authVerifier(master);
  const vaultKey = TC.randomBytes(32);
  const wrappedVaultKey = await TC.wrapRawKey(master, vaultKey);
  const identity = await TC.generateIdentity();
  const wrappedPrivateKey = await TC.wrapPrivateKey(master, identity.privateJwk);
  const reg = await api('POST', '/api/auth/register', {
    name, email, salt, iterations, verifier, wrappedVaultKey, wrappedPrivateKey, publicKey: identity.publicJwk,
  });
  return { email, password, salt, iterations, master, verifier, vaultKey, identity, token: reg.body.token, reg };
}
async function login(email, password) {
  const pre = await api('POST', '/api/auth/prelogin', { email });
  const master = await TC.deriveMasterBits(password, pre.body.salt, pre.body.iterations);
  const verifier = await TC.authVerifier(master);
  const res = await api('POST', '/api/auth/login', { email, verifier });
  return { master, verifier, res };
}
(async () => {
  const health = await api('GET', '/api/health');
  check('health endpoint', health.status === 200 && health.body.ok === true);

  const a = await makeUser('Asha', 'asha@test.local', 'asha-master-password-1');
  check('register A', a.reg.status === 201 && !!a.token);
  const b = await makeUser('Bala', 'bala@test.local', 'bala-master-password-1');
  check('register B', b.reg.status === 201 && !!b.token);
  const dup = await makeUser('X', 'asha@test.local', 'whatever-password-1');
  check('duplicate email rejected 409', dup.reg.status === 409);

  // Wrong password login must fail; right password must succeed and unwrap key
  const bad = await login('asha@test.local', 'wrong-password-xyz');
  check('wrong password rejected 401', bad.res.status === 401);
  const good = await login('asha@test.local', 'asha-master-password-1');
  check('correct login 200', good.res.status === 200);
  a.token = good.res.body.token; // a fresh login replaces the register token (one session per user)
  const vaultKeyBack = await TC.unwrapRawKey(good.master, good.res.body.wrappedVaultKey);
  check('master password unwraps vault key', Buffer.from(vaultKeyBack).equals(Buffer.from(a.vaultKey)));

  // Vault sync: A encrypts + PUTs, then GETs and decrypts
  const blob = await TC.encryptJSONWithRawKey(a.vaultKey, { items: [{ title: 'Gmail', secret: 'S3cret!2026' }] });
  const put = await api('PUT', '/api/vault', { blob }, a.token);
  if (put.status !== 200) console.log('  vault PUT response:', put.status, put.body, 'token?', !!a.token, 'blob keys:', Object.keys(blob || {}));
  check('vault PUT', put.status === 200 && put.body.version === 1);
  const got = await api('GET', '/api/vault', null, a.token);
  const dec = await TC.decryptJSONWithRawKey(vaultKeyBack, got.body.blob);
  check('vault sync roundtrip decrypts', dec.items[0].secret === 'S3cret!2026');
  const noAuth = await api('GET', '/api/vault');
  check('vault requires auth', noAuth.status === 401);

  // Family share: A wraps vault key for B (ECDH), B unwraps and reads shared vault
  const bPub = await api('GET', `/api/users/public?email=${encodeURIComponent(b.email)}`, null, a.token);
  const context = 'tijori-share-' + TC.b64e(TC.randomBytes(16));
  const wrappedForB = await TC.wrapVaultKeyFor(a.identity.privateJwk, bPub.body.publicKey, context, a.vaultKey);
  const share = await api('POST', '/api/family/shares', { memberEmail: b.email, wrappedKey: wrappedForB, context }, a.token);
  check('family share created', share.status === 201);
  const bShares = await api('GET', '/api/family/shares', null, b.token);
  check('B sees incoming share', bShares.body.incoming.length === 1);
  const inc = bShares.body.incoming[0];
  const bLogin = await login(b.email, b.password);
  b.token = bLogin.res.body.token;
  const bPriv = await TC.unwrapPrivateKey(b.master, bLogin.res.body.wrappedPrivateKey);
  const keyViaShare = await TC.unwrapVaultKeyFrom(bPriv, inc.ownerPublicKey, inc.context, inc.wrappedKey);
  check('B unwraps A vault key via ECDH', Buffer.from(keyViaShare).equals(Buffer.from(a.vaultKey)));
  const sharedVault = await api('GET', `/api/family/shared-vault?ownerEmail=${encodeURIComponent(a.email)}`, null, b.token);
  check('B can fetch shared vault blob', sharedVault.status === 200);

  // Legacy: A sets B as trusted (90d). Early claim must fail.
  const lContext = 'tijori-legacy-' + TC.b64e(TC.randomBytes(16));
  const wrappedLegacy = await TC.wrapVaultKeyFor(a.identity.privateJwk, bPub.body.publicKey, lContext, a.vaultKey);
  const leg = await api('POST', '/api/legacy', { trustedEmail: b.email, wrappedKey: wrappedLegacy, context: lContext, inactivityDays: 90, message: 'hi' }, a.token);
  check('legacy plan saved with deadline', leg.status === 200 && !!leg.body.deadline);
  const early = await api('POST', '/api/legacy/claim', { ownerEmail: a.email }, b.token);
  check('early legacy claim blocked 403', early.status === 403 && early.body.ready === false);
  const hb = await api('POST', '/api/legacy/heartbeat', {}, a.token);
  check('heartbeat resets deadline', hb.status === 200);

  // Time capsules: future sealed, past opens
  const capKey = TC.randomBytes(32);
  const capBlob = await TC.encryptJSONWithRawKey(capKey, { text: 'Open at the right time' });
  const future = await api('POST', '/api/capsules', { title: 'Future', unlockAt: new Date(Date.now() + 86400000).toISOString(), iv: capBlob.iv, ct: capBlob.ct, capsuleKey: TC.b64e(capKey) }, a.token);
  check('future capsule created', future.status === 201);
  const sealedOpen = await api('GET', `/api/capsules/${future.body.id}/open`, null, a.token);
  check('future capsule stays sealed 403', sealedOpen.status === 403);
  const past = await api('POST', '/api/capsules', { title: 'Past', unlockAt: new Date(Date.now() - 1000).toISOString(), iv: capBlob.iv, ct: capBlob.ct, capsuleKey: TC.b64e(capKey) }, a.token);
  const opened = await api('GET', `/api/capsules/${past.body.id}/open`, null, a.token);
  check('due capsule releases key', opened.status === 200 && opened.body.capsuleKey === TC.b64e(capKey));
  const payload = await TC.decryptJSONWithRawKey(TC.b64d(opened.body.capsuleKey), { iv: opened.body.iv, ct: opened.body.ct });
  check('capsule payload decrypts', payload.text === 'Open at the right time');

  console.log(failures === 0 ? '\nALL BACKEND TESTS PASSED' : `\n${failures} FAILURE(S)`);
  process.exit(failures ? 1 : 0);
})().catch((e) => { console.error('ERROR', e); process.exit(1); });
