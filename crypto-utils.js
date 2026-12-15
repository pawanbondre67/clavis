/* Clavis client cryptography — WebCrypto only, no server-visible secrets.
   - Master password -> PBKDF2-SHA256 (600k rounds default) -> master key
   - Random 256-bit vault key; vault JSON encrypted with AES-256-GCM
   - Identity keypair (ECDH P-256); private key wrapped by the master key
   - Family/legacy sharing: ECDH(owner, member) -> HKDF -> wrap vault key
   Works in browsers (window.ClavisCrypto) and Node >=19 (module.exports). */
(function (global) {
  'use strict';
  const subtle = global.crypto && global.crypto.subtle;
  const DEFAULT_ITERATIONS = 600000;

  function needSubtle() {
    if (!subtle) throw new Error('WebCrypto unavailable: open Clavis over HTTPS or localhost (secure context required).');
  }
  function b64e(bytes) {
    let s = '';
    const arr = new Uint8Array(bytes);
    for (let i = 0; i < arr.length; i += 0x8000) s += String.fromCharCode.apply(null, arr.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function b64d(str) { return Uint8Array.from(atob(str), (c) => c.charCodeAt(0)); }
  function randomBytes(n) { const a = new Uint8Array(n); global.crypto.getRandomValues(a); return a; }
  function concat(...parts) {
    const total = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total); let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }
  async function sha256(bytes) { return new Uint8Array(await subtle.digest('SHA-256', bytes)); }
  async function deriveMasterBits(password, saltB64, iterations) {
    needSubtle();
    const base = await subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await subtle.deriveBits(
      { name: 'PBKDF2', salt: b64d(saltB64), iterations: iterations || DEFAULT_ITERATIONS, hash: 'SHA-256' }, base, 256));
  }
  async function authVerifier(masterBits) {
    needSubtle();
    return b64e(await sha256(concat(masterBits, new TextEncoder().encode(':tijori-auth'))));
  }
  async function aesKey(rawBytes) {
    needSubtle();
    return subtle.importKey('raw', rawBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
  }
  async function encryptTextWithKey(key, text) {
    needSubtle();
    const iv = randomBytes(12);
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(text));
    return { iv: b64e(iv), ct: b64e(new Uint8Array(ct)) };
  }
  async function decryptTextWithKey(key, blob) {
    needSubtle();
    const pt = await subtle.decrypt({ name: 'AES-GCM', iv: b64d(blob.iv) }, key, b64d(blob.ct));
    return new TextDecoder().decode(pt);
  }
  async function encryptJSONWithRawKey(rawKey, obj) {
    return encryptTextWithKey(await aesKey(rawKey), JSON.stringify(obj));
  }
  async function decryptJSONWithRawKey(rawKey, blob) {
    return JSON.parse(await decryptTextWithKey(await aesKey(rawKey), blob));
  }
  async function wrapRawKey(wrappingRaw, rawToWrap) {
    const key = await aesKey(wrappingRaw);
    const iv = randomBytes(12);
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, rawToWrap);
    return { iv: b64e(iv), ct: b64e(new Uint8Array(ct)) };
  }
  async function unwrapRawKey(wrappingRaw, blob) {
    const key = await aesKey(wrappingRaw);
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: b64d(blob.iv) }, key, b64d(blob.ct)));
  }
  async function generateIdentity() {
    needSubtle();
    const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    return {
      publicJwk: await subtle.exportKey('jwk', pair.publicKey),
      privateJwk: await subtle.exportKey('jwk', pair.privateKey),
    };
  }
  async function importPrivate(jwk) {
    needSubtle();
    return subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  }
  async function importPublic(jwk) {
    needSubtle();
    return subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, true, []);
  }
  async function deriveShareKey(myPrivateJwk, otherPublicJwk, context) {
    needSubtle();
    const priv = await importPrivate(myPrivateJwk);
    const pub = await importPublic(otherPublicJwk);
    const shared = await subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256);
    const hkdfBase = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
    return subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: new TextEncoder().encode(context) },
      hkdfBase, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function wrapVaultKeyFor(ownerPrivateJwk, memberPublicJwk, context, vaultKeyRaw) {
    const key = await deriveShareKey(ownerPrivateJwk, memberPublicJwk, context);
    const iv = randomBytes(12);
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, vaultKeyRaw);
    return { iv: b64e(iv), ct: b64e(new Uint8Array(ct)) };
  }
  async function unwrapVaultKeyFrom(myPrivateJwk, ownerPublicJwk, context, blob) {
    const key = await deriveShareKey(myPrivateJwk, ownerPublicJwk, context);
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: b64d(blob.iv) }, key, b64d(blob.ct)));
  }
  async function wrapPrivateKey(masterBits, privateJwk) {
    return encryptTextWithKey(await aesKey(masterBits), JSON.stringify(privateJwk));
  }
  async function unwrapPrivateKey(masterBits, blob) {
    return JSON.parse(await decryptTextWithKey(await aesKey(masterBits), blob));
  }

  async function generateDeviceKey() {
    needSubtle();
    // Non-extractable: can encrypt/decrypt in-page but key bytes never leave
    // the browser. Stored as a CryptoKey object in IndexedDB for reload unlock.
    return subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function wrapRawWithKey(key, rawToWrap) {
    needSubtle();
    const iv = randomBytes(12);
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, rawToWrap);
    return { iv: b64e(iv), ct: b64e(new Uint8Array(ct)) };
  }
  async function unwrapRawWithKey(key, blob) {
    needSubtle();
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: b64d(blob.iv) }, key, b64d(blob.ct)));
  }

  const api = {
    DEFAULT_ITERATIONS, b64e, b64d, randomBytes, deriveMasterBits, authVerifier,
    encryptJSONWithRawKey, decryptJSONWithRawKey, wrapRawKey, unwrapRawKey,
    generateIdentity, wrapPrivateKey, unwrapPrivateKey, wrapVaultKeyFor, unwrapVaultKeyFrom,
    generateDeviceKey, wrapRawWithKey, unwrapRawWithKey, encryptTextWithKey, decryptTextWithKey,
    available: !!subtle,
  };
  global.ClavisCrypto = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
