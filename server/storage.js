/* Clavis storage layer.
   Two interchangeable backends behind one interface { load(), save(db) }:
   - FileStorage: JSON file (local dev + single-VM Docker). Default when
     DATABASE_URL is not set.
   - PgStorage:   Neon/Supabase Postgres for serverless (Cloud Run).
     Tables mirror the in-memory collections; each row's payload is JSONB.
     save() rewrites the dataset inside one transaction — fine at personal
     scale, and safe when Cloud Run is capped at max-instances=1.
   The in-memory `db` shape is identical for both backends. */
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const DEFAULT_DB = () => ({ users: [], vaults: {}, shares: [], legacies: [], capsules: [], sessions: [] });

class FileStorage {
  constructor(file) { this.file = file; }
  async load() {
    try { return { ...DEFAULT_DB(), ...JSON.parse(fs.readFileSync(this.file, 'utf8')) }; }
    catch { return DEFAULT_DB(); }
  }
  async save(db) {
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS tijori_users (
  id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, data JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS tijori_vaults (
  user_id TEXT PRIMARY KEY, data JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS tijori_shares (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, member_id TEXT NOT NULL, data JSONB NOT NULL);
CREATE INDEX IF NOT EXISTS tijori_shares_owner_idx ON tijori_shares(owner_id);
CREATE INDEX IF NOT EXISTS tijori_shares_member_idx ON tijori_shares(member_id);
CREATE TABLE IF NOT EXISTS tijori_legacies (
  id TEXT PRIMARY KEY, owner_id TEXT UNIQUE NOT NULL, trusted_id TEXT NOT NULL, data JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS tijori_capsules (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, data JSONB NOT NULL);
CREATE INDEX IF NOT EXISTS tijori_capsules_owner_idx ON tijori_capsules(owner_id);
CREATE TABLE IF NOT EXISTS tijori_sessions (
  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, data JSONB NOT NULL);
`;

class PgStorage {
  constructor(connectionString) {
    const { Pool } = require('pg');
    const needsSsl = /sslmode=require|neon\.tech|supabase\./i.test(connectionString);
    this.pool = new Pool({
      connectionString,
      max: 5,
      ...(needsSsl ? { ssl: { rejectUnauthorized: true } } : {}),
    });
    this.ready = null;
  }
  async init() {
    if (!this.ready) this.ready = this.pool.query(SCHEMA).then(() => true);
    return this.ready;
  }
  async load() {
    await this.init();
    const [users, vaults, shares, legacies, capsules, sessions] = await Promise.all([
      this.pool.query('SELECT data FROM tijori_users'),
      this.pool.query('SELECT user_id, data FROM tijori_vaults'),
      this.pool.query('SELECT data FROM tijori_shares'),
      this.pool.query('SELECT data FROM tijori_legacies'),
      this.pool.query('SELECT data FROM tijori_capsules'),
      this.pool.query('SELECT data FROM tijori_sessions'),
    ]);
    return {
      users: users.rows.map((r) => r.data),
      vaults: Object.fromEntries(vaults.rows.map((r) => [r.user_id, r.data])),
      shares: shares.rows.map((r) => r.data),
      legacies: legacies.rows.map((r) => r.data),
      capsules: capsules.rows.map((r) => r.data),
      sessions: sessions.rows.map((r) => r.data),
    };
  }
  async save(db) {
    await this.init();
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('DELETE FROM tijori_users');
      await client.query('DELETE FROM tijori_vaults');
      await client.query('DELETE FROM tijori_shares');
      await client.query('DELETE FROM tijori_legacies');
      await client.query('DELETE FROM tijori_capsules');
      await client.query('DELETE FROM tijori_sessions');
      for (const u of db.users) {
        await client.query('INSERT INTO tijori_users(id,email,data) VALUES($1,$2,$3::jsonb)',
          [u.id, u.email, JSON.stringify(u)]);
      }
      for (const [userId, v] of Object.entries(db.vaults)) {
        await client.query('INSERT INTO tijori_vaults(user_id,data) VALUES($1,$2::jsonb)',
          [userId, JSON.stringify(v)]);
      }
      for (const s of db.shares) {
        await client.query('INSERT INTO tijori_shares(id,owner_id,member_id,data) VALUES($1,$2,$3,$4::jsonb)',
          [s.id, s.ownerId, s.memberId, JSON.stringify(s)]);
      }
      for (const l of db.legacies) {
        await client.query('INSERT INTO tijori_legacies(id,owner_id,trusted_id,data) VALUES($1,$2,$3,$4::jsonb)',
          [l.id, l.ownerId, l.trustedId, JSON.stringify(l)]);
      }
      for (const c of db.capsules) {
        await client.query('INSERT INTO tijori_capsules(id,owner_id,data) VALUES($1,$2,$3::jsonb)',
          [c.id, c.ownerId, JSON.stringify(c)]);
      }
      for (const s of db.sessions) {
        await client.query('INSERT INTO tijori_sessions(token_hash,user_id,data) VALUES($1,$2,$3::jsonb)',
          [s.tokenHash, s.userId, JSON.stringify(s)]);
      }
      await client.query('COMMIT');
    } catch (e) {
      await client.query('ROLLBACK').catch(() => {});
      throw e;
    } finally {
      client.release();
    }
  }
  async close() { await this.pool.end(); }
}

async function createStorage() {
  if (process.env.DATABASE_URL) {
    const s = new PgStorage(process.env.DATABASE_URL);
    await s.init();
    return s;
  }
  return new FileStorage(process.env.CLAVIS_DATA || path.join(__dirname, 'data.json'));
}

module.exports = { createStorage, FileStorage, PgStorage, DEFAULT_DB };
