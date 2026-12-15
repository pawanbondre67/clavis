/* Export the full Clavis server state (file or Postgres) to a private JSON
   backup. The vault contents are still client-encrypted; this file also
   contains metadata, legacy messages and sealed capsule keys — treat it
   like a password. Usage:
     DATABASE_URL=postgres://... node server/export-state.cjs backup.json
     node server/export-state.cjs backup.json        (local file mode) */
'use strict';
const fs = require('node:fs');
const { createStorage } = require('./storage');

(async () => {
  const out = process.argv[2] || `clavis-backup-${new Date().toISOString().slice(0, 10)}.json`;
  const storage = await createStorage();
  const db = await storage.load();
  fs.writeFileSync(out, JSON.stringify(db, null, 2), { mode: 0o600 });
  if (storage.close) await storage.close();
  console.log(`Exported to ${out}: ${db.users.length} users, ${Object.keys(db.vaults).length} vaults, ${db.capsules.length} capsules. Keep private.`);
})().catch((e) => { console.error('Export failed:', e.message); process.exit(1); });
