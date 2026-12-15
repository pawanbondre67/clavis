'use strict';
// Vercel catch-all function: every /api/* request is handled by the
// Clavis server core (server/server.js exports the request handler).
// Neon Postgres (DATABASE_URL) + CLAVIS_SERVER_SECRET must be set in
// the Vercel project's Environment Variables — see DEPLOY-VERCEL.md.
module.exports = require('../server/server.js');
