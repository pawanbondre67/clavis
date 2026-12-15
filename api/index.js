'use strict';
// Vercel function entry: vercel.json rewrites every /api/* request here
// (source /api/:path* -> /api/index?__clavis_path=:path*). The handler in
// server/server.js restores the original sub-path before routing.
// Neon Postgres (DATABASE_URL) + CLAVIS_SERVER_SECRET must be set in the
// Vercel project's Environment Variables — see DEPLOY-VERCEL.md.
module.exports = require('../server/server.js');
