/* Simulate Vercel's Node.js function runtime locally:
   imports the handler (no listen()) and serves it over HTTP.
     VERCEL=1 CLAVIS_DATA=/tmp/tijori-adapter.json \
     CLAVIS_SERVER_SECRET=... node server/test-vercel-adapter.cjs 8898
   Then: node server/test-integration.cjs http://127.0.0.1:8898 */
'use strict';
process.env.VERCEL = process.env.VERCEL || '1'; // must be set before requiring the handler
const http = require('node:http');
const handler = require('./server.js');
const port = parseInt(process.argv[2] || '8898', 10);
http.createServer(handler).listen(port, '127.0.0.1', () => {
  console.log(`Clavis Vercel-adapter simulation on http://127.0.0.1:${port} (storage: ${process.env.DATABASE_URL ? 'Postgres' : 'file'})`);
});
