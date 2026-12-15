FROM node:24-alpine

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY . .

# NOTE: no CLAVIS_PORT here — platforms like Render/Cloud Run inject $PORT.
# server.js falls back to 8123 when neither is set (Docker/VPS default).
ENV NODE_ENV=production \
    CLAVIS_HOST=0.0.0.0 \
    CLAVIS_NO_TLS=1 \
    CLAVIS_DATA=/app/data/data.json \
    CLAVIS_SECRET_FILE=/app/data/.server-secret

RUN mkdir -p /app/data && chown -R node:node /app

VOLUME ["/app/data"]
EXPOSE 8123

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD-SHELL wget -qO- "http://127.0.0.1:${CLAVIS_PORT:-${PORT:-8123}}/api/health" || exit 1

USER node
CMD ["node", "server/server.js"]
