FROM node:20-bookworm-slim

WORKDIR /app

# better-sqlite3 uses a prebuilt binary, so no compiler is needed.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY . .

ENV NODE_ENV=production
# Render gives its own PORT at runtime; this is only the local default.
ENV HOST=0.0.0.0
ENV PORT=3000
EXPOSE 3000

CMD ["node", "server.js"]
