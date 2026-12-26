# SastaNumber - permanent deploy (Node + SQLite, always on)

The quick cloudflared link is temporary. It stops when the sandbox stops.
To keep the site open 24/7, use a Node host with a persistent disk.
This project is ready for Render (easiest) and for any Docker host
(Railway, a VPS, and so on).

The database file must live on the disk. The app reads its path from
`DB_PATH` (for example `/data/site.db`). If `DB_PATH` is not set, it uses
`./site.db` as before, so local run does not change.

## Option A - Render (recommended, about $7.25 per month)

Free Render web services sleep and lose files, so this needs the Starter
plan ($7/month) plus a 1 GB disk ($0.25/month). One service only, always on.

1. Push this project to a GitHub repository (private is fine). Do not
   commit `.env` or `site.db`; both are in `.gitignore`.
2. Make a Render account at https://render.com and connect GitHub.
3. In Render: **New > Blueprint**, pick the repository.
   Render reads `render.yaml` and creates the service `sastanumber` with a
   1 GB disk at `/data` and `DB_PATH=/data/site.db`.
4. Render asks for these environment variables (values come from the
   owner's `.env`, never from chat):
   - `SESSION_SECRET` - a long random sentence
   - `ADMIN_PATH` - the hidden admin path, e.g. `/my-panel-xyz`
   - `ADMIN_PASSWORD` - the admin password
   - `SASTASMS_API_KEY` - the SastaSMS key
   - `UPI_ID` - the UPI ID (9667832718@fam, the FamApp UPI)
   - `UPI_NAME` - the UPI name
   - `GMAIL_USER` - the Gmail address that gets FamApp payment alerts
   - `GMAIL_APP_PASSWORD` - the 16-character Google app password for that Gmail
   - `FAM_API_KEY` - a long random secret for the payment webhook header `x-api-key`
   - `EMAIL_POLL_SECONDS` - optional, default 15
5. Click **Apply**. Wait for the first deploy. The public URL looks like
   `https://sastanumber.onrender.com`.
6. Open the Render **Shell** tab and fill the database on the disk:
   - `node seed-prices.js` - fills `country_prices` with the price list.
   - To move the current accounts, deposits and prices, upload the current
     `site.db` to `/data/site.db` instead (Render Shell: Files > Upload,
     or from the owner's computer), then restart the service.
7. Check `https://sastanumber.onrender.com/login` and `/qr.png`.

`PORT` is set by Render itself. The app uses `process.env.PORT` and binds
`0.0.0.0`.

## Option B - Railway (pay as you go, about $5 per month)

1. Push the project to GitHub (same rules: no `.env`, no `site.db`).
2. Make a Railway account at https://railway.com, **New Project >
   Deploy from GitHub repo**. Railway finds the `Dockerfile`.
3. Add a volume to the service with mount path `/data`. Set the variable
   `DB_PATH=/data/site.db`.
4. Add the same variables as in Option A (Variables tab).
5. Open the service shell and run `node seed-prices.js` (or upload the
   existing `site.db` to `/data/site.db`).
6. Settings > Networking > Generate Domain gives the public URL.
   Railway needs the Hobby plan ($5/month credit) for always-on services.

## Option C - small VPS with pm2 (about $4-6 per month)

1. Take a small Linux VPS (for example Hetzner, DigitalOcean, Contabo).
2. Install Node 20, then:
   ```
   git clone <repo> sastanumber && cd sastanumber
   npm ci --omit=dev
   cp .env.example .env      # fill in the real values
   npm install -g pm2
   pm2 start server.js --name sastanumber
   pm2 save && pm2 startup
   ```
3. Put Nginx or Caddy in front for HTTPS on port 443 and proxy to
   `http://127.0.0.1:3000`.
4. Run `node seed-prices.js` once (or copy the old `site.db` into the folder).

## Docker (any host)

```
docker build -t sastanumber .
docker run -d --name sastanumber -p 3000:3000 \
  -v sastanumber-data:/data -e DB_PATH=/data/site.db --env-file .env sastanumber
```

## Auto UPI recharge (in the same service)

Wallet recharge sessions (`FAM_XXXXXXXX`, unique paise, 5 minute expiry) are
verified by a Gmail IMAP poller inside `server.js` (see `gateway.js`). It reads
INBOX and Spam every `EMAIL_POLL_SECONDS`. No second service is needed.

- On Render the **Starter plan is required**. A free service sleeps, and
the IMAP poller stops while it sleeps.
- If `GMAIL_USER` / `GMAIL_APP_PASSWORD` are empty, auto checking is off and
the manual screenshot + UTR deposit still works.
- The Android notification webhook is `POST /api/fam/webhook/notification`
with header `x-api-key: <FAM_API_KEY>`. If `FAM_API_KEY` is empty, it is off.
- To make a Gmail app password: Google Account > Security > 2-Step
Verification (turn on) > App passwords > make one for "Mail". Copy the 16
characters (no spaces) into `GMAIL_APP_PASSWORD` on Render.

## Notes

- Keep a backup of `/data/site.db` (Render takes daily disk snapshots).
- The session store is in memory, so a restart logs users out. Accounts,
  balances and orders stay in `site.db` on the disk.
- `public/qr.png` is in the repository, so it deploys with the code.
- SastaSMS key, session secret and admin password go only in the host's
  environment variables, never in the repository or in chat.
