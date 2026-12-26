# SastaNumber - virtual number site ("code part 1" PDF)

This folder holds the code exactly as described in the PDF
"Virtual number site - code part 1.pdf", with all parts joined:

- Part 1: sign up, login, logout, home page.
- Part 2: SastaSMS connection (sasta.js), prices with commission, buying a
  number, OTP status, cancel after 5 minutes, refund after 20 minutes.
- Part 3A: wallet page with UPI QR, deposit form, hidden admin page to
  confirm or reject payments.
- Both safety fixes from the end of the PDF are applied (safe refund, one
  purchase at a time per user).

## Files

- `package.json` - dependencies, start script.
- `db.js` - SQLite database and all tables (users, orders, settings,
  country_prices, deposits).
- `sasta.js` - the only file that talks to SastaSMS. Reads the key from .env.
- `check.js` - read-only check of the SastaSMS key. Costs nothing.
- `server.js` - Express app with all pages and routes.
- `.env.example` - copy to `.env` and fill in real values.

## Still needed from the owner

- `SASTASMS_API_KEY` in `.env` (not in the files).
- `public/qr.png` - the UPI QR photo. The wallet page shows `/qr.png`.
- A real `SESSION_SECRET`, `ADMIN_PATH` and `ADMIN_PASSWORD` in `.env`.
