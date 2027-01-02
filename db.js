const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

// On a host with a persistent disk, set DB_PATH (for example /data/site.db).
// If DB_PATH is not set, the database stays at ./site.db next to this file.
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'site.db');
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  balance REAL NOT NULL DEFAULT 0,
  last_seen INTEGER NOT NULL DEFAULT 0,
  terms_accepted_at TEXT,
  signup_ip TEXT NOT NULL DEFAULT '',
  signup_city TEXT NOT NULL DEFAULT '',
  signup_region TEXT NOT NULL DEFAULT '',
  signup_country TEXT NOT NULL DEFAULT '',
  signup_geo_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  activation_id TEXT NOT NULL,
  service TEXT NOT NULL,
  country TEXT NOT NULL,
  phone TEXT NOT NULL,
  price REAL NOT NULL,
  cost REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'waiting',
  code TEXT,
  created_at INTEGER NOT NULL,
  refunded INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS country_prices (
  country TEXT NOT NULL,
  service TEXT NOT NULL DEFAULT '',
  price REAL NOT NULL,
  PRIMARY KEY (country, service)
);

CREATE TABLE IF NOT EXISTS deposits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  amount REAL NOT NULL,
  utr TEXT NOT NULL UNIQUE,
  screenshot TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS service_min_prices (
  code TEXT PRIMARY KEY,
  price REAL NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS wallet_adjustments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  amount REAL NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  old_balance REAL,
  new_balance REAL,
  actor TEXT NOT NULL DEFAULT 'admin',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Admin price overrides (manual selling prices). A row with service='' applies to
-- every app for that country. These win over the default 2.5x cost price.
CREATE TABLE IF NOT EXISTS price_overrides (
  country TEXT NOT NULL,
  service TEXT NOT NULL DEFAULT '',
  price REAL NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (country, service)
);

CREATE TABLE IF NOT EXISTS sessions (
  sid TEXT PRIMARY KEY,
  data TEXT NOT NULL,
  expires INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS password_resets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  email TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  done_at TEXT
);

-- Password reset OTPs. Only a salted hash of the OTP is stored, never the plain code.
CREATE TABLE IF NOT EXISTS password_otps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  email TEXT NOT NULL,
  otp_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  verified INTEGER NOT NULL DEFAULT 0,
  used INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  sent_at INTEGER NOT NULL,
  verified_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_password_otps_user ON password_otps (user_id, id);

INSERT OR IGNORE INTO settings (key, value) VALUES ('default_commission_percent', '150');

-- Auto UPI recharge sessions (FamApp gateway style). One row per FAM_XXXXXXXX session.
CREATE TABLE IF NOT EXISTS payment_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  session_id TEXT NOT NULL UNIQUE,
  base_amount REAL NOT NULL,
  amount REAL NOT NULL,
  upi_link TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'PENDING',
  utr TEXT,
  tx_id TEXT,
  credited INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  paid_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_payment_sessions_user ON payment_sessions (user_id, id);
CREATE INDEX IF NOT EXISTS idx_payment_sessions_status ON payment_sessions (status, amount);

-- Recharge history (auto UPI payments that were verified and added to the wallet).
CREATE TABLE IF NOT EXISTS recharges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  session_id TEXT NOT NULL UNIQUE,
  amount REAL NOT NULL,
  paid_amount REAL NOT NULL,
  utr TEXT,
  tx_id TEXT,
  method TEXT NOT NULL DEFAULT 'auto_upi',
  status TEXT NOT NULL DEFAULT 'paid',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_recharges_user ON recharges (user_id, id);

-- "Finding Number..." searches. The wallet price is held while the retry loop runs.
CREATE TABLE IF NOT EXISTS number_searches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  service TEXT NOT NULL,
  country TEXT NOT NULL,
  price REAL NOT NULL,
  cost REAL NOT NULL,
  max_attempts INTEGER NOT NULL DEFAULT 600,
  attempts INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'searching',
  order_id INTEGER,
  operator TEXT,
  error TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_number_searches_user ON number_searches (user_id, status);
`);

// Older site.db files have country_prices (country PRIMARY KEY, price).
// Add the service column so a price can be set per service ('' = all services).
const cpCols = db.prepare('PRAGMA table_info(country_prices)').all();
if (!cpCols.some(c => c.name === 'service')) {
  db.exec(`
    ALTER TABLE country_prices RENAME TO country_prices_old;
    CREATE TABLE country_prices (
      country TEXT NOT NULL,
      service TEXT NOT NULL DEFAULT '',
      price REAL NOT NULL,
      PRIMARY KEY (country, service)
    );
    INSERT OR IGNORE INTO country_prices (country, service, price)
      SELECT country, '', price FROM country_prices_old;
    DROP TABLE country_prices_old;
  `);
}

// Older site.db files have no screenshot column for deposits. Add it.
const depCols = db.prepare('PRAGMA table_info(deposits)').all();
if (!depCols.some(c => c.name === 'screenshot')) {
  db.exec("ALTER TABLE deposits ADD COLUMN screenshot TEXT NOT NULL DEFAULT ''");
}

// Older site.db files have no last_seen column for users. Add it.
const userCols = db.prepare('PRAGMA table_info(users)').all();
if (!userCols.some(c => c.name === 'last_seen')) {
  db.exec('ALTER TABLE users ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0');
}

// Older site.db files have number_searches without the operator (pool) column. Add it.
try {
  const nsCols = db.prepare('PRAGMA table_info(number_searches)').all();
  if (nsCols.length && !nsCols.some(c => c.name === 'operator')) {
    db.exec('ALTER TABLE number_searches ADD COLUMN operator TEXT');
  }
} catch (e) {}

// Older site.db files have no terms_accepted_at column for users. Add it.
if (!userCols.some(c => c.name === 'terms_accepted_at')) {
  db.exec('ALTER TABLE users ADD COLUMN terms_accepted_at TEXT');
}

// Older site.db files have no signup IP/location columns for users. Add them.
const userGeoCols = db.prepare('PRAGMA table_info(users)').all();
if (!userGeoCols.some(c => c.name === 'signup_ip')) {
  db.exec("ALTER TABLE users ADD COLUMN signup_ip TEXT NOT NULL DEFAULT ''");
}
if (!userGeoCols.some(c => c.name === 'signup_city')) {
  db.exec("ALTER TABLE users ADD COLUMN signup_city TEXT NOT NULL DEFAULT ''");
}
if (!userGeoCols.some(c => c.name === 'signup_region')) {
  db.exec("ALTER TABLE users ADD COLUMN signup_region TEXT NOT NULL DEFAULT ''");
}
if (!userGeoCols.some(c => c.name === 'signup_country')) {
  db.exec("ALTER TABLE users ADD COLUMN signup_country TEXT NOT NULL DEFAULT ''");
}
if (!userGeoCols.some(c => c.name === 'signup_geo_at')) {
  db.exec('ALTER TABLE users ADD COLUMN signup_geo_at TEXT');
}

// Older site.db files have no old_balance/new_balance/actor columns for wallet_adjustments. Add them.
const adjCols = db.prepare('PRAGMA table_info(wallet_adjustments)').all();
if (!adjCols.some(c => c.name === 'old_balance')) {
  db.exec('ALTER TABLE wallet_adjustments ADD COLUMN old_balance REAL');
}
if (!adjCols.some(c => c.name === 'new_balance')) {
  db.exec('ALTER TABLE wallet_adjustments ADD COLUMN new_balance REAL');
}
if (!adjCols.some(c => c.name === 'actor')) {
  db.exec("ALTER TABLE wallet_adjustments ADD COLUMN actor TEXT NOT NULL DEFAULT 'admin'");
}

module.exports = db;
