// Auto UPI verification for wallet recharge.
// Based on the open-source famapp-gateway (UmangSattawan/famapp-gateway, MIT-style
// public repo): Gmail IMAP poller (INBOX + Spam), FAM_XXXXXXXX session id,
// unique paise amount, 5 min expiry, late payment recovery.
// Everything runs inside this same Node process, so one Render service (Starter,
// always on) keeps the IMAP poller running 24x7. All secrets come from env vars.
const crypto = require('crypto');
const db = require('./db');

const SESSION_MINUTES = 5;
const MIN_AMOUNT = 10;
const MAX_AMOUNT = 2000;
const LATE_MS = 30 * 60 * 1000; // late payment recovery window

function env(name) {
  return String(process.env[name] || '').trim();
}
function gatewayReady() {
  return !!(env('GMAIL_USER') && env('GMAIL_APP_PASSWORD'));
}
function webhookKey() {
  return env('FAM_API_KEY');
}
function upiId() {
  return env('UPI_ID');
}
function upiName() {
  return env('UPI_NAME');
}
const round2 = n => Math.round(Number(n) * 100) / 100;

// ---------- Parsing a FamApp / UPI credit message ----------
// Same rules as famapp-gateway src/parser.js: only incoming credit messages.
function parseFamNotification({ title = '', text = '' } = {}) {
  const combined = `${title} ${text}`.replace(/\s+/g, ' ').trim();
  if (!combined) return null;
  const lower = combined.toLowerCase();
  const debitKeywords = ['you sent', 'paid to', 'debited', 'failed', 'declined', 'requested', 'requesting'];
  if (debitKeywords.some(kw => lower.includes(kw))) return null;
  const creditKeywords = ['received', 'credited', 'sent you', 'paid you', 'added to', 'got ₹', 'got rs'];
  if (!creditKeywords.some(kw => lower.includes(kw))) return null;
  const amountMatch = combined.match(/(?:₹|rs\.?|inr)\s*([\d,]+(?:\.\d{1,2})?)/i);
  if (!amountMatch) return null;
  const amount = parseFloat(amountMatch[1].replace(/,/g, ''));
  if (!Number.isFinite(amount) || amount <= 0) return null;
  const senderMatch = combined.match(/from\s+([A-Za-z0-9 ._-]{2,40}?)(?:\s+(?:on|via|for|utr|ref)|[.!]|$)/i);
  const sender = senderMatch ? senderMatch[1].trim() : null;
  const utrMatch = combined.match(/(?:utr|ref(?:\s*no\.?)?)[:\s#-]*([A-Za-z0-9]{8,22})/i);
  const utr = utrMatch ? utrMatch[1].trim() : null;
  return { isCredit: true, amount: round2(amount), sender, utr, raw: combined };
}

// ---------- Sessions ----------
function expireOldSessions() {
  const now = Date.now();
  return db.prepare("UPDATE payment_sessions SET status='EXPIRED' WHERE status='PENDING' AND expires_at <= ?").run(now).changes;
}

// Pick base + 0.01..0.99 so every session has its own unique paise amount.
// Example: Rs 100 -> Rs 100.37. The start paise is random, and the total is
// kept different from all open (and recently expired) sessions.
function pickUniqueAmount(baseAmount) {
  const since = Date.now() - LATE_MS;
  const used = new Set(
    db.prepare("SELECT amount FROM payment_sessions WHERE status='PENDING' OR (status='EXPIRED' AND created_at >= ?)").all(since)
      .map(r => Number(r.amount).toFixed(2))
  );
  const start = crypto.randomInt(1, 100);
  for (let i = 0; i < 99; i++) {
    const p = ((start - 1 + i) % 99) + 1;
    const candidate = round2(baseAmount + p / 100);
    if (!used.has(candidate.toFixed(2))) return candidate;
  }
  return round2(baseAmount + 0.99);
}

function createSession(userId, baseAmount) {
  expireOldSessions();
  const base = round2(baseAmount);
  if (!(base >= MIN_AMOUNT && base <= MAX_AMOUNT)) throw new Error('Amount must be Rs 10 to Rs 2000.');
  if (!upiId()) throw new Error('UPI_ID is not set on the server.');
  // Only one open session per user: close older pending ones.
  db.prepare("UPDATE payment_sessions SET status='CANCELLED' WHERE user_id=? AND status='PENDING'").run(userId);
  const amount = pickUniqueAmount(base);
  const sessionId = 'FAM_' + crypto.randomBytes(4).toString('hex').toUpperCase();
  const now = Date.now();
  const expiresAt = now + SESSION_MINUTES * 60 * 1000;
  const params = new URLSearchParams({
    pa: upiId(),
    pn: upiName(),
    am: amount.toFixed(2),
    cu: 'INR',
    tn: sessionId
  });
  const upiLink = 'upi://pay?' + params.toString();
  db.prepare(`INSERT INTO payment_sessions (user_id, session_id, base_amount, amount, upi_link, status, created_at, expires_at)
    VALUES (?,?,?,?,?,'PENDING',?,?)`).run(userId, sessionId, base, amount, upiLink, now, expiresAt);
  return { sessionId, baseAmount: base, amount, upiLink, expiresAt, status: 'PENDING', minutes: SESSION_MINUTES };
}

function getSessionForUser(sessionId, userId) {
  expireOldSessions();
  const s = db.prepare('SELECT * FROM payment_sessions WHERE session_id=? AND user_id=?').get(sessionId, userId);
  if (!s) return null;
  const u = db.prepare('SELECT balance FROM users WHERE id=?').get(userId);
  return {
    ok: true,
    sessionId: s.session_id,
    status: s.status,
    paid: s.status === 'PAID',
    baseAmount: s.base_amount,
    amount: s.amount,
    upiLink: s.upi_link,
    utr: s.utr || null,
    expiresAt: s.expires_at,
    paidAt: s.paid_at || null,
    balance: u ? Number(u.balance) : 0
  };
}

function cancelSession(sessionId, userId) {
  const s = db.prepare('SELECT * FROM payment_sessions WHERE session_id=? AND user_id=?').get(sessionId, userId);
  if (!s) return null;
  if (s.status === 'PENDING') db.prepare("UPDATE payment_sessions SET status='CANCELLED' WHERE session_id=? AND status='PENDING'").run(sessionId);
  const s2 = db.prepare('SELECT status FROM payment_sessions WHERE session_id=?').get(sessionId);
  return { ok: true, sessionId, status: s2.status };
}

// ---------- Matching and crediting (idempotent) ----------
// A session can be credited only once: the UPDATE ... WHERE status IN (...) AND
// credited=0 must change exactly one row before the wallet is touched, and all
// of it runs inside one SQLite transaction.
const creditTx = db.transaction((session, tx) => {
  const r = db.prepare(`UPDATE payment_sessions SET status='PAID', utr=?, tx_id=?, paid_at=?, credited=1
    WHERE session_id=? AND status IN ('PENDING','EXPIRED') AND credited=0 AND ABS(amount - ?) < 0.001`)
    .run(tx.utr || null, tx.txId, Date.now(), session.session_id, tx.amount);
  if (r.changes !== 1) return null;
  db.prepare('UPDATE users SET balance = balance + ? WHERE id=?').run(session.base_amount, session.user_id);
  try {
    db.prepare(`INSERT INTO recharges (user_id, session_id, amount, paid_amount, utr, tx_id, method, status)
      VALUES (?,?,?,?,?,?,'auto_upi','paid')`).run(session.user_id, session.session_id, session.base_amount, tx.amount, tx.utr || null, tx.txId);
  } catch (e) { /* unique session_id: already recorded */ }
  return db.prepare('SELECT * FROM payment_sessions WHERE session_id=?').get(session.session_id);
});

function findSessionForTx(tx) {
  const amt = round2(tx.amount);
  if (!(amt > 0)) return null;
  const raw = String(tx.raw || '').toUpperCase();
  const idMatch = raw.match(/FAM_[A-F0-9]{8}/);
  if (idMatch) {
    // Session id in the message: that exact session must exist and the amount
    // (with paise) must match exactly.
    const s = db.prepare('SELECT * FROM payment_sessions WHERE session_id=?').get(idMatch[0]);
    if (!s) return null;
    if (Math.abs(Number(s.amount) - amt) >= 0.001) return null;
    if (s.status === 'CANCELLED' || s.status === 'PAID') return null;
    if (s.status === 'EXPIRED' && Date.now() - s.expires_at > LATE_MS) return null;
    return s;
  }
  // No session id in the message text: match by the exact unique paise amount.
  const pending = db.prepare("SELECT * FROM payment_sessions WHERE status='PENDING' AND ABS(amount - ?) < 0.001 ORDER BY id DESC LIMIT 1").get(amt);
  if (pending) return pending;
  const expired = db.prepare("SELECT * FROM payment_sessions WHERE status='EXPIRED' AND ABS(amount - ?) < 0.001 AND created_at >= ? ORDER BY id DESC LIMIT 1").get(amt, Date.now() - LATE_MS);
  return expired || null;
}

// Process one incoming credit transaction. Safe to call many times with the
// same payment: after the first credit the session is PAID and nothing is added.
function processTransaction({ amount, utr = null, raw = '', source = 'unknown', txId = null }) {
  expireOldSessions();
  const tx = {
    amount: round2(amount),
    utr: utr || null,
    raw: String(raw || ''),
    source,
    txId: txId || 'TX_' + crypto.randomBytes(4).toString('hex').toUpperCase()
  };
  const session = findSessionForTx(tx);
  if (!session) return { ok: true, matched: false, credited: false };
  const wasLate = session.status === 'EXPIRED';
  const paid = creditTx(session, tx);
  if (!paid) {
    const cur = db.prepare('SELECT status FROM payment_sessions WHERE session_id=?').get(session.session_id);
    return { ok: true, matched: false, credited: false, alreadyPaid: !!(cur && cur.status === 'PAID'), sessionId: session.session_id };
  }
  console.log('[upi] Wallet credited: ' + session.session_id + ' Rs ' + session.base_amount + ' to user ' + session.user_id);
  return {
    ok: true,
    matched: true,
    credited: true,
    latePayment: wasLate,
    sessionId: paid.session_id,
    userId: paid.user_id,
    amount: paid.base_amount,
    paidAmount: paid.amount,
    utr: paid.utr
  };
}

// ---------- Gmail IMAP poller (INBOX + Spam) ----------
function stripHtml(html) {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&#8377;|&rupee;/gi, '₹')
    .replace(/\s+/g, ' ')
    .trim();
}
function getProcessedIds() {
  try {
    const r = db.prepare("SELECT value FROM settings WHERE key='fam_processed_email_ids'").get();
    const arr = r ? JSON.parse(r.value) : [];
    return Array.isArray(arr) ? arr : [];
  } catch (e) { return []; }
}
function setProcessedIds(ids) {
  try {
    db.prepare("INSERT INTO settings (key, value) VALUES ('fam_processed_email_ids', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
      .run(JSON.stringify(ids.slice(-300)));
  } catch (e) {}
}

function logPollerError(err) {
  const msg = err && err.message ? err.message : String(err);
  console.error('[upi] Email poller error: ' + msg);
}

async function pollGmailOnce({ user, pass, host, port } = {}) {
  const { ImapFlow } = require('imapflow');
  const client = new ImapFlow({
    host: host || env('IMAP_HOST') || 'imap.gmail.com',
    port: Number(port || env('IMAP_PORT')) || 993,
    secure: true,
    auth: { user, pass },
    logger: false,
    connectionTimeout: 30 * 1000,
    greetingTimeout: 20 * 1000,
    socketTimeout: 60 * 1000
  });
  // Attach error listeners BEFORE connect. ImapFlow only keeps a one-time
  // listener on its TLS socket and removes it on close, so a late socket error
  // (read ECONNABORTED) would otherwise be unhandled and kill the process.
  client.on('error', err => { logPollerError(err); });
  let socketWatched = false;
  const watchSocket = () => {
    try {
      if (socketWatched || !client.socket || typeof client.socket.on !== 'function') return;
      socketWatched = true;
      client.socket.on('error', err => { logPollerError(err); });
      if (typeof client.socket.on === 'function') {
        client.socket.on('tlsClientError', err => { logPollerError(err); });
      }
    } catch (e) { /* socket already gone */ }
  };
  let creditedCount = 0;
  try {
    await client.connect();
    watchSocket();
    const FOLDERS = ['[Gmail]/Spam', 'INBOX'];
    const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
    let processed = getProcessedIds();
    let changed = false;
    for (const folder of FOLDERS) {
      let lock;
      try { lock = await client.getMailboxLock(folder); } catch (e) { continue; }
      try {
        const uids = await client.search({ since });
        if (!uids || !uids.length) continue;
        const recent = uids.slice(-20);
        for await (const msg of client.fetch(recent, { envelope: true, source: true })) {
          const msgId = (msg.envelope && msg.envelope.messageId) || (folder + ':' + msg.uid);
          if (processed.includes(msgId)) continue;
          processed.push(msgId);
          changed = true;
          const subject = (msg.envelope && msg.envelope.subject) || '';
          const rawSource = msg.source ? msg.source.toString('utf8') : '';
          const cleanText = stripHtml(rawSource).slice(0, 3000);
          const parsed = parseFamNotification({ title: subject, text: cleanText });
          if (!parsed) continue;
          const res = processTransaction({
            amount: parsed.amount,
            utr: parsed.utr,
            raw: subject + ' | ' + parsed.raw.slice(0, 400),
            source: 'email:' + folder
          });
          if (res.credited) creditedCount++;
        }
      } finally {
        try { lock.release(); } catch (e) {}
      }
    }
    if (changed) setProcessedIds(processed);
  } finally {
    // Keep the error listener on any socket that was created, even if connect
    // failed or logout is in progress. Late TLS errors are logged, not thrown.
    watchSocket();
    try {
      let t = null;
      await Promise.race([
        client.logout().catch(() => {}),
        new Promise(resolve => { t = setTimeout(resolve, 5000); if (t.unref) t.unref(); })
      ]);
      if (t) clearTimeout(t);
    } catch (e) { /* ignore logout errors */ }
  }
  return { creditedCount };
}

function startEmailPoller() {
  const user = env('GMAIL_USER');
  const pass = env('GMAIL_APP_PASSWORD');
  const intervalSec = Math.max(5, Number(env('EMAIL_POLL_SECONDS')) || 15);
  const baseMs = intervalSec * 1000;
  const MAX_BACKOFF_MS = 5 * 60 * 1000;
  if (!user || !pass) {
    console.warn('[startup] GMAIL_USER / GMAIL_APP_PASSWORD is not set. Auto UPI email checking is off; manual screenshot + UTR deposit still works.');
    return;
  }
  // Only one poller can run at a time, even if startEmailPoller is called twice.
  if (startEmailPoller.started) return;
  startEmailPoller.started = true;
  console.log('[upi] Gmail IMAP poller started for ' + user + ' (INBOX + Spam every ' + intervalSec + 's)');
  let timer = null;
  let failures = 0;
  const schedule = (delayMs) => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(run, delayMs);
    if (timer.unref) timer.unref();
  };
  const run = async () => {
    timer = null;
    let failed = false;
    try {
      await pollGmailOnce({ user, pass });
      failures = 0;
    } catch (err) {
      failed = true;
      failures++;
      logPollerError(err);
    }
    // Normal wait is the poll interval (15s). After an error wait longer each
    // time: 30s, 60s, 120s ... up to 5 minutes. The next poll starts only after
    // this one finished, so two IMAP connections are never open at the same time.
    let delay = baseMs;
    if (failed) delay = Math.min(baseMs * Math.pow(2, Math.min(failures, 10)), MAX_BACKOFF_MS);
    schedule(delay);
  };
  schedule(0);
}

// Expire old sessions every 30s so the timer and history stay correct without
// waiting for a page visit.
function startExpiryJob() {
  const timer = setInterval(() => { try { expireOldSessions(); } catch (e) {} }, 30 * 1000);
  if (timer.unref) timer.unref();
}

module.exports = {
  MIN_AMOUNT,
  MAX_AMOUNT,
  SESSION_MINUTES,
  gatewayReady,
  webhookKey,
  upiId,
  upiName,
  parseFamNotification,
  createSession,
  getSessionForUser,
  cancelSession,
  expireOldSessions,
  processTransaction,
  pollGmailOnce,
  startEmailPoller,
  startExpiryJob
};
