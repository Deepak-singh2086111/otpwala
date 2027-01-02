require('dotenv').config();

// Process-level safety nets. A socket or library error must never kill the web
// server. Only clear startup errors (database, port binding) call process.exit.
process.on('uncaughtException', err => {
  console.error('[error] Uncaught exception: ' + (err && err.stack ? err.stack : err));
});
process.on('unhandledRejection', reason => {
  console.error('[error] Unhandled rejection: ' + (reason && reason.stack ? reason.stack : reason));
});

const express = require('express');
const session = require('express-session');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const db = require('./db');
const sasta = require('./sasta');
const COUNTRY_META = require('./countries');
const { SERVICES } = require('./services');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const net = require('net');
const nodeFetch = require('node-fetch');
const QRCode = require('qrcode');
const nodemailer = require('nodemailer');
const gateway = require('./gateway');
const { logoFor, badgeFor } = require('./logos');

// ---------- Startup settings ----------
// Missing optional settings must not crash the server (for example on Render
// before env vars are filled). Required things that are missing give a clear message.
function getSetting(key) {
  try {
    const r = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
    return r ? r.value : null;
  } catch (e) { return null; }
}
function setSetting(key, value) {
  try {
    db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
  } catch (e) {}
}
const randomHex = n => crypto.randomBytes(n).toString('hex');

// SESSION_SECRET: env value first. If missing, keep one random secret in the
// database so logins still work and sessions survive restarts.
let SESSION_SECRET = (process.env.SESSION_SECRET || '').trim();
if (!SESSION_SECRET) {
  SESSION_SECRET = getSetting('session_secret') || '';
  if (!SESSION_SECRET) { SESSION_SECRET = randomHex(32); setSetting('session_secret', SESSION_SECRET); }
  console.warn('[startup] SESSION_SECRET is not set. Using a saved random secret.');
}
process.env.SESSION_SECRET = SESSION_SECRET;

// ADMIN_PATH: env value first. If missing, make a random hidden path once and
// save it in the database. The path is written to the server log only.
let ADMIN_PATH_VALUE = (process.env.ADMIN_PATH || '').trim();
if (!ADMIN_PATH_VALUE) {
  ADMIN_PATH_VALUE = getSetting('admin_path') || '';
  if (!ADMIN_PATH_VALUE) { ADMIN_PATH_VALUE = '/panel-' + randomHex(6); setSetting('admin_path', ADMIN_PATH_VALUE); }
  console.warn('[startup] ADMIN_PATH is not set. Using the saved admin path: ' + ADMIN_PATH_VALUE);
}
if (!ADMIN_PATH_VALUE.startsWith('/')) ADMIN_PATH_VALUE = '/' + ADMIN_PATH_VALUE;
process.env.ADMIN_PATH = ADMIN_PATH_VALUE;

if (!(process.env.ADMIN_PASSWORD || '').trim()) {
  console.warn('[startup] ADMIN_PASSWORD is not set. Admin login is off until you set it.');
}
if (!(process.env.UPI_ID || '').trim()) console.warn('[startup] UPI_ID is not set. The wallet page will show an empty UPI ID.');
if (!(process.env.UPI_NAME || '').trim()) console.warn('[startup] UPI_NAME is not set. The wallet page will show an empty UPI name.');
if (!(process.env.SASTASMS_API_KEY || '').trim()) console.warn('[startup] SASTASMS_API_KEY is not set. Buying is off until you set it.');
if (!(process.env.FAM_API_KEY || '').trim()) console.warn('[startup] FAM_API_KEY is not set. The payment webhook is off until you set it.');
if (!(process.env.GMAIL_USER || '').trim() || !(process.env.GMAIL_APP_PASSWORD || '').trim()) console.warn('[startup] GMAIL_USER / GMAIL_APP_PASSWORD is not set. Password reset OTP email is off until you set them.');

// A clear message for the one thing the server really needs: its database.
try {
  db.prepare('SELECT 1').get();
} catch (e) {
  console.error('[startup] Database is not usable (' + (process.env.DB_PATH || 'site.db') + '): ' + e.message);
  process.exit(1);
}

const app = express();
// Behind Cloudflare / the host proxy: count rate limits per real visitor
// Cloudflare edge + local cloudflared tunnel are the only trusted proxies.
app.set('trust proxy', ip => {
  const a = String(ip || '').replace(/^::ffff:/, '');
  return a === '127.0.0.1' || a === '::1' || a.startsWith('10.') || a.startsWith('192.168.') || /^172\.(1[6-9]|2\d|3[01])\./.test(a);
});

// Real visitor IP: Cloudflare header first, then first X-Forwarded-For entry,
// then the socket address.
function cleanIp(raw) {
  let ip = String(raw || '').trim();
  if (ip.startsWith('[')) {
    const end = ip.indexOf(']');
    if (end > 0) ip = ip.slice(1, end);
  } else if (/^\d+\.\d+\.\d+\.\d+:\d+$/.test(ip)) {
    ip = ip.slice(0, ip.lastIndexOf(':'));
  }
  if (ip.toLowerCase().startsWith('::ffff:')) ip = ip.slice(7);
  return net.isIP(ip) ? ip : '';
}
function clientIp(req) {
  const h = req.headers || {};
  const cf = cleanIp(h['cf-connecting-ip']);
  if (cf) return cf;
  const xff = String(h['x-forwarded-for'] || '').split(',')[0];
  const fromXff = cleanIp(xff);
  if (fromXff) return fromXff;
  return cleanIp(req.ip || (req.socket && req.socket.remoteAddress) || '');
}
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    if (p[0] === 10 || p[0] === 127 || p[0] === 0) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    return false;
  }
  const low = String(ip || '').toLowerCase();
  if (low === '::1' || low === '::') return true;
  return low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80');
}
const geoCache = new Map();
// Free IP location lookup. It never throws; on failure it returns null.
async function geoLookup(ip) {
  if (!ip || !net.isIP(ip) || isPrivateIp(ip)) return null;
  if (geoCache.has(ip)) return geoCache.get(ip);
  try {
    const r = await nodeFetch('http://ip-api.com/json/' + encodeURIComponent(ip) + '?fields=status,city,regionName,country,query', { timeout: 2500 });
    if (!r.ok) return null;
    const j = await r.json();
    if (!j || j.status !== 'success') return null;
    const g = {
      city: String(j.city || '').trim(),
      region: String(j.regionName || '').trim(),
      country: String(j.country || '').trim()
    };
    if (geoCache.size >= 500) geoCache.clear();
    geoCache.set(ip, g);
    return g;
  } catch (e) {
    return null;
  }
}

// Payment screenshots are saved here (set UPLOAD_DIR on a host with a disk)
const UPLOAD_DIR = process.env.UPLOAD_DIR || path.join(__dirname, 'uploads');

// Big limit: screenshots are usually compressed in the browser, but any size must work
app.use(express.urlencoded({ extended: false, limit: '40mb' }));
app.use(express.json({ limit: '100kb' }));
app.use(express.static('public'));
// Sessions are saved in SQLite, so a login survives server restarts.
const COOKIE_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
class SqliteSessionStore extends session.Store {
  constructor() {
    super();
    this.stGet = db.prepare('SELECT data, expires FROM sessions WHERE sid = ?');
    this.stSet = db.prepare('INSERT INTO sessions (sid, data, expires) VALUES (?,?,?) ON CONFLICT(sid) DO UPDATE SET data=excluded.data, expires=excluded.expires');
    this.stDel = db.prepare('DELETE FROM sessions WHERE sid = ?');
    this.stTouch = db.prepare('UPDATE sessions SET expires = ? WHERE sid = ?');
  }
  get(sid, cb) {
    try {
      const row = this.stGet.get(sid);
      if (!row) return cb(null, null);
      if (row.expires <= Date.now()) { this.stDel.run(sid); return cb(null, null); }
      const s = JSON.parse(row.data);
      if (s && s.cookie && s.cookie.expires) s.cookie.expires = new Date(s.cookie.expires);
      cb(null, s);
    } catch (e) { cb(e); }
  }
  set(sid, sess, cb) {
    try {
      const exp = sess && sess.cookie && sess.cookie.expires ? new Date(sess.cookie.expires).getTime() : Date.now() + COOKIE_MS;
      this.stSet.run(sid, JSON.stringify(sess), exp);
      cb && cb(null);
    } catch (e) { cb && cb(e); }
  }
  destroy(sid, cb) {
    try { this.stDel.run(sid); cb && cb(null); } catch (e) { cb && cb(e); }
  }
  touch(sid, sess, cb) {
    try {
      const exp = sess && sess.cookie && sess.cookie.expires ? new Date(sess.cookie.expires).getTime() : Date.now() + COOKIE_MS;
      this.stTouch.run(exp, sid);
      cb && cb(null);
    } catch (e) { cb && cb(e); }
  }
}
app.use(session({
  store: new SqliteSessionStore(),
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: { httpOnly: true, sameSite: 'lax', secure: 'auto', maxAge: COOKIE_MS }
}));
// Remove expired sessions now and then
setInterval(() => { try { db.prepare('DELETE FROM sessions WHERE expires < ?').run(Date.now()); } catch (e) {} }, 60 * 60 * 1000).unref();

// Remember the last visit of each user for the "online now" number on admin
app.use((req, res, next) => {
  if (req.session && req.session.userId) {
    try { db.prepare('UPDATE users SET last_seen = ? WHERE id = ?').run(Date.now(), req.session.userId); } catch (e) {}
  }
  next();
});

// Too many failed tries from one address: wait 15 minutes. A good login is not counted.
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 10, skipSuccessfulRequests: true });

// Floating customer care button: opens WhatsApp chat on every page
const WA_FLOAT = `<a class="wa-float" href="https://wa.me/6285710786092" target="_blank" rel="noopener" aria-label="Customer care on WhatsApp" title="Customer care on WhatsApp"><svg width="24" height="24" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12.04 2C6.58 2 2.13 6.45 2.13 11.91c0 1.75.46 3.45 1.32 4.95L2 22l5.25-1.38c1.45.79 3.08 1.21 4.79 1.21 5.46 0 9.91-4.45 9.91-9.91C21.95 6.45 17.5 2 12.04 2zm5.8 14.03c-.24.68-1.4 1.3-1.93 1.35-.53.05-1.02.24-3.43-.71-2.9-1.14-4.75-4.12-4.9-4.31-.14-.19-1.17-1.56-1.17-2.97 0-1.41.74-2.11 1-2.4.26-.29.57-.36.76-.36.19 0 .38 0 .55.01.18.01.41-.07.64.49.24.56.81 1.97.88 2.12.07.14.12.31.02.5-.1.19-.14.31-.29.48-.14.17-.3.38-.43.51-.14.14-.29.29-.12.57.17.28.75 1.24 1.61 2 1.1.98 2.03 1.28 2.32 1.42.29.14.46.12.63-.07.17-.19.73-.85.93-1.14.19-.29.38-.24.64-.14.26.1 1.66.78 1.94.92.29.14.48.21.55.33.07.12.07.68-.17 1.36z"/></svg><span class="wa-float-text">Help</span></a>`;

// Terms and disclaimer text. Shown on the signup form and on /terms, and in the footer of every page.
const TERMS_DISCLAIMER = 'ज़रूरी सूचना: सस्ता नंबर के वर्चुअल नंबर सिर्फ़ वैध इस्तेमाल के लिए हैं, जैसे अपनी निजी जानकारी बचाना, ऐप की टेस्टिंग और सामान्य सेवाओं में साइन अप करना। इन नंबरों का इस्तेमाल धोखाधड़ी, ठगी, किसी को परेशान करने या किसी भी गैरकानूनी काम के लिए करना सख़्त मना है। ऐसा पाए जाने पर खाता बिना सूचना बंद कर दिया जाएगा और वॉलेट की रकम वापस नहीं होगी। नंबर पर आने वाले संदेशों और उनके इस्तेमाल की ज़िम्मेदारी पूरी तरह उपयोगकर्ता की है।';
const TERMS_REFUND = 'रिफ़ंड नियम: नंबर लेने के बाद पाँच मिनट तक कैंसल नहीं हो सकता। पाँच मिनट के बाद अगर ओटीपी नहीं आया, तभी कैंसल करके रकम वापस मिलेगी। ओटीपी आ जाने के बाद कोई रिफ़ंड नहीं मिलेगा। नंबर बीस मिनट तक चालू रहता है।';
const TERMS_CHECK_LINE = 'I Agree With Term &amp; Conditions';
const POLICY_LINKS = `<a href="/terms" target="_blank" rel="noopener">Terms and Conditions</a><a href="/privacy" target="_blank" rel="noopener">Privacy Policy</a><a href="/refund" target="_blank" rel="noopener">Refund Policy</a><a href="/contact" target="_blank" rel="noopener">Contact</a>`;
const SITE_FOOTER = `<footer class="site-footer">
<div class="site-footer-in">
<p>${TERMS_DISCLAIMER}</p>
<p>${TERMS_REFUND}</p>
<p class="site-footer-links"><a href="/terms">नियम और शर्तें</a></p>
</div>
</footer>`;
// Footer for the login, signup and other logged-out account pages: old notice text plus policy links.
const SITE_FOOTER_AUTH = `<footer class="site-footer">
<div class="site-footer-in">
<p>${TERMS_DISCLAIMER}</p>
<p>${TERMS_REFUND}</p>
<p class="site-footer-links">${POLICY_LINKS}</p>
</div>
</footer>`;
// English footer for the logged-out public landing page only.
const TERMS_DISCLAIMER_EN = 'Important note: SastaNumber virtual numbers are only for valid use, such as protecting your personal information, testing apps and signing up for normal services. Using these numbers for fraud, cheating, harassing anyone or any illegal work is strictly forbidden. If this is found, the account will be closed without notice and the wallet money will not be returned. The user is fully responsible for the messages received on the number and their use.';
const TERMS_REFUND_EN = 'Refund rule: A number cannot be cancelled for five minutes after you take it. After five minutes, if the OTP has not arrived, you can cancel the number and get your money back. There is no refund after the OTP arrives. The number stays active for twenty minutes.';
const SITE_FOOTER_EN = `<footer class="site-footer">
<div class="site-footer-in">
<p>${TERMS_DISCLAIMER_EN}</p>
<p>${TERMS_REFUND_EN}</p>
<p class="site-footer-links">${POLICY_LINKS}</p>
</div>
</footer>`;

const page = (req, title, body, opts = {}) => {
  const s = (req && req.session) || {};
  const head = `<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="apple-touch-icon" href="/logo-icon.svg">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<link rel="stylesheet" href="/style.css">
${opts.desc ? `<meta name="description" content="${esc(opts.desc)}">` : ''}
${opts.canonical ? `<link rel="canonical" href="${esc(opts.canonical)}">` : ''}`;

  if (opts.auth) {
    return `<!doctype html>
<html lang="en"><head>${head}
</head><body class="auth-body">
<div class="auth-shell">
<div class="auth-wrap">
<a href="/" class="auth-logo" aria-label="SastaNumber home"><img class="auth-logo-img" src="/logo.svg" alt="SastaNumber" width="192" height="80"></a>
${body}
</div>
${SITE_FOOTER_AUTH}
<p class="auth-back"><a href="/">← Back to Homepage</a></p>
</div>
${opts.noWaFloat ? '' : WA_FLOAT}
</body></html>`;
  }

  let actions = '';
  let bottomNav = '';
  // Admin link only for the signed-in admin; the secret path is never shown to others
  if (s.isAdmin) {
    actions += `<a href="${esc(process.env.ADMIN_PATH)}" class="admin-chip" title="Admin panel">Admin</a>`;
  }
  if (s.userId) {
    const row = db.prepare('SELECT name, email, balance FROM users WHERE id = ?').get(s.userId);
    if (row) {
      const initial = (String(row.name || '').trim().charAt(0) || 'U').toUpperCase();
      actions += `<div class="top-acct"><a href="/wallet" class="top-wallet" title="Wallet balance: add money"><span class="top-wallet-val">₹${Number(row.balance || 0).toFixed(2)}</span><span class="top-plus" aria-hidden="true">+</span></a><button type="button" class="avatar-btn" id="acct-btn" aria-label="Account menu" aria-expanded="false">${esc(initial)}</button><div class="acct-menu" id="acct-menu" hidden><div class="acct-head"><b>${esc(row.name || 'User')}</b><span data-em="${emHex(row.email || '')}"></span></div><a href="/wallet">Wallet</a><a href="/orders">Order History</a><a href="/stats">Stats</a><a href="/settings">Settings</a><a href="/logout" class="acct-out">Log out</a></div></div>`;
    } else {
      actions += `<a href="/logout" class="nav-link">Log out</a>`;
    }
    if (!opts.admin) bottomNav = bottomNavHtml(opts.tab || '');
  } else if (!s.isAdmin) {
    actions = `<a href="/login" class="nav-link">Log in</a><a href="/signup" class="btn btn-primary btn-sm">Sign up</a>`;
  } else {
    actions += `<a href="/logout" class="nav-link">Log out</a>`;
  }

  if (opts.admin) {
    const adminActive = opts.adminActive || 'payments';
    return `<!doctype html>
<html lang="en"><head>${head}
</head><body>
<header class="admin-bar">
<div class="admin-bar-in">
<a class="admin-brand" href="${esc(process.env.ADMIN_PATH)}" aria-label="SastaNumber Admin"><img class="admin-logo" src="/logo.svg" alt="SastaNumber Admin" width="144" height="60"></a>
<nav class="admin-nav" aria-label="Admin menu">
<a class="admin-nav-link${adminActive === 'payments' ? ' is-active' : ''}" href="${esc(process.env.ADMIN_PATH)}">Pending payments</a>
<a class="admin-nav-link${adminActive === 'customers' ? ' is-active' : ''}" href="/admin/customers">Customers</a>
<a class="admin-nav-link${adminActive === 'prices' ? ' is-active' : ''}" href="/admin/prices">Prices</a>
<a class="admin-nav-link" href="/">Home</a>
<a class="admin-nav-link admin-nav-out" href="/logout">Log out</a>
</nav>
</div>
</header>
<main class="wrap">${body}</main>
${EMAIL_JS}
${WA_FLOAT}
</body></html>`;
  }

  return `<!doctype html>
<html lang="en"><head>${head}
</head><body${bottomNav ? ' class="has-bnav"' : ''}>
<header class="topbar"><div class="nav">
<a class="brand" href="/" aria-label="SastaNumber home"><img class="brand-logo" src="/logo.svg" alt="SastaNumber" width="120" height="50"></a>
<nav class="nav-actions">${actions}</nav>
</div></header>
<main class="wrap">${body}</main>
${opts.footerEn ? SITE_FOOTER_EN : SITE_FOOTER}
${bottomNav}
${EMAIL_JS}
${WA_FLOAT}
${s.userId ? TOPBAR_JS : ''}
${opts.tab ? SECTION_ROUTER_JS : ''}
</body></html>`;
};

// Instant bottom-nav section switching for the signed-in pages.
// Each section is fetched once, kept in memory and shown without a full page
// load. Returning to a section shows the cached content at once and refreshes
// the data quietly in the background.
const SECTION_ROUTER_JS = `<script>
(function(){
  var ROUTES = { '/': 'services', '/orders': 'history', '/stats': 'stats', '/wallet': 'wallet', '/settings': 'settings' };
  var main = document.querySelector('main.wrap');
  var nav = document.querySelector('.bottom-nav');
  if (!main || !nav) return;
  function norm(p){
    p = String(p || '/');
    if (p === '/history' || p === '/orders/') p = '/orders';
    if (p.length > 1 && p.charAt(p.length - 1) === '/') p = p.slice(0, -1);
    return p;
  }
  var current = norm(location.pathname);
  if (!ROUTES[current]) return;
  var cache = {};      // route -> { node, clean, html, title, native }
  var scrolling = {};  // route -> last scroll position
  var navSeq = 0;

  function closeMenu(){
    var menu = document.getElementById('acct-menu');
    if (menu && !menu.hidden) {
      menu.hidden = true;
      var b = document.getElementById('acct-btn');
      if (b) b.setAttribute('aria-expanded', 'false');
    }
  }
  function setActive(route){
    var items = nav.querySelectorAll('.bn-item');
    for (var i = 0; i < items.length; i++) {
      var it = items[i];
      var on = norm(it.getAttribute('href')) === route;
      if (on) { it.classList.add('is-active'); it.setAttribute('aria-current', 'page'); }
      else { it.classList.remove('is-active'); it.removeAttribute('aria-current'); }
    }
  }
  function updateTopBalance(txt){
    var el = document.querySelector('.top-wallet-val');
    if (el && txt && el.textContent !== txt) el.textContent = txt;
  }

  // Run the inline scripts of a section once. Document/window listeners and
  // timers created by these scripts are recorded so a refresh can remove them
  // before the section is rebuilt.
  function buildNode(route, html, title){
    var node = document.createElement('div');
    node.className = 'sec-node';
    node.setAttribute('data-route', route);
    node.hidden = true;
    node.innerHTML = html;
    if (window.__decodeEmails) window.__decodeEmails(node);
    main.appendChild(node);
    var tracked = [];
    var origDocAdd = document.addEventListener, origWinAdd = window.addEventListener;
    var origSetInterval = window.setInterval, origSetTimeout = window.setTimeout;
    try {
      document.addEventListener = function(t, fn, o){ if (fn) tracked.push({ kind: 'doc', t: t, fn: fn, o: o }); return origDocAdd.call(document, t, fn, o); };
      window.addEventListener = function(t, fn, o){ if (fn) tracked.push({ kind: 'win', t: t, fn: fn, o: o }); return origWinAdd.call(window, t, fn, o); };
      window.setInterval = function(){ var id = origSetInterval.apply(window, arguments); tracked.push({ kind: 'int', id: id }); return id; };
      window.setTimeout = function(){ var id = origSetTimeout.apply(window, arguments); tracked.push({ kind: 'to', id: id }); return id; };
      var scripts = Array.prototype.slice.call(node.querySelectorAll('script'));
      for (var i = 0; i < scripts.length; i++) {
        var old = scripts[i];
        var s = document.createElement('script');
        if (old.src) s.src = old.src; else s.textContent = old.textContent;
        old.parentNode.replaceChild(s, old);
      }
    } catch (e) {
    } finally {
      document.addEventListener = origDocAdd;
      window.addEventListener = origWinAdd;
      window.setInterval = origSetInterval;
      window.setTimeout = origSetTimeout;
    }
    function clean(){
      for (var j = 0; j < tracked.length; j++) {
        var x = tracked[j];
        try {
          if (x.kind === 'doc') document.removeEventListener(x.t, x.fn, x.o);
          else if (x.kind === 'win') window.removeEventListener(x.t, x.fn, x.o);
          else if (x.kind === 'int') clearInterval(x.id);
          else if (x.kind === 'to') clearTimeout(x.id);
        } catch (e) {}
      }
      tracked = [];
    }
    return { node: node, clean: clean, html: html, title: title || '', native: false };
  }

  function getHtml(route){
    return fetch(route, { credentials: 'same-origin', headers: { 'Accept': 'text/html' }, cache: 'no-store' })
      .then(function(r){
        if (!r.ok || r.redirected) return null;
        return r.text().then(function(html){
          var doc = new DOMParser().parseFromString(html, 'text/html');
          var m = doc.querySelector('main.wrap');
          var nv = doc.querySelector('.bottom-nav');
          if (!m || !nv) return null;
          var t = doc.querySelector('title');
          var bal = doc.querySelector('.top-wallet-val');
          if (bal) updateTopBalance(bal.textContent);
          return { html: m.innerHTML, title: t ? t.textContent : '' };
        });
      })
      .catch(function(){ return null; });
  }

  function show(route, push, href, restore){
    var entry = cache[route];
    if (!entry || !entry.node) return false;
    for (var r in cache) {
      if (cache[r] && cache[r].node) cache[r].node.hidden = (r !== route);
    }
    current = route;
    if (push) { try { history.pushState({ sec: route }, '', href || route); } catch (e) {} }
    setActive(route);
    document.title = entry.title || document.title;
    window.scrollTo(0, restore ? (scrolling[route] || 0) : 0);
    return true;
  }

  function canRebuildOrders(node){
    var q = node.querySelector('#hist-q'), f = node.querySelector('#hist-from'), t = node.querySelector('#hist-to'), s = node.querySelector('#hist-sort');
    if ((q && q.value) || (f && f.value) || (t && t.value) || (s && s.value && s.value !== 'new')) return false;
    var chip = node.querySelector('.hist-chip.is-active');
    if (chip && chip.getAttribute('data-status') !== 'all') return false;
    var ae = document.activeElement;
    if (ae && node.contains(ae)) return false;
    return true;
  }
  function rebuildNode(route, data){
    var old = cache[route];
    if (!old || !old.node) return;
    if (old.clean) old.clean();
    var wasHidden = old.node.hidden;
    // Remove the old node first so its element ids cannot clash with the new one.
    if (old.node.parentNode) old.node.parentNode.removeChild(old.node);
    var built = buildNode(route, data.html, data.title);
    built.node.hidden = wasHidden;
    cache[route] = built;
    if (route === current) document.title = built.title || document.title;
  }
  function canUpdateWallet(node){
    var panel = node.querySelector('#rc-panel');
    if (panel && !panel.hidden) return false;
    var form = node.querySelector('#deposit-form');
    if (form) {
      var ins = form.querySelectorAll('input');
      for (var i = 0; i < ins.length; i++) {
        var el = ins[i];
        if (el.type === 'file') { if (el.files && el.files.length) return false; }
        else if (el.value) return false;
      }
    }
    var ae = document.activeElement;
    if (ae && node.contains(ae)) return false;
    return true;
  }
  function applyWalletUpdate(node, freshHtml){
    var tmp = document.createElement('div');
    tmp.innerHTML = freshHtml;
    var sels = ['#wallet-bal', '.wallet-bal-line', '#deposit-history', '#recharge-history', '#pending-history', '#spend-history', '#adjustment-history'];
    for (var i = 0; i < sels.length; i++) {
      var a = node.querySelector(sels[i]), b = tmp.querySelector(sels[i]);
      if (a && b) a.outerHTML = b.outerHTML;
    }
  }
  function canUpdateSettings(node){
    var ins = node.querySelectorAll('input');
    for (var i = 0; i < ins.length; i++) { if (ins[i].value) return false; }
    var ae = document.activeElement;
    if (ae && node.contains(ae)) return false;
    return true;
  }

  function refresh(route){
    if (route === '/') return;            // home keeps its live app/country state
    var entry = cache[route];
    if (!entry || !entry.node) return;
    getHtml(route).then(function(data){
      if (!data || current !== route) return;
      var cur = cache[route];
      if (!cur || !cur.node) return;
      if (data.html === cur.html) { cur.title = data.title || cur.title; return; }
      if (route === '/orders') {
        if (!cur.clean) return;           // page loaded directly: keep its handlers
        if (!canRebuildOrders(cur.node)) return;
        rebuildNode(route, data);
        return;
      }
      if (route === '/wallet') {
        if (!canUpdateWallet(cur.node)) return;
        applyWalletUpdate(cur.node, data.html);
        cur.html = data.html; cur.title = data.title || cur.title;
        return;
      }
      if (route === '/settings' && !canUpdateSettings(cur.node)) return;
      // /stats and /settings have no page scripts of their own
      cur.node.innerHTML = data.html;
      cur.html = data.html;
      cur.title = data.title || cur.title;
      if (route === current) document.title = cur.title;
    });
  }

  function navigate(route, href, push, restore){
    closeMenu();
    if (route === current) {
      window.scrollTo(0, 0);
      refresh(route);
      return;
    }
    var entry = cache[route];
    if (entry && entry.node) {
      scrolling[current] = window.scrollY || 0;
      show(route, push, href, restore);
      refresh(route);
      return;
    }
    var seq = ++navSeq;
    scrolling[current] = window.scrollY || 0;
    getHtml(route).then(function(data){
      if (seq !== navSeq) return;
      if (!data) { window.location.href = href || route; return; }
      if (!cache[route]) cache[route] = buildNode(route, data.html, data.title);
      show(route, push, href, restore);
    });
  }

  // Wrap the server-rendered page as the first cached section.
  var first = document.createElement('div');
  first.className = 'sec-node';
  first.setAttribute('data-route', current);
  while (main.firstChild) first.appendChild(main.firstChild);
  main.appendChild(first);
  cache[current] = { node: first, clean: null, html: first.innerHTML, title: document.title, native: true };
  try { history.replaceState({ sec: current }, '', location.href); } catch (e) {}
  setActive(current);

  document.addEventListener('click', function(e){
    if (e.defaultPrevented || (e.button !== undefined && e.button !== 0) || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    var a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
    if (!a) return;
    if (a.target && a.target !== '_self') return;
    if (a.hasAttribute('download')) return;
    var href = a.getAttribute('href');
    if (!href || href.charAt(0) === '#' || href.indexOf('javascript:') === 0) return;
    var url;
    try { url = new URL(a.href, location.href); } catch (err) { return; }
    if (url.origin !== location.origin) return;
    if (url.search || url.hash) return;
    var route = norm(url.pathname);
    if (!ROUTES[route]) return;
    e.preventDefault();
    navigate(route, route, true, true);
  }, true);

  window.addEventListener('popstate', function(){
    if (location.search) { location.reload(); return; }
    var route = norm(location.pathname);
    if (!ROUTES[route]) return;
    if (route === current) return;
    var entry = cache[route];
    if (entry && entry.node) {
      scrolling[current] = window.scrollY || 0;
      show(route, false, null, true);
      refresh(route);
    } else {
      navigate(route, route, false, true);
    }
  });

  // Quietly load the other sections once, after the first page is ready.
  var routes = ['/', '/orders', '/stats', '/wallet', '/settings'];
  var prefetchTimer = null;
  function prefetch(){
    var i = 0;
    function next(){
      if (i >= routes.length) return;
      var r = routes[i++];
      if (r === current || cache[r]) { next(); return; }
      getHtml(r).then(function(data){
        if (data && !cache[r]) cache[r] = buildNode(r, data.html, data.title);
        next();
      }, next);
    }
    next();
  }
  function startPrefetch(){
    if (prefetchTimer) return;
    prefetchTimer = setTimeout(prefetch, 200);
  }
  if (document.readyState === 'complete') startPrefetch();
  else window.addEventListener('load', startPrefetch);
})();
</script>`;

const TOPBAR_JS = `<script>
(function(){
  var btn = document.getElementById('acct-btn'), menu = document.getElementById('acct-menu');
  if (!btn || !menu) return;
  function close(){ menu.hidden = true; btn.setAttribute('aria-expanded', 'false'); }
  btn.addEventListener('click', function(e){
    e.stopPropagation();
    var open = menu.hidden;
    menu.hidden = !open;
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
  });
  document.addEventListener('click', function(e){
    if (!menu.hidden && !e.target.closest('#acct-menu') && !e.target.closest('#acct-btn')) close();
  });
  document.addEventListener('keydown', function(e){ if (e.key === 'Escape') close(); });
})();
</script>`;

function bottomNavHtml(tab) {
  const ic = {
    services: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>`,
    history: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/></svg>`,
    stats: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="20" x2="4" y2="12"/><line x1="10" y1="20" x2="10" y2="6"/><line x1="16" y1="20" x2="16" y2="10"/><line x1="21" y1="20" x2="21" y2="4"/></svg>`,
    wallet: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 12V8a2 2 0 0 0-2-2H5a2 2 0 0 1 0-4h13v4"/><path d="M3 6v12a2 2 0 0 0 2 2h15a2 2 0 0 0 2-2v-4"/><circle cx="17" cy="14" r="1.5"/></svg>`,
    settings: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1.08-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1.08 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`
  };
  const item = (key, href, label) => `<a href="${href}" class="bn-item${tab === key ? ' is-active' : ''}"${tab === key ? ' aria-current="page"' : ''}>${ic[key]}<span>${label}</span></a>`;
  return `<nav class="bottom-nav" aria-label="Main navigation">${item('services', '/', 'Services')}${item('history', '/orders', 'History')}${item('stats', '/stats', 'Stats')}${item('wallet', '/wallet', 'Wallet')}${item('settings', '/settings', 'Settings')}</nav>`;
}
const authPage = (req, title, body) => page(req, title, body, { auth: true });
// Forgot password pages: same auth layout but without the floating WhatsApp button.
const forgotAuthPage = (req, title, body) => page(req, title, body, { auth: true, noWaFloat: true });

const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
// Email addresses are sent as hex in data-em and decoded in the browser, so
// proxies like Cloudflare Email Obfuscation cannot replace them with [email protected].
const emHex = s => Buffer.from(String(s == null ? '' : s), 'utf8').toString('hex');
const EMAIL_JS = `<script>
(function(){
  window.__decodeEmails = function(root){
    var els = (root || document).querySelectorAll('[data-em]');
    for (var i = 0; i < els.length; i++) {
      var h = els[i].getAttribute('data-em') || '';
      var v = '';
      try { v = decodeURIComponent(h.replace(/../g, '%$&')); } catch (e) {}
      if (v) els[i].textContent = v;
    }
  };
  window.__decodeEmails(document);
})();
</script>`;

// ---------- SastaSMS helpers ----------

const KEY_PLACEHOLDER = 'paste-your-sastasms-key-here';

// True only when a real SastaSMS key is set in .env
function sastaReady() {
  const k = (process.env.SASTASMS_API_KEY || '').trim();
  return k !== '' && k !== KEY_PLACEHOLDER;
}

function countryMeta(code) {
  const m = COUNTRY_META[String(code)];
  return m ? { name: m.name, flag: m.flag } : { name: 'Country ' + code, flag: '🌐' };
}

// App logos now come from logos.js (real local logo files in public/logos, or a letter badge).
function svcBadge(s) {
  const b = badgeFor(s && s.code, s && s.name);
  return { icon: (s && s.icon) || b.icon, color: (s && s.color) || b.color, dark: !!(s && s.dark) };
}
function isMultiService(s) {
  return !!(s && (s.multi || /multi/i.test(String(s.code || '') + ' ' + String(s.name || ''))));
}

// Cheapest selling price per app (cached in the DB, refreshed in the background)
const MIN_PRICE_TTL = 30 * 60 * 1000;
const minPriceCache = new Map();
const minPriceAt = new Map();
try {
  for (const r of db.prepare('SELECT code, price, updated_at FROM service_min_prices').all()) {
    minPriceCache.set(r.code, r.price);
    minPriceAt.set(r.code, r.updated_at);
  }
} catch (e) {}
let minPriceBusy = false;
function saveMinPrice(code, price) {
  const key = String(code || '');
  const p = Number(price);
  if (!key || !Number.isFinite(p)) return;
  const now = Date.now();
  if (minPriceCache.get(key) === p && now - (minPriceAt.get(key) || 0) < 60000) return;
  minPriceCache.set(key, p);
  minPriceAt.set(key, now);
  try {
    db.prepare('INSERT INTO service_min_prices (code, price, updated_at) VALUES (?,?,?) ON CONFLICT(code) DO UPDATE SET price=excluded.price, updated_at=excluded.updated_at').run(key, p, now);
  } catch (e) {}
}
async function refreshMinPrices(codes) {
  if (minPriceBusy || !sastaReady()) return;
  const now = Date.now();
  const todo = (codes || []).filter(c => !minPriceAt.has(String(c)) || now - minPriceAt.get(String(c)) > MIN_PRICE_TTL);
  if (!todo.length) return;
  minPriceBusy = true;
  try {
    for (let i = 0; i < todo.length; i += 4) {
      await Promise.all(todo.slice(i, i + 4).map(async code => {
        try {
          const cs = buildCountryList(await sasta.getPrices(String(code)), String(code));
          if (cs && cs.length) saveMinPrice(code, cs[0].price);
        } catch (e) {}
      }));
    }
  } finally { minPriceBusy = false; }
}
function decorateServices(list) {
  return (list || []).map(s => {
    const logo = s.logo !== undefined ? s.logo : logoFor(s.code, s.name, s.iconUrl);
    const row = { ...s, logo, multi: isMultiService(s) };
    if (!logo) {
      const b = svcBadge(s);
      row.icon = b.icon; row.color = b.color; row.dark = b.dark;
    }
    const mp = minPriceCache.get(String(s.code));
    if (mp != null) row.minPrice = mp;
    return row;
  });
}

// App look for order cards: icon, colour and name from services.js
function serviceMeta(code) {
  const key = String(code || '');
  const s = SERVICES.find(x => x.code === key);
  let live = null;
  try { live = svcCache.list ? svcCache.list.find(x => x.code === key) : null; } catch (e) {}
  const name = (s && s.name) || (live && live.name) || key || 'Service';
  const logo = logoFor(key, name, live && live.iconUrl);
  if (logo) return { name, logo };
  const b = badgeFor(key, name);
  return { name, logo: null, icon: b.icon, color: b.color, dark: false };
}

// Logo tile for order/wallet cards, with a coloured letter fallback if the image fails
function appLogoChip(sm, cls) {
  if (sm.logo) return `<span class="${cls} app-logo svc-logo"><img src="${esc(sm.logo)}" alt="" width="44" height="44" onerror="this.remove()"><span class="svc-logo-fb" style="background:${esc(sm.color || '#6366f1')}">${esc(sm.icon || '?')}</span></span>`;
  return `<span class="svc-icon ${cls}${sm.dark ? ' dark' : ''}" style="background:${esc(sm.color)}">${esc(sm.icon)}</span>`;
}

// Phone numbers come from the supplier with the country code in front.
// For known countries show the dial code separately, like +62 8516...
const DIAL_CODES = { '6': '62', '22': '91', '12': '1', '187': '1', '16': '44', '66': '92', '60': '880', '4': '63', '7': '60', '10': '84', '52': '66', '110': '963', '1': '380', '2': '7', '36': '1', '43': '49', '78': '33', '86': '39', '175': '61', '182': '81', '10350': '82', '10351': '65', '95': '971', '53': '966' };
function splitPhone(phone, country) {
  const digits = String(phone || '').replace(/\D/g, '');
  const cc = DIAL_CODES[String(country)];
  if (cc && digits.indexOf(cc) === 0 && digits.length >= cc.length + 6) {
    return { dial: '+' + cc, number: digits.slice(cc.length) };
  }
  return { dial: '', number: String(phone || '') };
}

// Short readable date in Indian time for an order time (ms)
function shortDate(ms) {
  const d = new Date(Number(ms) || 0);
  if (isNaN(d)) return '';
  return d.toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: true });
}

function pickSupplierPrice(v) {
  if (v == null || typeof v !== 'object') return null;
  const raw = v.cost ?? v.price ?? v.supplierPrice ?? v.cost_price;
  if (raw === undefined || raw === null || raw === '') return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : null;
}

// SastaSMS GET getPrices response (from the API docs):
//   { status: "OK", data: { "22": { "wa": { cost: 120.96, count: 67100 } }, "*": {...} } }
// Older/likely shapes are also handled:
//   { "<country>": { cost: "12.5", count: 10 } }, { prices: {...} }, { data: {...} },
//   [ { country: "0", cost: 12.5 } ]
// Returns the supplier price as a number, or null when the shape is
// unexpected or the country is not found.
function findSupplierNode(data, country, service) {
  if (!data || typeof data !== 'object') return null;
  let src = data;
  if (!Array.isArray(src) && src.data && typeof src.data === 'object') src = src.data;
  else if (!Array.isArray(src) && src.prices && typeof src.prices === 'object') src = src.prices;
  const key = String(country);
  if (Array.isArray(src)) {
    for (const item of src) {
      if (item && typeof item === 'object' && String(item.country ?? item.id ?? item.code) === key) return item;
    }
    return null;
  }
  if (!Object.prototype.hasOwnProperty.call(src, key)) return null;
  let v = src[key];
  if (service != null && v && typeof v === 'object' && Object.prototype.hasOwnProperty.call(v, String(service))) v = v[String(service)];
  return v;
}

function extractSupplierPrice(data, country, service) {
  return pickSupplierPrice(findSupplierNode(data, country, service));
}

// Stock count from the supplier price list: { cost, count }. Kept only as a number.
function pickSupplierCount(v) {
  if (!v || typeof v !== 'object') return null;
  const raw = v.count ?? v.stock ?? v.available ?? v.total ?? v.numbers;
  if (raw === undefined || raw === null || raw === '') return null;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : null;
}

function extractSupplierCount(data, country, service) {
  return pickSupplierCount(findSupplierNode(data, country, service));
}

// Build a clean country list with our selling price, never the supplier cost.
// Response shape: [ { country, price, name, flag }, ... ]
function buildCountryList(data, service) {
  if (!data || typeof data !== 'object') return null;
  let src = data;
  if (!Array.isArray(src) && src.data && typeof src.data === 'object') src = src.data;
  else if (!Array.isArray(src) && src.prices && typeof src.prices === 'object') src = src.prices;
  const out = [];
  if (Array.isArray(src)) {
    for (const item of src) {
      if (!item || typeof item !== 'object') continue;
      const country = item.country ?? item.id ?? item.code;
      const sp = extractSupplierPrice([item], country, service);
      const availRaw = extractSupplierCount([item], country, service);
      const avail = availRaw === 999 ? null : availRaw;
      if (country != null && sp !== null) out.push({ country: String(country), price: sellPrice(country, sp, service), available: avail, ...countryMeta(country) });
    }
  } else {
    for (const country of Object.keys(src)) {
      if (String(country) === '*') continue; // SastaSMS "listed price" row, not a country
      const sp = extractSupplierPrice(src, country, service);
      const availRaw = extractSupplierCount(src, country, service);
      const avail = availRaw === 999 ? null : availRaw;
      if (sp !== null) out.push({ country: String(country), price: sellPrice(country, sp, service), available: avail, ...countryMeta(country) });
    }
  }
  out.sort((a, b) => a.price - b.price);
  return out.length ? out : null;
}

// Country prices saved in country_prices (used when there is no API key yet)
function seededCountries(service) {
  if (!service) return [];
  const rows = db.prepare('SELECT country, price FROM country_prices WHERE service = ?').all(String(service));
  const out = rows.map(r => { const ov = getPriceOverride(r.country, service); return { country: String(r.country), price: ov ? ov.price : r.price, ...countryMeta(r.country) }; });
  out.sort((a, b) => a.price - b.price);
  return out;
}

// Read SastaSMS getServicesList reply into [{ code, name }]
function liveServiceList(data) {
  if (!data || typeof data !== 'object') return [];
  let src = data;
  if (!Array.isArray(src) && src.services && typeof src.services === 'object') src = src.services;
  else if (!Array.isArray(src) && src.data && typeof src.data === 'object') src = src.data;
  const out = [];
  if (Array.isArray(src)) {
    for (const item of src) {
      if (!item || typeof item !== 'object') continue;
      const code = item.code ?? item.id;
      if (code == null) continue;
      const iu = item.icon || item.logo || item.icon_url || item.iconUrl || '';
      out.push({ code: String(code), name: String(item.name ?? code).trim() || String(code), multi: !!item.multi_sms, iconUrl: typeof iu === 'string' ? iu : '' });
    }
  } else {
    for (const k of Object.keys(src)) {
      const v = src[k];
      if (!v || typeof v !== 'object') continue;
      const code = String(v.code ?? k);
      const iu = v.icon || v.logo || v.icon_url || v.iconUrl || '';
      out.push({ code, name: String(v.name ?? code).trim() || code, multi: !!v.multi_sms, iconUrl: typeof iu === 'string' ? iu : '' });
    }
  }
  return out.filter(x => x.code && x.code !== 'undefined');
}

// ---------- Sign up / login / logout ----------

const ICON_MAIL = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>`;
const ICON_LOCK = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;
const ICON_USER = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>`;

const field = (label, icon, input) => `<div class="form-group"><label>${label}</label><div class="input-wrap">${icon}${input}</div></div>`;

const signupForm = `<section class="auth-card">
<h1 class="auth-title">Create account</h1>
<p class="auth-sub">Get virtual phone numbers from 180+ countries</p>
<form method="post" action="/signup" class="form">
${field('Full Name', ICON_USER, '<input name="name" placeholder="Your full name" autocomplete="name" required>')}
${field('Email Address', ICON_MAIL, '<input name="email" type="email" placeholder="you@example.com" autocomplete="email" required>')}
${field('Password', ICON_LOCK, '<input name="password" type="password" placeholder="Password (8+ characters)" autocomplete="new-password" required minlength="8">')}
${field('Confirm Password', ICON_LOCK, '<input name="password2" type="password" placeholder="Type password again" autocomplete="new-password" required minlength="8">')}
<label class="terms-check"><input type="checkbox" name="terms" id="terms-check" value="1" required><span><a href="/terms" target="_blank" rel="noopener" onclick="event.stopPropagation()">${TERMS_CHECK_LINE}</a></span></label>
<button class="btn btn-primary btn-block" id="signup-btn" disabled>Create account</button>
</form>
<script>
(function(){
  var c = document.getElementById('terms-check'), b = document.getElementById('signup-btn');
  if (!c || !b) return;
  function sync(){ b.disabled = !c.checked; b.classList.toggle('btn-disabled', !c.checked); }
  c.addEventListener('change', sync); sync();
})();
</script>
<p class="alt">Already have an account? <a href="/login">Log in here</a></p>
</section>`;

const loginForm = `<section class="auth-card">
<h1 class="auth-title">Welcome back</h1>
<p class="auth-sub">Login to your SastaNumber account</p>
<form method="post" action="/login" class="form">
${field('Email Address', ICON_MAIL, '<input name="email" type="email" placeholder="you@example.com" autocomplete="email" required>')}
${field('Password', ICON_LOCK, '<input name="password" type="password" placeholder="Enter your password" autocomplete="current-password" required>')}
<p class="forgot-link"><a href="/forgot-password">Forgot password?</a></p>
<button class="btn btn-primary btn-block">Log in</button>
</form>
<p class="alt">New here? <a href="/signup">Create account</a></p>
</section>`;

// ---------- Google indexing: sitemap, robots, public home page ----------
const SITE_URL = 'https://sastanumber.dpdns.org';
const HOME_TITLE = 'SastaNumber - Cheap Virtual Numbers and OTP';
const HOME_DESC = 'Get cheap temporary virtual numbers and OTP on SastaNumber for WhatsApp, Telegram, Google and other apps.';

app.get('/sitemap.xml', (req, res) => {
  res.set('Content-Type', 'application/xml; charset=utf-8');
  res.send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n<url><loc>${SITE_URL}/</loc></url>\n</urlset>\n`);
});

app.get('/robots.txt', (req, res) => {
  const privatePaths = ['/login', '/signup', '/admin', '/wallet', '/history', '/orders', '/order/', '/stats', '/settings', '/buy', '/terms', '/api/', '/deposit', '/deposit-shot/', '/logout', '/forgot-password'];
  const adminPath = (process.env.ADMIN_PATH || '').trim();
  if (adminPath && !privatePaths.includes(adminPath)) privatePaths.push(adminPath);
  const lines = ['User-agent: *', 'Allow: /', ...privatePaths.map(p => 'Disallow: ' + p), '', 'Sitemap: ' + SITE_URL + '/sitemap.xml'];
  res.set('Content-Type', 'text/plain; charset=utf-8');
  res.send(lines.join('\n') + '\n');
});

const homePublicBody = `<section class="card pub-hero">
<p class="eyebrow">SastaNumber</p>
<h1>SastaNumber - Cheap Virtual Numbers and OTP</h1>
<p class="pub-lead">SastaNumber is an OTP and virtual number website. Here you can get temporary virtual numbers for WhatsApp, Telegram, Google and other apps at a very low price and see your OTP.</p>
<div class="pub-cta">
<a class="btn btn-primary" href="/signup">Sign up — Create new account</a>
<a class="btn btn-outline" href="/login">Login — Log in</a>
</div>
</section>

<section class="card">
<h2>Which apps can you get numbers for?</h2>
<ul class="pub-apps">
<li class="pub-app"><span class="dot"><img src="/logos/whatsapp.svg" alt="" width="20" height="20"></span>WhatsApp</li>
<li class="pub-app"><span class="dot"><img src="/logos/telegram.png" alt="" width="20" height="20"></span>Telegram</li>
<li class="pub-app"><span class="dot"><img src="/logos/google.png" alt="" width="20" height="20"></span><span class="dot"><img src="/logos/gmail.svg" alt="" width="20" height="20"></span><span class="dot"><img src="/logos/youtube.png" alt="" width="20" height="20"></span>Google, Gmail, YouTube</li>
<li class="pub-app"><span class="dot"><img src="/logos/facebook.png" alt="" width="20" height="20"></span>Facebook</li>
<li class="pub-app"><span class="dot"><img src="/logos/instagram.png" alt="" width="20" height="20"></span>Instagram</li>
<li class="pub-app"><span class="dot"><img src="/logos/x.png" alt="" width="20" height="20"></span>X (Twitter)</li>
<li class="pub-app"><span class="dot"><img src="/logos/tiktok.svg" alt="" width="20" height="20"></span>TikTok</li>
<li class="pub-app"><span class="dot"><img src="/logos/amazon.svg" alt="" width="20" height="20"></span>Amazon</li>
<li class="pub-app"><span class="dot"><img src="/logos/discord.png" alt="" width="20" height="20"></span>Discord</li>
</ul>
<p class="muted">… and many more apps and countries are available.</p>
</section>

<section class="card">
<h2>How does it work?</h2>
<ol class="pub-steps">
<li class="pub-step"><span class="pub-num">1</span><div><b>Create an account</b><p class="muted">Sign up and add money to your wallet using UPI.</p></div></li>
<li class="pub-step"><span class="pub-num">2</span><div><b>Choose app and country</b><p class="muted">Choose WhatsApp, Telegram, Google or another app, pick a country and get a number.</p></div></li>
<li class="pub-step"><span class="pub-num">3</span><div><b>See the OTP</b><p class="muted">The number stays active for 20 minutes. You can see the OTP during this time.</p></div></li>
<li class="pub-step"><span class="pub-num">4</span><div><b>Refund if no OTP</b><p class="muted">After 5 minutes, if the OTP has not arrived, you can cancel the number and get your money back. There is no refund after the OTP arrives.</p></div></li>
</ol>
<div class="pub-cta">
<a class="btn btn-primary" href="/signup">Sign up</a>
<a class="btn btn-outline" href="/login">Login</a>
</div>
</section>`;

app.get('/signup', (req, res) => {
  res.send(authPage(req, 'Sign up', signupForm));
});

// ---------- Public policy pages: Terms, Privacy, Refund, Contact ----------
const WA_LINK = 'https://wa.me/6285710786092';
const WA_NUMBER = '+62 857 1078 6092';
const waLink = () => `<a href="${WA_LINK}" target="_blank" rel="noopener">${WA_NUMBER}</a>`;

const termsBody = `<section class="card policy-card">
<p class="policy-back"><a href="/">← Back to home</a></p>
<h1 class="auth-title">Terms and Conditions</h1>
<p>These Terms and Conditions apply when you use SastaNumber at sastanumber.dpdns.org. By creating an account or using the service, you agree to these terms.</p>

<h2>About the service</h2>
<p>SastaNumber is an OTP and virtual number website. You can buy temporary virtual numbers to receive OTP for WhatsApp, Telegram, Google and other apps.</p>

<h2>Account rules</h2>
<ul>
<li>You can keep one account per person.</li>
<li>Give correct details, such as your name and email, when you create an account.</li>
<li>Keep your password safe. Do not share it with anyone.</li>
</ul>

<h2>Legal use only</h2>
<p>Virtual numbers from SastaNumber are only for valid use, such as protecting your personal information, testing apps and signing up for normal services. You must not use these numbers for fraud, cheating, harassing anyone or any illegal work. If misuse is found, your account can be blocked without notice and the wallet money will not be returned. You are fully responsible for the messages that arrive on the number and for their use.</p>

<h2>Pricing and wallet</h2>
<ul>
<li>All prices on SastaNumber are shown in INR (Indian Rupees).</li>
<li>You buy a number from your wallet balance.</li>
<li>You can add money to your wallet with a UPI deposit.</li>
</ul>

<h2>OTP delivery and number validity</h2>
<ul>
<li>OTP delivery depends on the app you choose. We cannot guarantee that the OTP will arrive.</li>
<li>A virtual number is temporary. It expires about 20 minutes after you buy it.</li>
</ul>

<h2>Refund rule</h2>
<ul>
<li>You cannot cancel a number in the first 5 minutes after taking it.</li>
<li>After 5 minutes, you can cancel the number and get a refund only if no OTP has arrived.</li>
<li>There is no refund after the OTP arrives.</li>
<li>The refund amount goes back to your site wallet.</li>
<li>You are responsible for any messages that arrive on the number.</li>
</ul>

<h2>Deposit rule</h2>
<ul>
<li>A manual UPI payment needs the payment screenshot and the UTR number.</li>
<li>Admin checks the payment and approves it.</li>
<li>After approval, the money is added to your wallet within 12 hours.</li>
</ul>

<h2>Changes to these terms</h2>
<p>SastaNumber may change these terms at any time. The new terms apply from the time they are posted on this page. If you continue to use the service after a change, you accept the new terms.</p>

<h2>Contact</h2>
<p>For support, contact customer care on WhatsApp at ${waLink()}.</p>
</section>`;

const privacyBody = `<section class="card policy-card">
<p class="policy-back"><a href="/">← Back to home</a></p>
<h1 class="auth-title">Privacy Policy</h1>
<p>This Privacy Policy explains what data SastaNumber at sastanumber.dpdns.org collects, how we use it and how we keep it safe. By using the service, you accept this policy.</p>

<h2>Data we collect</h2>
<ul>
<li>Name and email address when you create an account.</li>
<li>Phone number, if you give it to us.</li>
<li>Wallet balance and order history, including numbers you buy and orders you cancel.</li>
<li>Payment screenshot and UTR number for manual UPI deposits.</li>
<li>Cookies and session data that keep you logged in.</li>
</ul>

<h2>How we use your data</h2>
<ul>
<li>To create and run your account and provide the service.</li>
<li>To process your orders and deposits.</li>
<li>To give customer support.</li>
<li>To find and stop misuse of the service.</li>
</ul>

<h2>Password safety</h2>
<p>Passwords are stored securely in hashed form. A hash is a one-way scrambled form of your password, so your password cannot be read from the site database. We do not store your password as plain text.</p>

<h2>Payment proof</h2>
<p>Your payment screenshot and UTR are used only to check and approve your deposit. Only the admin can see them.</p>

<h2>Data sharing</h2>
<p>We do not sell your data to third parties.</p>

<h2>Data deletion and questions</h2>
<p>You can ask us to delete your account data or ask any question about your data on WhatsApp at ${waLink()}.</p>
</section>`;

const refundBody = `<section class="card policy-card">
<p class="policy-back"><a href="/">← Back to home</a></p>
<h1 class="auth-title">Refund Policy</h1>
<p>This Refund Policy explains when you can get a refund for a virtual number bought on SastaNumber at sastanumber.dpdns.org. It is part of our Terms and Conditions.</p>

<h2>Order statuses</h2>
<ul>
<li><b>Waiting</b>: the number is active and you are waiting for the OTP.</li>
<li><b>Done</b>: the OTP has arrived.</li>
<li><b>Cancelled</b>: the order was cancelled.</li>
<li><b>Expired</b>: the number expired after its active time. A number stays active for about 20 minutes.</li>
</ul>

<h2>Refund rules</h2>
<ul>
<li>You cannot cancel a number in the first 5 minutes after taking it.</li>
<li>After 5 minutes, you can cancel the number and get a refund only if no OTP has arrived.</li>
<li>There is no refund after the OTP arrives.</li>
<li>If you bought a wrong number by mistake, there is no refund once the OTP arrives.</li>
<li>Refunds go back to your SastaNumber wallet balance.</li>
<li>Wallet deposits are not refundable as cash.</li>
</ul>

<h2>How to cancel and get a refund</h2>
<ol>
<li>Open the order from your Order History.</li>
<li>Wait until 5 minutes have passed after you bought the number. The Cancel and Refund button unlocks after 5 minutes.</li>
<li>If no OTP has arrived, tap Cancel and Refund.</li>
<li>The amount you paid is added back to your wallet balance.</li>
</ol>

<h2>Support</h2>
<p>If you need help with a refund, contact customer care on WhatsApp at ${waLink()}. Include your order ID.</p>
</section>`;

const contactBody = `<section class="card policy-card">
<p class="policy-back"><a href="/">← Back to home</a></p>
<h1 class="auth-title">Contact Us</h1>
<p>Do you need help with a number, an OTP or a deposit? Contact SastaNumber customer care on WhatsApp.</p>

<h2>Customer care on WhatsApp</h2>
<p>WhatsApp number: ${waLink()}</p>
<p><a class="btn btn-primary" href="${WA_LINK}" target="_blank" rel="noopener">Chat on WhatsApp</a></p>

<h2>What to include when you contact us</h2>
<ul>
<li>Your order ID for any question about a number or OTP.</li>
<li>Your UTR number for a UPI deposit.</li>
</ul>

<h2>Response</h2>
<p>We reply on WhatsApp as soon as possible.</p>
</section>`;

app.get(['/terms', '/terms-and-conditions'], (req, res) => {
  res.send(page(req, 'SastaNumber - Terms and Conditions', termsBody, { footerEn: true }));
});
app.get(['/privacy', '/privacy-policy'], (req, res) => {
  res.send(page(req, 'SastaNumber - Privacy Policy', privacyBody, { footerEn: true }));
});
app.get(['/refund', '/refund-policy'], (req, res) => {
  res.send(page(req, 'SastaNumber - Refund Policy', refundBody, { footerEn: true }));
});
app.get('/contact', (req, res) => {
  res.send(page(req, 'SastaNumber - Contact Us', contactBody, { footerEn: true }));
});

app.post('/signup', authLimiter, async (req, res) => {
  const { name, email, password, password2 } = req.body;
  const fail = msg => res.send(authPage(req, 'Sign up', `<section class="auth-card"><h1 class="auth-title">Create account</h1><p class="err">${esc(msg)}</p><a class="btn btn-outline btn-block" href="/signup">Back</a></section>`));
  const termsOk = req.body.terms === '1' || req.body.terms === 'on' || req.body.terms === 'true';
  if (!termsOk) return fail('Please accept the Terms and Conditions to create an account.');
  if (!name || !email || !password) return fail('Please fill everything.');
  if (password.length < 8) return fail('Password must be at least 8 characters.');
  if (password !== password2) return fail('The two passwords do not match.');
  const mail = email.trim().toLowerCase();
  if (db.prepare('SELECT id FROM users WHERE email = ?').get(mail)) return fail('This email already has an account.');
  const hash = bcrypt.hashSync(password, 12);
  const ip = clientIp(req);
  const info = db.prepare('INSERT INTO users (name, email, password_hash, terms_accepted_at, signup_ip) VALUES (?, ?, ?, ?, ?)').run(name.trim(), mail, hash, new Date().toISOString(), ip);
  // Location lookup is optional. A slow or failed lookup never stops signup.
  try {
    const g = await geoLookup(ip);
    if (g) {
      db.prepare('UPDATE users SET signup_city = ?, signup_region = ?, signup_country = ?, signup_geo_at = ? WHERE id = ?')
        .run(g.city, g.region, g.country, new Date().toISOString(), info.lastInsertRowid);
    }
  } catch (e) {}
  req.session.userId = info.lastInsertRowid;
  res.redirect('/');
});

app.get('/login', (req, res) => {
  const form = req.query.reset === '1'
    ? loginForm.replace('<form', '<p class="ok" role="status">Password changed. Please log in with your new password.</p>\n<form')
    : loginForm;
  res.send(authPage(req, 'Log in', form));
});

app.post('/login', authLimiter, (req, res) => {
  const mail = String(req.body.email || '').trim().toLowerCase();
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(mail);
  if (!user || !bcrypt.compareSync(String(req.body.password || ''), user.password_hash)) {
    return res.send(authPage(req, 'Log in', `<section class="auth-card"><h1 class="auth-title">Welcome back</h1><p class="err">Wrong email or password.</p><a class="btn btn-outline btn-block" href="/login">Try again</a></section>`));
  }
  req.session.userId = user.id;
  res.redirect('/');
});

app.get('/logout', (req, res) => req.session.destroy(() => res.redirect('/login')));

const needLogin = (req, res, next) => req.session.userId ? next() : res.redirect('/login');

// Forgot password: email OTP flow. User requests an OTP for their email, verifies
// the 6 digit code, then sets a new password. No WhatsApp redirect on this page.
const WA_HELP = 'https://wa.me/6285710786092';
const OTP_TTL_MS = 10 * 60 * 1000;        // OTP valid for 10 minutes
const OTP_RESEND_MS = 60 * 1000;          // new OTP at most once per 60 seconds
const OTP_MAX_ATTEMPTS = 5;               // 5 wrong tries invalidate the OTP
const RESET_GRANT_MS = 15 * 60 * 1000;    // verified OTP can set a new password for 15 minutes

function mailConfigured() {
  return !!(String(process.env.GMAIL_USER || '').trim() && String(process.env.GMAIL_APP_PASSWORD || '').trim());
}
let mailTransport = null;
function getMailTransport() {
  if (!mailConfigured()) return null;
  if (!mailTransport) {
    mailTransport = nodemailer.createTransport({
      service: 'gmail',
      auth: { user: String(process.env.GMAIL_USER).trim(), pass: String(process.env.GMAIL_APP_PASSWORD).trim() }
    });
  }
  return mailTransport;
}

async function sendPasswordOtpMail(to, otp) {
  const tx = getMailTransport();
  if (!tx) return { ok: false, error: 'not_configured' };
  const from = String(process.env.GMAIL_USER).trim();
  const text = [
    'Hello,',
    '',
    'Your SastaNumber password reset OTP is: ' + otp,
    '',
    'This OTP is valid for 10 minutes. Do not share it with anyone.',
    '',
    'If this was not you, ignore this email. Your password will stay the same.',
    '',
    'SastaNumber',
    'https://sastanumber.dpdns.org'
  ].join('\n');
  const html = '<div style="font-family:Arial,Helvetica,sans-serif;background:#0b1020;padding:24px;color:#e8edf8">'
    + '<div style="max-width:480px;margin:0 auto;background:#121a2e;border:1px solid #25314d;border-radius:14px;padding:24px">'
    + '<p style="margin:0 0 12px;font-size:15px;color:#cbd5e1">Hello,</p>'
    + '<p style="margin:0 0 10px;font-size:15px;color:#cbd5e1">Your SastaNumber password reset OTP is:</p>'
    + '<p style="margin:0 0 14px;font-size:32px;letter-spacing:8px;font-weight:800;color:#ffffff;background:#0f1729;border:1px solid #31405f;border-radius:10px;padding:12px 16px;text-align:center">' + otp + '</p>'
    + '<p style="margin:0 0 10px;font-size:14px;color:#cbd5e1">This OTP is valid for 10 minutes. Do not share it with anyone.</p>'
    + '<p style="margin:0 0 14px;font-size:14px;color:#94a3b8">If this was not you, ignore this email. Your password will stay the same.</p>'
    + '<p style="margin:0;font-size:14px;color:#cbd5e1">SastaNumber<br><a href="https://sastanumber.dpdns.org" style="color:#a5b4fc">sastanumber.dpdns.org</a></p>'
    + '</div></div>';
  try {
    const info = await tx.sendMail({ from: 'SastaNumber <' + from + '>', to, subject: 'SastaNumber password reset OTP', text, html });
    console.log('[forgot-password] OTP email sent to ' + to + ' (id ' + (info && info.messageId ? info.messageId : 'none') + ')');
    return { ok: true, messageId: info && info.messageId };
  } catch (e) {
    console.error('[forgot-password] OTP email failed for ' + to + ': ' + (e && e.message ? e.message : e));
    return { ok: false, error: 'send_failed' };
  }
}

function hashOtp(otp, salt) {
  return crypto.scryptSync(String(otp), String(salt), 32).toString('hex');
}
function makeOtpRecord(otp) {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + hashOtp(otp, salt);
}
function checkOtpHash(otp, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const a = Buffer.from(hashOtp(otp, parts[0]), 'hex');
  const b = Buffer.from(parts[1], 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function findUserByEmail(mail) {
  const m = String(mail || '').trim().toLowerCase();
  if (!m) return null;
  return db.prepare('SELECT * FROM users WHERE LOWER(email) = ?').get(m) || null;
}
function invalidateUserSessions(userId) {
  try {
    const rows = db.prepare('SELECT sid, data FROM sessions').all();
    const del = db.prepare('DELETE FROM sessions WHERE sid = ?');
    for (const r of rows) {
      try { const d = JSON.parse(r.data); if (d && String(d.userId) === String(userId)) del.run(r.sid); } catch (e) {}
    }
  } catch (e) {}
}
function resetGrant(req) {
  const uid = Number((req.session && req.session.resetUserId) || 0);
  const oid = Number((req.session && req.session.resetOtpId) || 0);
  if (!uid || !oid) return null;
  const row = db.prepare('SELECT * FROM password_otps WHERE id = ? AND user_id = ?').get(oid, uid);
  if (!row || !row.verified || row.used) return null;
  if (!row.verified_at || Date.now() - Number(row.verified_at) > RESET_GRANT_MS) return null;
  const user = db.prepare('SELECT id, email FROM users WHERE id = ?').get(uid);
  if (!user) return null;
  return { row, user };
}

async function startOtpReset(req, res, rawMail) {
  const mail = String(rawMail || '').trim().toLowerCase();
  if (!mail) {
    return res.send(forgotAuthPage(req, 'Forgot password', `<section class="auth-card">
<h1 class="auth-title">Forgot password?</h1>
<p class="err">Please enter your email address.</p>
<a class="btn btn-outline btn-block" href="/forgot-password">Back</a>
</section>`));
  }
  if (!mailConfigured()) {
    console.error('[forgot-password] Email service is not configured (GMAIL_USER / GMAIL_APP_PASSWORD missing).');
    return res.send(forgotAuthPage(req, 'Forgot password', `<section class="auth-card">
<h1 class="auth-title">Forgot password?</h1>
<p class="err">Email service is not configured yet. Please contact support on WhatsApp.</p>
<a class="btn btn-outline btn-block" href="/contact">Contact support</a>
<a class="btn btn-outline btn-block" href="/login">← Back to login</a>
</section>`));
  }
  req.session.resetEmail = mail;
  try {
    const user = findUserByEmail(mail);
    if (user) {
      const now = Date.now();
      const last = db.prepare('SELECT * FROM password_otps WHERE user_id = ? ORDER BY id DESC LIMIT 1').get(user.id);
      const tooSoon = last && Number(last.used) === 0 && now - Number(last.sent_at || 0) < OTP_RESEND_MS;
      if (!tooSoon) {
        const otp = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
        db.prepare('DELETE FROM password_otps WHERE user_id = ?').run(user.id);
        db.prepare('INSERT INTO password_otps (user_id, email, otp_hash, created_at, expires_at, sent_at) VALUES (?,?,?,?,?,?)')
          .run(user.id, user.email, makeOtpRecord(otp), now, now + OTP_TTL_MS, now);
        const sent = await sendPasswordOtpMail(user.email, otp);
        if (!sent.ok) db.prepare('DELETE FROM password_otps WHERE user_id = ?').run(user.id);
      }
    }
  } catch (e) {
    console.error('[forgot-password] Request failed: ' + (e && e.message ? e.message : e));
  }
  return res.redirect('/forgot-password/verify');
}

app.get('/forgot-password', (req, res) => {
  res.send(forgotAuthPage(req, 'Forgot password', `<section class="auth-card">
<h1 class="auth-title">Forgot password?</h1>
<p class="auth-sub">Enter your account email. We will send a 6 digit OTP to that email.</p>
<form method="post" action="/forgot-password" class="form">
${field('Email Address', ICON_MAIL, '<input name="email" type="email" placeholder="you@example.com" autocomplete="email" required>')}
<button class="btn btn-primary btn-block">Send OTP</button>
</form>
<p class="alt"><a href="/login">← Back to login</a></p>
</section>`));
});

app.post('/forgot-password', (req, res) => {
  startOtpReset(req, res, req.body.email);
});

app.get('/forgot-password/verify', (req, res) => {
  if (!req.session.resetEmail) return res.redirect('/forgot-password');
  res.send(forgotAuthPage(req, 'Verify OTP', `<section class="auth-card">
<h1 class="auth-title">Verify OTP</h1>
<p class="auth-sub">If this email is registered, an OTP has been sent. Enter the 6 digit OTP from your email.</p>
<form method="post" action="/forgot-password/verify" class="form">
${field('6 digit OTP', ICON_LOCK, '<input name="otp" type="text" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" placeholder="123456" autocomplete="one-time-code" required>')}
<button class="btn btn-primary btn-block">Verify OTP</button>
</form>
<form method="post" action="/forgot-password/resend" class="form">
<button class="btn btn-outline btn-block">Send OTP again</button>
</form>
<p class="muted" style="font-size:12.5px;margin:0">The OTP is valid for 10 minutes. You can request a new OTP after 60 seconds.</p>
<p class="alt"><a href="/forgot-password">Use a different email</a> · <a href="/login">Back to login</a></p>
</section>`));
});

app.post('/forgot-password/resend', (req, res) => {
  const mail = req.session.resetEmail;
  if (!mail) return res.redirect('/forgot-password');
  startOtpReset(req, res, mail);
});

app.post('/forgot-password/verify', (req, res) => {
  const mail = req.session.resetEmail;
  if (!mail) return res.redirect('/forgot-password');
  const fail = msg => res.send(forgotAuthPage(req, 'Verify OTP', `<section class="auth-card">
<h1 class="auth-title">Verify OTP</h1>
<p class="err">${esc(msg)}</p>
<a class="btn btn-outline btn-block" href="/forgot-password/verify">Try again</a>
<a class="btn btn-outline btn-block" href="/forgot-password">Request a new OTP</a>
</section>`));
  const otp = String(req.body.otp || '').trim();
  if (!/^\d{6}$/.test(otp)) return fail('Enter the 6 digit OTP.');
  const user = findUserByEmail(mail);
  if (!user) return fail('Invalid or expired OTP. Please request a new OTP.');
  const row = db.prepare('SELECT * FROM password_otps WHERE user_id = ? ORDER BY id DESC LIMIT 1').get(user.id);
  if (!row || row.used || row.verified) return fail('Invalid or expired OTP. Please request a new OTP.');
  const now = Date.now();
  if (Number(row.expires_at) < now) {
    db.prepare('UPDATE password_otps SET used = 1 WHERE id = ?').run(row.id);
    return fail('This OTP has expired. Please request a new OTP.');
  }
  if (Number(row.attempts) >= OTP_MAX_ATTEMPTS) {
    db.prepare('UPDATE password_otps SET used = 1 WHERE id = ?').run(row.id);
    return fail('Too many wrong attempts. Please request a new OTP.');
  }
  if (!checkOtpHash(otp, row.otp_hash)) {
    const attempts = Number(row.attempts) + 1;
    if (attempts >= OTP_MAX_ATTEMPTS) {
      db.prepare('UPDATE password_otps SET attempts = ?, used = 1 WHERE id = ?').run(attempts, row.id);
      return fail('Too many wrong attempts. Please request a new OTP.');
    }
    db.prepare('UPDATE password_otps SET attempts = ? WHERE id = ?').run(attempts, row.id);
    const left = OTP_MAX_ATTEMPTS - attempts;
    return fail('Wrong OTP. ' + left + ' attempt' + (left === 1 ? '' : 's') + ' left.');
  }
  db.prepare('UPDATE password_otps SET verified = 1, verified_at = ? WHERE id = ?').run(now, row.id);
  req.session.resetUserId = user.id;
  req.session.resetOtpId = row.id;
  res.redirect('/forgot-password/reset');
});

app.get('/forgot-password/reset', (req, res) => {
  const g = resetGrant(req);
  if (!g) return res.redirect('/forgot-password');
  res.send(forgotAuthPage(req, 'Reset password', `<section class="auth-card">
<h1 class="auth-title">Set a new password</h1>
<p class="auth-sub">Your OTP is verified. Choose a new password of at least 8 characters.</p>
<form method="post" action="/forgot-password/reset" class="form">
${field('New password', ICON_LOCK, '<input name="password" type="password" placeholder="New password (8+ characters)" autocomplete="new-password" minlength="8" required>')}
${field('Confirm new password', ICON_LOCK, '<input name="password2" type="password" placeholder="Type new password again" autocomplete="new-password" minlength="8" required>')}
<button class="btn btn-primary btn-block">Update password</button>
</form>
</section>`));
});

app.post('/forgot-password/reset', (req, res) => {
  const g = resetGrant(req);
  if (!g) return res.redirect('/forgot-password');
  const pw = String(req.body.password || '');
  const pw2 = String(req.body.password2 || '');
  const fail = msg => res.send(forgotAuthPage(req, 'Reset password', `<section class="auth-card">
<h1 class="auth-title">Set a new password</h1>
<p class="err">${esc(msg)}</p>
<form method="post" action="/forgot-password/reset" class="form">
${field('New password', ICON_LOCK, '<input name="password" type="password" placeholder="New password (8+ characters)" autocomplete="new-password" minlength="8" required>')}
${field('Confirm new password', ICON_LOCK, '<input name="password2" type="password" placeholder="Type new password again" autocomplete="new-password" minlength="8" required>')}
<button class="btn btn-primary btn-block">Update password</button>
</form>
</section>`));
  if (pw.length < 8) return fail('Password must be at least 8 characters.');
  if (pw !== pw2) return fail('The two passwords do not match.');
  const hash = bcrypt.hashSync(pw, 12);
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hash, g.user.id);
  db.prepare('DELETE FROM password_otps WHERE user_id = ?').run(g.user.id);
  invalidateUserSessions(g.user.id);
  req.session.destroy(() => res.redirect('/login?reset=1'));
});

// ---------- Prices, buying, OTP, refunds ----------

const CANCEL_AFTER_MS = 5 * 60 * 1000; // cancel button opens after 5 minutes
const LIFE_MS = 20 * 60 * 1000;        // number lives 20 minutes

// Admin price override: app + country first, then a country-wide row (all apps).
// Overrides come from price_overrides and always win over the computed price.
function getPriceOverride(country, service) {
  try {
    if (service != null && String(service) !== '') {
      const one = db.prepare('SELECT price, updated_at FROM price_overrides WHERE country = ? AND service = ?').get(String(country), String(service));
      if (one && Number(one.price) > 0) return { price: Math.round(Number(one.price) * 100) / 100, scope: 'app', updatedAt: one.updated_at };
    }
    const all = db.prepare("SELECT price, updated_at FROM price_overrides WHERE country = ? AND service = ''").get(String(country));
    if (all && Number(all.price) > 0) return { price: Math.round(Number(all.price) * 100) / 100, scope: 'country', updatedAt: all.updated_at };
  } catch (e) {}
  return null;
}

// Price shown to the user for one country.
// 1. A manual admin override (price_overrides) wins, even if it is below cost.
// 2. A fixed own price (row in country_prices) is used only when it is above the
//    live supplier price.
// 3. Default: supplier cost + default commission from settings (150% = 2.5x cost),
//    rounded to paise, and never below supplier price + 0.01.
function baseSellPrice(country, supplierPrice, service) {
  const above = p => p > supplierPrice;
  if (service != null) {
    const one = db.prepare('SELECT price FROM country_prices WHERE country = ? AND service = ?').get(String(country), String(service));
    if (one && above(one.price)) return one.price;
  }
  const fixed = db.prepare("SELECT price FROM country_prices WHERE country = ? AND service = ''").get(String(country));
  if (fixed && above(fixed.price)) return fixed.price;
  const row = db.prepare("SELECT value FROM settings WHERE key='default_commission_percent'").get();
  const pct = Number(row ? row.value : 150);
  let p = Math.round(supplierPrice * (1 + pct / 100) * 100) / 100;
  if (!(p > supplierPrice)) p = Math.round((supplierPrice + 0.01) * 100) / 100;
  return p;
}
function sellPrice(country, supplierPrice, service) {
  const ov = getPriceOverride(country, service);
  if (ov) return ov.price;
  return baseSellPrice(country, supplierPrice, service);
}

// Admin price changes must show at once on the buy page and in app min prices.
function clearPriceCaches() {
  try { countryCache.clear(); } catch (e) {}
  try { minPriceCache.clear(); minPriceAt.clear(); } catch (e) {}
  try { db.prepare('DELETE FROM service_min_prices').run(); } catch (e) {}
  try {
    const p = refreshMinPrices(SERVICES.filter(s => s.popular && s.code).map(s => s.code));
    if (p && p.catch) p.catch(() => {});
  } catch (e) {}
}

// ---------- Cached service and country lists ----------
// The home page is built with these lists inside the HTML, so a refresh shows
// apps and countries at once with no loading text. Lists are cached for 10 minutes.
const LIST_TTL = 10 * 60 * 1000;
let svcCache = { at: 0, list: null };
const countryCache = new Map();

async function getServiceList() {
  if (!sastaReady()) return { services: decorateServices(SERVICES), notice: 'Number service is not set up yet.' };
  if (svcCache.list && Date.now() - svcCache.at < LIST_TTL) {
    refreshMinPrices(svcCache.list.filter(s => s.popular && s.code).map(s => s.code));
    return { services: decorateServices(svcCache.list) };
  }
  let live = [];
  try { live = liveServiceList(await sasta.getServices()); } catch (e) { live = []; }
  if (!live.length) {
    refreshMinPrices(SERVICES.filter(s => s.popular && s.code).map(s => s.code));
    return { services: decorateServices(SERVICES) };
  }
  const liveByCode = new Map(live.map(x => [x.code, x]));
  const out = SERVICES.map(s => {
    const l = liveByCode.get(s.code);
    return l ? { ...s, name: l.name || s.name, multi: !!l.multi } : s;
  });
  const seen = new Set(out.map(s => s.code));
  const extras = [];
  for (const l of live) {
    if (seen.has(l.code)) continue;
    seen.add(l.code);
    const name = (l.name || l.code).trim();
    const b = badgeFor(l.code, name);
    extras.push({ code: l.code, name, icon: b.icon, color: b.color, multi: !!l.multi, iconUrl: l.iconUrl || '' });
  }
  extras.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
  svcCache = { at: Date.now(), list: out.concat(extras) };
  refreshMinPrices(out.filter(s => s.popular && s.code).map(s => s.code));
  return { services: decorateServices(svcCache.list) };
}

async function getCountryList(service) {
  const key = String(service || '');
  if (!key) return { countries: [] };
  if (!sastaReady()) {
    return {
      notice: 'Number service is not set up yet. Country prices are shown from the saved price list. Buying will start when the number service is connected.',
      countries: seededCountries(key)
    };
  }
  const hit = countryCache.get(key);
  if (hit && Date.now() - hit.at < LIST_TTL) return { countries: hit.list };
  let data = null, err = '';
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      data = await sasta.getPrices(key);
      const countries = buildCountryList(data, key);
      if (countries && countries.length) {
        countryCache.set(key, { at: Date.now(), list: countries });
        return { countries };
      }
      err = 'empty or unexpected price list';
    } catch (e) {
      err = (e && e.message) || 'request failed';
    }
    if (attempt === 0) await new Promise(r => setTimeout(r, 500));
  }
  try {
    const safeErr = String(err || '').replace(/api_key=[^&\s]+/gi, 'api_key=***');
    const safeRaw = JSON.stringify(data == null ? null : data).replace(/api_key=[^&"\s]+/gi, 'api_key=***').slice(0, 240);
    console.log('[countries] ' + key + ' failed: ' + safeErr + ' raw=' + safeRaw);
  } catch (e) {}
  // Never hide the country list on a bad API moment: use the last good list, then saved prices.
  if (hit && Array.isArray(hit.list) && hit.list.length) {
    return { countries: hit.list, notice: 'Prices may be old. Could not refresh the price list right now.' };
  }
  const seeded = seededCountries(key);
  if (seeded && seeded.length) {
    return { countries: seeded, notice: 'Showing saved prices. Could not refresh the price list right now.' };
  }
  return { error: 'Price list is not available right now.' };
}

// ---------- Home (buy page) ----------

app.get('/', async (req, res) => {
  if (!req.session.userId) {
    return res.send(page(req, HOME_TITLE, homePublicBody, { desc: HOME_DESC, canonical: SITE_URL + '/', footerEn: true }));
  }
  const u = db.prepare('SELECT name, balance FROM users WHERE id = ?').get(req.session.userId);
  const wantSvc = String(req.query.service || '');
  const svcRes = await getServiceList();
  const sList = svcRes.services || decorateServices(SERVICES);
  const pick = sList.find(s => s.code === wantSvc) || sList.find(s => s.popular) || sList[0];
  const serviceCode = pick ? pick.code : '';
  const cRes = serviceCode ? await getCountryList(serviceCode) : { countries: [] };
  const boot = JSON.stringify({
    services: sList,
    active: serviceCode,
    countries: cRes.countries || [],
    notice: cRes.notice || cRes.error || '',
    wantCountry: String(req.query.country || '')
  }).replace(/</g, '\\u003c');
  res.send(page(req, 'SastaNumber - Buy number', `<section class="card search-card">
<div class="search-wrap"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
<input id="search" class="input search-input" type="search" placeholder="Search app or country" autocomplete="off"></div>
</section>

<section class="hero home-head">
<div><p class="eyebrow">Welcome back</p><h1>Hello, ${esc(u.name)}</h1></div>
<a class="btn btn-outline btn-sm" href="/wallet">Add money</a>
</section>

<div id="alert" class="err" hidden></div>

<div id="find-back" class="find-back" hidden>
<div class="find-modal" role="dialog" aria-modal="true" aria-labelledby="find-title">
<div class="find-head">
<span class="find-spinner" aria-hidden="true"></span>
<h3 id="find-title">Finding Number...</h3>
<button type="button" class="find-x" id="find-x" aria-label="Close">✕</button>
</div>
<div class="find-apps">
<div class="find-tile-wrap"><span class="find-tile find-flag" id="find-flag">🌐</span><span class="find-name" id="find-country-name"></span></div>
<span class="find-plus" aria-hidden="true">+</span>
<div class="find-tile-wrap"><span class="find-tile find-app-tile" id="find-app-tile"></span><span class="find-name" id="find-app-name"></span></div>
</div>
<div class="find-status-row">
<div class="find-status" id="find-status">Attempt 1 of 600 • retrying...</div>
<button type="button" class="btn find-cancel" id="find-cancel">Cancel Search</button>
</div>
<div class="find-other" id="find-other" hidden>
<p class="find-other-title">Or try another country</p>
<div class="find-other-list" id="find-other-list"></div>
</div>
</div>
</div>

<section class="card">
<div class="section-head"><h2>Select an app</h2><span class="muted" id="svc-count"></span></div>
<div id="svc-grid" class="svc-grid"></div>
<button type="button" id="svc-more" class="btn btn-outline btn-block" hidden></button>
</section>

<section class="card" id="country-card">
<div class="section-head country-head"><div class="country-head-text"><h2 id="country-title">Top countries</h2><span class="muted country-sub" id="country-sub"></span><span class="muted country-count" id="country-count"></span></div>
<div class="country-sort">
<select id="sort-qty" class="input sort-select" aria-label="Sort by quantity">
<option value="qty_desc">Qty ↓</option>
<option value="qty_asc">Qty ↑</option>
</select>
<select id="sort-price" class="input sort-select" aria-label="Sort by price">
<option value="price_asc" selected>Price ↑</option>
<option value="price_desc">Price ↓</option>
</select>
</div></div>
<div id="country-notice" class="notice" hidden></div>
<div id="country-list" class="country-list"></div>
<button type="button" id="country-more" class="btn btn-outline btn-block" hidden></button>
<div class="country-search-below">
<div class="search-wrap"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
<input id="country-search" class="input search-input" type="search" placeholder="Search by country..." autocomplete="off"></div>
</div>
</section>

<script>
(function(){
  var boot = ${boot};
  var $ = function(id){ return document.getElementById(id); };
  var services = Array.isArray(boot.services) ? boot.services : [];
  var active = null, showAll = false, showAllCountries = false, countries = [], buyingCode = null;
  var selectedCountry = '', loadingCountries = false;
  var sortBy = 'price', sortDir = 'asc';
  function setText(id, txt){ var el = $(id); if (el) el.textContent = txt; }
  var wantCountry = boot.wantCountry || '';
  var mem = {};
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]; }); }
  function setAlert(msg, isErr){
    var a = $('alert');
    if (!msg) { a.hidden = true; a.innerHTML = ''; return; }
    a.hidden = false; a.className = isErr ? 'err' : 'ok';
    if (msg.indexOf('Not enough balance') !== -1) a.innerHTML = esc(msg) + ' <a href="/wallet">Add money</a>';
    else a.textContent = msg;
  }
  function svcLogo(s){
    if (s.logo) return '<span class="svc-logo"><img src="' + esc(s.logo) + '" alt="" loading="lazy" decoding="async" width="46" height="46" onerror="this.remove()"><span class="svc-logo-fb" style="background:' + esc(s.color || '#6366f1') + '">' + esc(s.icon || String(s.name || '?').trim().charAt(0).toUpperCase()) + '</span></span>';
    var cls = 'svc-logo svc-logo-letter' + (s.dark ? ' dark' : '');
    return '<span class="' + cls + '" style="background:' + esc(s.color || '#7c3aed') + '">' + esc(s.icon || String(s.name || '?').trim().charAt(0).toUpperCase()) + '</span>';
  }
  function svcPrice(s){
    if (s.minPrice == null || !isFinite(Number(s.minPrice))) return '<span class="svc-price"></span>';
    var p = Number(s.minPrice);
    return '<span class="svc-price">Rs ' + (p % 1 === 0 ? p.toFixed(0) : p.toFixed(2)) + '</span>';
  }
  function renderServices(){
    var q = $('search').value.trim().toLowerCase();
    var list = services.filter(function(s){ return !q || s.name.toLowerCase().indexOf(q) !== -1 || s.code.toLowerCase().indexOf(q) !== -1; });
    var popular = list.filter(function(s){ return s.popular; });
    var rest = list.filter(function(s){ return !s.popular; });
    var shown = q ? list : (showAll ? popular.concat(rest) : popular);
    if (!shown.length && !q && services.length) shown = services.slice(0, 12);
    $('svc-count').textContent = q ? shown.length + ' found' : popular.length + ' popular · ' + services.length + ' total';
    $('svc-grid').innerHTML = shown.length
      ? shown.map(function(s){
          return '<button type="button" class="svc-card' + (active === s.code ? ' active' : '') + '" data-code="' + esc(s.code) + '">' + svcLogo(s) + '<span class="svc-info"><span class="svc-name">' + esc(s.name) + '</span><span class="svc-tag' + (s.multi ? ' multi' : '') + '">' + (s.multi ? 'MULTI OTP' : 'SINGLE OTP') + '</span></span>' + svcPrice(s) + '</button>';
        }).join('')
      : '<p class="empty">No service matches your search.</p>';
    var more = $('svc-more');
    if (!q && rest.length) {
      more.hidden = false;
      more.textContent = showAll ? 'Show fewer services' : 'Show all ' + services.length + ' services';
    } else more.hidden = true;
  }
  function fmtAvail(n){
    n = Number(n);
    if (!isFinite(n) || n < 0) return '';
    if (n >= 1e6) return String(Math.round(n / 1e5) / 10) + 'M available';
    if (n >= 1000) return String(Math.round(n / 1e2) / 10) + 'K available';
    return n.toLocaleString('en-IN') + ' available';
  }
  function countryAvail(c){
    if (c.available === null || c.available === undefined || c.available === '' || !isFinite(Number(c.available))) return null;
    return Number(c.available);
  }
  function sortCountries(list){
    var sorted = list.slice();
    if (sortBy === 'qty') {
      sorted.sort(function(a, b){
        var av = countryAvail(a), bv = countryAvail(b);
        var d = (av === null ? -1 : av) - (bv === null ? -1 : bv);
        if (d === 0) d = Number(a.price) - Number(b.price);
        return sortDir === 'desc' ? -d : d;
      });
    } else {
      sorted.sort(function(a, b){
        var d = Number(a.price) - Number(b.price);
        return sortDir === 'desc' ? -d : d;
      });
    }
    return sorted;
  }
  function renderCountries(){
    var q = $('search').value.trim().toLowerCase();
    var cq = $('country-search').value.trim().toLowerCase();
    var all = countries.filter(function(c){
      var name = String(c.name || '').toLowerCase();
      var okTop = !q || name.indexOf(q) !== -1 || String(c.country) === q;
      var okCountry = !cq || name.indexOf(cq) !== -1 || String(c.country) === cq;
      return okTop && okCountry;
    });
    var searching = !!(q || cq);
    var sorted = sortCountries(all);
    var list = (!searching && !showAllCountries && sorted.length > 25) ? sorted.slice(0, 25) : sorted;
    $('country-list').innerHTML = list.length
      ? list.map(function(c){
          var av = countryAvail(c);
          var avLine = av === null ? '' : '<span class="country-avail">' + esc(fmtAvail(av)) + '</span>';
          var sel = String(c.country) === String(selectedCountry);
          var selTag = sel ? '<span class="country-selected-tag">Selected</span>' : '';
          return '<div class="country-row' + (sel ? ' selected' : '') + '" data-country="' + esc(c.country) + '"><span class="country-flag">' + esc(c.flag || '🌐') + '</span><span class="country-name"><span class="country-name-text">' + esc(c.name) + '</span><span class="country-subline">' + selTag + avLine + '</span></span><span class="country-price-chip">₹' + Number(c.price).toFixed(2) + '</span><button type="button" class="btn btn-primary btn-sm buy-btn" data-country="' + esc(c.country) + '"' + (buyingCode ? ' disabled' : '') + '>' + (buyingCode === c.country ? 'Buying...' : 'Buy') + '</button></div>';
        }).join('')
      : (searching ? '<p class="empty">No country matches your search.</p>'
        : (loadingCountries ? '<p class="empty">Loading country prices...</p>'
        : '<p class="empty">No country price is available for this service.</p><div class="country-empty-actions"><button type="button" class="btn btn-outline btn-sm" id="country-retry">Retry</button></div>'));
    setText('country-count', all.length ? (all.length === 1 ? '1 country' : all.length + ' countries') : '');
    var more = $('country-more');
    if (!searching && sorted.length > 25) {
      more.hidden = false;
      more.textContent = showAllCountries ? 'Show fewer countries' : 'Show all ' + sorted.length + ' countries';
    } else more.hidden = true;
  }
  function highlightPick(){
    if (!wantCountry) return;
    var pick = document.querySelector('.buy-btn[data-country="' + String(wantCountry).replace(/"/g, '') + '"]');
    if (pick) {
      var row = pick.closest ? pick.closest('.country-row') : null;
      if (row) row.classList.add('repeat-pick');
      pick.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  }
  function noteMinPrice(code, list){
    if (!code || !Array.isArray(list) || !list.length) return;
    var nums = list.map(function(c){ return Number(c.price); }).filter(function(n){ return isFinite(n); });
    if (!nums.length) return;
    var min = Math.min.apply(null, nums);
    var changed = false;
    services.forEach(function(s){ if (s.code === code && s.minPrice !== min) { s.minPrice = min; changed = true; } });
    if (changed) renderServices();
  }
  function showCountries(list, notice){
    loadingCountries = false;
    countries = Array.isArray(list) ? list : [];
    if (wantCountry && countries.some(function(c){ return String(c.country) === String(wantCountry); })) showAllCountries = true;
    var n = $('country-notice');
    if (notice) { n.hidden = false; n.textContent = notice; } else { n.hidden = true; n.textContent = ''; }
    noteMinPrice(active, countries);
    if (!selectedCountry || !countries.some(function(c){ return String(c.country) === String(selectedCountry); })) {
      var top = sortCountries(countries)[0];
      selectedCountry = top ? String(top.country) : '';
    }
    renderCountries();
    highlightPick();
  }
  function cachedCountries(code){
    if (mem[code]) return mem[code];
    try {
      var raw = localStorage.getItem('otpw_countries_' + code);
      if (raw) { var d = JSON.parse(raw); if (d && Array.isArray(d.countries)) { mem[code] = d; return d; } }
    } catch (e) {}
    return null;
  }
  function saveCountries(code, data){
    mem[code] = data;
    try { localStorage.setItem('otpw_countries_' + code, JSON.stringify(data)); } catch (e) {}
  }
  function loadCountries(code, preloaded){
    active = code; renderServices();
    showAllCountries = false;
    selectedCountry = '';
    $('country-search').value = '';
    var svc = services.filter(function(s){ return s.code === code; })[0];
    setText('country-sub', svc ? 'for ' + svc.name : '');
    setText('country-count', '');
    loadingCountries = true;
    if (preloaded && Array.isArray(preloaded.countries) && preloaded.countries.length) {
      showCountries(preloaded.countries, preloaded.notice);
      saveCountries(code, { countries: preloaded.countries, notice: preloaded.notice || '' });
      return;
    }
    var c = cachedCountries(code);
    if (c && Array.isArray(c.countries) && c.countries.length) showCountries(c.countries, c.notice);
    else showCountries([], 'Loading country prices...');
    fetchCountries(code, 0, c);
  }
  function fetchCountries(code, attempt, cached){
    fetch('/api/countries?service=' + encodeURIComponent(code), { headers: { 'Accept': 'application/json' }, cache: 'no-store' })
      .then(function(r){ return r.json().then(function(d){ return { ok: r.ok && !r.redirected, d: d }; }); })
      .then(function(x){
        if (active !== code) return;
        var d = x.d || {};
        var list = Array.isArray(d.countries) ? d.countries : [];
        if ((!x.ok || d.error || !list.length) && attempt < 1) {
          // Try once more before showing an error.
          setTimeout(function(){ if (active === code) fetchCountries(code, attempt + 1, cached); }, 1200);
          return;
        }
        if (!x.ok || d.error) {
          if (cached && cached.countries && cached.countries.length) showCountries(cached.countries, 'Prices may be old. Could not refresh the price list right now.');
          else showCountries([], d.error || 'Country prices are not available right now.');
          return;
        }
        var data = { countries: list, notice: d.notice || '' };
        if (data.countries.length) saveCountries(code, data);
        showCountries(data.countries, data.notice);
      })
      .catch(function(){
        if (active !== code) return;
        if (attempt < 1) { setTimeout(function(){ if (active === code) fetchCountries(code, attempt + 1, cached); }, 1200); return; }
        if (cached && cached.countries && cached.countries.length) showCountries(cached.countries, 'Prices may be old. Could not refresh the price list right now.');
        else showCountries([], 'Country prices are not available right now.');
      });
  }
  // ----- "Finding Number..." modal: real retry loop on the server -----
  var find = null;         // active search: { id, service, country, price, maxAttempts, attempts }
  var findPoll = null, findTick = null, findOtherTimer = null;
  var findLeftBase = 0, findBaseAt = 0, findBusy = false, findSwitching = false;
  function svcByCode(code){ return services.filter(function(s){ return s.code === code; })[0] || null; }
  function countryByCode(code){ return countries.filter(function(c){ return String(c.country) === String(code); })[0] || null; }
  function findStopTimers(){
    if (findPoll) { clearInterval(findPoll); findPoll = null; }
    if (findTick) { clearInterval(findTick); findTick = null; }
    if (findOtherTimer) { clearTimeout(findOtherTimer); findOtherTimer = null; }
  }
  function findSetHeader(svcCode, countryCode){
    var c = countryByCode(countryCode), s = svcByCode(svcCode);
    $('find-flag').textContent = c && c.flag ? c.flag : '🌐';
    $('find-country-name').textContent = c && c.name ? c.name : ('Country ' + countryCode);
    $('find-app-tile').innerHTML = svcLogo(s || { name: svcCode, code: svcCode });
    $('find-app-name').textContent = s && s.name ? s.name : svcCode;
  }
  function findStatusText(){
    if (!find) return '';
    var left = Math.max(0, findLeftBase - Math.floor((Date.now() - findBaseAt) / 1000));
    var tail = left > 30 ? 'retrying...' : (left + 's left');
    return 'Attempt ' + Math.max(1, find.attempts) + ' of ' + find.maxAttempts + ' • ₹' + Number(find.price).toFixed(2) + ' • ' + tail;
  }
  function findTickFn(){ var el = $('find-status'); if (el && find) el.textContent = findStatusText(); }
  function renderOtherCountries(){
    var cur = find ? String(find.country) : '';
    var list = countries.filter(function(c){ return String(c.country) !== cur; })
      .slice().sort(function(a, b){ return Number(a.price) - Number(b.price); }).slice(0, 10);
    $('find-other-list').innerHTML = list.length ? list.map(function(c){
      return '<button type="button" class="find-country-row" data-country="' + esc(c.country) + '"><span class="find-flag-row">' + esc(c.flag || '🌐') + '</span><span class="find-row-name">' + esc(c.name) + '</span><span class="find-row-price">₹' + Number(c.price).toFixed(2) + '</span></button>';
    }).join('') : '';
    $('find-other').hidden = !list.length;
  }
  function showOther(){ if (!find || !$('find-other').hidden) return; renderOtherCountries(); }
  function findClose(){
    findStopTimers();
    $('find-back').hidden = true;
    document.body.classList.remove('find-open');
    find = null; buyingCode = null; findBusy = false; findSwitching = false;
    renderCountries();
  }
  function findShowError(msg){
    findClose();
    setAlert(msg || 'This number is out of stock at this time.', true);
  }
  function findPollOnce(){
    if (!find) return;
    var sid = find.id;
    fetch('/api/buy/search/' + sid + '/status', { headers: { 'Accept': 'application/json' }, cache: 'no-store' })
      .then(function(r){ return r.json().then(function(d){ return { ok: r.ok && !r.redirected, d: d }; }); })
      .then(function(x){
        if (!find || find.id !== sid) return;
        var d = x.d || {};
        if (!x.ok || (d.error && !d.state)) {
          findShowError(d.error || 'Search stopped. Your money is back in your wallet.');
          return;
        }
        find.attempts = Number(d.attempts) || find.attempts;
        findLeftBase = Number(d.secondsLeft); if (!isFinite(findLeftBase)) findLeftBase = 0;
        findBaseAt = Date.now();
        if (d.state === 'found' && d.orderId) { window.location.href = '/order/' + d.orderId; return; }
        if (d.state === 'cancelled' || d.state === 'failed') { findShowError(d.error || 'Search stopped. Your money is back in your wallet.'); return; }
        findTickFn();
        if (find.attempts >= 2) showOther();
      })
      .catch(function(){ /* try again on the next poll */ });
  }
  function startFind(svcCode, countryCode){
    if (findBusy || findSwitching || find) return;
    var c = countryByCode(countryCode);
    if (!c) return;
    buyingCode = countryCode; renderCountries(); setAlert('');
    $('find-back').hidden = false;
    document.body.classList.add('find-open');
    findSetHeader(svcCode, countryCode);
    $('find-other').hidden = true;
    var startPrice = Number(c.price);
    $('find-status').textContent = 'Attempt 1 of 600 • ₹' + startPrice.toFixed(2) + ' • retrying...';
    var cancelBtn = $('find-cancel'); cancelBtn.disabled = false; cancelBtn.textContent = 'Cancel Search';
    findBusy = true;
    var payload = { service: svcCode, country: String(c.country) };
    fetch('/api/buy/search/start', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' }, body: JSON.stringify(payload) })
      .then(function(r){ return r.json().then(function(d){ return { ok: r.ok && !r.redirected, d: d }; }); })
      .then(function(x){
        findBusy = false;
        var d = x.d || {};
        if (!x.ok || d.error || !d.id) {
          if (d.lowBalance) { window.location.href = '/wallet?lowbal=1'; return; }
          findClose();
          setAlert(d.error || 'This number is out of stock at this time.', true);
          return;
        }
        find = { id: d.id, service: svcCode, country: String(c.country), price: Number(d.price), maxAttempts: Number(d.maxAttempts) || 600, attempts: Number(d.attempts) || 0 };
        findLeftBase = Number(d.secondsLeft) || 0; findBaseAt = Date.now();
        findTickFn();
        findOtherTimer = setTimeout(showOther, 2500);
        findTick = setInterval(findTickFn, 250);
        findPoll = setInterval(findPollOnce, 700);
        findPollOnce();
      })
      .catch(function(){
        findBusy = false;
        findClose();
        setAlert('Could not reach the server. Please try again.', true);
      });
  }
  // Cancel Search / X: stops the retry loop and gives the held money back.
  function cancelFind(){
    if (!find) { findClose(); return; }
    var sid = find.id;
    var btn = $('find-cancel'); btn.disabled = true; btn.textContent = 'Cancelling...';
    findStopTimers();
    fetch('/api/buy/search/' + sid + '/cancel', { method: 'POST', headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' }, cache: 'no-store' })
      .then(function(r){ return r.json().then(function(d){ return { ok: r.ok, d: d }; }); })
      .then(function(x){
        var d = x.d || {};
        if (d.state === 'found' && d.orderId) { window.location.href = '/order/' + d.orderId; return; }
        findClose();
      })
      .catch(function(){
        if (!find) return;
        if (btn) { btn.disabled = false; btn.textContent = 'Cancel Search'; }
        findTick = setInterval(findTickFn, 250);
        findPoll = setInterval(findPollOnce, 700);
      });
  }
  // Tap a country in "Or try another country": stop this search, start the same app there.
  function switchFindCountry(countryCode){
    if (!find || findSwitching || findBusy) return;
    if (String(countryCode) === String(find.country)) return;
    var svcCode = find.service, sid = find.id;
    findSwitching = true;
    findStopTimers();
    fetch('/api/buy/search/' + sid + '/cancel', { method: 'POST', headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' }, cache: 'no-store' })
      .then(function(r){ return r.json().catch(function(){ return {}; }); })
      .then(function(d){
        if (d && d.state === 'found' && d.orderId) { window.location.href = '/order/' + d.orderId; return; }
        find = null; findSwitching = false; buyingCode = null;
        startFind(svcCode, countryCode);
      })
      .catch(function(){
        find = null; findSwitching = false; buyingCode = null;
        findClose();
        setAlert('Could not reach the server. Please try again.', true);
      });
  }
  function buy(code){
    var c = countryByCode(code);
    if (!c || buyingCode) return;
    selectedCountry = String(c.country);
    startFind(active, String(c.country));
  }
  document.addEventListener('click', function(e){
    var b = e.target.closest ? e.target.closest('.svc-card') : null;
    if (b) { loadCountries(b.getAttribute('data-code')); $('country-card').scrollIntoView({ behavior: 'smooth', block: 'start' }); return; }
    var buyBtn = e.target.closest ? e.target.closest('.buy-btn') : null;
    if (buyBtn) { buy(buyBtn.getAttribute('data-country')); return; }
    var cRow = e.target.closest ? e.target.closest('.country-row') : null;
    if (cRow) {
      var ccode = String(cRow.getAttribute('data-country') || '');
      if (ccode && ccode !== String(selectedCountry)) {
        selectedCountry = ccode;
        renderCountries();
      }
    }
  });
  document.addEventListener('click', function(e){
    var t = e.target;
    if (!t || !t.closest) return;
    if (t.closest('#find-cancel') || t.closest('#find-x')) { cancelFind(); return; }
    if (t.closest('#country-retry')) { loadCountries(active); return; }
    if (t.id === 'find-back') { cancelFind(); return; }
    var row = t.closest('.find-country-row');
    if (row) switchFindCountry(row.getAttribute('data-country'));
  });
  document.addEventListener('keydown', function(e){
    if (e.key === 'Escape' && !$('find-back').hidden) cancelFind();
  });
  $('svc-more').addEventListener('click', function(){ showAll = !showAll; renderServices(); });
  $('country-more').addEventListener('click', function(){ showAllCountries = !showAllCountries; renderCountries(); });
  $('search').addEventListener('input', function(){ renderServices(); if (active) renderCountries(); });
  $('country-search').addEventListener('input', function(){ renderCountries(); });
  function onSortChange(v){
    var parts = String(v).split('_');
    sortBy = parts[0] === 'qty' ? 'qty' : 'price';
    sortDir = parts[1] === 'desc' ? 'desc' : 'asc';
    renderCountries();
  }
  $('sort-qty').addEventListener('change', function(){ onSortChange(this.value); });
  $('sort-price').addEventListener('change', function(){ onSortChange(this.value); });
  // First paint: apps and countries are already inside this HTML from the server
  renderServices();
  if (boot.active && services.length) loadCountries(boot.active, { countries: boot.countries || [], notice: boot.notice || '' });
  else $('svc-grid').innerHTML = '<p class="empty">Services could not be loaded.</p>';
  // Refresh the app list in the background; no loading text is shown
  function applyServices(d){
    if (!d || !Array.isArray(d.services) || !d.services.length) return;
    services = d.services;
    if (!active) loadCountries(services[0].code);
    else renderServices();
  }
  var svcRetried = false;
  function loadSvcList(){
    fetch('/api/services')
      .then(function(r){ return r.json(); })
      .then(function(d){
        applyServices(d);
        // Popular prices may still be loading on the server: try once more shortly
        if (!svcRetried && services.some(function(s){ return s.popular && s.minPrice == null; })) {
          svcRetried = true;
          setTimeout(loadSvcList, 4000);
        }
      })
      .catch(function(){});
  }
  loadSvcList();
})();
</script>`, { tab: 'services' }));
});

app.get('/api/services', needLogin, async (req, res) => {
  res.json(await getServiceList());
});

app.get('/api/countries', needLogin, async (req, res) => {
  const result = await getCountryList(req.query.service);
  if (result.error) return res.status(502).json({ error: result.error });
  if (Array.isArray(result.countries) && result.countries.length) {
    const prices = result.countries.map(c => Number(c.price)).filter(n => Number.isFinite(n));
    if (prices.length) saveMinPrice(req.query.service, Math.min.apply(null, prices));
  }
  res.json(result);
});

const OUT_OF_STOCK_MSG = 'This number is out of stock at this time.';

// Allow only one purchase at a time per user
const buying = new Set();
app.use('/buy', needLogin, (req, res, next) => {
  const id = req.session.userId;
  if (buying.has(id)) return res.json({ error: 'Please wait, your last purchase is still running.' });
  buying.add(id);
  res.on('close', () => buying.delete(id));
  next();
});

app.post('/buy', needLogin, async (req, res) => {
  if (!sastaReady()) return res.json({ error: 'Number service is not set up yet.' });
  const { service, country } = req.body;
  const uid = req.session.userId;
  const sent = req.body.supplierPrice != null && req.body.supplierPrice !== '' ? Number(req.body.supplierPrice) : null;

  // Check the supplier price sent by the client against the real price
  // from sasta.getPrices(service), so a user cannot send a fake low price.
  // When the client sends no supplierPrice (normal buy page), the server
  // uses the real supplier price it just read.
  let realSp = null;
  try {
    realSp = extractSupplierPrice(await sasta.getPrices(service), country, service);
  } catch (e) {
    realSp = null;
  }
  if (sent !== null && realSp !== null && !(Math.abs(realSp - sent) < 0.005)) {
    return res.json({ error: 'Price changed. Please refresh and try again.' });
  }
  const sp = realSp !== null ? realSp : sent;
  if (sp === null || !Number.isFinite(sp)) return res.json({ error: 'Price list is not available right now.' });

  const price = sellPrice(country, sp, service);

  // Wallet check comes first, so a low balance always gives the balance message
  const user = db.prepare('SELECT balance FROM users WHERE id = ?').get(uid);
  if (user.balance < price) {
    console.log('[buy] user ' + uid + ' ' + service + '/' + country + ' refused: low balance ' + user.balance + ' < ' + price);
    return res.json({ error: 'Balance is low. Please add money to your wallet.', lowBalance: true });
  }

  // Never sell at a loss: supplier price must be below the price we charge
  if (!(sp < price)) {
    console.log('[buy] user ' + uid + ' ' + service + '/' + country + ' refused: cost ' + sp + ' >= price ' + price);
    return res.json({ error: OUT_OF_STOCK_MSG });
  }

  // maxPrice = what we are willing to pay SastaSMS (never above this)
  let r;
  try {
    r = await sasta.getNumber(service, country, sp);
  } catch (e) {
    r = {};
  }
  const activationId = r.activationId || r.activation_id || r.id;
  const phone = r.phone || r.phone_number || r.number;
  if (!activationId || !phone) return res.json({ error: OUT_OF_STOCK_MSG });

  db.prepare('UPDATE users SET balance = balance - ? WHERE id = ?').run(price, uid);
  const info = db.prepare(`INSERT INTO orders (user_id, activation_id, service, country, phone, price, cost, created_at) VALUES (?,?,?,?,?,?,?,?)`)
    .run(uid, String(activationId), service, String(country), String(phone), price, sp, Date.now());
  res.json({ orderId: info.lastInsertRowid });
});

// ---------- "Finding Number..." search: real retry loop with a wallet hold ----------
// The user's price is held when the search starts. Each attempt really calls
// SastaSMS getNumber. When a number comes, the hold becomes an order. When the
// user cancels or the search fails/times out, the hold goes back to the wallet.
const SEARCH_MAX_ATTEMPTS = 600;
const SEARCH_WINDOW_MS = 5 * 60 * 1000; // one search runs for at most 5 minutes
const SEARCH_RETRY_MS = 2500;            // wait between failed attempts
const SEARCH_FAIL_MSG = 'No number was found right now. Your money is back in your wallet.';
const SEARCH_CANCEL_MSG = 'Search cancelled. Your money is back in your wallet.';
const needBuyLogin = (req, res, next) => req.session.userId ? next() : res.status(401).json({ error: 'Please log in.' });

// Give the held money back once and close the search. Only a searching row can be closed.
function releaseSearchHold(id, status, error) {
  let refunded = 0;
  db.transaction(() => {
    const h = db.prepare('SELECT * FROM number_searches WHERE id = ?').get(id);
    if (!h || h.status !== 'searching') return;
    const r = db.prepare('UPDATE number_searches SET status = ?, error = ?, updated_at = ? WHERE id = ? AND status = ?')
      .run(status, error || null, Date.now(), id, 'searching');
    if (r.changes) {
      db.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').run(h.price, h.user_id);
      refunded = h.price;
    }
  })();
  return refunded;
}

async function runSearchLoop(id) {
  const h = db.prepare('SELECT * FROM number_searches WHERE id = ?').get(id);
  if (!h || h.status !== 'searching') return;
  const { user_id: uid, service, country, price, cost, operator } = h;
  while (true) {
    const cur = db.prepare('SELECT status, attempts, expires_at FROM number_searches WHERE id = ?').get(id);
    if (!cur || cur.status !== 'searching') break;
    if (cur.attempts >= SEARCH_MAX_ATTEMPTS || Date.now() >= cur.expires_at) {
      releaseSearchHold(id, 'failed', SEARCH_FAIL_MSG);
      break;
    }
    db.prepare('UPDATE number_searches SET attempts = attempts + 1, updated_at = ? WHERE id = ? AND status = ?')
      .run(Date.now(), id, 'searching');
    let r = {};
    try { r = await sasta.getNumber(service, country, cost, operator || null); } catch (e) { r = {}; }
    const now = db.prepare('SELECT status FROM number_searches WHERE id = ?').get(id);
    const activationId = r && (r.activationId || r.activation_id || r.id);
    const phone = r && (r.phone || r.phone_number || r.number);
    if (!now || now.status !== 'searching') {
      // The search was cancelled while the supplier call was running.
      // Free the number at SastaSMS if one came back.
      if (activationId) { try { await sasta.setStatus(String(activationId), 8); } catch (e) {} }
      break;
    }
    if (activationId && phone) {
      let orderId = null;
      db.transaction(() => {
        const upd = db.prepare("UPDATE number_searches SET status = 'found', updated_at = ? WHERE id = ? AND status = 'searching'")
          .run(Date.now(), id);
        if (!upd.changes) return;
        const info = db.prepare(`INSERT INTO orders (user_id, activation_id, service, country, phone, price, cost, created_at) VALUES (?,?,?,?,?,?,?,?)`)
          .run(uid, String(activationId), service, String(country), String(phone), price, cost, Date.now());
        orderId = info.lastInsertRowid;
        db.prepare('UPDATE number_searches SET order_id = ? WHERE id = ?').run(orderId, id);
      })();
      if (orderId) break;
      // Cancelled in the same moment: free the supplier number and the hold was already returned.
      try { await sasta.setStatus(String(activationId), 8); } catch (e) {}
      break;
    }
    // No number / supplier error: wait a little, then try again.
    const left = Math.max(0, cur.expires_at - Date.now());
    if (left <= 0) { releaseSearchHold(id, 'failed', SEARCH_FAIL_MSG); break; }
    await new Promise(res => setTimeout(res, Math.min(SEARCH_RETRY_MS, left)));
  }
}

// After a crash or restart, no loop is running for old searching rows: return their holds.
try {
  for (const h of db.prepare("SELECT id FROM number_searches WHERE status = 'searching'").all()) {
    releaseSearchHold(h.id, 'cancelled', 'Server restarted. Your money is back in your wallet.');
  }
} catch (e) {}

app.post('/api/buy/search/start', needBuyLogin, async (req, res) => {
  if (!sastaReady()) return res.json({ error: 'Number service is not set up yet.' });
  const service = String(req.body.service || '').trim();
  const country = String(req.body.country || '').trim();
  if (!service || !country) return res.json({ error: 'Please pick an app and a country.' });
  const uid = req.session.userId;
  const old = db.prepare("SELECT id FROM number_searches WHERE user_id = ? AND status = 'searching' LIMIT 1").get(uid);
  if (old) return res.json({ error: 'Please wait, your last purchase is still running.' });

  let realSp = null;
  try { realSp = extractSupplierPrice(await sasta.getPrices(service), country, service); } catch (e) { realSp = null; }
  if (realSp === null || !Number.isFinite(realSp)) return res.json({ error: 'Price list is not available right now.' });
  const price = sellPrice(country, realSp, service);
  if (!(realSp < price)) {
    console.log('[search] user ' + uid + ' ' + service + '/' + country + ' refused: cost ' + realSp + ' >= price ' + price);
    return res.json({ error: OUT_OF_STOCK_MSG });
  }
  const user = db.prepare('SELECT balance FROM users WHERE id = ?').get(uid);
  if (!user || user.balance < price) {
    console.log('[search] user ' + uid + ' ' + service + '/' + country + ' refused: low balance ' + (user && user.balance) + ' < ' + price);
    return res.json({ error: 'Balance is low. Please add money to your wallet.', lowBalance: true });
  }
  const now = Date.now();
  let id = null;
  try {
    db.transaction(() => {
      const r = db.prepare('UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?').run(price, uid, price);
      if (!r.changes) throw new Error('LOW_BALANCE');
      const info = db.prepare(`INSERT INTO number_searches (user_id, service, country, price, cost, operator, max_attempts, attempts, status, created_at, expires_at, updated_at) VALUES (?,?,?,?,?,?,?,0,'searching',?,?,?)`)
        .run(uid, service, country, price, realSp, null, SEARCH_MAX_ATTEMPTS, now, now + SEARCH_WINDOW_MS, now);
      id = info.lastInsertRowid;
    })();
  } catch (e) {
    return res.json({ error: 'Balance is low. Please add money to your wallet.', lowBalance: true });
  }
  runSearchLoop(id).catch(err => {
    console.log('[search] loop error for ' + id + ': ' + ((err && err.message) || err));
    releaseSearchHold(id, 'failed', SEARCH_FAIL_MSG);
  });
  res.json({ id, price, maxAttempts: SEARCH_MAX_ATTEMPTS, attempts: 0, secondsLeft: Math.ceil(SEARCH_WINDOW_MS / 1000) });
});

app.get('/api/buy/search/:id/status', needBuyLogin, (req, res) => {
  let h = db.prepare('SELECT * FROM number_searches WHERE id = ? AND user_id = ?').get(req.params.id, req.session.userId);
  if (!h) return res.status(404).json({ error: 'Not found' });
  if (h.status === 'searching' && Date.now() >= h.expires_at) {
    releaseSearchHold(h.id, 'failed', SEARCH_FAIL_MSG);
    h = db.prepare('SELECT * FROM number_searches WHERE id = ?').get(h.id);
  }
  res.json({
    id: h.id, state: h.status, attempts: h.attempts, maxAttempts: h.max_attempts,
    price: h.price, secondsLeft: Math.max(0, Math.ceil((h.expires_at - Date.now()) / 1000)),
    orderId: h.order_id || null, error: h.error || null
  });
});

app.post('/api/buy/search/:id/cancel', needBuyLogin, (req, res) => {
  const h = db.prepare('SELECT * FROM number_searches WHERE id = ? AND user_id = ?').get(req.params.id, req.session.userId);
  if (!h) return res.status(404).json({ error: 'Not found' });
  if (h.status === 'found' && h.order_id) return res.json({ ok: false, state: 'found', orderId: h.order_id });
  if (h.status !== 'searching') return res.json({ ok: true, state: h.status, refunded: 0 });
  const refunded = releaseSearchHold(h.id, 'cancelled', SEARCH_CANCEL_MSG);
  res.json({ ok: true, state: 'cancelled', refunded });
});

// created_at is saved as milliseconds (Date.now()). A very old row can hold
// seconds: accept both so the timers are always right.
function createdMs(o) {
  const t = Number(o.created_at) || 0;
  return t > 0 && t < 1e12 ? t * 1000 : t;
}

// Read a SastaSMS getStatus reply. state: pending | completed | cancelled | unknown
function parseSupplierStatus(s) {
  if (!s || typeof s !== 'object') return { code: null, state: 'unknown' };
  const raw = typeof s.raw === 'string' ? s.raw : '';
  let code = s.code || (s.sms && s.sms.code) || null;
  const m = raw.match(/STATUS_OK:\s*([^\s]+)/);
  if (!code && m) code = m[1];
  if (code) return { code: String(code), state: 'completed' };
  const state = String(s.status || '').toLowerCase();
  if (raw.startsWith('STATUS_WAIT_CODE') || state === 'pending' || state === 'waiting' || state === 'active' || state === 'waiting_next') return { code: null, state: 'pending' };
  if (raw.startsWith('STATUS_CANCEL') || state === 'cancelled' || state === 'canceled' || state === 'api_cancelled' || state === 'expired' || state === 'cancel') return { code: null, state: 'cancelled' };
  if (/NO_ACTIVATION|WRONG_ACTIVATION_ID|BAD_ACTIVATION_ID|ACTIVATION_NOT_FOUND|ALREADY_FINISHED|ALREADY_CANCEL|ALREADY_EXPIRED/i.test(raw)) return { code: null, state: 'cancelled' };
  return { code: null, state: 'unknown' };
}

// All text of a SastaSMS reply (JSON or plain text) for error matching
function supplierText(r) {
  if (r == null) return '';
  if (typeof r === 'string') return r;
  if (typeof r !== 'object') return String(r);
  return [r.raw, r.error, r.message, r.response, r.result, r.reply, r.status, r.text]
    .filter(x => typeof x === 'string').join(' ');
}

// Read a SastaSMS setStatus (cancel, status 8) reply.
// ok = supplier confirmed cancel (ACCESS_CANCEL); gone = supplier says already cancelled/expired;
// time_limit = cancel lock not over yet (EARLY_CANCEL_DENIED, number is still active);
// fail = any other error (number still active), keep order waiting and do not refund.
function cancelReplyInfo(text) {
  const t = String(text || '');
  if (/ALREADY_FINISHED|ALREADY_CANCEL|ALREADY_EXPIRED|ACTIVATION_CANCELED|ACTIVATION_CANCELLED/i.test(t)) return 'gone';
  if (/ACCESS_CANCEL|CANCEL_OK|CANCELLED|CANCELED|\bSUCCESS\b/i.test(t)) return 'ok';
  if (/EARLY_CANCEL_DENIED|CANCEL_LOCK|TIME_LIMIT|TOO_EARLY|CANNOT_CANCEL_YET|CANCEL_WINDOW/i.test(t)) return 'time_limit';
  return 'fail';
}

// Text of a supplier reply in plain form for the error message
function supplierReason(text) {
  const t = String(text || '').trim().replace(/\s+/g, ' ');
  return t ? t.slice(0, 160) : 'no reply from SastaSMS';
}

// Refunds exactly once: only a waiting order with refunded=0 can get money back
function refund(o, newStatus = 'cancelled') {
  let refunded = 0;
  db.transaction(() => {
    const r = db.prepare('UPDATE orders SET status=?, refunded=1 WHERE id=? AND refunded=0 AND status=?').run(newStatus, o.id, 'waiting');
    if (r.changes) {
      db.prepare('UPDATE users SET balance=balance+? WHERE id=?').run(o.price, o.user_id);
      refunded = o.price;
    }
  })();
  return refunded;
}

const getOrder = id => db.prepare('SELECT * FROM orders WHERE id = ?').get(id);

// Check one waiting order against SastaSMS and apply the rules:
// - OTP arrived -> done, no refund
// - supplier cancelled/expired it -> cancelled, refund once
// - 20 minutes passed with no OTP -> cancel at supplier, expired, refund once
async function syncOrder(o) {
  if (!o || o.status !== 'waiting') return o;
  const age = Date.now() - createdMs(o);
  let st = null;
  if (sastaReady()) {
    try { st = parseSupplierStatus(await sasta.getStatus(o.activation_id)); } catch (e) { st = null; }
  }
  if (st && st.code) {
    db.prepare("UPDATE orders SET status='done', code=? WHERE id=? AND status='waiting'").run(st.code, o.id);
    return getOrder(o.id);
  }
  if (st && st.state === 'cancelled') {
    refund(o, 'cancelled');
    return getOrder(o.id);
  }
  if (age >= LIFE_MS) {
    // 20 minutes are over and no OTP came: stop the number at the supplier
    if (sastaReady() && (!st || st.state === 'pending')) {
      try {
        await sasta.setStatus(o.activation_id, 8); // 8 = cancel at SastaSMS
        // A code could have arrived at the same moment: check before refunding
        let after = null;
        try { after = parseSupplierStatus(await sasta.getStatus(o.activation_id)); } catch (e) { after = null; }
        if (after && after.code) {
          db.prepare("UPDATE orders SET status='done', code=? WHERE id=? AND status='waiting'").run(after.code, o.id);
          return getOrder(o.id);
        }
      } catch (e) { /* supplier cleanup failed; the user is still refunded for the expired order */ }
    }
    refund(o, 'expired');
    return getOrder(o.id);
  }
  return o;
}

// Look at one order: checks SastaSMS and applies all rules
app.get('/order/:id/status', needLogin, async (req, res) => {
  let o = db.prepare('SELECT * FROM orders WHERE id = ? AND user_id = ?').get(req.params.id, req.session.userId);
  if (!o) return res.status(404).json({ error: 'Not found' });
  o = await syncOrder(o);
  const now = Date.now();
  const created = createdMs(o);
  const waiting = o.status === 'waiting';
  res.json({
    phone: o.phone,
    status: o.status,
    code: o.code,
    price: o.price,
    refunded: o.refunded,
    serverNow: now,
    expiresAt: created + LIFE_MS,
    cancelAt: created + CANCEL_AFTER_MS,
    canCancelInMs: waiting ? Math.max(0, CANCEL_AFTER_MS - (now - created)) : 0,
    expiresInMs: Math.max(0, LIFE_MS - (now - created))
  });
});

app.post('/order/:id/cancel', needLogin, async (req, res) => {
  const o = db.prepare('SELECT * FROM orders WHERE id = ? AND user_id = ?').get(req.params.id, req.session.userId);
  if (!o) return res.status(404).json({ error: 'Not found' });
  if (o.status === 'done') return res.json({ error: 'OTP already received. This order cannot be cancelled.', status: 'done', code: o.code });
  if (o.status !== 'waiting') return res.json({ error: 'This order can no longer be cancelled.', status: o.status });
  const now = Date.now();
  // 20 minutes are over: the order expires and the money goes back automatically
  if (now - createdMs(o) >= LIFE_MS) {
    const done = await syncOrder(o);
    return res.json({ error: 'This order has expired. The amount was returned to your wallet.', status: done.status, refunded: done.refunded ? done.price : 0 });
  }

  // Cancel is locked for the first 5 minutes after purchase. Server clock only.
  const sinceCreated = now - createdMs(o);
  if (sinceCreated < CANCEL_AFTER_MS) {
    const waitMs = CANCEL_AFTER_MS - sinceCreated;
    const left = Math.ceil(waitMs / 1000);
    return res.json({
      error: 'You can cancel after 5 minutes. Cancel unlocks in ' + Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0') + '. No money was refunded.',
      status: 'waiting', canCancelInMs: waitMs, locked: true
    });
  }

  // 5 minutes are over: cancel is open any time while waiting for the OTP.
  if (sastaReady()) {
    // 1. Check the supplier first: an OTP may already be there
    let st = null;
    try { st = parseSupplierStatus(await sasta.getStatus(o.activation_id)); } catch (e) { st = null; }
    if (st && st.code) {
      db.prepare("UPDATE orders SET status='done', code=? WHERE id=? AND status='waiting'").run(st.code, o.id);
      return res.json({ error: 'OTP already received. This order cannot be cancelled. No money was refunded.', status: 'done', code: st.code });
    }
    if (st && st.state === 'cancelled') {
      // Number already cancelled/expired at SastaSMS: return the money once
      const refunded = refund(o, 'cancelled');
      return res.json({ ok: true, status: 'cancelled', refunded });
    }

    // 2. Ask SastaSMS to cancel (status 8). Try even if the status check failed.
    let cr = null, cancelErr = '';
    try { cr = await sasta.setStatus(o.activation_id, 8); } catch (e) { cancelErr = (e && e.message) || 'no reply'; cr = null; }
    const cancelText = supplierText(cr) || cancelErr || '';
    const reply = cancelReplyInfo(cancelText);

    // 3. Check the supplier again: an OTP may have come at the same time
    let after = null;
    try { after = parseSupplierStatus(await sasta.getStatus(o.activation_id)); } catch (e) { after = null; }
    if (after && after.code) {
      db.prepare("UPDATE orders SET status='done', code=? WHERE id=? AND status='waiting'").run(after.code, o.id);
      return res.json({ error: 'OTP already received. This order cannot be cancelled. No money was refunded.', status: 'done', code: after.code });
    }
    if (after && after.state === 'cancelled') {
      const refunded = refund(o, 'cancelled');
      return res.json({ ok: true, status: 'cancelled', refunded });
    }

    // 4. Refund only when SastaSMS confirmed the cancel, or said the number
    //    was already cancelled/expired earlier.
    if (reply === 'ok' || reply === 'gone') {
      if (reply !== 'ok') console.log('[cancel] order ' + o.id + ' supplier says already gone (' + reply + '): ' + cancelText);
      const refunded = refund(o, 'cancelled');
      return res.json({ ok: true, status: 'cancelled', refunded });
    }

    // 5. Supplier did not cancel (time lock or real error): number is still active
    //    at SastaSMS. Keep order waiting, no refund, show the real supplier reason.
    console.log('[cancel] order ' + o.id + ' supplier did not cancel (' + reply + '): ' + cancelText);
    const why = supplierReason(cancelText);
    return res.json({ error: 'SastaSMS did not cancel: ' + why + '. Your order is still waiting and no money was refunded. Please try again.', status: 'waiting', supplierReply: why });
  }

  // No supplier key (local/test mode): cancel locally and refund once
  const refunded = refund(o, 'cancelled');
  res.json({ ok: true, status: 'cancelled', refunded });
});

// Order screen: phone number, countdown, cancel, OTP
app.get('/order/:id', needLogin, async (req, res) => {
  let o = db.prepare('SELECT * FROM orders WHERE id = ? AND user_id = ?').get(req.params.id, req.session.userId);
  if (!o) return res.status(404).send(page(req, 'Order not found', `<section class="card auth-card"><h2>Order not found</h2><p class="muted">This order does not exist.</p><a class="btn btn-primary btn-block" href="/">Back to home</a></section>`));
  // Opening the page also checks the order: OTP, supplier cancel, or 20 minute expiry
  o = await syncOrder(o);
  const serverNow = Date.now();
  const created = createdMs(o);
  const expiresInMs = Math.max(0, LIFE_MS - (serverNow - created));
  const canCancelInMs = o.status === 'waiting' ? Math.max(0, CANCEL_AFTER_MS - (serverNow - created)) : 0;
  const sm = serviceMeta(o.service);
  const cm = countryMeta(o.country);
  const ph = splitPhone(o.phone, o.country);
  const repeatUrl = '/?service=' + encodeURIComponent(o.service) + '&country=' + encodeURIComponent(o.country);
  const init = JSON.stringify({
    id: o.id, phone: o.phone, dial: ph.dial, activation: o.activation_id,
    service: o.service, repeatUrl,
    status: o.status, code: o.code || null,
    price: o.price, serverNow, expiresAt: created + LIFE_MS, cancelAt: created + CANCEL_AFTER_MS,
    expiresInMs, canCancelInMs, refunded: o.refunded
  }).replace(/</g, '\\u003c');
  res.send(page(req, 'Order #' + o.id, `<section class="card order-card" id="order">
<div class="order-app-head">
${appLogoChip(sm, 'order-app-icon')}
<div class="order-app-info">
<span class="order-app-name">${esc(sm.name)}</span>
<span class="order-app-sub">Order #${o.id} · ACT ${esc(o.activation_id)}</span>
</div>
</div>
<div class="order-meta">
<span class="order-country"><span class="order-flag">${esc(cm.flag)}</span> <span class="order-country-name">${esc(cm.name)}</span></span>
<span class="order-paid">Rs ${Number(o.price).toFixed(2)}</span>
</div>
<div id="order-msg" class="ok" hidden></div>
<div id="order-main"><p class="muted">Loading order...</p></div>
</section>
<a class="btn btn-outline btn-block" href="/">Back to home</a>
<script>
(function(){
  var init = ${init};
  var $ = function(id){ return document.getElementById(id); };
  var main = $('order-main'), msg = $('order-msg');
  var id = init.id, phone = init.phone, status = init.status, code = init.code, price = Number(init.price) || 0;
  var dial = init.dial || '', repeatUrl = init.repeatUrl || '/';
  var restPhone = phone;
  if (dial) { var ccDigits = dial.replace('+', ''); if (restPhone.indexOf(ccDigits) === 0) restPhone = restPhone.slice(ccDigits.length); }
  var fullPhone = dial ? (dial + restPhone) : phone;
  // Server times are turned into local deadlines once, so a wrong phone clock
  // cannot change the countdown. Both timers tick every second locally.
  var expiresAt = Date.now() + Number(init.expiresInMs || 0);
  var canCancelAt = Date.now() + Number(init.canCancelInMs || 0);
  var stopped = status !== 'waiting', cancelBusy = false, pollTimer = null, tickTimer = null, redirectTimer = null;
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]; }); }
  function fmt(ms){ var s = Math.max(0, Math.ceil(ms / 1000)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); }
  function toast(text, error){ msg.hidden = false; msg.className = error ? 'err' : 'ok'; msg.textContent = text; }
  function phoneHTML(){ return '<div class="phone-box"><span class="phone-parts">' + (dial ? '<span class="phone-cc">' + esc(dial) + '</span> ' : '') + '<span class="phone-num" id="phone-num">' + esc(restPhone) + '</span></span><button type="button" class="btn btn-outline btn-sm" id="copy-phone" aria-label="Copy number">Copy</button></div>'; }
  function otpHTML(){ return '<div class="otp-box"><span class="otp-label">Your OTP code</span><span class="otp-code" id="otp-code">' + esc(code) + '</span><button type="button" class="btn btn-primary btn-block" id="copy-otp">Copy OTP</button></div>'; }
  function render(){
    if (status === 'done') {
      main.innerHTML = otpHTML() +
        '<a class="btn btn-primary btn-block done-btn" id="done-btn" href="/">Done</a>' +
        '<p class="muted center thanks-line">Thanks for visiting website.</p>' +
        phoneHTML();
      stop();
      // Go back to the home page by itself so the user can buy another number
      if (!redirectTimer) redirectTimer = setTimeout(function(){ window.location.href = '/'; }, 4000);
      return;
    }
    if (status === 'expired') {
      main.innerHTML = '<div class="order-end"><div class="order-end-icon">⏰</div><h2>Number expired</h2><p class="muted">No SMS came in 20 minutes. Rs ' + price.toFixed(2) + ' was returned to your wallet.</p><a class="btn btn-primary btn-block" href="/wallet">Open wallet</a><a class="btn btn-outline btn-block" href="' + esc(repeatUrl) + '">Repeat Order</a></div>';
      stop(); return;
    }
    if (status === 'cancelled') {
      main.innerHTML = '<div class="order-end"><div class="order-end-icon">↩</div><h2>Order cancelled</h2><p class="muted">Rs ' + price.toFixed(2) + ' was returned to your wallet.</p><a class="btn btn-primary btn-block" href="/wallet">Open wallet</a><a class="btn btn-outline btn-block" href="' + esc(repeatUrl) + '">Repeat Order</a></div>';
      stop(); return;
    }
    var now = Date.now();
    main.innerHTML = '<p class="muted">Enter this number in the app and wait for the SMS.</p>' +
      phoneHTML() +
      '<div class="order-timer"><span>Number expires in</span><b id="time-left">' + fmt(expiresAt - now) + '</b></div>' +
      '<div class="wait-line"><span class="spinner"></span><span>Waiting for OTP...</span></div>' +
      '<div class="cancel-box">' +
      '<div class="order-timer cancel-timer" id="cancel-timer"></div>' +
      '<button type="button" class="btn btn-danger btn-block" id="cancel-btn" aria-label="Cancel order" disabled>Cancel & Refund</button>' +
      '</div>' +
      '<a class="btn btn-outline btn-block" id="repeat-btn" href="' + esc(repeatUrl) + '">Repeat Order</a>' +
      '<p class="muted center small">Cancel unlocks after 5 minutes. After that you can cancel any time before the OTP arrives. The full amount returns to your wallet.</p>';
    tick(true);
  }
  // Update only the timer text once per second (no full redraw)
  function tick(force){
    if (stopped || status !== 'waiting') return;
    var now = Date.now();
    var tl = $('time-left'); if (tl) tl.textContent = fmt(expiresAt - now);
    var rem = canCancelAt - now;
    var locked = rem > 0;
    var ct = $('cancel-timer');
    if (ct) {
      if (locked) {
        var t = 'Cancel unlocks in ' + fmt(rem);
        if (force || ct.textContent !== t) ct.innerHTML = 'Cancel unlocks in <b id="cancel-left">' + fmt(rem) + '</b>';
        ct.className = 'order-timer cancel-timer';
      } else {
        if (force || ct.textContent !== 'Cancel is available') ct.textContent = 'Cancel is available';
        ct.className = 'order-timer cancel-timer unlocked';
      }
    }
    var btn = $('cancel-btn');
    if (btn) {
      var dis = cancelBusy || locked;
      if (btn.disabled !== dis) btn.disabled = dis;
      btn.textContent = cancelBusy ? 'Cancelling...' : 'Cancel & Refund';
    }
  }
  function stop(){ stopped = true; if (pollTimer) { clearInterval(pollTimer); pollTimer = null; } if (tickTimer) { clearInterval(tickTimer); tickTimer = null; } }
  function copyText(text){
    function done(ok){ if (ok) toast('Copied: ' + text); else toast('Could not copy. Select the number and copy it.', true); }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function(){ done(true); }, function(){ done(false); });
    } else {
      var t = document.createElement('textarea'); t.value = text; document.body.appendChild(t); t.select();
      var ok = false; try { ok = document.execCommand('copy'); } catch (e) {}
      t.remove(); done(ok);
    }
  }
  function poll(){
    if (stopped) return;
    fetch('/order/' + id + '/status', { headers: { 'Accept': 'application/json' }, cache: 'no-store' })
      .then(function(r){ return r.json().then(function(d){ return { ok: r.ok && !r.redirected, d: d }; }); })
      .then(function(x){
        if (!x.ok || !x.d || x.d.error) return;
        var d = x.d, was = status;
        if (d.phone) phone = d.phone;
        status = d.status || status; code = d.code || code;
        var sNow = Number(d.serverNow) || Date.now();
        var eIn = d.expiresAt != null ? Math.max(0, Number(d.expiresAt) - sNow) : Math.max(0, Number(d.expiresInMs) || 0);
        var cIn = d.cancelAt != null ? Math.max(0, Number(d.cancelAt) - sNow) : Math.max(0, Number(d.canCancelInMs) || 0);
        if (status === 'waiting') {
          expiresAt = Date.now() + eIn;
          canCancelAt = Date.now() + cIn;
        }
        if (status !== was || status !== 'waiting') render(); else tick();
      })
      .catch(function(){ /* try again on the next poll */ });
  }
  function cancel(){
    if (cancelBusy || status !== 'waiting') return;
    if (Date.now() < canCancelAt) { toast('Cancel unlocks in ' + fmt(canCancelAt - Date.now()) + '.', true); tick(true); return; }
    cancelBusy = true; tick();
    toast('Cancelling your number...');
    fetch('/order/' + id + '/cancel', { method: 'POST', headers: { 'Accept': 'application/json', 'X-Requested-With': 'fetch' }, cache: 'no-store' })
      .then(function(r){ return r.text().then(function(txt){ var d = null; try { d = JSON.parse(txt); } catch (e) {} return { ok: r.ok && !r.redirected, http: r.status, d: d }; }); })
      .then(function(x){
        cancelBusy = false;
        var d = x.d || {};
        if (d.ok) {
          status = 'cancelled';
          toast('Order cancelled. Rs ' + price.toFixed(2) + ' was returned to your wallet.');
          render();
          return;
        }
        if (d.status === 'done' || d.status === 'expired' || d.status === 'cancelled') {
          status = d.status; if (d.code) code = d.code;
          render();
          toast(d.error || 'This order can no longer be cancelled.', true);
          return;
        }
        render();
        // Show the real reason from the server / SastaSMS, never a blind generic line
        var why = d.error || (x.d ? 'Cancel failed (HTTP ' + x.http + '). No money was refunded. Please try again.' : 'Unexpected reply from the server (HTTP ' + x.http + '). No money was refunded. Please try again.');
        toast(why, true);
        poll();
      })
      .catch(function(e){
        cancelBusy = false; render();
        toast('Could not reach the server: ' + ((e && e.message) ? e.message : 'network error') + '. No money was refunded. Please try again.', true);
      });
  }
  main.addEventListener('click', function(e){
    if (e.target.closest('#copy-phone')) copyText(fullPhone);
    else if (e.target.closest('#copy-otp')) copyText(code || '');
    else if (e.target.closest('#cancel-btn')) cancel();
  });
  render();
  if (!stopped) {
    pollTimer = setInterval(poll, 3000);
    tickTimer = setInterval(function(){ tick(); }, 1000);
    poll();
  }
})();
</script>`));
});

// ---------- Stats page (real data of the logged-in user only) ----------
const IST_OFFSET_MS = 19800 * 1000;

app.get('/stats', needLogin, (req, res) => {
  const uid = req.session.userId;
  const user = db.prepare('SELECT name, balance FROM users WHERE id = ?').get(uid) || { balance: 0 };
  const orders = db.prepare('SELECT service, country, price, status, refunded, created_at FROM orders WHERE user_id = ?').all(uid);
  const depsSum = Number(db.prepare("SELECT COALESCE(SUM(amount),0) AS s FROM deposits WHERE user_id = ? AND status = 'approved'").get(uid).s) || 0;
  const recSum = Number(db.prepare("SELECT COALESCE(SUM(amount),0) AS s FROM recharges WHERE user_id = ? AND status = 'paid'").get(uid).s) || 0;
  const adjSum = Number(db.prepare("SELECT COALESCE(SUM(amount),0) AS s FROM wallet_adjustments WHERE user_id = ? AND amount > 0").get(uid).s) || 0;
  const totalAdded = depsSum + recSum + adjSum;
  let done = 0, cancelled = 0, active = 0, spent = 0;
  const appCount = new Map(), countryCount = new Map();
  const dayMap = new Map();
  const now = Date.now();
  for (let i = 6; i >= 0; i--) {
    const k = new Date(now - i * 86400000 + IST_OFFSET_MS).toISOString().slice(0, 10);
    dayMap.set(k, { key: k, count: 0, spent: 0 });
  }
  for (const o of orders) {
    if (o.status === 'done') done++;
    else if (o.status === 'cancelled' || o.status === 'expired') cancelled++;
    else if (o.status === 'waiting') active++;
    if (!o.refunded) spent += Number(o.price) || 0;
    appCount.set(o.service, (appCount.get(o.service) || 0) + 1);
    countryCount.set(String(o.country), (countryCount.get(String(o.country)) || 0) + 1);
    const k = new Date(createdMs(o) + IST_OFFSET_MS).toISOString().slice(0, 10);
    if (dayMap.has(k)) {
      const d = dayMap.get(k);
      d.count++;
      if (!o.refunded) d.spent += Number(o.price) || 0;
    }
  }
  const topOf = map => { let best = null, n = 0; for (const [k, v] of map) if (v > n) { best = k; n = v; } return best ? { key: best, n } : null; };
  const topApp = topOf(appCount);
  const topCountry = topOf(countryCount);
  let topAppName = '—', topAppSub = 'No orders yet';
  if (topApp) { const sm = serviceMeta(topApp.key); topAppName = sm.name; topAppSub = topApp.n + (topApp.n === 1 ? ' order' : ' orders'); }
  let topCountryName = '—', topCountrySub = 'No orders yet';
  if (topCountry) { const cm = countryMeta(topCountry.key); topCountryName = (cm.flag ? cm.flag + ' ' : '') + cm.name; topCountrySub = topCountry.n + (topCountry.n === 1 ? ' order' : ' orders'); }
  const days = Array.from(dayMap.values());
  const maxCount = Math.max(1, ...days.map(d => d.count));
  const daysHtml = days.map(d => {
    const label = new Date(d.key + 'T12:00:00Z').toLocaleDateString('en-IN', { timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short' });
    const pct = d.count ? Math.max(8, Math.round(d.count / maxCount * 100)) : 0;
    return `<div class="sd-row"><span class="sd-day">${esc(label)}</span><span class="sd-bar-wrap"><span class="sd-bar" style="width:${pct}%"></span></span><span class="sd-val">${d.count} ${d.count === 1 ? 'order' : 'orders'}${d.spent ? ' · ₹' + d.spent.toFixed(2) : ''}</span></div>`;
  }).join('');
  const stat = (cls, icon, num, label) => `<div class="hist-stat"><span class="hist-stat-icon ${cls}" aria-hidden="true">${icon}</span><span class="hist-stat-num">${num}</span><span class="hist-stat-label">${label}</span></div>`;
  const icList = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg>`;
  const icCheck = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>`;
  const icX = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>`;
  const icRupee = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3h12"/><path d="M6 8h12"/><path d="M6 13l8.5 8"/><path d="M6 13h3a4 4 0 0 0 0-8"/></svg>`;
  const icWallet = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 12V8a2 2 0 0 0-2-2H5a2 2 0 0 1 0-4h13v4"/><path d="M3 6v12a2 2 0 0 0 2 2h15a2 2 0 0 0 2-2v-4"/><circle cx="17" cy="14" r="1.5"/></svg>`;
  const icPlus = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`;
  res.send(page(req, 'SastaNumber - Stats', `<section class="hist-head"><div class="hist-title"><span class="hist-title-icon" aria-hidden="true"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="20" x2="4" y2="12"/><line x1="10" y1="20" x2="10" y2="6"/><line x1="16" y1="20" x2="16" y2="10"/><line x1="21" y1="20" x2="21" y2="4"/></svg></span><div><h1>Stats</h1><p class="muted hist-sub">Your real order numbers</p></div></div></section>
<section class="hist-stats">
${stat('blue', icList, orders.length, 'Total Orders')}
${stat('green', icCheck, done, 'Completed')}
${stat('red', icX, cancelled, 'Cancelled / Expired')}
${stat('orange', icRupee, '₹' + spent.toFixed(2), 'Total Spent')}
${stat('blue', icWallet, '₹' + Number(user.balance || 0).toFixed(2), 'Wallet Balance')}
${stat('green', icPlus, '₹' + totalAdded.toFixed(2), 'Total Added')}
</section>
<section class="stats-two">
<div class="card stats-mini"><span class="hist-stat-label">Most used app</span><b>${esc(topAppName)}</b><span class="muted">${esc(topAppSub)}</span></div>
<div class="card stats-mini"><span class="hist-stat-label">Most used country</span><b>${esc(topCountryName)}</b><span class="muted">${esc(topCountrySub)}</span></div>
</section>
<section class="card stats-days-card">
<div class="section-head"><h2>Last 7 days</h2><span class="muted">${active ? active + ' active now' : ''}</span></div>
${orders.length ? daysHtml : '<p class="muted">No orders yet. Buy a number to see your daily numbers here.</p>'}
</section>`, { tab: 'stats' }));
});

// ---------- Settings page ----------
function renderSettings(req, msg, isErr) {
  const u = db.prepare('SELECT id, name, email, balance, created_at FROM users WHERE id = ?').get(req.session.userId);
  if (!u) return null;
  const orderCount = db.prepare('SELECT COUNT(*) AS c FROM orders WHERE user_id = ?').get(u.id).c;
  let joined = '';
  if (u.created_at) {
    const t = Date.parse(String(u.created_at).replace(' ', 'T') + (String(u.created_at).includes('Z') || String(u.created_at).includes('+') ? '' : 'Z'));
    if (Number.isFinite(t)) joined = shortDate(t);
  }
  return page(req, 'SastaNumber - Settings', `<section class="hist-head"><div class="hist-title"><span class="hist-title-icon" aria-hidden="true"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1.08-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1.08 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg></span><div><h1>Settings</h1><p class="muted hist-sub">Profile and account security</p></div></div></section>
${msg ? `<div class="${isErr ? 'err' : 'ok'} set-msg" role="status">${esc(msg)}</div>` : ''}
<section class="card set-card">
<h2>Profile</h2>
<div class="set-row"><span>Name</span><b>${esc(u.name)}</b></div>
<div class="set-row"><span>Email</span><b data-em="${emHex(u.email)}"></b></div>
<div class="set-row"><span>Wallet balance</span><b>₹${Number(u.balance || 0).toFixed(2)}</b></div>
<div class="set-row"><span>Total orders</span><b>${orderCount}</b></div>
${joined ? `<div class="set-row"><span>Member since</span><b>${esc(joined)}</b></div>` : ''}
</section>
<section class="card set-card">
<h2>Change password</h2>
<p class="muted set-hint">Enter your current password, then choose a new password of at least 8 characters.</p>
<form method="post" action="/settings/password" class="form set-pw-form" autocomplete="off">
<label class="field-label" for="pw-cur">Current password</label>
<input class="input" id="pw-cur" name="current" type="password" autocomplete="current-password" required>
<label class="field-label" for="pw-new">New password (8+ characters)</label>
<input class="input" id="pw-new" name="new_password" type="password" autocomplete="new-password" minlength="8" required>
<label class="field-label" for="pw-new2">Confirm new password</label>
<input class="input" id="pw-new2" name="confirm_password" type="password" autocomplete="new-password" minlength="8" required>
<button class="btn btn-primary btn-block" type="submit">Update password</button>
</form>
</section>
<section class="card set-card">
<h2>Account</h2>
<a class="btn btn-outline btn-block set-link-btn" href="/orders">Order History</a>
<a class="btn btn-outline btn-block set-link-btn" href="/wallet">Wallet</a>
<a class="btn btn-danger btn-block set-logout" href="/logout">Log out</a>
</section>`, { tab: 'settings' });
}

app.get('/settings', needLogin, (req, res) => {
  const html = renderSettings(req);
  if (!html) return res.redirect('/login');
  res.send(html);
});

app.post('/settings/password', needLogin, (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.userId);
  if (!u) return res.redirect('/login');
  const cur = String(req.body.current || '');
  const nw = String(req.body.new_password || '');
  const nw2 = String(req.body.confirm_password || '');
  if (!bcrypt.compareSync(cur, u.password_hash)) return res.send(renderSettings(req, 'Current password is wrong. Password was not changed.', true));
  if (nw.length < 8) return res.send(renderSettings(req, 'New password must be at least 8 characters. Password was not changed.', true));
  if (nw !== nw2) return res.send(renderSettings(req, 'The two new passwords do not match. Password was not changed.', true));
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(bcrypt.hashSync(nw, 12), u.id);
  res.send(renderSettings(req, 'Password changed. Use the new password next time you log in.', false));
});

// ---------- Order History (My orders) ----------

// CSV of the logged-in user's own orders. No other user's data is ever included.
app.get('/orders/export.csv', needLogin, (req, res) => {
  const rows = db.prepare('SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC').all(req.session.userId);
  const LABEL = { waiting: 'Active', done: 'Completed', cancelled: 'Cancelled', expired: 'Expired' };
  const cell = v => {
    let s = String(v == null ? '' : v);
    if (/^[=+\-@]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  };
  const lines = ['"Order ID","App","Service Code","Country","Phone","Price (INR)","Status","Refunded","OTP","Date (IST)","Activation ID"'];
  for (const o of rows) {
    const sm = serviceMeta(o.service);
    const cm = countryMeta(o.country);
    lines.push([
      o.id, sm.name, o.service, cm.name, o.phone, Number(o.price || 0).toFixed(2),
      LABEL[o.status] || o.status, o.refunded ? 'Yes' : 'No', o.code || '', shortDate(createdMs(o)), o.activation_id
    ].map(cell).join(','));
  }
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="sastanumber-order-history.csv"');
  res.send('\ufeff' + lines.join('\r\n') + '\r\n');
});

app.get('/history', needLogin, (req, res) => res.redirect('/orders'));

// History page: all real orders of the logged-in user. Filtering, search and
// stats run in the browser on this user's own data only.
app.get('/orders', needLogin, (req, res) => {
  const rows = db.prepare('SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC').all(req.session.userId);
  const LABEL = { waiting: 'Active', done: 'Completed', cancelled: 'Cancelled', expired: 'Expired' };
  const orders = rows.map(o => {
    const sm = serviceMeta(o.service);
    const cm = countryMeta(o.country);
    const ph = splitPhone(o.phone, o.country);
    const t = createdMs(o);
    return {
      id: o.id, service: o.service, serviceName: sm.name, logo: sm.logo || '', icon: sm.icon || '', color: sm.color || '#6366f1', dark: !!sm.dark,
      countryName: cm.name, countryFlag: cm.flag, dial: ph.dial, number: ph.number, phone: o.phone,
      price: Number(o.price) || 0, status: o.status, statusLabel: LABEL[o.status] || o.status,
      code: o.code || '', activation: o.activation_id || '', refunded: o.refunded ? 1 : 0,
      createdAt: t, dateText: shortDate(t), orderUrl: '/order/' + o.id
    };
  });
  const boot = JSON.stringify({ orders }).replace(/</g, '\\u003c');
  res.send(page(req, 'SastaNumber - Order History', `<section class="hist-head">
<div class="hist-title">
<span class="hist-title-icon" aria-hidden="true"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.13.96.36 1.9.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.91.34 1.85.57 2.81.7A2 2 0 0 1 22 16.92z"/></svg></span>
<div><h1>Order History</h1><p class="muted hist-sub">All your number orders in one place</p></div>
</div>
<div class="hist-actions">
<a class="btn btn-outline btn-sm" href="/orders/export.csv" download>Export CSV</a>
<button type="button" class="btn btn-primary btn-sm" id="hist-refresh">Refresh</button>
</div>
</section>

<section class="hist-stats" aria-label="Order summary">
<div class="hist-stat"><span class="hist-stat-icon blue" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg></span><span class="hist-stat-num" id="stat-total">0</span><span class="hist-stat-label">Total Orders</span></div>
<div class="hist-stat"><span class="hist-stat-icon green" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg></span><span class="hist-stat-num" id="stat-done">0</span><span class="hist-stat-label">Completed</span></div>
<div class="hist-stat"><span class="hist-stat-icon red" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg></span><span class="hist-stat-num" id="stat-cancel">0</span><span class="hist-stat-label">Cancelled</span></div>
<div class="hist-stat"><span class="hist-stat-icon orange" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3h12"/><path d="M6 8h12"/><path d="M6 13l8.5 8"/><path d="M6 13h3a4 4 0 0 0 0-8"/></svg></span><span class="hist-stat-num" id="stat-spent">₹0</span><span class="hist-stat-label">Total Spent</span></div>
</section>

<section class="card hist-filters" id="hist-filters" hidden>
<div class="hist-search-wrap">
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
<input id="hist-q" class="input hist-search" type="search" placeholder="Search service, number, OTP" autocomplete="off">
</div>
<div class="hist-chips" id="hist-chips" role="group" aria-label="Filter by status">
<button type="button" class="hist-chip is-active" data-status="all">All</button>
<button type="button" class="hist-chip" data-status="waiting">Active</button>
<button type="button" class="hist-chip" data-status="done">Completed</button>
<button type="button" class="hist-chip" data-status="cancelled">Cancelled</button>
<button type="button" class="hist-chip" data-status="expired">Expired</button>
</div>
<div class="hist-dates">
<label class="hist-date"><span>From</span><input type="date" id="hist-from" class="input"></label>
<label class="hist-date"><span>To</span><input type="date" id="hist-to" class="input"></label>
<button type="button" class="btn btn-outline btn-sm" id="hist-clear">Clear</button>
<select id="hist-sort" class="input hist-sort" aria-label="Sort orders">
<option value="new" selected>Newest First</option>
<option value="old">Oldest First</option>
<option value="high">Highest Price</option>
<option value="low">Lowest Price</option>
</select>
</div>
<div class="hist-count" id="hist-count"></div>
</section>

<div id="hist-list" class="hist-list"></div>
<script>
(function(){
  var boot = ${boot};
  var orders = Array.isArray(boot.orders) ? boot.orders : [];
  var $ = function(id){ return document.getElementById(id); };
  var state = { q: '', status: 'all', from: '', to: '', sort: 'new' };
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]; }); }
  function money(n){ return '₹' + Number(n || 0).toFixed(2).replace(/\.00$/, '.00'); }
  function digits(s){ return String(s || '').replace(/\D/g, ''); }
  function logoHTML(o){
    if (o.logo) return '<span class="hist-logo svc-logo"><img src="' + esc(o.logo) + '" alt="" width="40" height="40" loading="lazy" decoding="async" onerror="this.remove()"><span class="svc-logo-fb" style="background:' + esc(o.color) + '">' + esc(o.icon || String(o.serviceName || '?').charAt(0).toUpperCase()) + '</span></span>';
    return '<span class="hist-logo hist-logo-letter' + (o.dark ? ' dark' : '') + '" style="background:' + esc(o.color || '#6366f1') + '">' + esc(o.icon || String(o.serviceName || '?').charAt(0).toUpperCase()) + '</span>';
  }
  function statNum(){
    var done = 0, cancel = 0, spent = 0;
    orders.forEach(function(o){
      if (o.status === 'done') done++;
      if (o.status === 'cancelled' || o.status === 'expired') cancel++;
      if (!o.refunded) spent += Number(o.price) || 0;
    });
    $('stat-total').textContent = orders.length;
    $('stat-done').textContent = done;
    $('stat-cancel').textContent = cancel;
    $('stat-spent').textContent = '₹' + spent.toFixed(2);
  }
  function filtered(){
    var q = state.q.trim().toLowerCase();
    var qd = digits(q);
    var fromMs = state.from ? new Date(state.from + 'T00:00:00').getTime() : null;
    var toMs = state.to ? new Date(state.to + 'T23:59:59.999').getTime() : null;
    var list = orders.filter(function(o){
      if (state.status !== 'all' && o.status !== state.status) return false;
      if (fromMs != null && !isNaN(fromMs) && o.createdAt < fromMs) return false;
      if (toMs != null && !isNaN(toMs) && o.createdAt > toMs) return false;
      if (q) {
        var hay = (o.serviceName + ' ' + o.service + ' ' + o.phone + ' ' + o.code).toLowerCase();
        var numHit = qd && digits(o.phone).indexOf(qd) !== -1;
        if (hay.indexOf(q) === -1 && !numHit) return false;
      }
      return true;
    });
    list.sort(function(a, b){
      if (state.sort === 'old') return a.createdAt - b.createdAt;
      if (state.sort === 'high') return b.price - a.price || b.createdAt - a.createdAt;
      if (state.sort === 'low') return a.price - b.price || b.createdAt - a.createdAt;
      return b.createdAt - a.createdAt;
    });
    return list;
  }
  function cardHTML(o){
    var full = (o.dial || '') + (o.number || '');
    var copyVal = digits(full) || full;
    return '<article class="hist-card" data-status="' + esc(o.status) + '" data-href="' + esc(o.orderUrl) + '" tabindex="0">' +
      '<div class="hist-card-top">' +
        '<div class="hist-app">' + logoHTML(o) + '<div class="hist-app-text"><b>' + esc(o.serviceName) + '</b><a class="hist-code" href="' + esc(o.orderUrl) + '">#' + esc(o.id) + '</a></div></div>' +
        '<span class="order-badge hist-badge st-' + esc(o.status) + '">' + esc(o.statusLabel) + '</span>' +
      '</div>' +
      '<div class="hist-card-mid"><span class="hist-country">' + esc(o.countryFlag || '🌐') + ' ' + esc(o.countryName) + '</span><span class="hist-date">' + esc(o.dateText) + '</span></div>' +
      '<div class="hist-card-bottom">' +
        '<span class="hist-num">' + (o.dial ? '<span class="hist-cc">' + esc(o.dial) + '</span> ' : '') + esc(o.number || o.phone) + '</span>' +
        '<button type="button" class="btn btn-outline btn-sm hist-copy" data-copy="' + esc(copyVal) + '" aria-label="Copy number">Copy</button>' +
        '<span class="hist-price">' + money(o.price) + '</span>' +
      '</div>' +
      (o.code ? '<div class="hist-otp-line"><span>OTP</span><b>' + esc(o.code) + '</b></div>' : '') +
    '</article>';
  }
  function render(){
    var list = filtered();
    var wrap = $('hist-list');
    if (!orders.length) {
      wrap.innerHTML = '<section class="card hist-empty"><div class="hist-empty-icon">📭</div><h2>No orders yet</h2><p class="muted">Buy a number from the Services page. Your orders will show here.</p><a class="btn btn-primary btn-block" href="/">Back to Services</a></section>';
      $('hist-filters').hidden = true;
      return;
    }
    $('hist-filters').hidden = false;
    $('hist-count').textContent = list.length + (list.length === 1 ? ' order' : ' orders');
    wrap.innerHTML = list.length
      ? list.map(cardHTML).join('')
      : '<section class="card hist-empty"><h2>No orders match</h2><p class="muted">Try another search, status or date.</p><button type="button" class="btn btn-outline btn-block" id="hist-empty-clear">Clear filters</button></section>';
  }
  $('hist-q').addEventListener('input', function(){ state.q = this.value; render(); });
  $('hist-from').addEventListener('change', function(){ state.from = this.value; render(); });
  $('hist-to').addEventListener('change', function(){ state.to = this.value; render(); });
  $('hist-sort').addEventListener('change', function(){ state.sort = this.value; render(); });
  $('hist-chips').addEventListener('click', function(e){
    var b = e.target.closest ? e.target.closest('.hist-chip') : null;
    if (!b) return;
    state.status = b.getAttribute('data-status') || 'all';
    var all = $('hist-chips').querySelectorAll('.hist-chip');
    for (var i = 0; i < all.length; i++) all[i].classList.toggle('is-active', all[i] === b);
    render();
  });
  function clearFilters(){
    state = { q: '', status: 'all', from: '', to: '', sort: 'new' };
    $('hist-q').value = ''; $('hist-from').value = ''; $('hist-to').value = ''; $('hist-sort').value = 'new';
    var all = $('hist-chips').querySelectorAll('.hist-chip');
    for (var i = 0; i < all.length; i++) all[i].classList.toggle('is-active', all[i].getAttribute('data-status') === 'all');
    render();
  }
  $('hist-clear').addEventListener('click', clearFilters);
  $('hist-refresh').addEventListener('click', function(){ window.location.reload(); });
  document.addEventListener('click', function(e){
    var t = e.target;
    if (!t || !t.closest) return;
    if (t.closest('#hist-empty-clear')) { clearFilters(); return; }
    var b = t.closest('.hist-copy');
    if (b) {
      var text = b.getAttribute('data-copy') || '';
      function done(ok){ b.textContent = ok ? 'Copied' : 'Failed'; setTimeout(function(){ b.textContent = 'Copy'; }, 1500); }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function(){ done(true); }, function(){ done(false); });
      } else {
        var ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
        var ok = false; try { ok = document.execCommand('copy'); } catch (err) {}
        ta.remove(); done(ok);
      }
      return;
    }
    // Whole card opens the order/OTP view. Buttons and links inside the card
    // keep their own action.
    if (t.closest('button, a, input, select, textarea, label')) return;
    var card = t.closest('.hist-card');
    if (!card) return;
    var href = card.getAttribute('data-href');
    if (href) window.location.href = href;
  });
  document.addEventListener('keydown', function(e){
    if (e.key !== 'Enter' && e.key !== ' ') return;
    var t = e.target;
    if (!t || !t.classList || !t.classList.contains('hist-card')) return;
    var href = t.getAttribute('data-href');
    if (href) { e.preventDefault(); window.location.href = href; }
  });
  statNum();
  render();
})();
</script>`, { tab: 'history' }));
});

// ---------- Wallet ----------

const DEP_STATUS = { pending: 'Pending approval', approved: 'Approved', rejected: 'Rejected' };
const WALLET_ORDER_STATUS = { waiting: 'Waiting for OTP', done: 'OTP received', cancelled: 'Cancelled & refunded', expired: 'Expired & refunded' };

function walletDepositRow(d, undoneIds) {
  const st = DEP_STATUS[d.status] || d.status;
  const undone = !!(undoneIds && undoneIds.has(d.id));
  const added = d.status === 'approved';
  return `<article class="wallet-hist-row dep-${esc(d.status)}">
<div class="wallet-hist-top"><span class="wallet-hist-amt ${added ? 'dep' : 'spend'}">${added ? '+ ' : ''}Rs ${Number(d.amount).toFixed(2)}</span><span class="wallet-badge dep-${esc(d.status)}">${esc(st)}</span></div>
<div class="wallet-hist-sub"><span>${depositDate(d.created_at)}</span><span>UTR: ${esc(d.utr)}</span>${undone ? '<span class="wallet-badge dep-rejected">Undone by admin</span>' : ''}${d.screenshot ? `<a href="/deposit-shot/${d.id}" target="_blank" rel="noopener">View screenshot</a>` : ''}</div>
${undone ? '<div class="wallet-hist-sub"><span>This money was added, then taken back by admin. It is not in your balance.</span></div>' : ''}
${d.status === 'pending' ? '<div class="wallet-hist-sub"><span>Not added yet. Money joins your wallet after admin approval.</span></div>' : ''}
${d.status === 'rejected' && !undone ? '<div class="wallet-hist-sub"><span>Rejected. This money was not added to your wallet.</span></div>' : ''}
</article>`;
}

function walletRechargeRow(r) {
  return `<article class="wallet-hist-row">
<div class="wallet-hist-top"><span class="wallet-hist-amt dep">+ Rs ${Number(r.amount).toFixed(2)}</span><span class="wallet-badge dep-approved">Paid (auto UPI)</span></div>
<div class="wallet-hist-sub"><span>${depositDate(r.created_at)}</span><span>UTR: ${esc(r.utr || 'Not in message')}</span><span>Paid: Rs ${Number(r.paid_amount).toFixed(2)}</span><span>ID: ${esc(r.session_id)}</span></div>
</article>`;
}

function walletAdjRow(a) {
  const amt = Number(a.amount) || 0;
  return `<article class="wallet-hist-row">
<div class="wallet-hist-top"><span class="wallet-hist-amt ${amt >= 0 ? 'dep' : 'spend'}">${amt >= 0 ? '+' : '-'} Rs ${Math.abs(amt).toFixed(2)}</span><span class="wallet-badge dep-${amt >= 0 ? 'approved' : 'rejected'}">${amt >= 0 ? 'Added' : 'Deducted'} by admin</span></div>
<div class="wallet-hist-sub"><span>${depositDate(a.created_at)}</span><span>${esc(a.reason)}</span></div>
</article>`;
}

function walletSpendRow(o) {
  const sm = serviceMeta(o.service);
  const cm = countryMeta(o.country);
  const ph = splitPhone(o.phone, o.country);
  const st = WALLET_ORDER_STATUS[o.status] || o.status;
  const num = (ph.dial ? ph.dial + ' ' : '') + ph.number;
  return `<article class="wallet-hist-row">
<div class="wallet-hist-top">
<span class="wallet-hist-app">${appLogoChip(sm, 'wallet-hist-icon')}<span class="wallet-hist-app-text"><b>${esc(sm.name)}</b><span class="wallet-hist-country">${esc(cm.flag)} ${esc(cm.name)}</span></span></span>
<span class="wallet-hist-amt spend">- Rs ${Number(o.price).toFixed(2)}</span>
</div>
<div class="wallet-hist-sub"><span>Order #${o.id}</span><span>${esc(num)}</span><span>${esc(shortDate(createdMs(o)))}</span></div>
<div class="wallet-hist-sub"><span class="order-badge st-${esc(o.status)}">${esc(st)}</span>${o.refunded ? '<span class="wallet-refund">Money returned to wallet</span>' : ''}<a href="/order/${o.id}">View order</a></div>
</article>`;
}

app.get('/wallet', needLogin, async (req, res) => {
  const u = db.prepare('SELECT balance FROM users WHERE id=?').get(req.session.userId);
  const deposits = db.prepare('SELECT * FROM deposits WHERE user_id = ? ORDER BY id DESC').all(req.session.userId);
  const recharges = db.prepare('SELECT * FROM recharges WHERE user_id = ? ORDER BY id DESC LIMIT 100').all(req.session.userId);
  const activeUpi = db.prepare("SELECT * FROM payment_sessions WHERE user_id=? AND status='PENDING' AND expires_at > ? ORDER BY id DESC LIMIT 1").get(req.session.userId, Date.now()) || null;
  const orders = db.prepare('SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC LIMIT 200').all(req.session.userId);
  const adjustments = db.prepare('SELECT * FROM wallet_adjustments WHERE user_id = ? ORDER BY id DESC LIMIT 100').all(req.session.userId);
  const pending = deposits.filter(d => d.status === 'pending');
  const undoneIds = new Set();
  for (const a of adjustments) {
    const m = /^Deposit #(\d+) undone by admin/.exec(a.reason || '');
    if (m) undoneIds.add(Number(m[1]));
  }
  const totalAdded = db.prepare("SELECT COALESCE(SUM(amount),0) AS s FROM deposits WHERE user_id=? AND status='approved'").get(req.session.userId).s;
  const totalSpent = db.prepare('SELECT COALESCE(SUM(price),0) AS s FROM orders WHERE user_id=? AND refunded=0').get(req.session.userId).s;
  const adjHtml = adjustments.length
    ? '<div class="wallet-hist-list">' + adjustments.map(walletAdjRow).join('') + '</div>'
    : '<p class="muted">No wallet adjustments yet.</p>';
  const pendingHtml = pending.length
    ? '<div class="wallet-hist-list">' + pending.map(d => walletDepositRow(d, undoneIds)).join('') + '</div>'
    : '<p class="muted">No deposit is waiting for approval.</p>';
  const depHtml = deposits.length
    ? '<div class="wallet-hist-list">' + deposits.map(d => walletDepositRow(d, undoneIds)).join('') + '</div>'
    : '<p class="muted">No deposits yet.</p>';
  const rechargeHtml = recharges.length
    ? '<div class="wallet-hist-list">' + recharges.map(walletRechargeRow).join('') + '</div>'
    : '<p class="muted">No auto UPI recharges yet.</p>';
  const spendHtml = orders.length
    ? '<div class="wallet-hist-list">' + orders.map(walletSpendRow).join('') + '</div>'
    : '<p class="muted">No spending yet.</p>';
  let activeUpiJson = 'null';
  if (activeUpi) {
    let qr = '';
    try { qr = await QRCode.toDataURL(activeUpi.upi_link, { width: 260, margin: 1 }); } catch (e) {}
    activeUpiJson = JSON.stringify({ sessionId: activeUpi.session_id, amount: activeUpi.amount, baseAmount: activeUpi.base_amount, upiLink: activeUpi.upi_link, expiresAt: activeUpi.expires_at, qr }).replace(/</g, '\\u003c');
  }
  res.send(page(req, 'SastaNumber - Wallet', `${req.query.lowbal === '1' ? '<section class="card"><p class="err">Balance is low. Please add money to your wallet.</p></section>' : ''}<section class="card wallet-bal-card">
<div class="wallet-bal-label">Wallet balance</div>
<div class="wallet-bal" id="wallet-bal">Rs ${Number(u.balance).toFixed(2)}</div>
<div class="wallet-bal-line"><span>Total added: <b>Rs ${Number(totalAdded).toFixed(2)}</b></span><span>Total spent: <b>Rs ${Number(totalSpent).toFixed(2)}</b></span></div>
</section>

<section class="card" id="upi-recharge">
<h2>Instant UPI recharge (Rs 1 to Rs 2000)</h2>
<p class="muted">Choose an amount. This page creates a payment ID (FAM_...) and a special amount with paise, for example Rs 100.37. Pay that exact amount within 5 minutes. The wallet is credited automatically when the payment is found.</p>
<div class="form">
<label class="field-label" for="rc-amount">Amount (Rs 1 to Rs 2000)</label>
<input class="input" id="rc-amount" type="number" min="1" max="2000" step="1" value="100" inputmode="numeric">
<button class="btn btn-primary btn-block" id="rc-pay" type="button">Pay with UPI</button>
</div>
<div id="rc-err" class="err" hidden></div>
<div id="rc-panel" hidden>
<div class="recharge-box">
<div class="recharge-amt" id="rc-amt">Rs 0.00</div>
<p class="muted">Pay this exact amount, including the paise. A different amount will not match.</p>
<div class="qr-wrap"><img id="rc-qr" alt="UPI QR for this payment"></div>
<div class="upi-box">
<p class="upi-row"><span>UPI ID</span><b id="rc-upi">${esc(process.env.UPI_ID)}</b></p>
<p class="upi-row"><span>Name</span><b>${esc(process.env.UPI_NAME)}</b></p>
<p class="upi-row"><span>Payment ID</span><b id="rc-sid"></b></p>
</div>
<a class="btn btn-primary btn-block" id="rc-open" href="#">Open UPI app to pay</a>
<div class="recharge-timer">Time left: <b id="rc-timer">05:00</b></div>
<p class="muted" id="rc-status">Waiting for payment...</p>
<button class="btn btn-outline btn-block" id="rc-cancel" type="button">Cancel this payment</button>
</div>
</div>
</section>

<section class="card" id="deposit-history">
<div class="section-head"><h2>Deposit history</h2><span class="muted">${deposits.length ? deposits.length + (deposits.length === 1 ? ' deposit' : ' deposits') : ''}</span></div>
${depHtml}
</section>

<section class="card" id="recharge-history">
<div class="section-head"><h2>Recharge history (auto UPI)</h2><span class="muted">${recharges.length ? recharges.length + (recharges.length === 1 ? ' recharge' : ' recharges') : ''}</span></div>
${rechargeHtml}
</section>

<section class="card">
<h2>Manual deposit (screenshot + UTR)</h2>
<p class="muted">If auto verify does not find your payment, pay first, then upload the payment screenshot and enter the UTR number. Admin will approve it and your money will be added to the wallet within 12 hours.</p>
<form method="post" action="/deposit" class="form" id="deposit-form">
<input class="input" name="amount" type="number" min="1" step="1" placeholder="Amount paid (Rs)" required>
<label class="field-label" for="shot">Payment screenshot (any image: JPG, PNG, WEBP, HEIC, GIF, BMP)</label>
<input class="input file-input" id="shot" type="file" accept="image/*" required>
<input type="hidden" name="screenshot" id="screenshot-data">
<div id="shot-preview" class="shot-preview" hidden><img id="shot-img" alt="Payment screenshot preview"></div>
<div id="deposit-err" class="err" hidden></div>
<label class="field-label" for="utr">UTR number (numbers only, 8 to 12 digits)</label>
<input class="input" name="utr" id="utr" inputmode="numeric" pattern="[0-9]{8,12}" minlength="8" maxlength="12" placeholder="12 digit UTR / transaction ID" autocomplete="off" required>
<button class="btn btn-primary btn-block" id="deposit-submit">Submit</button>
</form>
<a class="btn btn-outline btn-block" href="/">Home</a>
</section>
<script>
(function(){
  var file = document.getElementById('shot'), hidden = document.getElementById('screenshot-data');
  var preview = document.getElementById('shot-preview'), img = document.getElementById('shot-img');
  var err = document.getElementById('deposit-err'), form = document.getElementById('deposit-form');
  var utr = document.getElementById('utr');
  function say(m){ if(!m){ err.hidden = true; err.textContent=''; return; } err.hidden = false; err.textContent = m; }
  // Any image is accepted. The browser makes it small (max 1600px, JPEG under 1 MB) before upload.
  function readOriginal(f, cb){
    var reader = new FileReader();
    reader.onload = function(){ cb(String(reader.result || '')); };
    reader.onerror = function(){ cb(''); };
    reader.readAsDataURL(f);
  }
  function shrinkImage(f, cb){
    var url = URL.createObjectURL(f);
    var im = new Image();
    im.onload = function(){
      try {
        var w = im.naturalWidth || im.width, h = im.naturalHeight || im.height;
        var scale = Math.min(1, 1600 / Math.max(w, h));
        var cw = Math.max(1, Math.round(w * scale)), ch = Math.max(1, Math.round(h * scale));
        var c = document.createElement('canvas'); c.width = cw; c.height = ch;
        var ctx = c.getContext('2d');
        ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, cw, ch);
        ctx.drawImage(im, 0, 0, cw, ch);
        URL.revokeObjectURL(url);
        var q = 0.85, data = '';
        for (var i = 0; i < 7; i++) {
          data = c.toDataURL('image/jpeg', q);
          var bytes = Math.round((data.length - data.indexOf(',') - 1) * 3 / 4);
          if (bytes < 1024 * 1024 || q <= 0.4) break;
          q -= 0.1;
        }
        cb(data);
      } catch (e) { URL.revokeObjectURL(url); readOriginal(f, cb); }
    };
    im.onerror = function(){ URL.revokeObjectURL(url); readOriginal(f, cb); };
    im.src = url;
  }
  file.addEventListener('change', function(){
    say('');
    var f = file.files && file.files[0];
    hidden.value = '';
    if (!f) { preview.hidden = true; img.removeAttribute('src'); return; }
    try { img.src = URL.createObjectURL(f); preview.hidden = false; } catch (e) { preview.hidden = true; }
    shrinkImage(f, function(data){
      if (!data) { say('Could not read this file. Please choose the image again.'); return; }
      hidden.value = data;
      img.src = data;
      preview.hidden = false;
    });
  });
  utr.addEventListener('input', function(){ var v = utr.value.replace(/[^0-9]/g, '').slice(0, 12); if (v !== utr.value) utr.value = v; });
  form.addEventListener('submit', function(e){
    var f = file.files && file.files[0];
    if (!f) { e.preventDefault(); say('Please choose a payment screenshot.'); return; }
    if (!hidden.value) { e.preventDefault(); say('Please wait, the screenshot is still loading. Try again in a second.'); return; }
    var v = utr.value.replace(/[^0-9]/g, '');
    if (v.length < 8 || v.length > 12) { e.preventDefault(); say('Enter a valid UTR number (8 to 12 digits, numbers only).'); return; }
  });
})();
</script>
</section>
<script>
(function(){
  var MINA = 1, MAXA = 2000;
  var payBtn = document.getElementById('rc-pay'), amountIn = document.getElementById('rc-amount');
  var panel = document.getElementById('rc-panel'), err = document.getElementById('rc-err');
  var amtEl = document.getElementById('rc-amt'), qrEl = document.getElementById('rc-qr'), sidEl = document.getElementById('rc-sid');
  var openEl = document.getElementById('rc-open'), timerEl = document.getElementById('rc-timer'), stEl = document.getElementById('rc-status');
  var cancelBtn = document.getElementById('rc-cancel');
  var cur = null, tick = null, poll = null;
  function say(m){ if(!m){ err.hidden = true; err.textContent=''; return; } err.hidden = false; err.textContent = m; }
  function stop(){ if(tick) clearInterval(tick); if(poll) clearInterval(poll); tick = null; poll = null; }
  function fmt(n){ return 'Rs ' + Number(n).toFixed(2); }
  function fmtLeft(ms){ if(ms < 0) ms = 0; var s = Math.ceil(ms / 1000); var m = Math.floor(s / 60); s = s % 60; return (m < 10 ? '0' : '') + m + ':' + (s < 10 ? '0' : '') + s; }
  function show(s){
    cur = s; panel.hidden = false;
    amtEl.textContent = fmt(s.amount); sidEl.textContent = s.sessionId;
    openEl.href = s.upiLink || '#';
    if (s.qr) { qrEl.src = s.qr; qrEl.style.display = ''; } else { qrEl.removeAttribute('src'); qrEl.style.display = 'none'; }
    stEl.textContent = 'Waiting for payment...'; stEl.className = 'muted';
    if (cancelBtn) cancelBtn.disabled = false;
    stop();
    var check = function(){
      if (!cur) return;
      var left = cur.expiresAt - Date.now();
      timerEl.textContent = fmtLeft(left);
      if (left <= 0) {
        stop(); stEl.textContent = 'This payment session expired. Start a new one if you still want to add money.'; stEl.className = 'err';
        return;
      }
      fetch('/api/recharge/' + encodeURIComponent(cur.sessionId), { headers: { 'Accept': 'application/json' } })
        .then(function(r){ return r.json(); })
        .then(function(d){
          if (!d || !d.ok) return;
          if (d.status === 'PAID') {
            stop(); stEl.textContent = 'Payment received. ' + fmt(d.baseAmount) + ' added to your wallet.'; stEl.className = 'ok';
            var wb = document.getElementById('wallet-bal'); if (wb) wb.textContent = fmt(d.balance);
            var chip = document.querySelector('.wallet-chip'); if (chip) chip.textContent = 'Wallet: ' + fmt(d.balance);
            if (cancelBtn) cancelBtn.disabled = true;
            setTimeout(function(){ window.location.href = '/wallet'; }, 2500);
          } else if (d.status === 'EXPIRED' || d.status === 'CANCELLED') {
            stop(); stEl.textContent = d.status === 'EXPIRED' ? 'This payment session expired.' : 'This payment session was cancelled.'; stEl.className = 'err';
          }
        }).catch(function(){});
    };
    check();
    tick = setInterval(check, 1000);
    poll = setInterval(function(){
      if (!cur) return;
      fetch('/api/recharge/' + encodeURIComponent(cur.sessionId), { headers: { 'Accept': 'application/json' } })
        .then(function(r){ return r.json(); }).then(function(d){
          if (!d || !d.ok || !cur) return;
          if (d.status === 'PAID') {
            stop(); stEl.textContent = 'Payment received. ' + fmt(d.baseAmount) + ' added to your wallet.'; stEl.className = 'ok';
            var wb = document.getElementById('wallet-bal'); if (wb) wb.textContent = fmt(d.balance);
            var chip = document.querySelector('.wallet-chip'); if (chip) chip.textContent = 'Wallet: ' + fmt(d.balance);
            if (cancelBtn) cancelBtn.disabled = true;
            setTimeout(function(){ window.location.href = '/wallet'; }, 2500);
          }
        }).catch(function(){});
    }, 3000);
  }
  if (payBtn) payBtn.addEventListener('click', function(){
    say('');
    var a = Number(amountIn.value);
    if (!(a >= MINA && a <= MAXA)) { say('Enter an amount from Rs 1 to Rs 2000.'); return; }
    payBtn.disabled = true;
    fetch('/api/recharge/create', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' }, body: JSON.stringify({ amount: a }) })
      .then(function(r){ return r.json(); })
      .then(function(d){
        payBtn.disabled = false;
        if (!d || !d.ok) { say((d && d.error) || 'Could not create a payment session. Please try again.'); return; }
        show(d);
      }).catch(function(){ payBtn.disabled = false; say('Network error. Please try again.'); });
  });
  if (cancelBtn) cancelBtn.addEventListener('click', function(){
    if (!cur) return;
    fetch('/api/recharge/' + encodeURIComponent(cur.sessionId) + '/cancel', { method: 'POST', headers: { 'Content-Type': 'application/json' } })
      .then(function(){ stop(); panel.hidden = true; cur = null; }).catch(function(){});
  });
  var active = ${activeUpiJson};
  if (active && active.sessionId && active.expiresAt > Date.now()) { amountIn.value = Math.round(active.baseAmount || active.amount); show(active); }
})();
</script>

<section class="card" id="pending-history">
<div class="section-head"><h2>Pending deposits</h2><span class="muted">${pending.length ? pending.length + ' waiting for approval' : ''}</span></div>
${pendingHtml}
</section>

<section class="card" id="spend-history">
<div class="section-head"><h2>Spend history</h2><span class="muted">${orders.length ? orders.length + (orders.length === 1 ? ' order' : ' orders') : ''}</span></div>
${spendHtml}
</section>

<section class="card" id="adjustment-history">
<div class="section-head"><h2>Wallet adjustments</h2><span class="muted">${adjustments.length ? adjustments.length + (adjustments.length === 1 ? ' entry' : ' entries') : ''}</span></div>
${adjHtml}
</section>`, { tab: 'wallet' }));
});

// Screenshot of a deposit: only the owner and the admin can open it
app.get('/deposit-shot/:id', (req, res) => {
  if (!req.session.userId && !req.session.isAdmin) return res.redirect('/login');
  const d = db.prepare('SELECT * FROM deposits WHERE id = ?').get(req.params.id);
  if (!d || !d.screenshot || (!req.session.isAdmin && d.user_id !== req.session.userId)) return res.status(404).send('Not found');
  const file = path.join(UPLOAD_DIR, path.basename(d.screenshot));
  if (!fs.existsSync(file)) return res.status(404).send('Not found');
  res.sendFile(file);
});

app.post('/deposit', needLogin, (req, res) => {
  const amount = Number(req.body.amount);
  const utr = String(req.body.utr || '').trim();
  const shot = String(req.body.screenshot || '');
  const back = (m, isErr) => res.send(page(req, 'SastaNumber', `<section class="card auth-card"><h2>Wallet</h2><p class="${isErr ? 'err' : 'ok'}">${esc(m)}</p><a class="btn btn-outline btn-block" href="/wallet">Back</a></section>`));
  if (!(amount >= 1)) return back('Check the amount and transaction ID.', true);
  if (!/^\d{8,12}$/.test(utr)) return back('Enter a valid UTR number (8 to 12 digits, numbers only).', true);
  // Accept any image type: jpg, jpeg, png, webp, heic, gif, bmp and more
  const m = shot.match(/^data:image\/([a-z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+)$/i);
  if (!shot || !m) return back('Please choose a payment screenshot.', true);
  const type = m[1].toLowerCase();
  const EXT = { jpeg: 'jpg', jpg: 'jpg', png: 'png', webp: 'webp', heic: 'heic', heif: 'heic', gif: 'gif', bmp: 'bmp' };
  const ext = EXT[type] || type.replace(/[^a-z0-9]/g, '').slice(0, 5) || 'img';
  const buf = Buffer.from(m[2], 'base64');
  if (!buf.length) return back('Please choose a payment screenshot.', true);
  if (buf.length > 25 * 1024 * 1024) return back('Screenshot is too big. Please try again.', true);
  const name = 'deposit-' + req.session.userId + '-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8) + '.' + ext;
  const full = path.join(UPLOAD_DIR, name);
  try {
    fs.mkdirSync(UPLOAD_DIR, { recursive: true });
    fs.writeFileSync(full, buf);
  } catch (e) {
    return back('Could not save the screenshot. Please try again.', true);
  }
  try {
    db.prepare('INSERT INTO deposits (user_id, amount, utr, screenshot) VALUES (?,?,?,?)').run(req.session.userId, amount, utr, 'uploads/' + name);
  } catch {
    try { fs.unlinkSync(full); } catch (e) {}
    return back('This transaction ID was already submitted.', true);
  }
  back('Your money will be added to your wallet within 12 hours.');
});

// ---------- Auto UPI wallet recharge (FamApp gateway style) ----------

const rechargeLimiter = rateLimit({ windowMs: 60 * 1000, max: 30 });
const needApiLogin = (req, res, next) => req.session.userId ? next() : res.status(401).json({ ok: false, error: 'Please log in.' });
function sameSecret(a, b) {
  const x = Buffer.from(String(a || ''));
  const y = Buffer.from(String(b || ''));
  if (!x.length || x.length !== y.length) return false;
  try { return crypto.timingSafeEqual(x, y); } catch (e) { return false; }
}

// Start a recharge session: Rs 1 to Rs 2000. The gateway adds unique paise and
// a FAM_XXXXXXXX payment id, and the session ends after 5 minutes.
app.post('/api/recharge/create', rechargeLimiter, needApiLogin, async (req, res) => {
  const amount = Number(req.body && req.body.amount);
  if (!Number.isFinite(amount) || amount < gateway.MIN_AMOUNT || amount > gateway.MAX_AMOUNT) {
    return res.status(400).json({ ok: false, error: 'Amount must be Rs 1 to Rs 2000.' });
  }
  try {
    const s = gateway.createSession(req.session.userId, amount);
    let qr = '';
    try { qr = await QRCode.toDataURL(s.upiLink, { width: 260, margin: 1 }); } catch (e) {}
    return res.json({ ok: true, ...s, qr });
  } catch (e) {
    return res.status(400).json({ ok: false, error: e.message || 'Could not create the payment session.' });
  }
});

// The wallet page polls this to know if the payment is verified.
app.get('/api/recharge/:sessionId', needApiLogin, (req, res) => {
  const s = gateway.getSessionForUser(req.params.sessionId, req.session.userId);
  if (!s) return res.status(404).json({ ok: false, error: 'Payment session not found.' });
  return res.json(s);
});

app.post('/api/recharge/:sessionId/cancel', needApiLogin, (req, res) => {
  const s = gateway.cancelSession(req.params.sessionId, req.session.userId);
  if (!s) return res.status(404).json({ ok: false, error: 'Payment session not found.' });
  return res.json(s);
});

// Android notification webhook (MacroDroid / Tasker). Protected by FAM_API_KEY.
// If FAM_API_KEY is not set, the webhook stays fully closed.
app.post('/api/fam/webhook/notification', rechargeLimiter, (req, res) => {
  const key = gateway.webhookKey();
  if (!key) return res.status(503).json({ ok: false, error: 'Webhook is off: FAM_API_KEY is not set.' });
  const provided = String(req.headers['x-api-key'] || '');
  if (!sameSecret(provided, key)) return res.status(401).json({ ok: false, error: 'Invalid or missing x-api-key.' });
  const title = String((req.body && req.body.title) || '').slice(0, 200);
  const text = String((req.body && req.body.text) || '').slice(0, 2000);
  const parsed = gateway.parseFamNotification({ title, text });
  if (!parsed) return res.json({ ok: true, matched: false, reason: 'Notification ignored (not an incoming credit)' });
  const r = gateway.processTransaction({ amount: parsed.amount, utr: parsed.utr, raw: (title + ' ' + parsed.raw).slice(0, 600), source: 'webhook' });
  return res.json(r);
});

// ---------- Admin ----------

const ADMIN = process.env.ADMIN_PATH;
const needAdmin = (req, res, next) => req.session.isAdmin ? next() : res.redirect(ADMIN);

// Friendly admin entry: only ever shows the password box, then lands on the real panel
app.get('/admin', (req, res) => {
  if (req.session.isAdmin) return res.redirect(ADMIN);
  res.send(page(req, 'SastaNumber Admin', `<section class="card auth-card"><h2>Admin login</h2>
<p class="muted">Enter the admin password to open pending payments.</p>
<form method="post" action="/admin" class="form">
<input class="input" name="password" type="password" placeholder="Admin password" autocomplete="current-password" required><button class="btn btn-primary btn-block">Open</button></form>
<p class="auth-back"><a href="/">← Back to shop</a></p></section>`));
});

app.post('/admin', authLimiter, (req, res) => {
  if (req.body.password && req.body.password === process.env.ADMIN_PASSWORD) {
    req.session.isAdmin = true;
    return res.redirect(ADMIN);
  }
  res.redirect('/admin');
});

// Deposit time from SQLite (UTC) as a short readable date in Indian time
function depositDate(t) {
  const d = new Date(String(t || '').replace(' ', 'T') + 'Z');
  if (isNaN(d)) return esc(t);
  return d.toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: true });
}

// Start of today / this month in Indian time, as epoch milliseconds
function istDayStartMs(now) {
  const IST = 5.5 * 3600 * 1000;
  const d = new Date(now + IST);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) - IST;
}
function istMonthStartMs(now) {
  const IST = 5.5 * 3600 * 1000;
  const d = new Date(now + IST);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1) - IST;
}

function adminDepositCard(d, actionsHtml) {
  return `<article class="deposit-item">
<div class="deposit-top"><span class="deposit-amt">Rs ${d.amount}</span><span class="deposit-date">${depositDate(d.created_at)}</span></div>
<div class="deposit-field"><span class="deposit-label">User email</span><span class="deposit-email" data-em="${emHex(d.email)}"></span></div>
<div class="deposit-field"><span class="deposit-label">UTR</span><span class="deposit-utr">${esc(d.utr)}</span></div>
<div class="deposit-field"><span class="deposit-label">Payment screenshot</span>${d.screenshot ? `<a class="deposit-shot-link" href="/deposit-shot/${d.id}" target="_blank" rel="noopener"><img class="deposit-shot" src="/deposit-shot/${d.id}" alt="Payment screenshot"></a><a class="deposit-shot-open" href="/deposit-shot/${d.id}" target="_blank" rel="noopener">Open full screenshot</a>` : '<span class="muted">No screenshot (old request)</span>'}</div>
${actionsHtml}</article>`;
}

// One wallet history row for the admin: who, amount, reason, old/new balance, time.
function adminAdjCard(a) {
  const amt = Number(a.amount) || 0;
  const hasBal = a.old_balance != null && a.new_balance != null;
  const bal = hasBal
    ? 'Rs ' + Number(a.old_balance).toFixed(2) + ' → Rs ' + Number(a.new_balance).toFixed(2)
    : 'Old record (balance not saved)';
  return `<article class="deposit-item">
<div class="deposit-top"><span class="deposit-email" data-em="${emHex(a.email || ('User #' + a.user_id))}"></span><span class="deposit-amt">${amt >= 0 ? '+' : '-'} Rs ${Math.abs(amt).toFixed(2)}</span></div>
<div class="deposit-field"><span class="deposit-label">Reason</span><span class="deposit-utr">${esc(a.reason || '')}</span></div>
<div class="deposit-field"><span class="deposit-label">Wallet</span><span class="deposit-utr">${esc(bal)}</span></div>
<div class="deposit-field"><span class="deposit-label">Time</span><span class="deposit-utr">${esc(depositDate(a.created_at))} · by ${esc(a.actor || 'admin')}</span></div>
</article>`;
}

// Apply one wallet change and save its history row (old and new balance included).
// Negative balances are allowed: this lets admin take back an accidental credit
// even after the customer already spent part of it.
function applyWalletAdjust(uid, delta, reason) {
  return db.transaction(() => {
    const u = db.prepare('SELECT balance FROM users WHERE id = ?').get(uid);
    if (!u) return null;
    const before = Math.round((Number(u.balance) || 0) * 100) / 100;
    const after = Math.round((before + Number(delta)) * 100) / 100;
    db.prepare('UPDATE users SET balance = ? WHERE id = ?').run(after, uid);
    db.prepare('INSERT INTO wallet_adjustments (user_id, amount, reason, old_balance, new_balance, actor) VALUES (?,?,?,?,?,?)')
      .run(uid, Number(delta), String(reason || '').slice(0, 200), before, after, 'admin');
    return { before, after };
  })();
}

app.get(ADMIN, (req, res) => {
  if (!req.session.isAdmin) return res.send(page(req, 'SastaNumber Admin - Login', `<section class="card auth-card"><h2>Admin login</h2>
<p class="muted">Enter the admin password to open pending payments.</p>
<form method="post" action="${ADMIN}" class="form">
<input class="input" name="password" type="password" placeholder="Admin password" autocomplete="current-password" required><button class="btn btn-primary btn-block">Open</button></form></section>`, { admin: true }));
  const now = Date.now();
  const dayStart = istDayStartMs(now);
  const monthStart = istMonthStartMs(now);
  const rows = db.prepare(`SELECT d.*, u.email FROM deposits d JOIN users u ON u.id=d.user_id WHERE d.status='pending' ORDER BY d.id`).all();
  const approved = db.prepare(`SELECT d.*, u.email FROM deposits d JOIN users u ON u.id=d.user_id WHERE d.status='approved' ORDER BY d.id DESC LIMIT 30`).all();
  const resetReqs = db.prepare(`SELECT r.*, u.name, u.email FROM password_resets r JOIN users u ON u.id=r.user_id WHERE r.status='pending' ORDER BY r.id DESC`).all();
  const upiRecharges = db.prepare(`SELECT r.*, u.email FROM recharges r JOIN users u ON u.id=r.user_id ORDER BY r.id DESC LIMIT 30`).all();
  const users = db.prepare('SELECT id, name, email, balance, last_seen FROM users ORDER BY id DESC LIMIT 100').all();
  const recentAdj = db.prepare(`SELECT a.*, u.email FROM wallet_adjustments a JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 100`).all();
  const stats = {
    users: db.prepare('SELECT COUNT(*) c FROM users').get().c,
    buyersToday: db.prepare('SELECT COUNT(DISTINCT user_id) c FROM orders WHERE created_at >= ?').get(dayStart).c,
    online: db.prepare('SELECT COUNT(*) c FROM users WHERE last_seen >= ?').get(now - 5 * 60 * 1000).c,
    soldToday: db.prepare('SELECT COUNT(*) c FROM orders WHERE created_at >= ? AND refunded = 0').get(dayStart).c,
    soldMonth: db.prepare('SELECT COUNT(*) c FROM orders WHERE created_at >= ? AND refunded = 0').get(monthStart).c
  };
  const onlineCheck = now - 5 * 60 * 1000;
  res.send(page(req, 'SastaNumber Admin', `${req.query.pwreset === '1' ? '<section class="card admin-summary"><p class="ok">Password updated. The old password no longer works. Tell the user the new password on WhatsApp.</p></section>' : req.query.pwreset === 'short' ? '<section class="card admin-summary"><p class="err">Password must be at least 8 characters. Please try again.</p></section>' : ''}
<section class="admin-stats">
<div class="admin-stat"><span class="admin-stat-num">${stats.users}</span><span class="admin-stat-label">Total users</span></div>
<div class="admin-stat"><span class="admin-stat-num">${stats.buyersToday}</span><span class="admin-stat-label">Bought today</span></div>
<div class="admin-stat"><span class="admin-stat-num">${stats.online}</span><span class="admin-stat-label">Online now (5 min)</span></div>
<div class="admin-stat"><span class="admin-stat-num">${stats.soldToday}</span><span class="admin-stat-label">Numbers sold today</span></div>
<div class="admin-stat"><span class="admin-stat-num">${stats.soldMonth}</span><span class="admin-stat-label">Numbers sold this month</span></div>
</section>

<section class="card admin-summary">
<div class="admin-head"><h2>Pending payments</h2><span class="admin-count">${rows.length ? rows.length + ' waiting' : 'All clear'}</span></div>
<p class="admin-note">Confirm only after you see the money in your own UPI app.</p>
</section>
` +
    (rows.length ? `<div class="deposit-list">` + rows.map(d => adminDepositCard(d, `<form method="post" action="${ADMIN}/deposit/${d.id}" class="deposit-actions">
<button class="btn btn-primary" name="do" value="approve">Confirm</button>
<button class="btn btn-danger" name="do" value="reject">Reject</button>
</form>`)).join('') + `</div>`
      : `<section class="card admin-empty"><div class="admin-empty-icon">✓</div><h3>Nothing pending.</h3><p class="muted">New payment requests will show up here.</p></section>`) +
    `
<section class="card admin-summary" id="password-reset-requests">
<div class="admin-head"><h2>Password reset requests</h2><span class="admin-count">${resetReqs.length ? resetReqs.length + ' waiting' : 'None'}</span></div>
<p class="admin-note">User forgot the password? Set a new password here (8 or more characters), then tell it to the user on WhatsApp. The old password stops working.</p>
</section>
` +
    (resetReqs.length ? `<div class="deposit-list">` + resetReqs.map(r => `<article class="deposit-item">
<div class="deposit-top"><span class="deposit-email">${esc(r.name)}</span><span class="deposit-date">${depositDate(r.created_at)}</span></div>
<div class="deposit-field"><span class="deposit-label">User email</span><span class="deposit-email" data-em="${emHex(r.email)}"></span></div>
<form method="post" action="${ADMIN}/reset-requests/${r.id}" class="deposit-actions adjust-form">
<input class="input" name="password" type="text" minlength="8" placeholder="New password (8+ characters)" autocomplete="off" required>
<button class="btn btn-primary">Set new password</button>
</form>
<a class="btn btn-outline admin-wa-btn" href="${WA_HELP}" target="_blank" rel="noopener">Open WhatsApp to tell the user</a>
</article>`).join('') + `</div>`
      : `<section class="card admin-empty"><h3>No password reset requests.</h3></section>`) +
    `
<section class="card admin-summary">
<div class="admin-head"><h2>Approved deposits</h2><span class="admin-count">${approved.length ? approved.length + ' shown' : 'None'}</span></div>
<p class="admin-note">Approved by mistake? Undo / Reject takes the money back from the user's wallet once and marks the deposit rejected.</p>
</section>
` +
    (approved.length ? `<div class="deposit-list">` + approved.map(d => adminDepositCard(d, `<form method="post" action="${ADMIN}/deposit/${d.id}" class="deposit-actions">
<button class="btn btn-danger" name="do" value="undo">Undo / Reject</button>
</form>`)).join('') + `</div>`
      : `<section class="card admin-empty"><h3>No approved deposits.</h3></section>`) +
    `
<section class="card admin-summary">
<div class="admin-head"><h2>User wallets</h2><span class="admin-count">${users.length} users</span></div>
<p class="admin-note">Add or subtract any amount with a reason (for example -35). The user sees it in wallet history.</p>
</section>
<div class="deposit-list">
` + users.map(u => `<article class="deposit-item admin-user">
<div class="deposit-top"><span class="deposit-email" data-em="${emHex(u.email)}"></span><span class="deposit-amt">Rs ${Number(u.balance).toFixed(2)}</span></div>
<div class="deposit-field"><span class="deposit-label">Name</span><span class="deposit-utr">${esc(u.name)} · ${u.last_seen >= onlineCheck ? 'online now' : 'offline'}</span></div>
<form method="post" action="${ADMIN}/user/${u.id}/adjust" class="deposit-actions adjust-form">
<input class="input" name="amount" type="number" step="0.01" placeholder="e.g. -35" required>
<input class="input" name="reason" placeholder="Reason" required>
<button class="btn btn-primary">Adjust</button>
</form></article>`).join('') + `
</div>

<section class="card admin-summary" id="wallet-history">
<div class="admin-head"><h2>Wallet change history</h2><span class="admin-count">${recentAdj.length ? recentAdj.length + ' shown' : 'None'}</span></div>
<p class="admin-note">Every manual wallet change and every reversed deposit is saved here: customer, amount, reason, time, old balance and new balance.</p>
</section>
` +
    (recentAdj.length ? `<div class="deposit-list">` + recentAdj.map(adminAdjCard).join('') + `</div>`
      : '') +
    `
<section class="card admin-summary" id="auto-upi-recharges">
<div class="admin-head"><h2>Auto UPI recharges</h2><span class="admin-count">${upiRecharges.length ? upiRecharges.length + ' shown' : 'None'}</span></div>
<p class="admin-note">Verified by the FamApp email check and added to the wallet automatically. No approval is needed.</p>
</section>
` +
    (upiRecharges.length ? `<div class="deposit-list">` + upiRecharges.map(r => `<article class="deposit-item">
<div class="deposit-top"><span class="deposit-email" data-em="${emHex(r.email)}"></span><span class="deposit-amt">+ Rs ${Number(r.amount).toFixed(2)}</span></div>
<div class="deposit-field"><span class="deposit-label">Paid</span><span class="deposit-utr">Rs ${Number(r.paid_amount).toFixed(2)} · UTR: ${esc(r.utr || 'Not in message')}</span></div>
<div class="deposit-field"><span class="deposit-label">Payment ID</span><span class="deposit-utr">${esc(r.session_id)} · ${esc(String(r.created_at))}</span></div>
</article>`).join('') + `</div>`
      : '') +
    `<a class="btn btn-outline btn-block admin-shop-link" href="/">← Back to shop</a>`, { admin: true }));
});

app.post(ADMIN, authLimiter, (req, res) => {
  if (req.body.password && req.body.password === process.env.ADMIN_PASSWORD) req.session.isAdmin = true;
  res.redirect(ADMIN);

});

app.post(ADMIN + '/deposit/:id', needAdmin, (req, res) => {
  const back = String(req.body.back || '');
  const doneUrl = back.startsWith('/admin/customers') ? back : ADMIN;
  if (req.body.do === 'undo') {
    // Reverse an approved deposit: take that credit back once and mark it rejected.
    // The wallet may go to zero or below; the history row records old and new balance.
    db.transaction(() => {
      const d = db.prepare("SELECT * FROM deposits WHERE id=? AND status='approved'").get(req.params.id);
      if (!d) return;
      db.prepare("UPDATE deposits SET status='rejected' WHERE id=?").run(d.id);
      applyWalletAdjust(d.user_id, -d.amount, 'Deposit #' + d.id + ' undone by admin');
    })();
    return res.redirect(doneUrl);
  }
  db.transaction(() => {
    const d = db.prepare("SELECT * FROM deposits WHERE id=? AND status='pending'").get(req.params.id);
    if (!d) return; // already handled: never add money twice
    const ok = req.body.do === 'approve';
    db.prepare('UPDATE deposits SET status=? WHERE id=?').run(ok ? 'approved' : 'rejected', d.id);
    if (ok) db.prepare('UPDATE users SET balance=balance+? WHERE id=?').run(d.amount, d.user_id);
  })();
  res.redirect(doneUrl);
});

// Admin sets a new password for a forgot-password request. The old password stops working.
app.post(ADMIN + '/reset-requests/:id', needAdmin, (req, res) => {
  const pw = String(req.body.password || '');
  if (pw.length < 8) return res.redirect(ADMIN + '?pwreset=short#password-reset-requests');
  db.transaction(() => {
    const r = db.prepare("SELECT * FROM password_resets WHERE id=? AND status='pending'").get(req.params.id);
    if (!r) return;
    const u = db.prepare('SELECT id FROM users WHERE id=?').get(r.user_id);
    if (!u) return;
    db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(bcrypt.hashSync(pw, 12), u.id);
    db.prepare("UPDATE password_resets SET status='done', done_at=CURRENT_TIMESTAMP WHERE id=?").run(r.id);
  })();
  res.redirect(ADMIN + '?pwreset=1#password-reset-requests');
});

// Add or subtract any amount from a user's wallet, with a reason.
// The change is saved in wallet_adjustments and shows in the user's wallet history.
app.post(ADMIN + '/user/:id/adjust', needAdmin, (req, res) => {
  const delta = Number(req.body.amount);
  const reason = String(req.body.reason || '').trim();
  const u = db.prepare('SELECT id FROM users WHERE id = ?').get(req.params.id);
  if (u && Number.isFinite(delta) && delta !== 0 && reason) {
    applyWalletAdjust(u.id, delta, reason);
  }
  const back = String(req.body.back || '');
  res.redirect(back.startsWith('/admin/customers') ? back : ADMIN);
});

// ---------- Admin: live price control ----------

// One row for the admin price table: supplier cost, default 2.5x price, current
// selling price and any manual override. Nothing here changes what customers pay
// until the override is saved; sellPrice() is the one source of truth.
function adminPriceRow(country, sp, service, availRaw) {
  const m = countryMeta(country);
  return {
    country: String(country), name: m.name, flag: m.flag, cost: sp,
    base: baseSellPrice(country, sp, service),
    price: sellPrice(country, sp, service),
    override: getPriceOverride(country, service),
    available: availRaw === 999 ? null : availRaw
  };
}
function buildAdminPriceRows(data, service) {
  if (!data || typeof data !== 'object') return null;
  let src = data;
  if (!Array.isArray(src) && src.data && typeof src.data === 'object') src = src.data;
  else if (!Array.isArray(src) && src.prices && typeof src.prices === 'object') src = src.prices;
  const out = [];
  if (Array.isArray(src)) {
    for (const item of src) {
      if (!item || typeof item !== 'object') continue;
      const country = item.country ?? item.id ?? item.code;
      if (country == null || String(country) === '*') continue;
      const sp = extractSupplierPrice([item], country, service);
      if (sp === null) continue;
      out.push(adminPriceRow(country, sp, service, extractSupplierCount([item], country, service)));
    }
  } else {
    for (const country of Object.keys(src)) {
      if (String(country) === '*') continue;
      const sp = extractSupplierPrice(src, country, service);
      if (sp === null) continue;
      out.push(adminPriceRow(country, sp, service, extractSupplierCount(src, country, service)));
    }
  }
  out.sort((a, b) => a.price - b.price);
  return out;
}

app.get('/admin/prices', needAdmin, async (req, res) => {
  const picked = String(req.query.service || 'wa');
  const svcList = SERVICES;
  const svc = svcList.find(s => s.code === picked) || svcList[0];
  const service = svc.code;
  let rows = [];
  let notice = '';
  if (!sastaReady()) {
    notice = 'Number service is not set up. Showing saved prices.';
    rows = seededCountries(service).map(c => {
      const sp = Number(c.price) || 0;
      const ov = getPriceOverride(c.country, service);
      const m = countryMeta(c.country);
      return { country: String(c.country), name: m.name, flag: m.flag, cost: null, base: sp, price: ov ? ov.price : sp, override: ov, available: c.available };
    });
  } else {
    let data = null;
    try { data = await sasta.getPrices(service); } catch (e) { data = null; }
    rows = buildAdminPriceRows(data, service);
    if (!rows || !rows.length) {
      rows = seededCountries(service).map(c => {
        const sp = Number(c.price) || 0;
        const ov = getPriceOverride(c.country, service);
        const m = countryMeta(c.country);
        return { country: String(c.country), name: m.name, flag: m.flag, cost: null, base: sp, price: ov ? ov.price : sp, override: ov, available: c.available };
      });
      notice = 'Live price list is not available right now. Showing saved prices.';
    }
  }
  const countryOverrides = db.prepare("SELECT country, price FROM price_overrides WHERE service = '' ORDER BY country").all();
  const allCountries = Object.keys(COUNTRY_META)
    .map(code => ({ code: String(code), ...countryMeta(code) }))
    .sort((a, b) => a.name.localeCompare(b.name));
  const countryOptions = allCountries.map(c => `<option value="${esc(c.code)}">${esc(c.flag + ' ' + c.name + ' (' + c.code + ')')}</option>`).join('');
  const svcOptions = svcList.map(s => `<option value="${esc(s.code)}"${s.code === service ? ' selected' : ''}>${esc(s.name)} (${esc(s.code)})</option>`).join('');
  const err = String(req.query.err || '');
  const savedMsg = req.query.saved === '1' ? '<section class="card admin-summary"><p class="ok">Price saved. The buy page shows the new price now.</p></section>'
    : req.query.reset === '1' ? '<section class="card admin-summary"><p class="ok">Override removed. The default price is active again.</p></section>'
    : err ? `<section class="card admin-summary"><p class="err">${esc(err)}</p></section>` : '';
  const rowsHtml = rows.map(r => {
    const ov = r.override;
    const edited = ov ? `<span class="wallet-badge dep-approved">Edited</span> <span class="muted small">${ov.scope === 'country' ? 'country-wide' : 'this app'}</span>` : '<span class="muted">Default</span>';
    const resetBtn = ov ? `<form method="post" action="/admin/prices/reset" class="deposit-actions adjust-form"><input type="hidden" name="country" value="${esc(r.country)}"><input type="hidden" name="service" value="${esc(service)}"><input type="hidden" name="returnService" value="${esc(service)}"><button class="btn btn-outline btn-sm">Reset</button></form>` : '';
    const avail = r.available == null ? '' : ` <span class="muted small">(${Number(r.available).toLocaleString('en-IN')} avail)</span>`;
    return `<tr>
<td><b>${esc(r.flag + ' ' + r.name)}</b> <span class="cust-id">#${esc(r.country)}</span>${avail}</td>
<td class="cust-num">${r.cost == null ? '—' : 'Rs ' + Number(r.cost).toFixed(2)}</td>
<td class="cust-num">Rs ${Number(r.base).toFixed(2)}</td>
<td class="cust-num"><b>Rs ${Number(r.price).toFixed(2)}</b></td>
<td>${edited}</td>
<td><form method="post" action="/admin/prices/set" class="deposit-actions adjust-form" style="display:flex;flex-wrap:wrap;gap:6px;align-items:center">
<input type="hidden" name="service" value="${esc(service)}"><input type="hidden" name="country" value="${esc(r.country)}"><input type="hidden" name="returnService" value="${esc(service)}">
<select class="input" name="action" style="width:auto;min-width:110px" aria-label="Change type">
<option value="up_amt">Increase by Rs</option>
<option value="down_amt">Decrease by Rs</option>
<option value="up_pct">Increase by %</option>
<option value="down_pct">Decrease by %</option>
<option value="fixed">Set fixed Rs</option>
</select>
<input class="input" name="value" type="number" step="0.01" min="0.01" placeholder="Amount" style="width:96px" required>
<button class="btn btn-primary btn-sm">Save</button>
</form>${resetBtn}</td>
</tr>`;
  }).join('');
  const countryOvHtml = countryOverrides.length ? '<div class="deposit-list">' + countryOverrides.map(o => {
    const m = countryMeta(o.country);
    return `<article class="deposit-item">
<div class="deposit-top"><span class="deposit-email">${esc(m.flag + ' ' + m.name)} <span class="cust-id">#${esc(o.country)}</span></span><span class="deposit-amt">Rs ${Number(o.price).toFixed(2)}</span></div>
<div class="deposit-field"><span class="deposit-label">Applies to</span><span class="deposit-utr">All apps (unless an app-specific override is set)</span></div>
<form method="post" action="/admin/prices/reset" class="deposit-actions adjust-form"><input type="hidden" name="country" value="${esc(o.country)}"><input type="hidden" name="service" value=""><input type="hidden" name="returnService" value="${esc(service)}"><button class="btn btn-outline btn-sm">Reset country-wide price</button></form>
</article>`;
  }).join('') + '</div>' : '<p class="muted">No country-wide override is set. The default 2.5x price is used.</p>';
  res.send(page(req, 'SastaNumber Admin - Prices', `${savedMsg}
<section class="card admin-summary">
<div class="admin-head"><h2>Live price control</h2><span class="admin-count">No restart needed</span></div>
<p class="admin-note">Default price is supplier cost x 2.5 (150% commission). Choose an app, then raise or lower any country price by an amount or percent, or set a fixed price. A manual override wins over the default and is saved in the database. The buy page and the buy flow use the same price at once. If you set a price below supplier cost, customers see Out of stock until you raise it.</p>
<form method="get" action="/admin/prices" class="deposit-actions adjust-form">
<select class="input" name="service" onchange="this.form.submit()" aria-label="App">${svcOptions}</select>
<noscript><button class="btn btn-primary">Show</button></noscript>
</form>
</section>

<section class="card admin-summary">
<div class="admin-head"><h2>Country-wide fixed price</h2><span class="admin-count">All apps</span></div>
<p class="admin-note">Set one fixed selling price for every app in a country. An app-specific override for the same country still wins.</p>
<form method="post" action="/admin/prices/set" class="deposit-actions adjust-form">
<input type="hidden" name="service" value=""><input type="hidden" name="action" value="fixed"><input type="hidden" name="returnService" value="${esc(service)}">
<select class="input" name="country" required>${countryOptions}</select>
<input class="input" name="value" type="number" step="0.01" min="0.01" placeholder="Fixed price Rs" required>
<button class="btn btn-primary">Save country-wide price</button>
</form>
${countryOvHtml}
</section>

<section class="card admin-summary">
<div class="admin-head"><h2>${esc(svc.name)} prices</h2><span class="admin-count">${rows.length} countries</span></div>
${notice ? `<p class="muted">${esc(notice)}</p>` : ''}
</section>
<section class="card">
<div class="admin-table-wrap"><table class="cust-table">
<thead><tr><th>Country</th><th>Supplier cost</th><th>Base (2.5x)</th><th>Selling price</th><th>Status</th><th>Change price</th></tr></thead>
<tbody>${rowsHtml || '<tr><td colspan="6" class="muted">No countries found for this app.</td></tr>'}</tbody>
</table></div>
</section>
<a class="btn btn-outline btn-block admin-shop-link" href="${esc(process.env.ADMIN_PATH)}">← Back to admin panel</a>`, { admin: true, adminActive: 'prices' }));
});

// Save one manual price override. service='' means country-wide (all apps).
app.post('/admin/prices/set', needAdmin, async (req, res) => {
  const service = String(req.body.service || '').trim();
  const country = String(req.body.country || '').trim();
  const action = String(req.body.action || '');
  const val = Number(req.body.value);
  const backSvc = String(req.body.returnService || service || 'wa');
  const back = '/admin/prices?service=' + encodeURIComponent(backSvc);
  const fail = m => res.redirect(back + '&err=' + encodeURIComponent(m));
  if (!country) return fail('Pick a country.');
  if (!Number.isFinite(val) || !(val > 0)) return fail('Enter a valid positive number.');
  if (!['fixed', 'up_amt', 'down_amt', 'up_pct', 'down_pct'].includes(action)) return fail('Pick a valid change type.');
  if (service === '') {
    if (action !== 'fixed') return fail('A country-wide override only supports a fixed price.');
    const fixed = Math.round(val * 100) / 100;
    if (!(fixed >= 0.01)) return fail('The new price must be at least Rs 0.01.');
    db.prepare(`INSERT INTO price_overrides (country, service, price, updated_at) VALUES (?,?,?,?)
      ON CONFLICT(country, service) DO UPDATE SET price=excluded.price, updated_at=excluded.updated_at`).run(country, '', fixed, Date.now());
    clearPriceCaches();
    return res.redirect(back + '&saved=1');
  }
  let sp = null;
  if (sastaReady()) {
    try { sp = extractSupplierPrice(await sasta.getPrices(service), country, service); } catch (e) { sp = null; }
  }
  const ov = getPriceOverride(country, service);
  let cur = null;
  if (sp !== null && Number.isFinite(sp)) cur = sellPrice(country, sp, service);
  else if (ov) cur = ov.price;
  if (cur == null) return fail('Current price is not available right now. Use "Set fixed Rs" instead.');
  let next;
  if (action === 'fixed') next = val;
  else if (action === 'up_amt') next = cur + val;
  else if (action === 'down_amt') next = cur - val;
  else if (action === 'up_pct') next = cur * (1 + val / 100);
  else next = cur * (1 - val / 100);
  next = Math.round(next * 100) / 100;
  if (!Number.isFinite(next) || next < 0.01) return fail('The new price must be at least Rs 0.01.');
  if (next > 1000000) return fail('The new price is too high.');
  db.prepare(`INSERT INTO price_overrides (country, service, price, updated_at) VALUES (?,?,?,?)
    ON CONFLICT(country, service) DO UPDATE SET price=excluded.price, updated_at=excluded.updated_at`).run(country, service, next, Date.now());
  clearPriceCaches();
  res.redirect(back + '&saved=1');
});

app.post('/admin/prices/reset', needAdmin, (req, res) => {
  const service = String(req.body.service || '').trim();
  const country = String(req.body.country || '').trim();
  const backSvc = String(req.body.returnService || service || 'wa');
  if (country) db.prepare('DELETE FROM price_overrides WHERE country = ? AND service = ?').run(country, service);
  clearPriceCaches();
  res.redirect('/admin/prices?service=' + encodeURIComponent(backSvc) + '&reset=1');
});

// ---------- Admin: customers ----------

// Date and time from epoch milliseconds (Indian time)
function seenDate(ms) {
  const n = Number(ms) || 0;
  if (!n) return 'Never';
  const d = new Date(n);
  if (isNaN(d)) return 'Never';
  return d.toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: true });
}

// Signup IP and city/region/country for the Customers table. "—" for old users.
function customerLocationCell(u) {
  const place = [u.signup_city, u.signup_region, u.signup_country]
    .map(x => String(x || '').trim()).filter(Boolean).join(', ');
  const ip = String(u.signup_ip || '').trim();
  if (!place && !ip) return '—';
  let html = place ? esc(place) : '—';
  if (ip) html += `<span class="cust-ip">${esc(ip)}</span>`;
  return html;
}

// All customers with wallet, orders and online status. Search by name, email or order phone.
app.get('/admin/customers', needAdmin, (req, res) => {
  const q = String(req.query.q || '').trim();
  const now = Date.now();
  const onlineCheck = now - 5 * 60 * 1000;
  const totalUsers = db.prepare('SELECT COUNT(*) c FROM users').get().c;
  const onlineNow = db.prepare('SELECT COUNT(*) c FROM users WHERE last_seen >= ?').get(onlineCheck).c;
  const base = `SELECT u.id, u.name, u.email, u.balance, u.last_seen, u.created_at,
    u.signup_ip, u.signup_city, u.signup_region, u.signup_country, u.signup_geo_at,
    (SELECT COUNT(*) FROM orders o WHERE o.user_id = u.id) AS orders_total,
    (SELECT COUNT(*) FROM orders o WHERE o.user_id = u.id AND o.status = 'done') AS orders_done,
    (SELECT COALESCE(SUM(o.price),0) FROM orders o WHERE o.user_id = u.id AND o.refunded = 0) AS spent
    FROM users u`;
  let users;
  if (q) {
    const like = '%' + q.replace(/[\\%_]/g, c => '\\' + c) + '%';
    users = db.prepare(base + ` WHERE u.name LIKE ? ESCAPE '\\' OR u.email LIKE ? ESCAPE '\\' OR EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id AND o.phone LIKE ? ESCAPE '\\') ORDER BY u.id DESC`).all(like, like, like);
  } else {
    users = db.prepare(base + ' ORDER BY u.id DESC').all();
  }
  const rowsHtml = users.map(u => {
    const online = u.last_seen >= onlineCheck;
    return `<tr class="cust-row" onclick="location.href='/admin/customers/${u.id}'">
<td><a class="cust-name-link" href="/admin/customers/${u.id}">${esc(u.name)}</a><span class="cust-id">#${u.id}</span></td>
<td class="cust-email"><span data-em="${emHex(u.email)}"></span></td>
<td class="cust-loc">${customerLocationCell(u)}</td>
<td class="cust-num">Rs ${Number(u.balance).toFixed(2)}</td>
<td class="cust-num">${u.orders_total}${u.orders_done ? ` <span class="cust-sub">(${u.orders_done} OTP)</span>` : ''}</td>
<td class="cust-num">Rs ${Number(u.spent).toFixed(2)}</td>
<td class="cust-date">${esc(seenDate(u.last_seen))}</td>
<td><span class="cust-badge ${online ? 'online' : 'offline'}">${online ? 'Online' : 'Offline'}</span></td>
<td class="cust-date">${esc(depositDate(u.created_at))}</td>
<td><a class="btn btn-outline btn-sm cust-view" href="/admin/customers/${u.id}">View</a></td>
</tr>`;
  }).join('');
  res.send(page(req, 'SastaNumber Admin - Customers', `<section class="card admin-summary">
<div class="admin-head"><h2>Customers</h2><span class="admin-count">${totalUsers} total · ${onlineNow} online</span></div>
<p class="admin-note">Total customers: <b>${totalUsers}</b> · Online now (last 5 minutes): <b>${onlineNow}</b>${q ? ` · Search: <b>${esc(q)}</b> (${users.length} found)` : ''}</p>
<form method="get" action="/admin/customers" class="cust-search">
<input class="input" name="q" value="${esc(q)}" placeholder="Search by name, email or phone">
<button class="btn btn-primary">Search</button>${q ? '<a class="btn btn-outline" href="/admin/customers">Clear</a>' : ''}
</form>
</section>

<section class="card">
${users.length ? `<div class="admin-table-wrap"><table class="cust-table">
<thead><tr><th>Name</th><th>Email</th><th>IP / Location</th><th>Wallet</th><th>Numbers bought</th><th>Total spent</th><th>Last seen</th><th>Status</th><th>Joined</th><th></th></tr></thead>
<tbody>${rowsHtml}</tbody>
</table></div>` : `<p class="muted">${q ? 'No customer matches this search.' : 'No customers yet.'}</p>`}
</section>
<a class="btn btn-outline btn-block admin-shop-link" href="${esc(process.env.ADMIN_PATH)}">← Back to admin panel</a>`, { admin: true, adminActive: 'customers' }));
});

// One customer: wallet, orders, deposits and adjustments
app.get('/admin/customers/:id', needAdmin, (req, res) => {
  const u = db.prepare('SELECT id, name, email, balance, last_seen, created_at FROM users WHERE id = ?').get(req.params.id);
  if (!u) return res.send(page(req, 'SastaNumber Admin - Customer', `<section class="card admin-empty"><h3>Customer not found.</h3><a class="btn btn-outline btn-block" href="/admin/customers">← Back to customers</a></section>`, { admin: true, adminActive: 'customers' }));
  const now = Date.now();
  const online = u.last_seen >= now - 5 * 60 * 1000;
  const orders = db.prepare('SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC').all(u.id);
  const deposits = db.prepare('SELECT * FROM deposits WHERE user_id = ? ORDER BY id DESC').all(u.id);
  const adjustments = db.prepare('SELECT * FROM wallet_adjustments WHERE user_id = ? ORDER BY id DESC LIMIT 100').all(u.id);
  const undoneIds = new Set();
  for (const a of adjustments) {
    const m = /^Deposit #(\d+) undone by admin/.exec(a.reason || '');
    if (m) undoneIds.add(Number(m[1]));
  }
  const doneCount = orders.filter(o => o.status === 'done').length;
  const totalSpent = orders.filter(o => !o.refunded).reduce((s, o) => s + Number(o.price || 0), 0);
  const ordersHtml = orders.length ? '<div class="wallet-hist-list">' + orders.map(o => {
    const sm = serviceMeta(o.service);
    const cm = countryMeta(o.country);
    const ph = splitPhone(o.phone, o.country);
    const num = (ph.dial ? ph.dial + ' ' : '') + ph.number;
    const st = WALLET_ORDER_STATUS[o.status] || o.status;
    return `<article class="wallet-hist-row">
<div class="wallet-hist-top">
<span class="wallet-hist-app">${appLogoChip(sm, 'wallet-hist-icon')}<span class="wallet-hist-app-text"><b>${esc(sm.name)}</b><span class="wallet-hist-country">${esc(cm.flag)} ${esc(cm.name)}</span></span></span>
<span class="wallet-hist-amt spend">Rs ${Number(o.price).toFixed(2)}</span>
</div>
<div class="wallet-hist-sub"><span>Order #${o.id}</span><span>${esc(num)}</span><span>${esc(shortDate(createdMs(o)))}</span><span class="order-badge st-${esc(o.status)}">${esc(st)}</span>${o.refunded ? '<span class="wallet-refund">Money returned</span>' : ''}</div>
</article>`;
  }).join('') + '</div>' : '<p class="muted">No orders yet.</p>';
  const depHtml = deposits.length ? '<div class="wallet-hist-list">' + deposits.map(d => {
    const undoForm = d.status === 'approved'
      ? `<form method="post" action="${ADMIN}/deposit/${d.id}" class="deposit-actions adjust-form" onsubmit="return confirm('Reverse this deposit approval and take Rs ${Number(d.amount).toFixed(2)} back from this wallet?')"><input type="hidden" name="back" value="/admin/customers/${u.id}"><button class="btn btn-danger btn-sm" name="do" value="undo">Reverse approval</button></form>`
      : '';
    return walletDepositRow(d, undoneIds) + undoForm;
  }).join('') + '</div>' : '<p class="muted">No deposits yet.</p>';
  const adjHtml = adjustments.length ? '<div class="wallet-hist-list">' + adjustments.map(a => adminAdjCard({ ...a, email: u.email })).join('') + '</div>' : '<p class="muted">No wallet adjustments yet.</p>';
  res.send(page(req, 'SastaNumber Admin - ' + u.name, `<section class="card admin-summary">
<div class="admin-head"><h2>${esc(u.name)} <span class="cust-badge ${online ? 'online' : 'offline'}">${online ? 'Online' : 'Offline'}</span></h2><span class="admin-count">Customer #${u.id}</span></div>
<p class="admin-note"><b>Email:</b> <span data-em="${emHex(u.email)}"></span> · <b>Joined:</b> ${esc(depositDate(u.created_at))} · <b>Last seen:</b> ${esc(seenDate(u.last_seen))}</p>
</section>

<section class="admin-stats">
<div class="admin-stat"><span class="admin-stat-num">Rs ${Number(u.balance).toFixed(2)}</span><span class="admin-stat-label">Wallet balance</span></div>
<div class="admin-stat"><span class="admin-stat-num">${orders.length}</span><span class="admin-stat-label">Numbers bought</span></div>
<div class="admin-stat"><span class="admin-stat-num">${doneCount}</span><span class="admin-stat-label">OTP received</span></div>
<div class="admin-stat"><span class="admin-stat-num">Rs ${totalSpent.toFixed(2)}</span><span class="admin-stat-label">Total spent</span></div>
<div class="admin-stat"><span class="admin-stat-num">${deposits.length}</span><span class="admin-stat-label">Deposits</span></div>
</section>

<section class="card admin-summary" id="wallet-correction">
<div class="admin-head"><h2>Correct wallet</h2><span class="admin-count">Add or deduct</span></div>
<p class="admin-note">Use a minus sign to deduct, for example -35. Use a positive number to add, for example 50. The wallet can go below zero when you take back an accidental credit. Every change is saved in wallet history.</p>
<form method="post" action="${ADMIN}/user/${u.id}/adjust" class="deposit-actions adjust-form">
<input type="hidden" name="back" value="/admin/customers/${u.id}">
<input class="input" name="amount" type="number" step="0.01" placeholder="e.g. -35 or 50" required>
<input class="input" name="reason" placeholder="Reason" required>
<button class="btn btn-primary">Apply</button>
</form>
</section>

<section class="card">
<div class="section-head"><h2>Orders</h2><span class="muted">${orders.length ? orders.length + (orders.length === 1 ? ' order' : ' orders') : ''}</span></div>
${ordersHtml}
</section>

<section class="card">
<div class="section-head"><h2>Deposit history</h2><span class="muted">${deposits.length ? deposits.length + (deposits.length === 1 ? ' deposit' : ' deposits') : ''}</span></div>
${depHtml}
</section>

<section class="card">
<div class="section-head"><h2>Wallet adjustments</h2><span class="muted">${adjustments.length ? adjustments.length + (adjustments.length === 1 ? ' entry' : ' entries') : ''}</span></div>
${adjHtml}
</section>
<a class="btn btn-outline btn-block admin-shop-link" href="/admin/customers">← Back to customers</a>`, { admin: true, adminActive: 'customers' }));
});

// Every 15 seconds finish waiting orders past 20 minutes, even if the user
// closed the page. The refund happens once inside the database transaction.
let sweeping = false;
async function sweepOrders() {
  if (sweeping) return;
  sweeping = true;
  try {
    const rows = db.prepare("SELECT * FROM orders WHERE status='waiting' AND created_at <= ?").all(Date.now() - LIFE_MS + 1000);
    for (const o of rows) {
      try { await syncOrder(o); } catch (e) { /* try again on the next sweep */ }
    }
  } finally { sweeping = false; }
}
setInterval(sweepOrders, 15 * 1000);

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const server = app.listen(PORT, HOST, () => {
  console.log(`Site is running on http://${HOST}:${PORT}`);
  // Gmail IMAP poller runs inside this same process (background, never blocks requests).
  // On Render, use the Starter plan or higher (always on) so polling runs 24x7.
  gateway.startExpiryJob();
  gateway.startEmailPoller();
});
server.on('error', err => {
  console.error('[startup] Server could not start on ' + HOST + ':' + PORT + ': ' + err.message);
  process.exit(1);
});

