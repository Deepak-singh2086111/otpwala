// seed-prices.js
// Fills the country_prices table with selling prices in Rs for the popular
// services. Each price is the public SastaSMS cost plus the default commission
// from settings.default_commission_percent (150% = 2.5x cost), so a seeded row
// is never equal to the supplier cost. The no-API-key page and fixed own prices both
// use these rows; with a live API key, sellPrice uses them only when they are
// above the live supplier cost, else it applies the commission itself.
//
// The prices are read from SastaSMS Pro's public pages (no login, no API key):
//   https://sastasms.pro/api/get-services.php
//   https://sastasms.pro/api/get-countries.php?service=<code>
// Each row is: country (SastaSMS country code), service (service code), price (Rs).
//
// Deepak's own fixed prices for WhatsApp live in the same country_prices table
// as rows with service = 'wa'. Examples in the live DB: country 6 (Indonesia)
// Rs 35, 12 (USA (2)) Rs 150, 187 (USA) Rs 150, 22 (India) Rs 200,
// 16 (United Kingdom) Rs 300, 66 (Pakistan) Rs 179.
// This script never deletes those fixed rows, and while seeding WhatsApp it
// skips any country that has a fixed 'wa' row so a re-seed cannot replace them.
// Every other service and country gets supplier price + default commission
// (150% = 2.5x cost). If the public list cannot be read, nothing is changed.
require('dotenv').config();
const fetch = require('node-fetch');
const db = require('./db');
const { SERVICES } = require('./services');

const BASE = 'https://sastasms.pro/api';
const HEADERS = { 'User-Agent': 'Mozilla/5.0 (SastaNumber price seed)' };

async function getJson(url) {
  const r = await fetch(url, { headers: HEADERS, timeout: 60000 });
  if (!r.ok) throw new Error('HTTP ' + r.status + ' for ' + url);
  const data = await r.json();
  if (!data || data.success === false) throw new Error('Bad reply from ' + url);
  return data;
}

// Run async fn for every item, at most `limit` at the same time
async function pool(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

async function main() {
  // Service codes to seed. By default the 12 popular services are seeded.
  // Pass codes to seed only those (e.g. node seed-prices.js wa tg),
  // or --all to seed every service in the built-in list.
  const args = process.argv.slice(2);
  let wanted;
  if (args.includes('--all')) wanted = SERVICES.map(s => s.code);
  else if (args.length) wanted = args;
  else wanted = SERVICES.filter(s => s.popular).map(s => s.code);

  let live = null;
  try {
    live = await getJson(BASE + '/get-services.php');
  } catch (e) {
    console.error('Could not read the public SastaSMS price list:', e.message);
    console.error('country_prices was not changed. The site will use supplier price + default commission.');
    process.exit(1);
  }
  const liveCodes = new Set((live.data || []).map(s => String(s.code)));
  const codes = wanted.filter(c => liveCodes.size === 0 || liveCodes.has(c));

  // Selling price = supplier cost + default commission (never below cost + 0.01)
  const setRow = db.prepare("SELECT value FROM settings WHERE key='default_commission_percent'").get();
  const pct = Number(setRow ? setRow.value : 150);
  const sellPrice = cost => {
    let p = Math.round(cost * (1 + pct / 100) * 100) / 100;
    if (!(p > cost)) p = Math.round((cost + 0.01) * 100) / 100;
    return p;
  };

  // Countries with a fixed WhatsApp price (service = 'wa') are left alone on re-seed
  const fixedCountries = new Set(db.prepare("SELECT country FROM country_prices WHERE service = 'wa'").all().map(r => String(r.country)));

  const upsert = db.prepare(`INSERT INTO country_prices (country, service, price) VALUES (?, ?, ?)
    ON CONFLICT(country, service) DO UPDATE SET price = excluded.price`);
  const saveAll = db.transaction(rows => {
    for (const r of rows) upsert.run(r.country, r.service, r.price);
  });

  let totalRows = 0, totalServices = 0;
  await pool(codes, 6, async code => {
    try {
      const res = await getJson(BASE + '/get-countries.php?service=' + encodeURIComponent(code));
      const rows = [];
      for (const c of (res.data || [])) {
        const cost = Number(c.price);
        if (c.code == null || !Number.isFinite(cost) || cost <= 0) continue;
        if (String(code) === 'wa' && fixedCountries.has(String(c.code))) continue; // keep Deepak's fixed WhatsApp price
        rows.push({ country: String(c.code), service: String(code), price: sellPrice(cost) });
      }
      if (!rows.length) return;
      saveAll(rows);
      totalRows += rows.length;
      totalServices++;
      console.log(code + ': ' + rows.length + ' countries');
    } catch (e) {
      console.error(code + ': skipped (' + e.message + ')');
    }
  });

  if (!totalServices) {
    console.error('No prices were saved. country_prices was not changed.');
    process.exit(1);
  }
  console.log('Saved ' + totalRows + ' prices for ' + totalServices + ' services into country_prices (cost + ' + pct + '%).');
}

main().catch(e => { console.error('Price seed failed:', e.message); process.exit(1); });
