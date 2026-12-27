const fetch = require('node-fetch');

const DEFAULT_BASE = 'https://sastasms.pro/stubs/handler_api.php';

async function call(params) {
  // SASTASMS_BASE is only for local tests with a mock supplier; live uses the default.
  const base = process.env.SASTASMS_BASE || DEFAULT_BASE;
  const q = new URLSearchParams({ api_key: process.env.SASTASMS_API_KEY, format: 'json', ...params });
  const r = await fetch(base + '?' + q.toString(), { timeout: 20000 });
  const text = await r.text();
  try {
    return JSON.parse(text);
  } catch {
    return { raw: text };
  }
}

module.exports = {
  getServices: () => call({ action: 'getServicesList' }),
  getCountries: () => call({ action: 'getCountries' }),
  getPrices: (service) => call({ action: 'getPrices', service }),
  getNumber: (service, country, maxPrice, operator) => call(operator ? { action: 'getNumber', service, country, maxPrice, operator } : { action: 'getNumber', service, country, maxPrice }),
  getProviders: (service, country) => call({ action: 'getProviders', service, country }),
  getStatus: (id) => call({ action: 'getStatus', id }),
  setStatus: (id, status) => call({ action: 'setStatus', id, status }),
  getBalance: () => call({ action: 'getBalance' })
};
