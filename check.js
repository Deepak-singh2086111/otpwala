require('dotenv').config();
const s = require('./sasta');

(async () => {
  console.log('balance', await s.getBalance());
  console.log('services', JSON.stringify(await s.getServices()).slice(0, 600));
  console.log('countries', JSON.stringify(await s.getCountries()).slice(0, 600));
})();
