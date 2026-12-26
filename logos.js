// App logo map for SastaNumber services.
// Every brand has a real domain. Logos are saved locally in public/logos/<key>.png
// from the official site icon, so the list loads fast and never shows a broken image.
// A brand that is not in this list gets a clean coloured letter badge.
const fs = require('fs');
const path = require('path');

const LOGO_DIR = path.join(__dirname, 'public', 'logos');
let LOGO_FILES = new Set();
try { LOGO_FILES = new Set(fs.readdirSync(LOGO_DIR).filter(f => /\.(png|svg|jpg|webp|ico)$/i.test(f))); } catch (e) {}

// [key, domain, regex on service name/code]
const BRANDS = [
  ['whatsapp', 'whatsapp.com', /whats\s*app/i],
  ['telegram', 'telegram.org', /telegram/i],
  ['google', 'google.com', /\bgoogle\b/i],
  ['gmail', 'mail.google.com', /gmail/i],
  ['youtube', 'youtube.com', /youtube/i],
  ['facebook', 'facebook.com', /facebook/i],
  ['instagram', 'instagram.com', /instagram|threads/i],
  ['x', 'x.com', /twitter|\bx\.com\b/i],
  ['tiktok', 'tiktok.com', /tiktok/i],
  ['snapchat', 'snapchat.com', /snapchat/i],
  ['amazon', 'amazon.com', /amazon|prime\s*video|kindle/i],
  ['microsoft', 'microsoft.com', /microsoft|outlook|hotmail|live\.com|xbox/i],
  ['apple', 'apple.com', /\bapple\b|icloud/i],
  ['netflix', 'netflix.com', /netflix/i],
  ['discord', 'discord.com', /discord/i],
  ['uber', 'uber.com', /uber/i],
  ['paypal', 'paypal.com', /paypal/i],
  ['binance', 'binance.com', /binance/i],
  ['bybit', 'bybit.com', /bybit/i],
  ['wechat', 'weixin.qq.com', /wechat|weixin/i],
  ['line', 'line.me', /^line\b/i],
  ['vk', 'vk.com', /vkontakte|\bvk\b/i],
  ['steam', 'steampowered.com', /steam/i],
  ['twitch', 'twitch.tv', /twitch/i],
  ['reddit', 'reddit.com', /reddit/i],
  ['spotify', 'spotify.com', /spotify/i],
  ['linkedin', 'linkedin.com', /linkedin/i],
  ['tinder', 'tinder.com', /tinder/i],
  ['bumble', 'bumble.com', /bumble/i],
  ['shopee', 'shopee.com', /shopee/i],
  ['grab', 'grab.com', /^grab\b/i],
  ['paytm', 'paytm.com', /paytm/i],
  ['phonepe', 'phonepe.com', /phone\s*pe/i],
  ['zomato', 'zomato.com', /zomato/i],
  ['swiggy', 'swiggy.com', /swiggy/i],
  ['flipkart', 'flipkart.com', /flipkart/i],
  ['meesho', 'meesho.com', /meesho/i],
  ['ola', 'olacabs.com', /\bola\b/i],
  ['alipay', 'alipay.com', /alipay/i],
  ['chatgpt', 'openai.com', /chat\s*gpt|openai/i],
  ['claude', 'claude.ai', /claude|anthropic/i],
  ['gemini', 'gemini.google.com', /gemini/i],
  ['perplexity', 'perplexity.ai', /perplexity/i],
  ['deepseek', 'deepseek.com', /deepseek/i],
  ['copilot', 'copilot.microsoft.com', /copilot/i],
  ['grok', 'grok.com', /\bgrok\b/i],
  ['midjourney', 'midjourney.com', /midjourney/i],
  ['aws', 'aws.amazon.com', /\baws\b/i],
  ['coinbase', 'coinbase.com', /coinbase/i],
  ['okx', 'okx.com', /\bokx\b/i],
  ['pinterest', 'pinterest.com', /pinterest/i],
  ['yahoo', 'yahoo.com', /yahoo/i],
  ['aol', 'aol.com', /\baol\b/i],
  ['ebay', 'ebay.com', /ebay/i],
  ['ajio', 'ajio.com', /ajio/i],
  ['airtel', 'airtel.in', /airtel/i],
  ['jio', 'jio.com', /\bjio\b/i],
  ['vi', 'myvi.in', /\bvi\b|vodafone|idea/i],
  ['bsnl', 'bsnl.co.in', /bsnl/i],
  ['blinkit', 'blinkit.com', /blinkit/i],
  ['bigbasket', 'bigbasket.com', /big\s*basket/i],
  ['licious', 'licious.in', /licious/i],
  ['delhivery', 'delhivery.com', /delhivery/i],
  ['hotstar', 'hotstar.com', /hotstar|disney/i],
  ['sonyliv', 'sonyliv.com', /sony\s*liv/i],
  ['jiocinema', 'jiocinema.com', /jio\s*cinema/i],
  ['aha', 'aha.video', /\baha\b/i],
  ['coinswitch', 'coinswitch.co', /coinswitch/i],
  ['cultfit', 'cult.fit', /cult\s*fit/i],
  ['firstcry', 'firstcry.com', /first\s*cry/i],
  ['astrotalk', 'astrotalk.com', /astrotalk/i],
  ['citymall', 'citymall.in', /city\s*mall/i],
  ['blablacar', 'blablacar.com', /bla\s*bla/i],
  ['truecaller', 'truecaller.com', /truecaller/i],
  ['zoom', 'zoom.us', /\bzoom\b/i],
  ['dropbox', 'dropbox.com', /dropbox/i],
  ['github', 'github.com', /github/i],
  ['gitlab', 'gitlab.com', /gitlab/i],
  ['notion', 'notion.so', /notion/i],
  ['canva', 'canva.com', /canva/i],
  ['figma', 'figma.com', /figma/i],
  ['slack', 'slack.com', /slack/i],
  ['skype', 'skype.com', /skype/i],
  ['viber', 'viber.com', /viber/i],
  ['signal', 'signal.org', /signal/i],
  ['imo', 'imo.im', /\bimo\b/i],
  ['messenger', 'messenger.com', /messenger/i],
  ['quora', 'quora.com', /quora/i],
  ['tumblr', 'tumblr.com', /tumblr/i],
  ['flickr', 'flickr.com', /flickr/i],
  ['vimeo', 'vimeo.com', /vimeo/i],
  ['soundcloud', 'soundcloud.com', /soundcloud/i],
  ['deezer', 'deezer.com', /deezer/i],
  ['audible', 'audible.com', /audible/i],
  ['hulu', 'hulu.com', /hulu/i],
  ['crunchyroll', 'crunchyroll.com', /crunchyroll/i],
  ['walmart', 'walmart.com', /walmart/i],
  ['aliexpress', 'aliexpress.com', /aliexpress/i],
  ['alibaba', 'alibaba.com', /alibaba/i],
  ['shein', 'shein.com', /shein/i],
  ['temu', 'temu.com', /temu/i],
  ['target', 'target.com', /target/i],
  ['myntra', 'myntra.com', /myntra/i],
  ['nykaa', 'nykaa.com', /nykaa/i],
  ['tatacliq', 'tatacliq.com', /tata\s*cliq/i],
  ['snapdeal', 'snapdeal.com', /snapdeal/i],
  ['olx', 'olx.in', /\bolx\b/i],
  ['indiamart', 'indiamart.com', /india\s*mart/i],
  ['irctc', 'irctc.co.in', /irctc/i],
  ['redbus', 'redbus.in', /red\s*bus/i],
  ['makemytrip', 'makemytrip.com', /make\s*my\s*trip/i],
  ['goibibo', 'goibibo.com', /goibibo/i],
  ['ixigo', 'ixigo.com', /ixigo/i],
  ['yatra', 'yatra.com', /yatra/i],
  ['oyo', 'oyorooms.com', /\boyo\b/i],
  ['airbnb', 'airbnb.com', /airbnb/i],
  ['booking', 'booking.com', /booking\.com|\bbooking\b/i],
  ['agoda', 'agoda.com', /agoda/i],
  ['trivago', 'trivago.com', /trivago/i],
  ['practo', 'practo.com', /practo/i],
  ['1mg', '1mg.com', /1\s*mg/i],
  ['netmeds', 'netmeds.com', /netmeds/i],
  ['pharmeasy', 'pharmeasy.in', /pharm\s*easy/i],
  ['cred', 'cred.club', /\bcred\b/i],
  ['groww', 'groww.in', /groww/i],
  ['zerodha', 'zerodha.com', /zerodha/i],
  ['upstox', 'upstox.com', /upstox/i],
  ['angelone', 'angelone.in', /angel\s*one/i],
  ['mobikwik', 'mobikwik.com', /mobi\s*kwik/i],
  ['freecharge', 'freecharge.in', /free\s*charge/i],
  ['bharatpe', 'bharatpe.com', /bharat\s*pe/i],
  ['indeed', 'indeed.com', /indeed/i],
  ['naukri', 'naukri.com', /naukri/i],
  ['coursera', 'coursera.org', /coursera/i],
  ['udemy', 'udemy.com', /udemy/i],
  ['byjus', 'byjus.com', /byju/i],
  ['unacademy', 'unacademy.com', /unacademy/i],
  ['vedantu', 'vedantu.com', /vedantu/i],
  ['duolingo', 'duolingo.com', /duolingo/i],
  ['proton', 'proton.me', /proton/i],
  ['zoho', 'zoho.com', /zoho/i],
  ['adobe', 'adobe.com', /adobe/i],
  ['oracle', 'oracle.com', /oracle/i],
  ['ibm', 'ibm.com', /\bibm\b/i],
  ['intel', 'intel.com', /intel/i],
  ['nvidia', 'nvidia.com', /nvidia/i],
  ['amd', 'amd.com', /\bamd\b/i],
  ['dell', 'dell.com', /dell/i],
  ['hp', 'hp.com', /\bhp\b/i],
  ['lenovo', 'lenovo.com', /lenovo/i],
  ['samsung', 'samsung.com', /samsung/i],
  ['xiaomi', 'mi.com', /xiaomi|redmi|\bmi\b/i],
  ['realme', 'realme.com', /realme/i],
  ['oneplus', 'oneplus.com', /one\s*plus/i],
  ['oppo', 'oppo.com', /oppo/i],
  ['vivo', 'vivo.com', /vivo/i],
  ['motorola', 'motorola.com', /motorola|moto/i],
  ['nokia', 'nokia.com', /nokia/i],
  ['sony', 'sony.com', /sony/i],
  ['lg', 'lg.com', /\blg\b/i],
  ['dominos', 'dominos.com', /domino/i],
  ['pizzahut', 'pizzahut.com', /pizza\s*hut/i],
  ['kfc', 'kfc.com', /\bkfc\b/i],
  ['mcdonalds', 'mcdonalds.com', /mcdonald/i],
  ['burgerking', 'bk.com', /burger\s*king/i],
  ['starbucks', 'starbucks.com', /starbucks/i],
  ['dunkin', 'dunkindonuts.com', /dunkin/i],
  ['subway', 'subway.com', /subway/i],
  ['rapido', 'rapido.bike', /rapido/i],
  ['indrive', 'indrive.com', /in\s*drive/i],
  ['porter', 'porter.in', /porter/i],
  ['dunzo', 'dunzo.com', /dunzo/i],
  ['urbancompany', 'urbancompany.com', /urban\s*company/i],
  ['epicgames', 'epicgames.com', /epic\s*games/i],
  ['riotgames', 'riotgames.com', /riot\s*games/i],
  ['ea', 'ea.com', /\bea\b/i],
  ['ubisoft', 'ubisoft.com', /ubisoft/i],
  ['playstation', 'playstation.com', /play\s*station/i],
  ['nintendo', 'nintendo.com', /nintendo/i],
  ['rockstargames', 'rockstargames.com', /rockstar/i],
  ['garena', 'garena.com', /garena|free\s*fire/i],
  ['pubg', 'pubg.com', /pubg|bgmi/i],
  ['nordvpn', 'nordvpn.com', /nord\s*vpn/i],
  ['expressvpn', 'expressvpn.com', /express\s*vpn/i],
  ['surfshark', 'surfshark.com', /surfshark/i],
  ['bereal', 'bereal.com', /be\s*real/i],
  ['clubhouse', 'clubhouse.com', /clubhouse/i],
  ['etsy', 'etsy.com', /etsy/i],
  ['ikea', 'ikea.com', /ikea/i],
  ['doordash', 'doordash.com', /door\s*dash/i],
  ['grubhub', 'grubhub.com', /grubhub/i],
  ['revolut', 'revolut.com', /revolut/i],
  ['wise', 'wise.com', /\bwise\b/i],
  ['stripe', 'stripe.com', /stripe/i],
  ['razorpay', 'razorpay.com', /razorpay/i],
  ['payoneer', 'payoneer.com', /payoneer/i],
  ['metamask', 'metamask.io', /meta\s*mask/i],
  ['trustwallet', 'trustwallet.com', /trust\s*wallet/i],
  ['phantom', 'phantom.app', /phantom/i],
  ['ledger', 'ledger.com', /ledger/i],
  ['kraken', 'kraken.com', /kraken/i],
  ['kucoin', 'kucoin.com', /kucoin/i],
  ['bitget', 'bitget.com', /bitget/i],
  ['gateio', 'gate.io', /gate\.io|gate\s*io/i],
  ['coinmarketcap', 'coinmarketcap.com', /coin\s*market\s*cap/i],
  ['coingecko', 'coingecko.com', /coin\s*gecko/i],
  ['hinge', 'hinge.co', /hinge/i],
  ['match', 'match.com', /match\.com/i],
  ['indigo', 'goindigo.in', /indigo/i],
  ['airindia', 'airindia.com', /air\s*india/i],
  ['spicejet', 'spicejet.com', /spice\s*jet/i],
  ['emirates', 'emirates.com', /emirates/i],
  ['upwork', 'upwork.com', /upwork/i],
  ['fiverr', 'fiverr.com', /fiverr/i],
  ['freelancer', 'freelancer.com', /freelancer/i],
  ['tata', 'tata.com', /\btata\b/i],
  ['11xgame', '', /11x\s*game/i],
  ['ziglu', '', /ziglu/i]
];

// SastaSMS service codes used by the popular list and order cards.
const CODE_KEYS = {
  wa: 'whatsapp', bye: 'whatsapp', tg: 'telegram', go: 'google', google_multi: 'gmail',
  fb: 'facebook', facebook_multi: 'facebook', ig: 'instagram', instagram_multi: 'instagram',
  tw: 'x', lf: 'tiktok', fu: 'snapchat', am: 'amazon', mm: 'microsoft', pffg: 'apple', nf: 'netflix',
  ds: 'discord', discord_1_multi: 'discord', ub: 'uber', ts: 'paypal', aon: 'binance', abn: 'bybit',
  wb: 'wechat', me: 'line', vk: 'vk', mt: 'steam', hb: 'twitch', bnl: 'reddit', sf: 'spotify',
  tn: 'linkedin', tb: 'tinder', mo: 'bumble', ka: 'shopee', jg: 'grab', ge: 'paytm', noh: 'phonepe',
  dy: 'zomato', jx: 'swiggy', xt: 'flipkart', hp: 'meesho', ly: 'ola', hw: 'alipay',
  chatgpt_1_multi: 'chatgpt', gr_aw: 'aws', re: 'coinbase', aor: 'okx', pnts: 'pinterest', mb: 'yahoo'
};
const KEY_DOMAIN = {};
for (const [k, d] of BRANDS) if (d) KEY_DOMAIN[k] = d;

// Find the logo key for a service code/service name.
function logoKey(code, name) {
  const c = String(code || '');
  if (CODE_KEYS[c]) return CODE_KEYS[c];
  const nm = String(name || '');
  if (nm) for (const [k, , re] of BRANDS) if (re.test(nm)) return k;
  if (c) for (const [k, , re] of BRANDS) if (re.test(c)) return k;
  return '';
}

// Local logo URL (saved file) for a service, or null when no safe logo is known.
function logoFor(code, name, iconUrl) {
  const u = String(iconUrl || '');
  if (/^https:\/\//i.test(u)) return u; // icon URL from SastaSMS service data
  const key = logoKey(code, name);
  if (key) {
    for (const ext of ['.svg', '.png', '.jpg']) if (LOGO_FILES.has(key + ext)) return '/logos/' + key + ext;
  }
  return null;
}

// Stable colour and 1-2 letter badge for services without a logo.
const BADGE_COLORS = ['#6366f1', '#0ea5e9', '#f97316', '#10b981', '#e11d48', '#8b5cf6', '#f59e0b', '#2563eb', '#db2777', '#0891b2', '#65a30d', '#9333ea'];
function badgeFor(code, name) {
  const nm = String(name || code || '?').trim();
  const s = nm || '?';
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  const words = s.split(/[^A-Za-z0-9]+/).filter(Boolean);
  let letters;
  if (words.length >= 2) letters = (words[0][0] + words[1][0]).toUpperCase();
  else {
    const caps = s.replace(/[^A-Z0-9]/g, '');
    letters = (caps.slice(0, 2) || s.charAt(0)).toUpperCase();
  }
  return { icon: letters, color: BADGE_COLORS[h % BADGE_COLORS.length] };
}

module.exports = { BRANDS, KEY_DOMAIN, CODE_KEYS, logoKey, logoFor, badgeFor };
