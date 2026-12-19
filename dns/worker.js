// PerisaiKids Smart DNS (Cloudflare Worker).
// iPhone/iPad profiles point at  https://<host>/q/<token>  (DNS over HTTPS).
// Each token is one iPhone; its rules live in Firestore idns/<token>, set from the parent dashboard.
//   GET /p/<token>   → the iPhone profile (.mobileconfig) for that token
//   GET|POST /q/<token> → DNS over HTTPS (RFC 8484)
const PROJECT = 'perisaikids';
const API_KEY = 'AIzaSyCXjxI5ggY9YLukZh_qon1AHzCCjKwCrX0';
const FILTER = 'https://doh.cleanbrowsing.org/doh/adult-filter/'; // sites unsuitable for children
const OPEN = 'https://cloudflare-dns.com/dns-query';                // parent-allowed sites
const POLICY_TTL = 90;   // seconds a policy is cached at the edge
const ANSWER_TTL = 60;   // cap on DNS answer TTLs, so dashboard changes reach the iPhone fast

// App → domains. Blocking an app blocks all of these and their subdomains.
const APPS = {
  tiktok: ['tiktok.com', 'tiktokv.com', 'tiktokcdn.com', 'tiktokcdn-us.com', 'tiktokv.us', 'tiktokw.us', 'byteoversea.com', 'ibytedtos.com', 'ibyteimg.com', 'musical.ly', 'tik-tokapi.com', 'bytedapm.com', 'byteintlapi.com',
    'tiktokv.eu', 'tiktokcdn-eu.com', 'tiktok.org', 'ttwstatic.com', 'isnssdk.com', 'sgsnssdk.com', 'snssdk.com', 'byteimg.com', 'muscdn.com',
    'ttlivecdn.com', 'tiktokrow-cdn.com', 'bdurl.net', 'pstatp.com', 'bytecdn.cn', 'byted.org', 'tiktokd.org', 'tiktokd.net', 'tiktokv.com.edgesuite.net',
    'tiktokcdn-in.com', 'tiktok-cdn.com', 'tiktokcdn.net', 'bytefcdn-oversea.com', 'bytefcdn-ttpeu.com', 'bytegecko.com', 'bytednsdoc.com',
    'byteoversea.net', 'ttdns2.com', 'tiktokglobalshop.com', 'tiktokshop.com', 'zijieapi.com', 'bytedance.com', 'tiktokvbak.com', 'capcut.com'],
  youtube: ['youtube.com', 'youtu.be', 'googlevideo.com', 'ytimg.com', 'youtube-nocookie.com', 'youtubei.googleapis.com', 'youtube.googleapis.com', 'youtubekids.com', 'yt.be',
    'yt3.ggpht.com', 'yt4.ggpht.com', 'youtube-ui.l.google.com', 'wide-youtube.l.google.com', 'youtube.l.google.com'],
  instagram: ['instagram.com', 'cdninstagram.com', 'ig.me', 'instagr.am'],
  facebook: ['facebook.com', 'fbcdn.net', 'facebook.net', 'fb.com', 'fb.me', 'fbsbx.com', 'messenger.com', 'm.me'],
  snapchat: ['snapchat.com', 'snap.com', 'sc-cdn.net', 'snapkit.co', 'sc-static.net', 'snap-dev.net', 'feelinsonice-hrd.appspot.com'],
  x: ['twitter.com', 'x.com', 'twimg.com', 't.co'],
  roblox: ['roblox.com', 'rbxcdn.com', 'rbx.com', 'roblox.cn', 'robloxlabs.com', 'roblox.qq.com'],
  mlbb: ['mobilelegends.com', 'moonton.com', 'mlbb.com', 'youngjoygame.com', 'mobilelegends.net'],
  freefire: ['freefiremobile.com', 'ff.garena.com', 'garena.com', 'garenanow.com', 'freefire.garena.com'],
  pubg: ['pubgmobile.com', 'pubg.com', 'igamecj.com', 'gpubgm.com', 'proximabeta.com', 'tencentgames.com'],
  minecraft: ['minecraft.net', 'minecraftservices.com', 'mojang.com', 'playfabapi.com'],
  netflix: ['netflix.com', 'nflxvideo.net', 'nflximg.net', 'nflxext.com', 'nflxso.net'],
  discord: ['discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net', 'discord.media'],
  telegram: ['telegram.org', 't.me', 'telegram.me', 'telesco.pe', 'tdesktop.com'],
  twitch: ['twitch.tv', 'ttvnw.net', 'jtvnw.net', 'twitchcdn.net'],
  threads: ['threads.net', 'threads.com'],
};
// Kept working when the parent turns the internet off: Apple services (push, iCloud, App Store sign-in), WhatsApp calls home.
const ALWAYS = ['apple.com', 'icloud.com', 'icloud-content.com', 'mzstatic.com', 'apple-dns.net', 'cdn-apple.com', 'aaplimg.com', 'apple.news',
  'whatsapp.com', 'whatsapp.net', 'wa.me', 'workers.dev', 'ktlabs.my', 'firebaseio.com', 'googleapis.com'];

const under = (host, list) => list.some((d) => host === d || host.endsWith('.' + d));

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const [, kind, raw] = url.pathname.split('/');
    const token = (raw || '').replace(/\.mobileconfig$/, '');
    if (kind === 'p' && /^[a-z0-9]{8,40}$/.test(token)) return profile(token, url.host, ctx);
    if (kind === 'q' && /^[a-z0-9]{8,40}$/.test(token)) { markSeen(token, env, ctx); return doh(req, url, token, ctx); }
    if (url.pathname === '/s') return seen(url, env);
    if (url.pathname === '/') return new Response('PerisaiKids DNS', { headers: { 'content-type': 'text/plain' } });
    return new Response('Not found', { status: 404 });
  },
};

// ---------- last seen ----------
// When a device's DNS last reached us, for the dashboard's "profil tidak aktif" warning.
// Saved in KV (binding SEEN) at most once every 20 minutes per device, to stay inside the free write limit.
const SEEN_EVERY = 20 * 60000, SEEN_MEM = new Map();
function markSeen(token, env, ctx) {
  if (!env.SEEN) return;
  const now = Date.now();
  if (now - (SEEN_MEM.get(token) || 0) < SEEN_EVERY) return;
  SEEN_MEM.set(token, now);
  if (SEEN_MEM.size > 5000) SEEN_MEM.clear();
  ctx.waitUntil((async () => {
    const k = new Request('https://seen.local/' + token);
    if (await caches.default.match(k)) return; // another copy of the worker here saved it lately
    await caches.default.put(k, new Response('1', { headers: { 'cache-control': 'max-age=1200' } }));
    await env.SEEN.put(token, String(now), { expirationTtl: 60 * 86400 });
  })().catch(() => {}));
}
// GET /s?t=token1,token2 → {"token1": last seen in ms, or 0 if never}
async function seen(url, env) {
  const ts = (url.searchParams.get('t') || '').split(',').filter((t) => /^[a-z0-9]{8,40}$/.test(t)).slice(0, 20);
  const out = {};
  if (env.SEEN) await Promise.all(ts.map(async (t) => { const v = await env.SEEN.get(t); out[t] = v ? +v : 0; }));
  return new Response(JSON.stringify(out), {
    headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*', 'cache-control': 'no-store' },
  });
}

// ---------- policy ----------
const MEM = new Map();
async function policy(token, ctx) {
  const m = MEM.get(token);
  if (m && m.until > Date.now()) return m.p;
  const p = await policyFetch(token, ctx);
  MEM.set(token, { p, until: Date.now() + (p.fail ? 15 : POLICY_TTL) * 1000 });
  if (MEM.size > 5000) MEM.clear();
  return p;
}
async function policyFetch(token, ctx) {
  const cache = caches.default, key = new Request('https://policy.local/' + token);
  const hit = await cache.match(key);
  if (hit) return hit.json();
  let p = null;
  try {
    const r = await fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/idns/${token}?key=${API_KEY}`);
    if (r.ok) p = fromFs((await r.json()).fields || {});
    else if (r.status === 404) p = { gone: true };
  } catch (e) { /* network trouble: fall through to the basic filter */ }
  p = p || { fail: true };
  ctx.waitUntil(cache.put(key, new Response(JSON.stringify(p), { headers: { 'cache-control': `max-age=${p.fail ? 15 : POLICY_TTL}` } })));
  return p;
}
function fromFs(f) {
  const v = (x) => x == null ? undefined : 'stringValue' in x ? x.stringValue : 'booleanValue' in x ? x.booleanValue
    : 'integerValue' in x ? +x.integerValue : 'doubleValue' in x ? x.doubleValue
    : 'arrayValue' in x ? (x.arrayValue.values || []).map(v) : 'mapValue' in x ? fromFs(x.mapValue.fields || {}) : undefined;
  const o = {}; for (const k in f) o[k] = v(f[k]); return o;
}

// ---------- DNS over HTTPS ----------
async function doh(req, url, token, ctx) {
  let q;
  if (req.method === 'POST') q = new Uint8Array(await req.arrayBuffer());
  else if (url.searchParams.get('dns')) q = b64u(url.searchParams.get('dns'));
  else return new Response('PerisaiKids DNS: ' + token, { headers: { 'content-type': 'text/plain' } });
  const qi = parseQ(q);
  if (!qi) return new Response('bad query', { status: 400 });
  const host = qi.name.toLowerCase().replace(/\.$/, '');
  const p = await policy(token, ctx);
  console.log('Q ' + host);
  const now = Date.now();
  const allow = Array.isArray(p.allow) ? p.allow : [];
  const off = p.off && (!p.offUntil || p.offUntil > now);
  // Bonus from the dashboard: apps the parent blocked open until then (sites unsuitable for children stay filtered).
  const bonus = p.bonusUntil > now;
  if (!p.gone && !bonus && !under(host, allow)) {
    for (const a of (Array.isArray(p.apps) ? p.apps : [])) if (APPS[a] && under(host, APPS[a])) return answer(blocked(q, qi));
    for (const d of (Array.isArray(p.sites) ? p.sites : [])) if (under(host, [d])) return answer(blocked(q, qi));
    if (off && !under(host, ALWAYS)) return answer(blocked(q, qi));
  }
  // SafeSearch always on: Google and Bing searches go to their safe-search addresses.
  if (!p.gone && SAFE[host]) return answer(fixedA(q, qi, SAFE[host]));
  // YouTube Restricted Mode from the dashboard (1 moderate, 2 strict): YouTube's own enforcement addresses.
  if (!p.gone && p.ytr > 0 && YT_HOSTS.includes(host)) return answer(fixedA(q, qi, p.ytr >= 2 ? [216, 239, 38, 120] : [216, 239, 38, 119]));
  const up = under(host, allow) || under(host, ALWAYS) ? OPEN : FILTER;
  try {
    const r = await fetch(up, { method: 'POST', headers: { 'content-type': 'application/dns-message', accept: 'application/dns-message' }, body: q });
    if (!r.ok) throw new Error('upstream ' + r.status);
    return answer(capTtl(new Uint8Array(await r.arrayBuffer())));
  } catch (e) {
    return answer(servfail(q, qi));
  }
}
const answer = (b) => new Response(b, { headers: { 'content-type': 'application/dns-message', 'cache-control': 'no-store' } });
function b64u(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); }

// Question: name, type, and where the question section ends.
function parseQ(b) {
  if (b.length < 17 || ((b[4] << 8) | b[5]) < 1) return null;
  let i = 12; const parts = [];
  while (i < b.length && b[i]) { const n = b[i]; if (n > 63) return null; parts.push(String.fromCharCode(...b.slice(i + 1, i + 1 + n))); i += n + 1; }
  if (i + 5 > b.length) return null;
  return { name: parts.join('.'), type: (b[i + 1] << 8) | b[i + 2], end: i + 5 };
}
// Blocked: A → 0.0.0.0, AAAA → ::, anything else → no records.
function blocked(q, qi) {
  const rd = qi.type === 1 ? 4 : qi.type === 28 ? 16 : 0;
  const out = new Uint8Array(qi.end + (rd ? 12 + rd : 0));
  out.set(q.slice(0, qi.end));
  out[2] = 0x81 | (q[2] & 0x01); out[3] = 0x80; // response, RD copied, RA, NOERROR
  out[6] = 0; out[7] = rd ? 1 : 0; out.fill(0, 8, 12);
  if (rd) { const a = qi.end; out.set([0xc0, 0x0c, 0, qi.type, 0, 1, 0, 0, 0, ANSWER_TTL, 0, rd], a); }
  return out;
}
const SAFE = {};
for (const t of ['com', 'com.my', 'com.sg', 'co.id', 'com.bn', 'co.uk', 'co.in', 'com.au', 'co.th', 'com.ph', 'com.vn', 'co.jp', 'com.sa', 'ae', 'com.eg', 'com.pk', 'com.bd'])
  for (const h of ['google.' + t, 'www.google.' + t]) SAFE[h] = [216, 239, 38, 120]; // forcesafesearch.google.com
for (const h of ['bing.com', 'www.bing.com']) SAFE[h] = [204, 79, 197, 220]; // strict.bing.com
const YT_HOSTS = ['www.youtube.com', 'm.youtube.com', 'youtubei.googleapis.com', 'youtube.googleapis.com', 'www.youtube-nocookie.com'];
// A → the given IPv4 address, anything else → no records (so the app connects over IPv4).
function fixedA(q, qi, ip) {
  const a = qi.type === 1, out = new Uint8Array(qi.end + (a ? 16 : 0));
  out.set(q.slice(0, qi.end));
  out[2] = 0x81 | (q[2] & 0x01); out[3] = 0x80;
  out[6] = 0; out[7] = a ? 1 : 0; out.fill(0, 8, 12);
  if (a) out.set([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, ...ip], qi.end);
  return out;
}
function servfail(q, qi) { const out = q.slice(0, qi.end); out[2] = 0x81 | (q[2] & 1); out[3] = 0x82; out.fill(0, 6, 12); return out; }
// Shorten answer TTLs so a change made on the dashboard takes effect within about a minute.
function capTtl(b) {
  try {
    const qd = (b[4] << 8) | b[5], rr = ((b[6] << 8) | b[7]) + ((b[8] << 8) | b[9]);
    let i = 12;
    const skip = () => { while (i < b.length) { const n = b[i]; if (n === 0) { i++; return; } if ((n & 0xc0) === 0xc0) { i += 2; return; } i += n + 1; } };
    for (let k = 0; k < qd; k++) { skip(); i += 4; }
    for (let k = 0; k < rr && i < b.length; k++) {
      skip(); const ttlAt = i + 4, len = (b[i + 8] << 8) | b[i + 9];
      const ttl = ((b[ttlAt] << 24) >>> 0) + (b[ttlAt + 1] << 16) + (b[ttlAt + 2] << 8) + b[ttlAt + 3];
      if (ttl > ANSWER_TTL) { b[ttlAt] = 0; b[ttlAt + 1] = 0; b[ttlAt + 2] = 0; b[ttlAt + 3] = ANSWER_TTL; }
      i += 10 + len;
    }
  } catch (e) {}
  return b;
}

// ---------- iPhone profile ----------
async function profile(token, host, ctx) {
  const p = await policy(token, ctx);
  if (p.gone) return new Response('Profil ini tidak wujud atau telah dibuang dari dashboard PerisaiKids.', { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8' } });
  const name = String(p.name || 'iPhone').replace(/[<>&]/g, '');
  const u1 = uuid(token + 'a'), u2 = uuid(token + 'b');
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>PayloadContent</key><array><dict>
<key>DNSSettings</key><dict><key>DNSProtocol</key><string>HTTPS</string><key>ServerURL</key><string>https://${host}/q/${token}</string></dict>
<key>PayloadDisplayName</key><string>PerisaiKids · ${name}</string>
<key>PayloadDescription</key><string>Kawalan PerisaiKids untuk ${name}: penapis web dan sekatan app dari dashboard ibu bapa.</string>
<key>PayloadIdentifier</key><string>my.ktlabs.perisaikids.smartdns.${token}.dns</string>
<key>PayloadType</key><string>com.apple.dnsSettings.managed</string>
<key>PayloadUUID</key><string>${u1}</string><key>PayloadVersion</key><integer>1</integer>
</dict></array>
<key>PayloadDisplayName</key><string>PerisaiKids · ${name}</string>
<key>PayloadDescription</key><string>Profil PerisaiKids untuk ${name}. Ibu bapa mengawal penapis web dan sekatan app dari dashboard PerisaiKids. Untuk membuang: Settings › General › VPN &amp; Device Management.</string>
<key>PayloadOrganization</key><string>KT Labs · PerisaiKids</string>
<key>PayloadIdentifier</key><string>my.ktlabs.perisaikids.smartdns.${token}</string>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadUUID</key><string>${u2}</string><key>PayloadVersion</key><integer>1</integer>
</dict></plist>`;
  return new Response(xml, { headers: {
    'content-type': 'application/x-apple-aspen-config',
    'content-disposition': `attachment; filename="PerisaiKids-${token.slice(0, 6)}.mobileconfig"`,
    'cache-control': 'no-store' } });
}
function uuid(s) { // stable UUID-shaped id from the token, so reinstalling replaces the same profile
  let h = [0x811c9dc5, 0x1000193, 0xdeadbeef, 0x12345678];
  for (let i = 0; i < s.length; i++) h = h.map((x, k) => Math.imul(x ^ s.charCodeAt(i), 16777619 + k * 2) >>> 0);
  const x = h.map((n) => n.toString(16).padStart(8, '0')).join('').toUpperCase();
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-4${x.slice(13, 16)}-8${x.slice(17, 20)}-${x.slice(20, 32)}`;
}
