// Everyday Malaysian time, e.g. 9:56 malam (the ms-MY locale says PTG for every afternoon/evening hour).
function jam(ms) {
  const d = new Date(ms), h = d.getHours(), m = String(d.getMinutes()).padStart(2, '0');
  const w = h < 12 ? 'pagi' : h < 14 ? 'tengah hari' : h < 19 ? 'petang' : 'malam';
  return `${h % 12 || 12}:${m} ${w}`;
}
// PerisaiKids – parent dashboard (Firebase Auth + Firestore, no server of our own).
import { initializeApp } from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js';
import {
  getAuth, onAuthStateChanged, signInWithEmailAndPassword, createUserWithEmailAndPassword,
  sendPasswordResetEmail, signOut, updatePassword, reauthenticateWithCredential, EmailAuthProvider,
  verifyPasswordResetCode, confirmPasswordReset,
} from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js';
import {
  initializeFirestore, persistentLocalCache, persistentMultipleTabManager, memoryLocalCache, doc, getDoc, setDoc, updateDoc, deleteDoc, collection, onSnapshot, query, orderBy, limit, where,
  serverTimestamp, runTransaction, writeBatch,
} from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js';

const app = initializeApp({
  apiKey: 'AIzaSyCXjxI5ggY9YLukZh_qon1AHzCCjKwCrX0',
  authDomain: 'perisaikids.firebaseapp.com',
  projectId: 'perisaikids',
  storageBucket: 'perisaikids.firebasestorage.app',
  messagingSenderId: '43952667231',
  appId: '1:43952667231:web:91d4c572197ba6b64039ea',
});
const auth = getAuth(app);
auth.languageCode = 'ms';
// Local cache (IndexedDB): the dashboard opens instantly with the last data, then updates live.
let db;
try { db = initializeFirestore(app, { experimentalAutoDetectLongPolling: true, localCache: persistentLocalCache({ tabManager: persistentMultipleTabManager() }) }); }
catch { db = initializeFirestore(app, { experimentalAutoDetectLongPolling: true, localCache: memoryLocalCache() }); }
const RESET_SETTINGS = { url: location.origin + '/dashboard/' };

// ---------------------------------------------------------------- helpers
const $ = (s) => document.querySelector(s);
const lastEmail = () => { try { return localStorage.getItem('pk_email') || ''; } catch (e) { return ''; } };
const WEB_FOREVER = 100000; // minutes: phone keeps the filter OFF until Web ON (older apps: 2 hours)
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = (m) => (m >= 60 ? Math.floor(m / 60) + 'j' + (m % 60 ? ' ' + String(m % 60).padStart(2, '0') + 'm' : '') : (m || 0) + 'm');
const nonce = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
function toast(t) {
  // The first line shown after a command to several devices names it on the Status arahan card.
  if (S.track && !S.track.label && Date.now() - S.track.t < 4000) { S.track.label = t.split(' · ')[0].replace(/^[✓🔓🔒]\s*/u, '').slice(0, 80); saveTrack(); setTimeout(render, 0); }
  const e = $('#toast'); e.textContent = t; e.classList.add('on'); clearTimeout(e._t); e._t = setTimeout(() => e.classList.remove("on"), Math.min(6500, 2200 + t.length * 45)); }
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));

// Same as the Android app: PBKDF2-HMAC-SHA256, 20 000 iterations, 256-bit, 16-byte salt, Base64.
async function pbkdf2(secret, saltB64) {
  const salt = Uint8Array.from(atob(saltB64), (c) => c.charCodeAt(0));
  const pw = new TextEncoder().encode(secret);
  if (globalThis.crypto?.subtle) {
    const key = await crypto.subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
    return b64(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 20000 }, key, 256));
  }
  return b64(pbkdf2js(pw, salt, 20000)); // page opened without HTTPS: same result, computed in plain JS
}

// ---- Plain-JS SHA-256 / HMAC / PBKDF2 (fallback when crypto.subtle is unavailable)
const K256 = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function sha256(msg) {
  const l = msg.length, nb = ((l + 9 + 63) >> 6) << 6, m = new Uint8Array(nb);
  m.set(msg); m[l] = 0x80;
  const dv = new DataView(m.buffer); dv.setUint32(nb - 4, l * 8); dv.setUint32(nb - 8, Math.floor(l / 0x20000000));
  const h = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]), w = new Uint32Array(64);
  const rr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < nb; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rr(w[i-15], 7) ^ rr(w[i-15], 18) ^ (w[i-15] >>> 3), s1 = rr(w[i-2], 17) ^ rr(w[i-2], 19) ^ (w[i-2] >>> 10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (hh + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) | 0;
      const t2 = ((rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  const out = new Uint8Array(32), ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i]);
  return out;
}
function hmac(key, data) {
  if (key.length > 64) key = sha256(key);
  const k = new Uint8Array(64); k.set(key);
  const ip = new Uint8Array(64 + data.length), op = new Uint8Array(96);
  for (let i = 0; i < 64; i++) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
  ip.set(data, 64); op.set(sha256(ip), 64);
  return sha256(op);
}
function pbkdf2js(pw, salt, iter) {
  const s = new Uint8Array(salt.length + 4); s.set(salt); s[salt.length + 3] = 1;
  let u = hmac(pw, s); const t = u.slice();
  for (let i = 1; i < iter; i++) { u = hmac(pw, u); for (let j = 0; j < 32; j++) t[j] ^= u[j]; }
  return t;
}
async function hashNew(secret) {
  const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
  return { salt, hash: await pbkdf2(secret, salt) };
}
function errMsg(e) {
  const c = e?.code || '';
  if (c.includes('invalid-credential') || c.includes('wrong-password') || c.includes('user-not-found')) return 'Emel atau kata laluan salah.';
  if (c.includes('email-already-in-use')) return 'Emel ini sudah didaftarkan. Sila log masuk.';
  if (c.includes('weak-password')) return 'Kata laluan terlalu lemah. Guna sekurang-kurangnya 8 aksara.';
  if (c.includes('invalid-email')) return 'Format emel tidak sah.';
  if (c.includes('too-many-requests')) return 'Terlalu banyak cubaan. Cuba lagi sebentar.';
  if (c.includes('network')) return 'Tiada sambungan internet.';
  if (c.includes('permission-denied')) return 'Tiada kebenaran. Cuba log keluar dan masuk semula.';
  return 'Ralat: ' + (e?.message || e);
}

// ---------------------------------------------------------------- state
const SEL_KEY = 'pk_sel';
function loadSel() { try { return JSON.parse(localStorage.getItem(SEL_KEY) || 'null'); } catch { return null; } }
function saveSel() { try { localStorage.setItem(SEL_KEY, JSON.stringify(S.sel)); } catch {} }
const S = { sel: loadSel(), reset: null, tab: new URLSearchParams(location.search).has('pin') ? 'pin' : 'home', user: null, family: null, devices: [], events: [], kid: null, actKid: 'all', modal: null, busy: false, authMode: new URLSearchParams(location.search).has('daftar') ? 'register' : 'login', authErr: '', showPin: false };
let unsubs = [];
function stopListeners() { unsubs.forEach((u) => u()); unsubs = []; if (evUnsub) { evUnsub(); evUnsub = null; } }

const ONLINE_MS = 25 * 60 * 1000; // phones report every 15 min (and at once on any change)
function devState(d) {
  const st = d.status || {};
  // Latest sign of life: the full report (every 15 min) or the live "now using" update, whichever is newer.
  const seen = Math.max(st.lastSeen?.toMillis ? st.lastSeen.toMillis() : 0, st.now?.at?.toMillis ? st.now.at.toMillis() : 0);
  const online = seen && Date.now() - seen < ONLINE_MS;
  const webOff = !!(st.webOffUntil && st.webOffUntil > Date.now());
  let locked = !!st.locked && (!st.lockedUntil || st.lockedUntil > Date.now());
  // A lock/unlock sent after the phone last reported: show what was asked, marked as waiting.
  const lc = d.cmd?.lock;
  // Waiting = the phone hasn't applied this command yet. New apps say exactly which command they applied (ack);
  // older apps are judged by time, with 2 minutes' slack for a parent phone whose clock runs ahead.
  const ack = st.ack || null;
  const pending = (c, k) => !!(c && c.at && Date.now() - c.at < 24 * 3600000 && (ack ? ack[k] !== c.n : c.at - 120000 > seen));
  const lockWait = pending(lc, 'lock');
  // Kunci penuh (from the Kunci sheet) is a lock too: cards show it as locked, with Buka kunci.
  const hard = !!st.hard;
  if (lockWait) locked = lc.min !== 0 && !(lc.from > Date.now()) && (lc.min < 0 || (lc.from || lc.at) + lc.min * 60000 > Date.now());
  // Lock set for a later time: locked only once that time has come; until then the cards say when it starts.
  const lockFrom = lc && lc.min !== 0 && lc.from && Date.now() - lc.at < 48 * 3600000 ? lc.from : 0;
  if (lockFrom && Date.now() >= lockFrom && (lc.min < 0 || lockFrom + lc.min * 60000 > Date.now())) locked = true;
  // App restrictions OFF: ends by itself at pausedUntil (PIN = 30 min), or what the parent just asked for.
  let paused = !!st.paused && (!st.pausedUntil || st.pausedUntil > Date.now());
  let pausedUntil = st.pausedUntil;
  const pc = d.cmd?.pause;
  if (pending(pc, 'pause')) {
    paused = pc.min !== 0 && (pc.min < 0 || pc.at + pc.min * 60000 > Date.now());
    pausedUntil = pc.min > 0 ? pc.at + pc.min * 60000 : 4e12;
  }
  const st2 = { ...st, paused, pausedUntil, lockFrom: lockFrom > Date.now() ? lockFrom : (st.lockFrom > Date.now() ? st.lockFrom : 0) };
  // Time just added or taken away, not yet reported back by the phone: show the new limit straight away.
  const xe = d.cmd?.extra, full = st.lastSeen?.toMillis ? st.lastSeen.toMillis() : 0;
  if (xe && xe.min && xe.at > full && Date.now() - xe.at < 20 * 60000 && st2.limitMin > 0 && (!xe.day || xe.day === new Date().toISOString().slice(0, 10))) {
    st2.limitMin = Math.max(0, st2.limitMin + xe.min);
    st2.extraMin = (st2.extraMin || 0) + xe.min;
    if (!st2.limitMin) st2.limitZero = true;
  }
  // The parent took away all of today's time: the phone reports limit 0, which means no time left (not "no limit").
  if (!st2.limitMin && (st2.extraMin || 0) < 0 && st.cfg?.entOn !== false) st2.limitZero = true;
  // Had sehari OFF (just switched on the dashboard, or as the phone reports it): no daily limit, so no "baki".
  const rc = d.cmd?.rules;
  const entOff = rc && 'entOn' in rc && (!st.cfg || rc.at > full) ? rc.entOn === false : st.cfg?.entOn === false;
  if (entOff) { st2.limitMin = 0; st2.limitZero = false; st2.extraMin = 0; }
  // Bonus sent but not yet received by the phone (pause is acknowledged; extra is judged by time).
  const ex = d.cmd?.extra;
  const bonusWait = (pending(pc, 'pause') && paused) || !!(ex && ex.min > 0 && ex.at && Date.now() - ex.at < 24 * 3600000 && ex.at - 120000 > seen);
  return { st: st2, seen, online, webOff, locked: locked || hard, hard, lockWait, bonusWait, protectedOk: st.protected !== false && !webOff };
}
const MISSING = { usage: 'Akses penggunaan', accessibility: 'Kebolehcapaian (Accessibility)', web: 'Penapis web keluarga (VPN)', admin: 'Pentadbir peranti',
  pcui: 'Paparan PerisaiKids di PC tidak berjalan (log keluar dan masuk semula)', pcadmin: 'Akaun Windows anak ialah Administrator: tukar ke akaun biasa' };
const isPC = (d) => d?.status?.platform === 'windows';
const PC_URL = '/muat-turun/PerisaiKids-PC-Setup.exe';
// Short names for the badge on the cards.
const MISSING_SHORT = { usage: 'Akses penggunaan', accessibility: 'Kebolehcapaian', web: 'Penapis web (VPN)', admin: 'Pentadbir peranti', battery: 'Bateri tanpa had', notif: 'Notifikasi' };
const missingShort = (st) => { const m = (st.missing || []).filter((k) => k !== 'accessibility').map((k) => MISSING_SHORT[k] || MISSING[k] || k); return m.length ? 'Belum ON: ' + m.join(', ') : 'Tidak lengkap'; };
function missingText(st) {
  const m = (st.missing || []).map((k) => MISSING[k] || k);
  return m.length ? 'Belum ON: ' + m.join(', ') + '. Buka PerisaiKids di peranti anak dan tekan item yang merah.' : 'Ada kebenaran yang dimatikan pada peranti anak';
}
function seenText(ms) {
  if (!ms) return 'Belum bersambung · buka PerisaiKids di peranti anak (perlu internet)';
  const m = Math.round((Date.now() - ms) / 60000);
  if (m < 2) return 'Dilihat sekarang';
  // No report for a while: say plainly the device has no connection, so changes won't arrive yet.
  const off = Date.now() - ms >= ONLINE_MS ? 'Tiada sambungan · dilihat ' : 'Dilihat ';
  if (m < 60) return `${off}${m} min lalu`;
  const h = Math.round(m / 60);
  if (h < 24) return `${off}${h} jam lalu`;
  return off + new Date(ms).toLocaleDateString('ms-MY');
}
// Protection turned off on a phone (accessibility off or killed): the most important thing to tell a parent.
const guardOff = (d) => (d.status?.missing || []).includes('accessibility');
const guardSeen = {};
function guardAlerts() {
  for (const d of S.devices) {
    const off = guardOff(d), was = guardSeen[d.id];
    guardSeen[d.id] = off;
    if (off && was === false) {
      const t = `⚠️ ${d.name || 'Peranti anak'}: perlindungan dimatikan. Buka PerisaiKids di peranti anak untuk hidupkan semula.`;
      toast(t);
      try { if (window.Notification && Notification.permission === 'granted') new Notification('PerisaiKids', { body: t }); } catch (e) {}
    }
  }
}
// A schedule that closes all apps and is on right now (days 1=Mon…7=Sun, ranges may cross midnight).
function activeSched(st) {
  const now = new Date(), dow = ((now.getDay() + 6) % 7) + 1, mins = now.getHours() * 60 + now.getMinutes();
  const hm = (x) => { const [h, m] = String(x || '0:0').split(':').map(Number); return h * 60 + (m || 0); };
  return (st.cfg?.sch || []).find((r) => {
    if (!r.on || !r.all) return false;
    const a = hm(r.start), b = hm(r.end), days = r.days || [];
    if (a <= b) return days.includes(dow) && mins >= a && mins < b;
    const prev = dow === 1 ? 7 : dow - 1;
    return (days.includes(dow) && mins >= a) || (days.includes(prev) && mins < b);
  }) || null;
}
// One answer per card: can the child use apps right now? Colour = the answer, label = the reason.
function cardState(d) {
  const { st, seen, online, locked, hard, lockWait, bonusWait } = devState(d);
  const lim = st.limitMin || 0, used = usedOf(st);
  const t = (ms) => jam(ms);
  if (!seen) return ['off', 'clock', 'Menunggu sambungan'];
  if (guardOff(d)) return ['danger', 'alert', 'Perlindungan dimatikan'];
  // Bonus given but the phone hasn't received it: say so instead of showing the old state.
  if (bonusWait) return online ? ['free', 'clock', 'Bonus sedang dihantar…'] : ['off', 'wifi', 'Bonus menunggu · peranti tiada sambungan'];
  if (hard) return ['closed', 'lock', 'Dikunci penuh' + (online ? '' : ' · tiada sambungan')];
  if (locked) return ['closed', 'lock', (lockWait ? 'Sedang dikunci…' : 'Dikunci') + (st.lockedUntil ? ' · hingga ' + t(st.lockedUntil) : '') + (online ? '' : ' · tiada sambungan')];
  // Opened for a while (bonus, PIN or an older Mod Bebas): shown as Bonus with the time left.
  // A "Kunci pada jam…" that starts before the bonus ends wins on the phone: the bonus really lasts until then.
  if (st.paused) {
    const lf = st.lockFrom > Date.now() ? st.lockFrom : 0, end = st.pausedUntil && st.pausedUntil < 4e12 ? st.pausedUntil : 0;
    const stop = lf && (!end || lf < end) ? lf : end;
    return ['free', 'time', stop ? 'Bonus · baki ' + fmt(Math.max(1, Math.ceil((stop - Date.now()) / 60000))) : 'Bonus · tiada had masa'];
  }
  const sc = activeSched(st);
  if (sc) return ['closed', 'moon', schName(sc) + ' · hingga ' + jamS(sc.end)];
  if (((lim && used >= lim) || st.limitZero) && !oldCount(st)) return ['closed', 'time', 'Had harian telah tamat'];
  if (!online) return ['off', 'wifi', seenText(seen)];
  return ['open', 'check', lim ? 'Terbuka · baki ' + fmt(Math.max(0, lim - used)) : 'Terbuka · tiada had masa'];
}
const ST_ICON = { clock: '⏳', alert: '⚠️', lock: '🔒', unlock: '🔓', moon: '🌙', time: '⌛', wifi: '📵', check: '✅' };
// During a schedule or Lock, bonus minutes can't come from the daily limit: they open the phone now instead (Mod Bebas).
// Time already used up: a bonus counts from now, so "+30 minit" really gives 30 minutes of use.
const bonusMin = (d, v) => { const st = d?.status || {}, lim = st.limitMin || 0, used = st.usedMin || 0; return v > 0 && lim && used >= lim ? used - lim + v : v; };
const bonusOpens = (d) => { const st = d?.status || {}; return !st.paused && (!!activeSched(st) || devState(d).locked); };
// Minutes left of a Bonus running on the device now (0 when none).
const bonusLeft = (d) => { const st = d?.status || {}; return st.paused && st.pauseKeep && st.pausedUntil > Date.now() ? Math.ceil((st.pausedUntil - Date.now()) / 60000) : 0; };
// What a Bonus of v minutes sends: added to a Bonus already running; opens a locked (even Kunci penuh) or
// scheduled device for that long; otherwise more time today.
function bonusPlan(d, v) {
  const left = bonusLeft(d);
  return ['pause', left + v > 0 ? { min: left + v, keep: true } : { min: 0 }];
}
function stateChip(d) {
  const [k, i, label] = cardState(d);
  const word = { open: 'BOLEH GUNA', free: 'BOLEH GUNA', closed: 'TERTUTUP', danger: 'TAK DILINDUNGI', off: '' }[k];
  return `<div class="fl-st s-${k}"><span>${ST_ICON[i] || ''}</span><b>${esc(label)}</b>${word ? `<em>${word}</em>` : ''}</div>`;
}
function pill(d) {
  const { st, online, seen, webOff, lockWait, locked } = devState(d);
  if (!seen) return '<span class="pill off">● Menunggu</span>';
  if (lockWait) return `<span class="pill" style="color:#92400E;background:#FEF3C7">⏳ ${locked ? 'Sedang dikunci' : 'Sedang dibuka'}…</span>`;
  if (webOff) return '<span class="pill bad">● Penapis OFF</span>';
  if (devState(d).locked) return '<span class="pill" style="color:#fff;background:#1E1B4B">● Dikunci</span>';
  if (st.paused) { const u = st.pausedUntil && st.pausedUntil < 4e12 ? ' · hingga ' + jam(st.pausedUntil) : '';
    return `<span class="pill" style="color:#92400E;background:#FEF3C7">● ${st.pauseKeep ? 'App dibuka (kecuali Disekat)' : 'Semua app dibuka'}${u}</span>`; }
  if (guardOff(d)) return '<span class="pill bad">⚠️ Perlindungan dimatikan</span>';
  if (st.protected === false) return `<span class="pill bad">● ${esc(missingShort(st))}</span>`;
  if (!online) return '<span class="pill off">● Tiada sambungan</span>';
  return '<span class="pill ok">● Dilindungi</span>';
}
const AVC = ['#E0E7FF;color:#4338CA', '#FFEDD5;color:#C2410C', '#DCFCE7;color:#15803D', '#DBEAFE;color:#1D4ED8', '#FCE7F3;color:#BE185D'];
const back = '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#1E1B4B" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 18l-6-6 6-6"/></svg>';
const shield = '<img src="/img/logo-mark.svg" alt="" width="40" height="40">';

// ---------------------------------------------------------------- account state (admin approval / trial)
const DAY = 86400000;
const ADMIN_WA = '60149645969'; // Mr Khairi
const ADMIN_MAIL = 'uruspay.sistem@gmail.com';
// Price and benefits: edited by the admin (config/public), with sensible defaults.
const PRICE_DEF = { price: 30, oldPrice: 0, tagline: 'Langganan tahunan · peranti anak tanpa had',
  benefits: ['Peranti anak tanpa had', 'Penapis web keluarga (Wi-Fi & data)', 'Kunci & buka peranti dari jauh', 'Had masa skrin & jadual', 'Kawal internet peranti anak', 'Lihat app yang sedang dibuka (live)', 'Kemas kini percuma', 'Sokongan terus melalui WhatsApp'] };
const price = () => ({ ...PRICE_DEF, ...(S.price?.yearly ? S.price : {}) });
const YEAR = 365 * 86400000;
// Paid until: one year from approvedAt (renewing moves approvedAt). Accounts approved before approvals existed: no end.
const paidUntil = (f) => (f?.approvedAt ? f.approvedAt + YEAR : 0);
async function loadPrice() { try { const x = await getDoc(doc(db, 'config', 'public')); if (x.exists()) { S.price = x.data(); lastHtml = ''; render(); } } catch {} }
function premiumCard(compact) {
  const P = price();
  return `<div class="prem">
    <div class="prem-top"><span class="prem-tag">PREMIUM</span><span class="prem-tl">${esc(P.tagline)}</span></div>
    <div class="prem-price">${P.oldPrice ? `<s>RM${esc(P.oldPrice)}</s>` : ''}<b>RM${esc(P.price)}</b><span>setahun</span></div>
    ${compact ? '' : `<ul>${(P.benefits || []).map((b) => `<li>${ico('check', '#FBBF24', 18)}<span>${esc(b)}</span></li>`).join('')}</ul>`}
    ${compact ? `<button class="wa" style="border:0;width:100%;font:inherit;font-weight:700;cursor:pointer" data-modal="pay">Bayar sekarang · RM${esc(P.price)}</button>` : ''}
  </div>`;
}
function waLink() {
  const msg = `Assalamualaikum Mr Khairi, saya ingin mendapatkan langganan PerisaiKids (RM${price().price} setahun). Resit pembayaran dilampirkan.\n\nEmel akaun: ${S.user?.email || ''}\n\nTerima kasih.`;
  return `https://wa.me/${ADMIN_WA}?text=${encodeURIComponent(msg)}`;
}
const WA_ICON = '<svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true"><path fill="#fff" d="M12 2a10 10 0 00-8.6 15.1L2 22l5-1.3A10 10 0 1012 2zm5.3 14.1c-.2.6-1.3 1.2-1.8 1.2-.5.1-1 .2-3.3-.7-2.8-1.1-4.6-4-4.7-4.2-.1-.2-1.1-1.5-1.1-2.9s.7-2 1-2.3c.2-.3.5-.3.7-.3h.5c.2 0 .4 0 .6.5l.8 2c.1.2.1.4 0 .6l-.4.6-.3.4c.1.2.5.9 1.2 1.5.9.8 1.6 1 1.8 1.1.2.1.4.1.5-.1l.7-.9c.2-.2.4-.2.6-.1l1.9.9c.2.1.4.2.4.3.1.2.1.7-.1 1.3z"/></svg>';
// "I've paid": opens WhatsApp with the receipt message, marks the account so the admin sees it first, and e-mails the admin.
const paidBtn = (label) => `<button class="wa" style="border:0;width:100%;font:inherit;font-weight:700;cursor:pointer" data-paid>${WA_ICON}${label}</button>`;
function welcomePayView() {
  const P = price();
  return `<div class="body" style="padding-top:22px">
    <div class="card" style="align-items:center;text-align:center;gap:6px;background:linear-gradient(160deg,#EEF2FF,#fff)">
      <div style="width:56px;height:56px;border-radius:28px;background:#DCFCE7;display:flex;align-items:center;justify-content:center;font-size:28px">✓</div>
      <b style="font-size:20px;color:#1E1B4B">Pendaftaran berjaya</b>
      <span style="font-size:14px;color:#475569;line-height:1.5">Akaun anda dalam <b>percubaan percuma 7 hari</b>. Langgan sekarang untuk teruskan selepas tempoh percubaan: <b>RM${esc(P.price)} setahun</b>, peranti anak tanpa had.</span>
    </div>
    <div class="card">${payCard()}</div>
    <button class="cta" style="background:#fff;color:#4338CA;border:1.5px solid #C7D2FE" data-welcomedone>${S.family?.payClaimAt ? 'Teruskan ke dashboard' : 'Nanti dulu, cuba percuma 7 hari'}</button>
  </div>`;
}
function notifyPaid() {
  const f = S.family || {};
  updateDoc(doc(db, 'families', S.user.uid), { payClaimAt: Date.now() }).catch(() => {});
  try {
    fetch('https://formsubmit.co/ajax/66f564d6991d1d5837d2093ff74e88eb', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ _subject: `PerisaiKids: pelanggan maklum dah bayar · ${S.user.email}`, _template: 'table', _captcha: 'false',
        Emel: S.user.email, Nama: f.name || '-', Peranti: f.phone || '-', Jumlah: `RM${price().price} (setahun)`, Masa: new Date().toLocaleString('ms-MY'),
        Semak: 'Semak resit di WhatsApp, kemudian luluskan: https://perisaikids.ktlabs.my/admin/' }),
    }).catch(() => {});
  } catch {}
}
const waBtn = (label) => `<a class="wa" href="${waLink()}" target="_blank" rel="noopener"><svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true"><path fill="#fff" d="M12 2a10 10 0 00-8.6 15.1L2 22l5-1.3A10 10 0 1012 2zm5.3 14.1c-.2.6-1.3 1.2-1.8 1.2-.5.1-1 .2-3.3-.7-2.8-1.1-4.6-4-4.7-4.2-.1-.2-1.1-1.5-1.1-2.9s.7-2 1-2.3c.2-.3.5-.3.7-.3h.5c.2 0 .4 0 .6.5l.8 2c.1.2.1.4 0 .6l-.4.6-.3.4c.1.2.5.9 1.2 1.5.9.8 1.6 1 1.8 1.1.2.1.4.1.5-.1l.7-.9c.2-.2.4-.2.6-.1l1.9.9c.2.1.4.2.4.3.1.2.1.7-.1 1.3z"/></svg>${label}</a>`;
// New sign-up: e-mail the admin (FormSubmit, no server of our own). Best effort, never blocks sign-up.
const SITE = 'https://perisaikids.ktlabs.my';
// Customer e-mails: Google Apps Script web app (firebase/mailer.gs) sending from the admin Gmail. Empty = off.
const MAIL_URL = 'https://script.google.com/macros/s/AKfycbyEecI5Ha_nQgZutkMSdNKCl7FV7ZkOyn4sIfpio3lnP-Drgy_2ulkiV0CTmnaRkUFo/exec';
async function sendMail(user, kind, extra) {
  if (!MAIL_URL || !user) return;
  try {
    const idToken = await user.getIdToken();
    await fetch(MAIL_URL, { method: 'POST', mode: 'no-cors', headers: { 'Content-Type': 'text/plain;charset=utf-8' }, body: JSON.stringify({ idToken, kind, price: price().price, ...extra }) });
  } catch {}
}
function notifyAdmin(email, name = '', phone = '') {
  try {
    fetch(`https://formsubmit.co/ajax/66f564d6991d1d5837d2093ff74e88eb`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ _subject: 'PerisaiKids: pendaftaran baru menunggu kelulusan', _template: 'table', _captcha: 'false',
        email,
        Nama: name || '-', Peranti: phone || '-', WhatsApp: phone ? `https://wa.me/${phone.replace(/^0/, '60').replace(/\D/g, '')}` : '-', Masa: new Date().toLocaleString('ms-MY'), Luluskan: 'https://perisaikids.ktlabs.my/admin/' }),
    }).catch(() => {});
  } catch {}
}
function acct() {
  const f = S.family || {};
  const status = f.status || 'approved';
  if (status === 'approved') {
    const end = paidUntil(f);
    if (end && end < Date.now()) return { ok: false, status: 'renew', end };
    return { ok: true, status, end, left: end ? Math.ceil((end - Date.now()) / DAY) : 0 };
  }
  if (status === 'rejected') return { ok: false, status };
  const left = Math.ceil(((f.trialEnds || 0) - Date.now()) / DAY);
  return left > 0 ? { ok: true, status: 'trial', left } : { ok: false, status: 'expired' };
}
const QR_IMG = '/img/duitnow-qr.png';
// How to pay: DuitNow QR (Bank Rakyat, Ahmad Khairi bin Mat Ali), then send the receipt on WhatsApp.
function payCard() {
  const P = price();
  return `<div class="pay">
    <div class="pay-h"><b>Bayar dengan DuitNow QR</b><span>RM${esc(P.price)} · ${esc(P.tagline)}</span></div>
    <img src="${QR_IMG}" alt="DuitNow QR · AHMAD KHAIRI BIN MAT ALI" class="pay-qr">
    <ol class="pay-steps">
      <li>Imbas QR dengan app bank atau e-wallet anda, dan bayar <b>RM${esc(P.price)}</b>.</li>
      <li>Hantar resit melalui WhatsApp (butang di bawah).</li>
      <li>Akaun diaktifkan (atau dilanjutkan 1 tahun) dalam masa 24 jam. Anda akan terima emel pengesahan.</li>
    </ol>
    <a class="cta" href="${QR_IMG}" download="PerisaiKids-DuitNow-QR.png" style="display:flex;align-items:center;justify-content:center;text-decoration:none;background:#EEF2FF;color:#3730A3">Simpan QR ke galeri</a>
    ${paidBtn(S.family?.payClaimAt ? 'Hantar resit sekali lagi' : 'Saya dah bayar · hantar resit')}
    ${S.family?.payClaimAt ? `<div class="rot-prev" style="background:#ECFDF5;color:#065F46">✓ Admin telah dimaklumkan pada ${new Date(S.family.payClaimAt).toLocaleString('ms-MY', { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' })}. Akaun akan diaktifkan selepas resit disemak.</div>` : ''}
    <small style="color:#64748B;text-align:center">Untuk bayar dari peranti yang sama: simpan QR, kemudian pilih gambar QR dalam app bank anda.</small>
  </div>`;
}
function trialBanner() {
  const a = acct();
  const f = S.family || {};
  let seen = ''; try { seen = localStorage.getItem('pk_ok_seen') || ''; } catch {}
  if (a.status === 'approved' && f.approvedAt && seen !== String(f.approvedAt)) return `<div class="trial" style="background:#DCFCE7;color:#14532D"><b>🎉 Akaun anda telah aktif</b><span>Terima kasih atas sokongan anda. Semua fungsi PerisaiKids kini boleh digunakan sepenuhnya.</span><button class="link" style="align-self:flex-start;padding:4px 0;color:#14532D" data-okseen="${f.approvedAt}">OK, faham</button></div>`;
  if (a.status === 'approved' && a.end && a.left <= 30) return `<div class="trial" style="background:#FEF3C7;color:#78350F"><b>Langganan tamat dalam ${a.left} hari</b><span>Aktif hingga ${new Date(a.end).toLocaleDateString('ms-MY', { day: 'numeric', month: 'long', year: 'numeric' })}. Perbaharui RM${esc(price().price)} setahun supaya kawalan dari dashboard tidak terhenti.</span><button class="link" style="align-self:flex-start;padding:4px 0;color:#78350F" data-modal="pay">Perbaharui (DuitNow QR) ›</button></div>`;
  return a.status === 'trial' ? `<div class="trial"><b>Percubaan percuma · ${a.left} hari lagi</b><span>Semua fungsi boleh digunakan sepanjang percubaan. Untuk teruskan selepas ${a.left} hari, langgan RM${esc(price().price)} setahun (peranti anak tanpa had).</span><button class="link" style="align-self:flex-start;padding:4px 0" data-modal="pay">Cara bayar (DuitNow QR) ›</button></div><div style="padding:6px 16px 4px">${premiumCard(true)}</div>` : '';
}
function blockedView() {
  const a = acct();
  return `<div class="authwrap"><div class="logo"><i>${shield}</i><span>Perisai<em>Kids</em></span></div>
    <h1 style="margin:8px 0 0;font-size:24px;font-weight:800">${a.status === 'rejected' ? 'Akaun tidak diluluskan' : a.status === 'renew' ? 'Langganan telah tamat' : 'Tempoh percubaan tamat'}</h1>
    <div class="info">${a.status === 'rejected' ? 'Akaun ini tidak diluluskan oleh admin.' : a.status === 'renew' ? `Langganan tahunan anda tamat pada ${new Date(a.end).toLocaleDateString('ms-MY', { day: 'numeric', month: 'long', year: 'numeric' })}. Perbaharui untuk terus mengawal peranti anak dari dashboard.` : 'Percubaan percuma 7 hari telah tamat dan akaun anda masih menunggu kelulusan admin.'}
    Peranti anak <b>tetap dilindungi</b> dengan tetapan terakhir, tetapi tetapan tidak boleh diubah dari dashboard buat masa ini.</div>
    ${premiumCard(false)}
    ${a.status === 'rejected' ? '' : payCard()}
    <button class="cta" onclick="location.reload()">Semak semula</button><button class="link" data-logout>Log keluar</button></div>`;
}
const IC = {
  lock: '<path d="M8 11V7a4 4 0 018 0v4"/><rect x="4" y="11" width="16" height="10" rx="2"/>',
  unlock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 017.5-2"/>',
  time: '<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2 2M9 2h6"/>',
  web: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18"/>',
  check: '<path d="M5 12l5 5 9-10"/>',
  set: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1.1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.5-1.1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3H9a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5 1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8V9a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z"/>',
  reset: '<path d="M3 12a9 9 0 109-9 9 9 0 00-6.4 2.6L3 8"/><path d="M3 3v5h5"/>',
  warn: '<path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M10.8 12.2L20 3M16 7l3 3"/>',
  ban: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
  chev: '<path d="M9 6l6 6-6 6"/>',
  down: '<path d="M6 9l6 6 6-6"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  bolt: '<path d="M13 2L4 14h7l-1 8 9-12h-7z"/>',
  phone: '<rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M11 18h2"/>',
  pc: '<rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8M12 17v4"/>',
  tv: '<rect x="2" y="6" width="20" height="13" rx="2"/><path d="M8 2l4 4 4-4"/>',
  hour: '<path d="M6 2h12M6 22h12M7 2c0 6 10 6 10 10S7 16 7 22M17 2c0 6-10 6-10 10s10 4 10 10"/>',
  cal: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
  apps: '<rect x="4" y="4" width="6" height="6" rx="1.5"/><rect x="14" y="4" width="6" height="6" rx="1.5"/><rect x="4" y="14" width="6" height="6" rx="1.5"/><rect x="14" y="14" width="6" height="6" rx="1.5"/>',
  ring: '<path d="M6 8a6 6 0 1112 0c0 7 3 8 3 8H3s3-1 3-8"/><path d="M10.3 21a1.9 1.9 0 003.4 0M3 4l2 2M21 4l-2 2"/>',
  bell: '<path d="M6 8a6 6 0 1112 0c0 7 3 8 3 8H3s3-1 3-8"/><path d="M10 20a2 2 0 004 0"/>',
};
const ico = (k, c = 'currentColor', s = 22) => `<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="${c}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${IC[k]}</svg>`;
function ring(used, lim, size, w, color, track) {
  const r = (size - w) / 2, c = 2 * Math.PI * r, pct = lim ? Math.min(1, used / lim) : 0;
  return `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" aria-hidden="true"><circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="${track}" stroke-width="${w}"/>${pct ? `<circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="${color}" stroke-width="${w}" stroke-linecap="round" stroke-dasharray="${(c * pct).toFixed(1)} ${c.toFixed(1)}" transform="rotate(-90 ${size / 2} ${size / 2})"/>` : ''}</svg>`;
}
function ringColors(d) {
  const { st, locked } = devState(d);
  if (locked) return ['#1E1B4B', '#E5E7EB'];
  if (st.paused) return ['#D97706', '#FEF3C7'];
  return (st.limitMin && (st.usedMin || 0) >= st.limitMin) ? ['#DC2626', '#FEE2E2'] : ['#4F46E5', '#EEF2FF'];
}
// Family Link style pieces: time today with top apps, time left, Lock and ± Time.
// Phones before 1.0.61 count only Entertainment apps: estimate from the apps used today instead, and say so.
const verNum = (v) => (String(v || '0').split('.').map((x) => parseInt(x, 10) || 0).reduce((a, x) => a * 1000 + x, 0));
const oldCount = (st) => !!st.appVersion && verNum(st.appVersion) < verNum('1.0.61') && !st.cfg?.all;
const usedOf = (st) => (oldCount(st) ? Math.max(st.usedMin || 0, (st.topApps || []).reduce((a, x) => a + (x.min || 0), 0)) : (st.usedMin || 0));
function leftText(st) {
  // During a bonus the phone is open until the bonus ends: show that, same as the card header.
  if (st.paused && st.pausedUntil > Date.now()) return st.pausedUntil < 4e12 ? 'Bonus · baki ' + fmt(Math.max(1, Math.ceil((st.pausedUntil - Date.now()) / 60000))) : 'Bonus · tiada had masa';
  if (oldCount(st)) return 'Had masa perlu v1.0.63';
  if (st.limitZero || (!st.limitMin && (st.extraMin || 0) < 0 && st.cfg?.entOn !== false)) return 'Had harian telah tamat';
  const lim = st.limitMin || 0, used = st.usedMin || 0;
  if (!lim) return 'Tiada had masa';
  return used >= lim ? 'Had harian telah tamat' : 'Baki ' + fmt(lim - used);
}
function usageCard(d, big) {
  const st = d.status || {};
  const top = (st.topApps || []).slice(0, 3);
  const tag = big ? 'div' : 'button';
  return `<${tag} class="fl-use"${big ? '' : ` data-kid="${d.id}"`}>
    <div class="grow"><b>${oldCount(st) ? '±' : ''}${fmt(usedOf(st))}</b><span>Masa skrin hari ini${oldCount(st) ? ' (anggaran)' : ''}</span>${oldCount(st) && big ? '<small style="display:block;margin-top:6px;font-size:12px;color:#B45309;line-height:1.4">Peranti ini masih versi lama: had masa skrin hanya berfungsi selepas dikemas kini ke v1.0.63 dari Play Store.</small>' : ''}</div>
    <div class="fl-apps">${top.map((a) => `<i${a.p ? ` data-icp="${esc(a.p)}"` : ''} title="${esc(a.label)}">${esc((a.label || '?')[0].toUpperCase())}</i>`).join('')}</div></${tag}>`;
}
// Phone page: everything about time in one box (used / limit, bar, top apps, ± Masa, Tukar had).
function timeBox(d) {
  const st = devState(d).st, c = st.cfg || {}, z = !!st.limitZero, lim = st.limitMin || 0, used = usedOf(st), left = lim - used;
  const top = (st.topApps || []).slice(0, 3);
  const pct = z ? 100 : lim ? Math.min(100, Math.round(used / lim * 100)) : 0;
  const col = z ? '#DC2626' : !lim ? '#94A3B8' : left <= 0 ? '#DC2626' : left <= 15 ? '#F59E0B' : '#16A34A';
  const seen = !!d.status;
  return `<div class="card pk-time">
    <div style="display:flex;align-items:flex-end;justify-content:space-between;gap:10px">
      <div><span class="pk-big">${oldCount(st) ? '±' : ''}${fmt(used)}</span>${lim ? ` <span class="sub">/ ${fmt(lim)}</span>` : ''}
        <div style="font-size:13px;font-weight:700;color:${col};margin-top:4px">${st.paused && st.pausedUntil > Date.now() ? leftText(st) + (lim ? ' · had harian ' + (left > 0 ? 'baki ' + fmt(left) : 'telah tamat') : '') : z ? 'Had harian telah tamat · had hari ini dikurangkan kepada 0 minit' : !lim ? 'Tiada had masa' : left > 0 ? 'Baki ' + fmt(left) : 'Had harian telah tamat'}</div></div>
      <div class="fl-apps">${top.map((a) => `<i${a.p ? ` data-icp="${esc(a.p)}"` : ''} title="${esc(a.label)}">${esc((a.label || '?')[0].toUpperCase())}</i>`).join('')}</div>
    </div>
    ${lim || z ? `<div class="pk-bar"><i style="width:${pct}%;background:${col}"></i></div>` : ''}
    ${c.entOn === false || (!lim && !z) ? '' : `<small class="sub" style="display:block">Had: ${weekText(c)}</small>`}
  </div>`;
}
// Live "now using" (phone v1.0.70+). Elapsed time uses the phone's own clock, so a skewed clock doesn't matter.
function nowLine(d, big) {
  const st = d.status || {}, n = st.now;
  if (!n || isPC(d)) return '';
  const at = n.at?.toMillis ? n.at.toMillis() : 0;
  const fresh = at && Date.now() - at < 4 * 60000;
  if (!fresh) return big ? `<div class="fl-now idle"><i class="dot"></i><span class="grow">Tiada aktiviti live sekarang<small>Peranti mungkin tidak digunakan atau tiada internet</small></span></div>` : '';
  const mins = Math.max(0, Math.round(((n.t || 0) - (n.since || n.t || 0) + Date.now() - at) / 60000));
  const since = mins < 1 ? 'baru sahaja' : 'sejak ' + fmt(mins);
  const what = n.off ? 'Skrin tutup' : n.home ? 'Di skrin utama' : n.blk ? 'Di skrin sekatan PerisaiKids' : `Sedang buka <b>${esc(n.l || n.p || '?')}</b>`;
  const icon = n.p ? `<i class="ai" data-icp="${esc(n.p)}">${esc((n.l || '?')[0].toUpperCase())}</i>` : '';
  return `<div class="fl-now${n.off ? ' idle' : ''}${big ? '' : ' sm'}"><i class="dot"></i>${icon}<span class="grow"><span>${what}</span><small>${since} · live</small></span></div>`;
}
// Line under the device name on home cards: the header already says the state and time left,
// so this says what happens next (or how much of today's limit is used) instead of repeating it.
function nextText(d) {
  const { st, locked } = devState(d);
  const lim = st.limitMin || 0, used = usedOf(st), now = Date.now();
  if (st.hard) return st.hardUntil > now ? 'Kunci penuh hingga ' + jam(st.hardUntil) : 'Kunci penuh sehingga dibuka oleh penjaga';
  if (locked) return st.lockedUntil && st.lockedUntil < 4e12 ? 'Dibuka semula pada ' + jam(st.lockedUntil) : 'Dikunci sehingga dibuka oleh penjaga';
  if (st.hardFrom > now) return 'Kunci penuh pada ' + jam(st.hardFrom);
  if (st.lockFrom) return 'Akan dikunci pada ' + jam(st.lockFrom);
  if (st.paused) {
    if (!st.pausedUntil || st.pausedUntil >= 4e12) return 'Sehingga penjaga tekan Ikut peraturan';
    const end = st.pausedUntil;
    const after = (st.locked && (!st.lockedUntil || st.lockedUntil > end)) || (lim && !oldCount(st) && used >= lim) ? 'dikunci semula'
      : activeSched(st) ? 'ikut jadual'
      : 'ikut peraturan';
    return 'Hingga ' + jam(end) + ', kemudian ' + after;
  }
  // The header already shows the time left: this line says the clock time it runs out (if used without a break).
  if (activeSched(st)) return lim && !oldCount(st) && used >= lim ? 'Had harian telah tamat' : 'Ikut jadual';
  if (oldCount(st)) return 'Had masa perlu v1.0.63';
  if (st.limitZero) return 'Had hari ini dikurangkan kepada 0 minit';
  if (!lim) return 'Tiada had harian';
  return used >= lim ? 'Boleh digunakan semula esok' : 'Dijangka tamat pada ' + jam(now + (lim - used) * 60000);
}
function deviceBox(d, link) {
  const { st, seen, locked } = devState(d);
  const lim = st.limitMin || 0, used = st.usedMin || 0;
  const color = locked ? '#1E1B4B' : st.paused ? '#B45309' : lim && used >= lim ? '#DC2626' : '#4338CA';
  if (!link) {
    // Phone page: status (same colours as the home cards) and one mode switch. Time lives in timeBox().
    const paused = !!st.paused;
    const seg = (attr, icon, label, on, cls) => `<button class="pk-seg ${cls}${on ? ' on' : ''}" ${on ? 'aria-pressed="true"' : attr + ` data-id="${d.id}"`}>${ico(icon, on ? '#fff' : '#1E1B4B', 18)}${label}</button>`;
    return `<div class="fl-dev">${stateChip(d)}
    ${seen ? `<div class="pk-segs" role="group" aria-label="Mod peranti">
      ${locked /* Locked: this button opens it (tap Buka kunci to open), the way the home card does. */
        ? `<button class="pk-seg k on" data-qmodal="unlock" data-id="${d.id}">${ico('unlock', '#fff', 18)}Buka kunci</button>`
        : seg('data-qmodal="lock"', 'lock', 'Kunci', false, 'k')}
      ${seg('data-quick="normal"', 'set', 'Ikut peraturan', !locked && !paused, 'b')}
      ${seg('data-qmodal="today"', 'time', 'Bonus', false, 'f')}
    </div><small class="pk-hint">Ikut peraturan = jadual &amp; app Disekat berjalan seperti biasa.</small>` : ''}</div>`;
  }
  return `<div class="fl-dev">
    <${link ? `button data-kid="${d.id}"` : 'div'} class="fl-devrow">${ico(isPC(d) ? 'pc' : 'phone', '#334155', 30)}
      <div class="grow"><b>${esc(d.name)}${isPC(d) ? ' <small class="pcchip">PC</small>' : ''}</b><span style="color:${color}">${nextText(d)}</span><small>${seenText(seen)}${st.battery != null ? ' · bateri ' + st.battery + '%' : ''}${st.appVersion ? ' · v' + esc(st.appVersion) : ''}</small></div>
      ${link ? ico('chev', '#94A3B8', 20) : pill(d)}</${link ? 'button' : 'div'}>
    ${nowLine(d, false)}
    ${seen ? `<div class="fl-btns">${locked ? `<button class="fl-btn on" data-qmodal="unlock" data-id="${d.id}">${ico('unlock', '#fff', 18)}Buka kunci</button>` : `<button class="fl-btn" data-qmodal="lock" data-id="${d.id}">${ico('lock', '#3730A3', 18)}Kunci</button>`}
      <button class="fl-btn" data-qmodal="today" data-id="${d.id}">${ico('time', '#3730A3', 18)}Bonus</button></div>`
      : '<div class="info" style="font-size:13px">Menunggu peranti bersambung: pastikan internet ON dan buka PerisaiKids sekali.</div>'}
  </div>`;
}
function weekText(c) {
  const wk = Array.isArray(c.wk) && c.wk.length === 7 ? c.wk : null, lim = c.lim ?? 60;
  if (!wk || wk.every((x) => x === wk[0])) return fmt(wk ? wk[0] : lim) + ' setiap hari';
  if (splitOk(wk, 'ss')) return fmt(wk[0]) + ' Isnin–Jumaat · ' + fmt(wk[5]) + ' Sabtu & Ahad';
  if (splitOk(wk, 'js')) return fmt(wk[0]) + ' Ahad–Khamis · ' + fmt(wk[4]) + ' Jumaat & Sabtu';
  return weekOrder().map((i) => HARI[i + 1] + ' ' + fmt(wk[i])).join(' · ');
}
// App updates: a phone is behind when Play told it there's a newer version, or another Android phone in the family runs a newer one.
const newestAndroid = () => S.devices.filter((x) => !isPC(x)).reduce((m, x) => Math.max(m, verNum(x.status?.appVersion)), 0);
const outdated = (d) => !!d?.status?.appVersion && (d.status.updAvail === true || (!isPC(d) && verNum(d.status.appVersion) < newestAndroid()));
// Blocked words: what the phone last reported, or what was just sent and not yet reported back.
const kwList = (d) => (S.kwPend?.[d?.id] || d?.status?.cfg?.kw || []);
// Blocked words on every selected device: each keeps its own list, changed by [fn].
async function saveKwAll(fn, msg) {
  const ds = selected();
  if (!ds.length) return toast('Tandakan sekurang-kurangnya satu peranti');
  const at = Date.now(), b = writeBatch(db);
  S.kwPend = { ...(S.kwPend || {}) };
  ds.forEach((x) => { const list = fn(kwList(x)).slice(0, 100); S.kwPend[x.id] = list; b.update(devRef(x.id), { 'cmd.rules': { kw: list, n: nonce(), at } }); });
  render();
  try { await b.commit(); wake(ds.map((x) => x.id)); toast(msg + offNote(ds.map((x) => x.id))); } catch (e) { toast(errMsg(e)); }
}
function saveKw(d, list, msg) {
  S.kwPend = { ...(S.kwPend || {}), [d.id]: list };
  render();
  return sendCmd(d.id, 'rules', { kw: list }, msg + offNote([d.id]));
}
// Sends this phone's app rules again with some fields changed (limit ON/OFF, minutes, weekly limits).
function sendRules(id, patch, msg) {
  const c = S.devices.find((x) => x.id === id)?.status?.cfg || {}, cat = catsFrom(id);
  const pick = (k) => Object.keys(cat).filter((p) => cat[p] === k);
  const v = { ent: pick('ent'), blk: pick('blk'), alw: pick('alw'), lim: c.lim ?? 60, entOn: c.entOn !== false, all: true, ...patch };
  if (Array.isArray(c.wk) && c.wk.length === 7 && !('wk' in patch)) v.wk = c.wk;
  return sendCmd(id, 'rules', v, msg);
}

// The 4 quick actions on a child card / child page.
function quickActs(d, big) {
  const { st, locked, webOff } = devState(d);
  const b = (attr, icon, color, label, on) => `<button class="qa${on ? ' on' : ''}${big ? ' big' : ''}" ${attr} data-id="${d.id}">${ico(icon, on ? '#fff' : color, big ? 24 : 22)}<span>${label}</span></button>`;
  return `<div class="qas">
    ${locked ? b('data-qmodal="unlock"', 'unlock', '#fff', 'Buka kunci', true) : b('data-qmodal="lock"', 'lock', '#1E1B4B', 'Kunci')}
    ${st.paused ? b('data-quick="resume"', 'check', '#fff', 'Ikut peraturan', true) : ''}
    ${b('data-qmodal="today"', 'time', '#1E1B4B', 'Bonus')}
    ${webOff ? b('data-quick="webon"', 'web', '#fff', 'Web OFF', true) : b('data-qmodal="weboff"', 'web', '#15803D', 'Web ON')}
  </div>`;
}

// ---------------------------------------------------------------- guided setup
// Parents go: 1 register, 2 family PIN, 3 install on the child's phone (guide at /pasang, opened on that phone).
const PASANG = 'https://perisaikids.ktlabs.my/pasang/';
function stepHead(n, title, next) {
  const dots = [1, 2, 3].map((k) => `<i style="flex:1;height:6px;border-radius:3px;background:${k <= n ? '#4F46E5' : '#E0E7FF'}"></i>`).join('');
  return `<div style="display:flex;flex-direction:column;gap:6px;width:100%"><div style="display:flex;gap:6px">${dots}</div>
    <span style="font-size:12px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#6366F1">Langkah ${n} daripada 3 · ${title}</span>
    ${next ? `<span style="font-size:13px;color:#64748B">Seterusnya: <b style="color:#1E1B4B">${next}</b></span>` : ''}</div>`;
}
function installSteps() {
  const email = S.user?.email || '';
  const wa = 'https://wa.me/?text=' + encodeURIComponent('Pasang PerisaiKids di peranti anak: buka pautan ini DI PERANTI ANAK dan ikut langkah. ' + PASANG + '?e=' + email);
  const box = 'background:#F8FAFC;border:1px solid #E2E8F0;border-radius:16px;padding:16px;display:flex;flex-direction:column;gap:10px;text-align:left';
  const btn = (href, label, primary, ext) => `<a href="${href}" ${ext ? 'target="_blank" rel="noopener"' : ''} style="display:flex;align-items:center;justify-content:center;min-height:50px;border-radius:14px;font-weight:700;font-size:16px;text-decoration:none;${primary ? 'background:linear-gradient(100deg,#4F46E5,#7C6CF0);color:#fff' : 'background:#EEF2FF;color:#3730A3'}">${label}</a>`;
  return `<p style="margin:0;font-size:15px;line-height:1.6;color:#334155;text-align:left">Sekarang pasang PerisaiKids <b>di peranti anak</b> dari Google Play. Panduan langkah demi langkah ada di <b>perisaikids.ktlabs.my/pasang</b>. Pilih satu cara:</p>
    <div style="${box}"><b style="font-size:15px">Cara A: Anda sedang pegang peranti anak</b>
      <span style="font-size:14px;color:#475569;line-height:1.5">Buka dashboard ini di peranti anak? Tekan butang di bawah.</span>
      ${btn('/pasang/?e=' + encodeURIComponent(email), 'Mula panduan pasang →', true)}</div>
    <div style="${box}"><b style="font-size:15px">Cara B: Hantar ke peranti anak</b>
      <span style="font-size:14px;color:#475569;line-height:1.5">Hantar pautan melalui WhatsApp ke peranti anak, atau imbas kod QR ini dengan kamera peranti anak.</span>
      ${btn(wa, 'Hantar pautan melalui WhatsApp ↗', false, true)}
      <img src="/img/qr-pasang.svg" alt="Kod QR ke perisaikids.ktlabs.my/pasang" width="140" height="140" style="align-self:center;background:#fff;border-radius:12px;padding:6px"></div>
    <div style="display:flex;gap:10px;align-items:center;background:#EEF2FF;border-radius:14px;padding:12px 14px;text-align:left"><span style="flex:none;width:10px;height:10px;border-radius:5px;background:#6366F1;animation:pkp 1.2s infinite"></span><span style="font-size:14px;color:#3730A3;line-height:1.5">Menunggu peranti anak… Selepas anak log masuk dalam app dengan <b>${esc(email)}</b>, peranti muncul di sini secara automatik.</span></div>
    <style>@keyframes pkp{0%,100%{opacity:1}50%{opacity:.25}}</style>`;
}

// ---------------------------------------------------------------- auth views
function authView() {
  const m = S.authMode;
  const title = m === 'register' ? 'Daftar akaun penjaga' : m === 'reset' ? 'Lupa kata laluan' : 'Log masuk';
  return `<div class="authwrap">
    <a href="/" style="align-self:flex-start;display:inline-flex;align-items:center;gap:6px;padding:10px 14px;border-radius:12px;background:#EEF2FF;color:#3730A3;font-weight:700;font-size:14px;text-decoration:none">← Kembali ke laman utama</a>
    <div class="logo"><i>${shield}</i><span>Perisai<em>Kids</em></span></div>
    ${m === 'register' ? stepHead(1, 'Daftar akaun', 'Tetapkan PIN keluarga, kemudian pasang di peranti anak') : ''}
    <h1 style="margin:8px 0 0;font-size:26px;font-weight:800">${title}</h1>
    ${m === 'register' ? '<div class="info">Kata laluan yang anda cipta di sini ialah <b>kata laluan utama</b>. Ia diperlukan untuk buka tetapan PerisaiKids dan buang app dari peranti anak. Jangan beri kepada anak.</div>' : ''}
    ${m === 'reset' ? '<div class="info">Kami akan hantar pautan untuk set kata laluan baru ke emel anda. Semak juga folder <b>Spam</b>. Pautan membawa anda terus ke dashboard.</div>' : ''}
    ${S.authErr ? `<div class="err">${esc(S.authErr)}</div>` : ''}
    <form id="authform" style="display:flex;flex-direction:column;gap:14px">
      ${m === 'register' ? '<div class="field"><label for="nm">Nama penuh</label><input id="nm" autocomplete="name" maxlength="60" required></div><div class="field"><label for="ph">No. telefon (WhatsApp)</label><input id="ph" type="tel" autocomplete="tel" inputmode="tel" placeholder="Contoh: 0123456789" maxlength="15" required></div>' : ''}
      <div class="field"><label for="em">Emel</label><input id="em" type="email" autocomplete="email" inputmode="email" value="${m === 'login' ? esc(lastEmail()) : ''}" required></div>
      ${m !== 'reset' ? `<div class="field"><label for="pw">${m === 'register' ? 'Kata laluan utama' : 'Kata laluan'}</label><input id="pw" type="password" autocomplete="${m === 'register' ? 'new-password' : 'current-password'}" minlength="${m === 'register' ? 8 : 1}" required>${m === 'register' ? '<small>Sekurang-kurangnya 8 aksara.</small>' : ''}</div>` : ''}
      ${m === 'register' ? '<div class="field"><label for="pw2">Taip semula kata laluan utama</label><input id="pw2" type="password" autocomplete="new-password" required></div>' : ''}
      <button class="cta" type="submit" ${S.busy ? 'disabled' : ''}>${S.busy ? 'Sila tunggu…' : m === 'register' ? 'Daftar' : m === 'reset' ? 'Hantar pautan' : 'Log masuk'}</button>
    </form>
    ${m === 'login' ? '<button class="link" data-auth="reset">Lupa kata laluan?</button><button class="cta" style="background:#EEF2FF;color:#3730A3" data-auth="register">Belum ada akaun? Daftar percuma</button>' : '<button class="link" data-auth="login">Kembali ke log masuk</button>'}
    <p style="font-size:12px;color:#64748B;text-align:center;margin:8px 0 0"><a href="/privacy/">Dasar Privasi</a> · <a href="/">Laman utama</a></p>
  </div>`;
}

async function submitAuth() {
  const email = $('#em').value.trim();
  const pw = $('#pw')?.value || '';
  S.authErr = '';
  const nm = ($('#nm')?.value || '').trim(), ph = ($('#ph')?.value || '').replace(/[^0-9+]/g, '');
  if (S.authMode === 'register' && pw !== $('#pw2').value) { S.authErr = 'Kata laluan tidak sama.'; return render(); }
  if (S.authMode === 'register' && ph.replace(/\D/g, '').length < 9) { S.authErr = 'Sila masukkan no. telefon yang betul.'; return render(); }
  S.busy = true; render();
  try {
    if (S.authMode === 'reset') {
      await sendPasswordResetEmail(auth, email, RESET_SETTINGS);
      S.authMode = 'login'; toast('Pautan dihantar. Semak emel anda (juga folder Spam).');
    } else if (S.authMode === 'register') {
      const cred = await createUserWithEmailAndPassword(auth, email, pw);
      await syncMaster(cred.user, pw, true);
      updateDoc(doc(db, 'families', cred.user.uid), { name: nm, phone: ph }).catch(() => {});
      notifyAdmin(cred.user.email, nm, ph);
      S.welcomePay = true; // show how to pay (QR) straight after signing up
      sendMail(cred.user, 'welcome', { name: nm, trialEnds: Date.now() + 7 * 86400000 });
    } else {
      const cred = await signInWithEmailAndPassword(auth, email, pw);
      await syncMaster(cred.user, pw, false);
    }
  } catch (e) { S.authErr = errMsg(e); }
  S.busy = false; render();
}

// The master password is the account password. Phones get only a hash of it, so they can check
// it offline. After a password reset by email, the next login refreshes that hash.
function maskEmail(e) {
  const [u, d] = String(e || '').split('@');
  if (!d) return '';
  return (u.length <= 2 ? u[0] + '*' : u.slice(0, 2) + '***' + u.slice(-1)) + '@' + d;
}
async function syncMaster(user, pw, isNew) {
  const fref = doc(db, 'families', user.uid);
  const lref = doc(db, 'families', user.uid, 'meta', 'lock');
  if (isNew) await setDoc(fref, { email: user.email, createdAt: serverTimestamp(), status: 'trial', trialEnds: Date.now() + 7 * 86400000 });
  try {
  const lock = (await getDoc(lref)).data() || {};
  // Shown on the child's phone under "Forgot the master password?" so the parent knows which email to use.
  if (lock.emailHint !== maskEmail(user.email)) await setDoc(lref, { emailHint: maskEmail(user.email) }, { merge: true });
  if (!lock.masterSalt || (await pbkdf2(pw, lock.masterSalt)) !== lock.masterHash) {
    const h = await hashNew(pw);
    await setDoc(lref, { masterSalt: h.salt, masterHash: h.hash, masterAt: Date.now() }, { merge: true });
  }
  } catch (e) { if (!String(e?.code).includes('permission')) throw e; } // account not active: still let the parent sign in
}

// ---------------------------------------------------------------- data
// "Install as app" (PWA): Android/Chrome gives an install prompt; iPhone needs Share › Add to Home Screen.
let installEvt = null;
const isApp = () => matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
const isIOS = () => /iphone|ipad|ipod/i.test(navigator.userAgent);
window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installEvt = e; if (S.tab === 'home') liveRender(); setTimeout(installSheet, 1500); });
// Pops up by itself (login screen too): one tap on "Pasang" opens Chrome's install box. "Nanti" hides it for 3 days.
function installSheet() {
  let snooze = 0, done = false;
  try { snooze = Number(localStorage.getItem('pk_app_later') || 0); done = localStorage.getItem('pk_app_done') === '1'; } catch {}
  if (isApp() || done || snooze > Date.now() || document.getElementById('instsheet')) return;
  if (!installEvt && !isIOS()) return;
  const el = document.createElement('div');
  el.id = 'instsheet';
  el.innerHTML = `<div class="is-back"></div><div class="is-card" role="dialog" aria-label="Pasang app PerisaiKids">
    <img src="/img/icon-parent-512.png" alt="" width="72" height="72">
    <b>Pasang app PK Ibu Bapa</b>
    <span>Buka dashboard dengan satu tekan, skrin penuh macam app biasa.</span>
    ${installEvt ? '<button class="cta" id="is-go">Pasang sekarang</button>'
      : '<ol><li>Tekan butang <b>Share</b> di Safari (kotak dengan anak panah ke atas)</li><li>Pilih <b>Add to Home Screen</b>, kemudian <b>Add</b></li></ol><button class="cta" id="is-ok">Faham</button>'}
    <button class="link" id="is-later">Nanti</button></div>`;
  document.body.appendChild(el);
  const close = (later) => { if (later) { try { localStorage.setItem('pk_app_later', String(Date.now() + 3 * 86400000)); } catch {} } el.remove(); };
  el.querySelector('.is-back').onclick = () => close(true);
  el.querySelector('#is-later').onclick = () => close(true);
  const ok = el.querySelector('#is-ok'); if (ok) ok.onclick = () => close(true);
  const go = el.querySelector('#is-go');
  if (go) go.onclick = async () => { const e = installEvt; close(false); if (!e) return; e.prompt(); const c = await e.userChoice.catch(() => null); installEvt = null; if (c?.outcome !== 'accepted') { try { localStorage.setItem('pk_app_later', String(Date.now() + 3 * 86400000)); } catch {} } };
}
if (isIOS() && !isApp()) setTimeout(installSheet, 2500);
window.addEventListener('appinstalled', () => { installEvt = null; try { localStorage.setItem('pk_app_done', '1'); } catch {} toast('PerisaiKids dipasang di skrin utama ✓'); render(); });
function installCard() {
  let hide = false; try { hide = localStorage.getItem('pk_app_done') === '1'; } catch {}
  if (isApp() || hide || (!installEvt && !isIOS())) return '';
  return `<div class="card inst"><img src="/img/icon-parent-192.png" alt="" width="44" height="44"><div class="grow"><b>Pasang dashboard sebagai app</b><span>Buka terus ke dashboard, skrin penuh, dengan ikon PerisaiKids di skrin utama.</span></div>
    <div class="inst-act"><button class="cta" style="min-height:38px;padding:0 14px;font-size:14px" data-install>Pasang</button><button class="link" style="font-size:12.5px;padding:2px" data-installno>Nanti</button></div></div>`;
}

let loadTimer = null;
function listen(uid) {
  stopListeners();
  clearTimeout(loadTimer);
  loadTimer = setTimeout(() => { if (S.user && S.family === null && !S.loadErr) { S.loadErr = 'Sambungan ke pelayan terlalu lambat.'; S.slowLoad = true; render(); } }, 15000);
  unsubs.push(onSnapshot(doc(db, 'families', uid), (s) => { const first = S.family === null; clearTimeout(loadTimer); S.loadErr = ''; S.slowLoad = false; S.family = s.data() || {}; first ? render() : liveRender(); if (first) checkInvites();
    // Phones show the family PIN (behind the master password): keep a copy where they can read it.
    if (first && S.family.pin && !S.pinSynced) { S.pinSynced = true; setDoc(doc(db, 'families', uid, 'meta', 'lock'), { pinShow: S.family.pin }, { merge: true }).catch(() => {}); } },
    (e) => { S.loadErr = errMsg(e); render(); }));
  unsubs.push(onSnapshot(collection(db, 'families', uid, 'devices'), (s) => {
    const docs = s.docs.map((d) => ({ id: d.id, ...d.data() }));
    // A phone disconnected on the device itself (PerisaiKids v1.0.132+) leaves the list by itself: removed here.
    docs.filter((x) => x.status?.unpaired).forEach((x) => { if (!S.unpairGone?.[x.id]) { (S.unpairGone ||= {})[x.id] = 1; deleteDoc(devRef(x.id)).then(() => toast(`${x.name || 'Peranti'} telah diputuskan di peranti itu dan dibuang dari senarai`)).catch(() => {}); } });
    S.devices = docs.filter((x) => !x.status?.unpaired).sort((a, b) => (a.pairedAt?.toMillis?.() || 0) - (b.pairedAt?.toMillis?.() || 0));
    if (S.kid && S.kid !== 'all' && !S.devices.some((x) => x.id === S.kid) && S.unpairGone?.[S.kid]) { S.kid = null; S.tab = 'home'; }
    // "Minta masa tambahan" e-mails go to the address on the device record (only the parent can write it).
    const em = (S.user?.email || '').toLowerCase();
    if (em) S.devices.filter((x) => x.pe !== em).forEach((x) => updateDoc(devRef(x.id), { pe: em }).catch(() => {}));
    // Link from the e-mail: open that child's page.
    if (S.askLink && S.devices.some((x) => x.id === S.askLink)) { S.kid = S.askLink; S.tab = 'kid'; S.askLink = null; render(); }
    guardAlerts();
    liveRender();
  }, (e) => toast(errMsg(e))));
  unsubs.push(onSnapshot(query(collection(db, 'idns'), where('fid', '==', uid)), (s) => {
    S.iphones = s.docs.map((d) => ({ id: d.id, ...d.data() })).sort((a, b) => (a.at || 0) - (b.at || 0));
    loadSeen(true);
    if (S.modal === 'ios') render(); else liveRender();
  }, () => {}));
}
let evUnsub = null;
function listenEvents(on) {
  if (on && !evUnsub && S.user) {
    evUnsub = onSnapshot(query(collection(db, 'families', S.user.uid, 'events'), orderBy('at', 'desc'), limit(40)), (s) => {
      S.events = s.docs.map((d) => ({ id: d.id, ...d.data() })); if (S.tab === 'act') liveRender();
    }, () => {});
  } else if (!on && evUnsub) { evUnsub(); evUnsub = null; }
}
const devRef = (id) => doc(db, 'families', S.user.uid, 'devices', id);
// Push wake-up: tells the chosen phones to fetch their commands now, even with the screen off.
const PUSH_URL = 'https://script.google.com/macros/s/AKfycbxY7PM4VKJvPbXEq3djdMnsjtaVrgmT4u8TCVCADQJi2ZRjq5X8qbUoiau-H1-B0HHr/exec';
function wake(ids) {
  // A command to several devices at once: follow which ones get it (Status arahan card).
  if (ids.length > 1) { S.track = { ids: [...ids], since: Date.now() - 20000, t: Date.now(), label: '', ok: [] }; saveTrack(); }
  pushWake(ids);
}
function pushWake(ids) {
  const t = ids.map((id) => S.devices.find((x) => x.id === id)?.status?.fcm).filter(Boolean);
  if (!PUSH_URL || !t.length) return;
  fetch(PUSH_URL, { method: 'POST', mode: 'no-cors', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify({ t }) }).catch(() => {});
}
// More time / apps opened by the parent: lift an automatic internet cut (too many tries) at the same time.
// A cut the parent switched OFF on purpose stays.
function liftsAutoCut(dv, key, value) {
  const st = dv?.status || {};
  return (key === 'extra' || key === 'pause') && (value.min || 0) > 0 && st.netCutUntil > Date.now() && st.netCutBy !== 'parent';
}
// "Kunci pada jam…": the device stays open (like a Bonus, Disekat apps still closed) until the lock starts,
// even if its time or bonus runs out sooner. Sent next to the lock command.
const openTill = (from) => ({ min: Math.max(1, Math.ceil((from - Date.now()) / 60000)), keep: true });
async function sendCmd(id, key, value, msg, extra = {}) {
  const dv = S.devices.find((x) => x.id === id);
  const off = dv && !devState(dv).online;
  const at = Date.now(), ch = { ['cmd.' + key]: { ...value, n: nonce(), at } };
  Object.entries(extra).forEach(([k, v]) => { ch['cmd.' + k] = { ...v, n: nonce(), at }; });
  if (liftsAutoCut(dv, key, value)) { ch['cmd.netcut'] = { stop: true, n: nonce(), at }; msg += ' · internet dihidupkan semula'; }
  try { await updateDoc(devRef(id), ch); wake([id]); toast(off ? msg + '. Peranti luar talian: akan berkuat kuasa bila peranti ada internet.' : msg); }
  catch (e) { toast(errMsg(e)); }
}

// "Kunci pada jam…" in the Kunci sheet: the start time as epoch ms (today, or tomorrow if passed), or 0 = now.
function lockFromInput() {
  const v = document.getElementById('lockat')?.value;
  if (!v) return 0;
  const [h, mi] = v.split(':').map(Number), t = new Date();
  t.setHours(h, mi, 0, 0);
  if (t.getTime() <= Date.now() + 30000) t.setDate(t.getDate() + 1);
  return t.getTime();
}
// Phones ticked in the "several phones" card (all by default, remembered on this browser).
function selected() { return S.sel ? S.devices.filter((d) => S.sel.includes(d.id)) : S.devices; }
// Devices that are offline now get a command only when they are back online: say which ones.
function offNote(ids) {
  const off = ids.map((id) => S.devices.find((x) => x.id === id)).filter((x) => x && !devState(x).online).map((x) => x.name);
  return off.length ? ` · ${off.join(', ')} luar talian: berkuat kuasa bila ada internet` : '';
}
async function sendCmdAll(key, value, msg) {
  const ds = selected();
  if (!ds.length) return toast('Tandakan sekurang-kurangnya satu peranti');
  try {
    const b = writeBatch(db);
    const v = { ...value, n: nonce(), at: Date.now() };
    ds.forEach((d) => b.update(devRef(d.id), liftsAutoCut(d, key, value)
      ? { ['cmd.' + key]: v, 'cmd.netcut': { stop: true, n: nonce(), at: v.at } } : { ['cmd.' + key]: v }));
    await b.commit(); wake(ds.map((d) => d.id)); toast(msg + offNote(ds.map((d) => d.id)));
  } catch (e) { toast(errMsg(e)); }
}

// ---- Connection and command delivery ----
function agoTxt(ms) { const m = Math.round(ms / 60000); return m < 1 ? 'baru sahaja' : m < 60 ? m + ' minit lalu' : m < 1440 ? Math.round(m / 60) + ' jam lalu' : Math.round(m / 1440) + ' hari lalu'; }
// Green = reachable now, amber = quiet for a while (screen off, battery saver), red = offline.
function conn(d) {
  const { seen } = devState(d), age = seen ? Date.now() - seen : Infinity;
  if (age < ONLINE_MS) return ['on', 'Dalam talian'];
  if (age < 3 * 3600000) return ['late', 'Lewat · dilihat ' + agoTxt(age)];
  return ['off', seen ? 'Luar talian · dilihat ' + agoTxt(age) : 'Belum pernah bersambung'];
}
const connDot = (d) => { const [c, t] = conn(d); return `<i class="cdot ${c}" role="img" aria-label="${t}" title="${t}"></i>`; };
const ACKED = ['lock', 'pause', 'web'];
// Has this device applied the commands sent since `since`? Phones report exactly which lock/pause/web command they
// applied (ack); for the rest (and older apps), a report from the phone after the command was sent.
function trackState(d, since) {
  const cmds = Object.entries(d.cmd || {}).filter(([, c]) => c && c.at >= since);
  const st = d.status || {}, ack = st.ack || null, { seen } = devState(d);
  const done = cmds.length && cmds.every(([k, c]) => (ack && ACKED.includes(k) && k in ack ? ack[k] === c.n : seen >= c.at));
  return done ? 'ok' : conn(d)[0] === 'on' ? 'wait' : 'off';
}
function saveTrack() { try { S.track ? localStorage.setItem('pk_track', JSON.stringify(S.track)) : localStorage.removeItem('pk_track'); } catch {} }
function trackCard() {
  if (S.track === undefined) { try { S.track = JSON.parse(localStorage.getItem('pk_track') || 'null'); } catch { S.track = null; } }
  const t = S.track;
  if (!t) return '';
  if (Date.now() - t.t > 24 * 3600000) { S.track = null; saveTrack(); return ''; }
  const rows = t.ids.map((id) => S.devices.find((x) => x.id === id)).filter(Boolean).map((d) => [d, trackState(d, t.since)]);
  if (!rows.length) return '';
  // A device that was waiting has it now: say so (not for the ones that answer within the first minute).
  rows.forEach(([d, s]) => {
    if (s !== 'ok' || t.ok.includes(d.id)) return;
    t.ok.push(d.id);
    if (Date.now() - t.t > 60000) setTimeout(() => toast(`✅ ${d.name}: arahan sudah sampai`), 0);
  });
  saveTrack();
  const n = rows.filter(([, s]) => s === 'ok').length, label = esc(t.label || 'Arahan');
  if (n === rows.length) {
    if (Date.now() - t.t > 10 * 60000) { S.track = null; saveTrack(); return ''; }
    return `<div class="trk all"><span>✅ <b>${label}</b> sampai ke semua ${n} peranti</span><button class="link" data-trackclose aria-label="Tutup status arahan">Tutup</button></div>`;
  }
  const txt = { ok: '✅ Sampai', wait: '⏳ Menunggu pengesahan' };
  const off = rows.filter(([, s]) => s === 'off');
  return `<div class="trk" aria-live="polite">
    <div class="trk-h"><span><b>Status arahan:</b> ${label}</span><span class="trk-n">${n}/${rows.length} sampai</span></div>
    ${rows.map(([d, s]) => `<div class="trk-r">${connDot(d)}<b>${esc(d.name)}</b><span class="${s}">${s === 'off' ? '📴 ' + conn(d)[1] + ' · berkuat kuasa bila bersambung' : txt[s]}</span></div>`).join('')}
    ${off.length ? '<p class="trk-tip">Peranti luar talian akan menerima arahan sebaik ada internet. Kalau kerap berlaku, di telefon itu tetapkan <b>Bateri › PerisaiKids › Tiada had</b>.</p>' : ''}
    <div class="trk-b"><button class="link" data-trackretry>Cuba semula</button><button class="link" data-trackclose>Tutup</button></div></div>`;
}

// ---- Simpler PerisaiKids (2027): daily limits, Kunci penuh, Mod Bebas and the internet switch are gone from the
// dashboard. Once per family, turn them off on the devices that still have them, so nothing stays on that the
// parent can no longer see or change.
async function migrateSimple() {
  if (S.migrating || !S.user || !S.family || S.family.simpleV1 || !S.devices.length) return;
  S.migrating = true;
  try {
    const b = writeBatch(db), at = Date.now(), now = Date.now();
    S.devices.forEach((x) => {
      const st = x.status; if (!st) return;
      const c = st.cfg || {}, ch = {};
      if (c.entOn !== false && ((st.limitMin || 0) > 0 || st.limitZero)) {
        const cat = catsFrom(x.id), pick = (k) => Object.keys(cat).filter((p) => cat[p] === k);
        ch['cmd.rules'] = { ent: pick('ent'), blk: pick('blk'), alw: pick('alw'), lim: c.lim ?? 60, entOn: false, all: true, n: nonce(), at };
      }
      if (st.hard) { ch['cmd.hard'] = { on: false, n: nonce(), at }; ch['cmd.lock'] = { min: -1, n: nonce(), at }; }
      if (st.netCutUntil > now && st.netCutBy === 'parent') ch['cmd.netcut'] = { stop: true, n: nonce(), at };
      if (st.paused && !st.pauseKeep) ch['cmd.pause'] = { min: 0, n: nonce(), at };
      if (Object.keys(ch).length) b.update(devRef(x.id), ch);
    });
    b.set(doc(db, 'families', S.user.uid), { simpleV1: true }, { merge: true });
    await b.commit();
    S.family = { ...S.family, simpleV1: true };
  } catch (e) { console.warn('simpleV1', e); }
  S.migrating = false;
}

// Rotating family PIN (like an authenticator app): dashboard and phones work out the same 4 digits from a shared key
// and the time, so no server is needed and phones offline still know it. Code = HMAC-SHA256(key, window) → 4 digits.
const rotCfg = () => { const r = S.family?.pinRot || {}; return r.every > 0 && r.key ? r : null; };
async function rotCode(key, every, t = Date.now()) {
  const w = Math.floor(t / (every * 60000));
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const b = new Uint8Array(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(String(w))));
  const n = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  return String(n % 10000).padStart(4, '0');
}
const rotLeftMin = (every) => { const p = every * 60000; return Math.ceil((p - (Date.now() % p)) / 60000); };
const rotLabel = (m) => (m < 60 ? `${m} minit` : m % 60 === 0 ? `${m / 60} jam` : `${Math.floor(m / 60)} jam ${m % 60} minit`);
const ROT_MORE = [15, 45, 90, 180, 240, 360, 480, 720, 1440];
const hhmm = (t) => new Date(t).toLocaleTimeString('ms-MY', { hour: 'numeric', minute: '2-digit' });
// Sites allowed past the family web filter, for every phone (phones read it from meta/lock).
const ALLOW_BUILTIN = ['wasap.my', 'wa.me', 'whatsapp.com'];
const cleanHost = (v) => String(v || '').trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/^www\./, '').split(/[/?#:\s]/)[0];
function allowCard() {
  const list = S.family?.webAllow || [];
  return `<div class="card" style="gap:10px"><b style="font-size:15px;color:#1E1B4B">Laman web dibenarkan</b>
    <p class="pinc-sub" style="margin:0">Laman yang tersekat oleh penapis tapi selamat (contohnya laman sekolah atau link kerja). Dibenarkan di semua peranti anak.</p>
    <div class="allow-list">${ALLOW_BUILTIN.map((d) => `<span class="allow-chip fixed">${d}</span>`).join('')}${list.map((d) => `<span class="allow-chip">${esc(d)}<button aria-label="Buang ${esc(d)}" data-unallow="${esc(d)}">✕</button></span>`).join('')}</div>
    <form id="allowform" class="allow-add"><input id="allowin" placeholder="contoh: sekolahku.edu.my" autocomplete="off" autocapitalize="none" inputmode="url"><button class="cta" type="submit">Tambah</button></form>
    <span style="font-size:12px;color:#94A3B8">Perlu PerisaiKids v1.0.96 ke atas di peranti anak.</span></div>`;
}
// Popup on the child's device for a Bonus or a lock set for later (and the 5-minute warning). On unless turned off.
function popupCard() {
  const on = S.family?.headsPopup !== false;
  return `<div class="card" style="gap:10px"><div style="display:flex;align-items:center;justify-content:space-between;gap:12px">
    <b style="font-size:15px;color:#1E1B4B">Popup makluman di peranti anak</b>
    <button data-hpop="${on ? 'off' : 'on'}" aria-pressed="${on}" style="min-width:64px;padding:6px 14px;border-radius:999px;border:0;font-weight:700;cursor:pointer;${on ? 'background:#16A34A;color:#fff' : 'background:#E2E8F0;color:#475569'}">${on ? 'ON' : 'OFF'}</button></div>
    <p class="pinc-sub" style="margin:0">Bila penjaga beri Bonus atau tetapkan masa kunci, makluman dipaparkan di tengah skrin peranti anak. Anak perlu tekan OK untuk teruskan. Bila OFF, hanya notifikasi biasa dipaparkan.</p>
    <span style="font-size:12px;color:#94A3B8">Perlu PerisaiKids v1.0.123 ke atas di telefon anak.</span></div>`;
}
async function saveAllow(list) {
  const uid = S.user.uid, b = writeBatch(db);
  b.set(doc(db, 'families', uid), { webAllow: list }, { merge: true });
  b.set(doc(db, 'families', uid, 'meta', 'lock'), { webAllow: list }, { merge: true });
  (S.iphones || []).forEach((p) => b.update(doc(db, 'idns', p.id), { allow: list }));
  await b.commit();
}

// ---------- iPhone / iPad (Smart DNS) ----------
// Each iPhone has a secret token: its profile points at DNS_HOST/q/<token>, and its rules live in idns/<token>.
const DNS_HOST = 'https://perisaikids-dns.uruspay-sistem.workers.dev';
const IOS_APPS = [['tiktok', 'TikTok'], ['youtube', 'YouTube'], ['instagram', 'Instagram'], ['facebook', 'Facebook & Messenger'], ['snapchat', 'Snapchat'], ['x', 'X (Twitter)'], ['threads', 'Threads'],
  ['roblox', 'Roblox'], ['mlbb', 'Mobile Legends'], ['freefire', 'Free Fire'], ['pubg', 'PUBG Mobile'], ['minecraft', 'Minecraft'], ['netflix', 'Netflix'], ['discord', 'Discord'], ['telegram', 'Telegram'], ['twitch', 'Twitch']];
const iosName = (k) => (IOS_APPS.find((a) => a[0] === k) || [k, k])[1];
const iosOff = (p) => p.off && (!p.offUntil || p.offUntil > Date.now());
const iosUrl = (t) => `${DNS_HOST}/p/${t}`;
// Android TV (PerisaiKids TV app) uses the same Smart DNS rules as an iPhone: idns/<token> with kind 'tv'.
const isTv = (p) => p?.kind === 'tv';
const devWord = (p) => (isTv(p) ? 'TV' : 'iPhone');
const tvCode = (t) => String(t).match(/.{1,4}/g).join('-');

// ---- "Profil tidak aktif": when each iPhone/TV's DNS last reached the Smart DNS (saved there every ~20 min).
// Kunci penuh with a start time or a length (older apps only know "on until opened").
const HARD_TIMED = '1.0.119';
const LOCK_AT_PHONE = '1.0.113', LOCK_AT_PC = '1.0.7';
const lockAtOk = (x) => !!x?.status?.appVersion && verNum(x.status.appVersion) >= verNum(isPC(x) ? LOCK_AT_PC : LOCK_AT_PHONE);
function hardPlan(min) {
  const from = lockFromInput() || 0, start = from || Date.now(), until = min > 0 ? start + min * 60000 : 0;
  const len = min > 0 ? (min >= 60 ? min / 60 + ' jam' : min + ' minit') : '';
  const msg = '🔒 Kunci penuh' + (from ? ' bermula ' + jam(from) : '') + (until ? ' hingga ' + jam(until) : from ? ' sehingga dibuka' : ': skrin dipadam, semua app dan internet ditutup') + (len ? ` (${len})` : '');
  return { cmd: { on: true, ...(from ? { from } : {}), ...(until ? { until } : {}) }, timed: !!(from || until), msg };
}
const IOS_IDLE = 2 * 3600000, SEEN_START = Date.UTC(2026, 11, 19, 13, 35);
let seenFetchedAt = 0;
async function loadSeen(force) {
  const ids = (S.iphones || []).map((p) => p.id);
  if (!ids.length || (!force && Date.now() - seenFetchedAt < 120000)) return;
  seenFetchedAt = Date.now();
  try {
    const r = await fetch(`${DNS_HOST}/s?t=${ids.join(',')}`, { cache: 'no-store' });
    if (r.ok) { S.iosSeen = await r.json(); liveRender(); }
  } catch (e) { /* no answer: show nothing rather than a wrong warning */ }
}
// null = not known yet; else { bad, text }.
function seenInfo(p) {
  const all = S.iosSeen;
  if (!all || !(p.id in all)) return null;
  const t = all[p.id];
  // Tracking started on SEEN_START: give devices that were asleep then time to show up before warning.
  if (!t) return Date.now() - Math.max(p.at || 0, SEEN_START) > (p.at > SEEN_START ? 30 * 60000 : IOS_IDLE)
    ? { bad: true, text: `Profil belum aktif · ${devWord(p)} belum bersambung ke Smart DNS` }
    : { bad: false, text: 'Menunggu sambungan pertama ke Smart DNS' };
  const m = Math.round((Date.now() - t) / 60000);
  if (m < 25) return { bad: false, text: 'Smart DNS aktif · penapis web aktif' };
  const ago = m < 60 ? m + ' min lalu' : m < 1440 ? Math.round(m / 60) + ' jam lalu' : new Date(t).toLocaleDateString('ms-MY');
  return Date.now() - t > IOS_IDLE ? { bad: true, text: 'Profil mungkin tidak aktif · kali terakhir ' + ago } : { bad: false, text: 'Smart DNS · dilihat ' + ago };
}
const seenSmall = (p) => { const i = seenInfo(p); return `<small${i?.bad ? ' style="color:#B91C1C;font-weight:700"' : ''}>${i ? (i.bad ? '⚠ ' : '') + esc(i.text) : 'Smart DNS · penapis web aktif'}</small>`; };
function seenWarn(p) {
  const i = seenInfo(p);
  if (!i?.bad) return '';
  const steps = isTv(p)
    ? '1. Pastikan TV bersambung ke internet.<br>2. Buka app <b>PerisaiKids TV</b> dan pastikan tertulis <b>Perlindungan aktif</b>. Jika tidak, tekan <b>Hidupkan perlindungan</b>.'
    : `Di ${devWord(p)}, buka Settings › General › VPN, DNS &amp; Device Management:<br>1. Tekan <b>DNS</b> dan pilih <b>PerisaiKids · ${esc(p.name || '')}</b>.<br>2. Buang profil PerisaiKids yang lama dan app kawalan lain yang memasang VPN.<br>3. Matikan WiFi, kemudian hidupkan semula.`;
  return `<div class="info" style="background:#FEE2E2;color:#7F1D1D;border:0;font-size:13.5px;line-height:1.6"><b>⚠ ${esc(i.text)}</b><br>Kunci, Bonus dan sekatan app tidak berkesan selagi profil tidak aktif.<br>${steps}</div>`;
}
function newToken() { const a = crypto.getRandomValues(new Uint8Array(20)); return [...a].map((n) => 'abcdefghijklmnopqrstuvwxyz0123456789'[n % 36]).join(''); }
const IPH = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#5B3FC4" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/></svg>';
// The iPhone's state, worded like the other devices: [chip, colour, big text, line under it, what happens next].
function iosState(p) {
  const off = iosOff(p), bonus = !off && iosBonus(p), apps = p.apps || [], now = Date.now();
  const left = (u) => fmt(Math.max(1, Math.ceil((u - now) / 60000)));
  if (off) return ['DIKUNCI', '#1E1B4B', p.offUntil ? left(p.offUntil) : 'Dikunci', p.offUntil ? 'baki kunci' : 'sehingga dibuka oleh penjaga',
    `Internet ditutup${p.offUntil ? ' hingga ' + jam(p.offUntil) : ''}. ` + (isTv(p) ? 'App di TV tidak dapat memuatkan kandungan.' : 'WhatsApp, panggilan dan perkhidmatan Apple masih boleh digunakan.')];
  if (bonus) return ['BONUS', '#B45309', left(p.bonusUntil), 'baki bonus',
    `Hingga ${jam(p.bonusUntil)}, kemudian ikut peraturan semula. Laman tidak sesuai untuk kanak-kanak tetap disekat.`];
  return ['IKUT PERATURAN', '#15803D', 'Dilindungi', `${apps.length ? apps.length + ' app disekat' : 'Tiada app disekat'} · penapis web aktif`,
    'Internet dibenarkan, kecuali app yang disekat dan laman tidak sesuai untuk kanak-kanak.'];
}
// Kunci · Peraturan · Bonus, the same switch as Android and PC. id: the iPhone the buttons act on.
function iosSegs(p) {
  const off = iosOff(p), bonus = !off && iosBonus(p);
  const seg = (k, icon, label, on) => `<button class="pk-seg ${{ lock: 'k', normal: 'b', bonus: 'f' }[k]}${on ? ' on' : ''}" data-iosmode="${k}" data-iosid="${p.id}">${ico(icon, on ? '#fff' : '#1E1B4B', 18)}${label}</button>`;
  return `<div class="pk-segs" role="group" aria-label="Mod ${esc(p.name || 'iPhone')}">${seg('lock', 'lock', 'Kunci', off)}${seg('normal', 'set', 'Peraturan', !off && !bonus)}${seg('bonus', 'time', 'Bonus', bonus)}</div>`;
}
// Home card for an iPhone, built from the same pieces as an Android or PC card:
// coloured state header, a white box (blocked apps instead of screen time) and the device box with its buttons.
function iosCard(p) {
  const off = iosOff(p), bonus = !off && iosBonus(p), apps = p.apps || [], now = Date.now();
  const left = (u) => fmt(Math.max(1, Math.ceil((u - now) / 60000)));
  const [k, icon, label, word] = off ? ['closed', '🔒', 'Dikunci' + (p.offUntil ? ' · hingga ' + jam(p.offUntil) : ''), 'TERTUTUP']
    : bonus ? ['free', '⌛', 'Bonus · baki ' + left(p.bonusUntil), 'BOLEH GUNA']
    : ['open', '✅', 'Ikut peraturan', 'BOLEH GUNA'];
  const next = off ? (p.offUntil ? 'Dibuka semula pada ' + jam(p.offUntil) : 'Dikunci sehingga dibuka oleh penjaga')
    : bonus ? 'Hingga ' + jam(p.bonusUntil) + ', kemudian ikut peraturan'
    : 'Internet dibenarkan kecuali app yang disekat';
  const color = off ? '#1E1B4B' : bonus ? '#B45309' : '#4338CA';
  const btn = (mode, ic, txt, on) => `<button class="fl-btn${on ? ' on' : ''}" data-iosmode="${mode}" data-iosid="${p.id}">${ico(ic, on ? '#fff' : '#3730A3', 18)}${txt}</button>`;
  // Same short card as the Android and PC devices on the home list.
  const cbtn = (mode, ic, txt, on) => `<button class="cc-btn${on ? ' on' : ''}" data-iosmode="${mode}" data-iosid="${p.id}">${ico(ic, on ? '#fff' : '#3730A3', 16)}${txt}</button>`;
  const sw = seenWarn(p) ? (isTv(p) ? 'TV tiada sambungan' : 'Profil belum aktif') : '';
  const [cdot, ctxt] = sw ? ['off', sw] : ['on', devWord(p)];
  return `<div class="cc s-${k}">
    <button class="cc-main" data-ios="${p.id}" aria-label="${esc(p.name || devWord(p))}: ${esc(label)}">
      <span class="cc-ic">${ico(isTv(p) ? 'tv' : 'phone', '#334155', 22)}<i class="cdot ${cdot}" role="img" aria-label="${esc(ctxt)}" title="${esc(ctxt)}"></i></span>
      <span class="cc-txt"><b>${esc(p.name || devWord(p))} <small class="cc-bat">${devWord(p)}</small></b>
        <small class="cc-st">${icon} ${esc(label)}${apps.length ? ' · ' + apps.length + ' app disekat' : ''}</small>
        ${sw ? `<small class="cc-warn">● ${esc(sw)}</small>` : ''}</span>
    </button>
    <div class="cc-act">${off ? cbtn('normal', 'unlock', 'Buka kunci', true) : cbtn('lock', 'lock', 'Kunci', false)}
      ${bonus ? cbtn('normal', 'check', 'Tamatkan bonus', true) : cbtn('bonus', 'time', 'Bonus', false)}</div>
  </div>`;
  // eslint-disable-next-line no-unreachable
  return `<div class="fl-card s-${k}"><div class="fl-st s-${k}"><span>${icon}</span><b>${esc(label)}</b><em>${word}</em></div>
    <button class="fl-use" data-ios="${p.id}"><div class="grow"><b>${apps.length}</b><span>App disekat</span></div>
      <div class="fl-apps">${apps.slice(0, 3).map((a) => `<i title="${esc(iosName(a))}">${esc(iosName(a)[0])}</i>`).join('')}</div></button>
    <div class="fl-dev"><button data-ios="${p.id}" class="fl-devrow">${ico(isTv(p) ? 'tv' : 'phone', '#334155', 30)}
      <div class="grow"><b>${esc(p.name || devWord(p))} <small class="pcchip">${devWord(p)}</small></b><span style="color:${color}">${next}</span>${seenSmall(p)}</div>
      ${ico('chev', '#94A3B8', 20)}</button>
      <div class="fl-btns">${off ? btn('normal', 'unlock', 'Buka kunci', true) : btn('lock', 'lock', 'Kunci', false)}
        ${bonus ? btn('normal', 'check', 'Tamatkan bonus', true) : btn('bonus', 'time', 'Bonus', false)}</div></div></div>`;
}
// One iPhone's own page, laid out like an Android or PC device page.
function iosPage() {
  const p = (S.iphones || []).find((x) => x.id === S.ios);
  if (!p) { S.tab = 'home'; return home(); }
  const [chip, cc, big, sub, next] = iosState(p), apps = p.apps || [];
  const row = (attr, icon, title, s, color) => `<button class="li" ${attr}><span class="fl-ic">${ico(icon, color || '#4338CA', 20)}</span><span class="t"><b>${title}</b><span>${s}</span></span>${ico('chev', '#94A3B8', 18)}</button>`;
  return `<div class="v2bar"><button class="back" aria-label="Kembali" data-tab="home">${back}</button>
      <span class="fl-ic" style="background:#EDE7FF">${isTv(p) ? ico('tv', '#5B3FC4', 20) : IPH}</span>
      <div class="grow"><h1>${esc(p.name || devWord(p))}</h1><small>${isTv(p) ? 'Android TV · app PerisaiKids TV' : 'iPhone · Smart DNS · profil dipasang'}</small></div></div>
  <div class="body">
    ${seenWarn(p)}
    <div class="pk-lbl">STATUS &amp; MOD</div>
    <div class="card pk-time" style="gap:6px">
      <span style="align-self:flex-start;font-size:11.5px;font-weight:800;letter-spacing:.6px;padding:4px 9px;border-radius:999px;background:#F1EEF9;color:${cc}">${chip}</span>
      <div class="pk-big" style="margin-top:8px">${big}</div>
      <span style="font-size:14px;color:#475569">${sub}</span>
      <span style="font-size:14px;color:#1E1B4B;line-height:1.45;margin:6px 0 8px">${next}</span>
      ${iosSegs(p)}</div>
    <div class="pk-lbl">TETAPAN</div>
    <div class="list">
      ${row('data-modal="iosapps"', 'ban', 'Sekat app', apps.length ? esc(apps.map(iosName).join(', ')) : 'Tiada app disekat · tekan untuk pilih', '#B91C1C')}
      ${row('data-modal="iosytr"', 'web', 'Mod Terhad YouTube', YTR_NAME[p.ytr || 0] + (p.ytr ? ' · video tidak sesuai disembunyikan' : ' · tekan untuk hidupkan'), p.ytr ? '#15803D' : '#64748B')}
      <div class="li"><span class="fl-ic">${ico('web', '#15803D', 20)}</span><span class="t"><b>Penapis web</b><span>ON · laman tidak sesuai untuk kanak-kanak disekat</span></span></div>
      ${isTv(p) ? `<div class="li"><span class="fl-ic">${ico('tv', '#64748B', 20)}</span><span class="t"><b>Kod TV</b><span>${tvCode(p.id)} · dipaparkan dalam app PerisaiKids TV</span></span></div>`
        : row('data-modal="iosqr"', 'set', 'Profil iPhone', 'Dipasang · QR untuk pasang semula', '#64748B')}
    </div>
    <div class="info" style="font-size:13px;line-height:1.5">Pada ${devWord(p)}, PerisaiKids mengawal <b>penggunaan internet</b>. Had masa skrin, jadual dan kata kunci disekat hanya tersedia pada Android dan PC.</div>
    <div class="list">
      <button class="li" data-iosdel="${S.iosDelAsk ? 'yes' : 'ask'}">${ico('ban', '#B91C1C')}<span class="t"><b style="color:#991B1B">${S.iosDelAsk ? 'Tekan sekali lagi untuk buang' : 'Buang ' + devWord(p) + ' dari dashboard'}</b><span>${isTv(p) ? 'Buang juga app PerisaiKids TV di TV itu selepas ini' : 'Buang juga profil di iPhone itu selepas ini'}</span></span></button>
    </div>
  </div>`;
}
let qrLib = null;
function loadQr() { return qrLib || (qrLib = new Promise((ok, no) => { const s = document.createElement('script'); s.src = 'https://cdnjs.cloudflare.com/ajax/libs/qrcode-generator/1.4.4/qrcode.min.js'; s.onload = () => ok(window.qrcode); s.onerror = no; document.head.appendChild(s); })); }
function drawQr(text) {
  loadQr().then((qrcode) => { const q = qrcode(0, 'M'); q.addData(text); q.make(); const e = document.getElementById('iosqr'); if (e) e.innerHTML = q.createSvgTag({ cellSize: 5, margin: 2, scalable: true }); }).catch(() => {});
}
function iosProfileBox(t) {
  setTimeout(() => drawQr(iosUrl(t)), 0);
  return `<div style="display:flex;flex-direction:column;gap:10px;align-items:center">
    <div id="iosqr" style="width:190px;height:190px;background:#fff;border-radius:14px;padding:4px"></div>
    <span style="font-size:13px;color:#475569;text-align:center;line-height:1.5">Imbas QR ini dengan <b>kamera iPhone anak</b>, atau jika anda sedang guna iPhone anak, tekan butang di bawah.</span>
    <a class="cta" href="${iosUrl(t)}" style="display:flex;align-items:center;justify-content:center;text-decoration:none;background:#EEF2FF;color:#3730A3;font-size:15px">Pasang profil di iPhone ini</a></div>
    <ol style="margin:0;padding-left:20px;color:#334155;font-size:14px;line-height:1.7">
      <li>Buka dalam <b>Safari</b>, tekan <b>Allow</b>.</li>
      <li><b>Settings › Profile Downloaded › Install</b>, masukkan kod laluan iPhone.</li>
      <li>Jika ada profil PerisaiKids lama, buang dulu: <b>Settings › General › VPN &amp; Device Management</b>.</li>
      <li>Supaya anak tak buang profil: <b>Screen Time › Content &amp; Privacy Restrictions</b>, set <b>Passcode Changes</b> dan <b>Account Changes</b> kepada <b>Don't Allow</b>, dengan kod Screen Time yang anak tak tahu.</li>
    </ol>`;
}
// iPhone modes, same as other devices: Kunci (internet off except WhatsApp and Apple), Ikut peraturan, Bonus (blocked apps open for a while).
const iosBonus = (p) => (p.bonusUntil || 0) > Date.now();
function iosModeCard(p, off) {
  const bonus = !off && iosBonus(p);
  const seg = (k, icon, label, on) => `<button class="pk-seg ${{ lock: 'k', normal: 'b', bonus: 'f' }[k]}${on ? ' on' : ''}" data-iosmode="${k}">${ico(icon, on ? '#fff' : '#1E1B4B', 18)}${label}</button>`;
  const status = off ? `<div class="info" style="background:#FEE2E2;color:#991B1B;border:0">🔒 Dikunci${p.offUntil ? ' hingga ' + jam(p.offUntil) : ' sehingga dibuka'}. Internet ditutup kecuali WhatsApp, panggilan dan perkhidmatan Apple.</div>`
    : bonus ? `<div class="info" style="background:#FEF3C7;color:#78350F;border:0">⏳ Bonus hingga ${jam(p.bonusUntil)}. App yang disekat dibuka; laman tidak sesuai untuk kanak-kanak tetap disekat.</div>`
    : '<div class="info" style="background:#DCFCE7;color:#14532D;border:0">✓ Ikut peraturan: app yang disekat dan penapis web berjalan seperti biasa.</div>';
  return `<div class="card" style="gap:10px;margin:0"><b style="font-size:15px">Mod peranti</b>
    <div class="pk-segs" role="group" aria-label="Mod iPhone">${seg('lock', 'lock', 'Kunci', off)}${seg('normal', 'set', 'Ikut peraturan', !off && !bonus)}${seg('bonus', 'time', 'Bonus', bonus)}</div>
    ${status}
  </div>`;
}
function iosView() {
  const p = (S.iphones || []).find((x) => x.id === S.ios); if (!p) return '<h2>iPhone tidak dijumpai</h2>';
  const apps = p.apps || [], off = iosOff(p);
  if (S.iosShowQr) return `<h2>Profil · ${esc(p.name)}</h2>${iosProfileBox(p.id)}<button class="link" data-iosqr="0">‹ Kembali</button>`;
  return `<h2>${esc(p.name)}</h2>
    ${iosModeCard(p, off)}
    <div class="card" style="gap:8px;margin:0"><b style="font-size:15px">Sekat app</b><span style="font-size:13px;color:#475569">Tekan untuk sekat atau benarkan. Berkuat kuasa dalam 1 hingga 3 minit.</span>
      <div class="kids" style="flex-wrap:wrap">${IOS_APPS.map(([k, l]) => { const on = apps.includes(k); return `<button aria-pressed="${on}" data-iosapp="${k}" style="${on ? 'background:#FEE2E2;color:#991B1B;border-color:#FCA5A5' : ''}">${on ? '🚫 ' : ''}${l}</button>`; }).join('')}</div>
    </div>
    <div class="card" style="gap:8px;margin:0"><b style="font-size:15px">Mod Terhad YouTube</b><span style="font-size:13px;color:#475569">${YTR_INFO}</span>
      ${ytrBtns(p.ytr || 0, 'data-iosytr')}
    </div>
    <div class="info" style="font-size:13px;line-height:1.5">Laman tidak sesuai untuk kanak-kanak sentiasa ditapis. Had masa dan kunci skrin iPhone: guna <b>Screen Time</b> Apple.</div>
    <button class="cta" style="background:#EEF2FF;color:#3730A3" data-iosqr="1">QR profil (pasang semula)</button>
    <button class="link" style="color:#B91C1C" data-iosdel="${S.iosDelAsk ? 'yes' : 'ask'}">${S.iosDelAsk ? 'Tekan sekali lagi untuk buang iPhone ini' : 'Buang iPhone ini dari dashboard'}</button>`;
}
// YouTube Restricted Mode, enforced by the web filter (Android VPN, iPhone Smart DNS): 0 off, 1 moderate, 2 strict.
const YTR = [[0, 'Tutup'], [1, 'Sederhana'], [2, 'Ketat']];
const YTR_NAME = { 0: 'Tutup', 1: 'Sederhana', 2: 'Ketat' };
const YTR_INFO = 'YouTube menyembunyikan video yang tidak sesuai untuk kanak-kanak, dan anak tidak boleh mematikannya. Ketat menapis lebih banyak. Komen YouTube biasanya turut disembunyikan. Berkuat kuasa selepas YouTube ditutup dan dibuka semula.';
const ytrBtns = (cur, attr) => `<div class="kids" style="flex-wrap:wrap">${YTR.map(([v, l]) => `<button aria-pressed="${cur === v}" ${attr}="${v}" style="${cur === v ? 'background:#4F46E5;color:#fff;border-color:#4F46E5' : ''}">${l}</button>`).join('')}</div>`;
const ytrOf = (d) => (S.ytrPend?.[d?.id] ?? d?.status?.cfg?.ytr ?? 0);
async function iosSave(fields, msg) {
  try { await updateDoc(doc(db, 'idns', S.ios), fields); if (msg) toast(msg); } catch (e) { toast(errMsg(e)); }
}

// Family PIN card: digits in tiles, and when it changes by itself a progress bar to the next change.
function pinCard(pin, rot) {
  const shown = rot ? S.rotPin : pin;
  const digits = (S.showPin && shown ? String(shown) : '••••').split('');
  const p = rot ? rot.every * 60000 : 0, done = rot ? (Date.now() % p) / p : 0;
  const seg = [[0, 'OFF'], [30, '30 min'], [60, '1 jam'], [120, '2 jam']];
  const custom = rot && !seg.some(([m]) => m === rot.every);
  return `<div class="card pinc">
    <div class="pinc-top"><span class="lbl" style="margin:0">PIN KELUARGA</span>${rot ? `<span class="pinc-chip">● Auto · setiap ${rotLabel(rot.every)}</span>` : '<span class="pinc-chip off">PIN tetap</span>'}</div>
    <div class="pinc-row"><div class="pinc-digits${S.showPin && shown ? '' : ' hid'}">${digits.map((d) => `<span>${esc(d)}</span>`).join('')}</div>
      <div class="pinc-act"><button class="pinc-btn" data-showpin>${S.showPin ? 'Sorok' : 'Tunjuk'}</button>${rot ? '' : '<button class="pinc-btn alt" data-go="pin">Tukar</button>'}</div></div>
    ${rot ? `<div class="pinc-bar"><i style="width:${Math.round(done * 100)}%"></i></div>
      <div class="pinc-meta"><span>PIN baru dalam <b>${rotLeftMin(rot.every)} min</b></span><span>Bertukar ${hhmm(Date.now() + rotLeftMin(rot.every) * 60000)}</span></div>` : ''}
    <p class="pinc-sub" style="margin:4px 0 0">PIN ini digunakan di skrin kunci telefon anak untuk membuka selama 30 minit.</p>
  </div>`;
}
let rotTimer = null;
async function refreshRot() {
  const r = rotCfg();
  const code = r ? await rotCode(r.key, r.every) : '';
  if (code !== S.rotPin) { S.rotPin = code; if (S.tab === 'acc' && !S.modal) render(); }
  if (r && !rotTimer) rotTimer = setInterval(refreshRot, 20000);
  if (!r && rotTimer) { clearInterval(rotTimer); rotTimer = null; }
}
async function setRotation(every) {
  const uid = S.user.uid;
  const key = every > 0 ? (rotCfg()?.key || Array.from(crypto.getRandomValues(new Uint8Array(16)), (x) => x.toString(16).padStart(2, '0')).join('')) : '';
  const b = writeBatch(db);
  b.set(doc(db, 'families', uid), { pinRot: { every, key } }, { merge: true });
  b.set(doc(db, 'families', uid, 'meta', 'lock'), { rotEvery: every, rotKey: key }, { merge: true });
  await b.commit();
}

async function setFamilyPin(pin) {
  const h = await hashNew(pin);
  const uid = S.user.uid;
  await runTransaction(db, async (tx) => {
    const lref = doc(db, 'families', uid, 'meta', 'lock');
    const cur = (await tx.get(lref)).data() || {};
    tx.set(lref, { pinSalt: h.salt, pinHash: h.hash, pinShow: pin, pinVersion: (cur.pinVersion || 0) + 1, pinAt: Date.now() }, { merge: true });
    tx.set(doc(db, 'families', uid), { pin, pinAt: serverTimestamp() }, { merge: true });
  });
}

// Codes made on the dashboard: the child's phone claims one by creating pairings/{code}; finish it here.
let invBusy = false;
async function checkInvites() {
  const inv = S.family?.invites; if (!inv || invBusy || !S.user) return;
  const live = Object.entries(inv); if (!live.length) return;
  invBusy = true;
  try {
    const left = { ...inv }; let changed = false, joined = '';
    for (const [code, v] of live) {
      if ((v.exp || 0) + 24 * 3600000 < Date.now()) { delete left[code]; changed = true; continue; }
      const p = await getDoc(doc(db, 'pairings', code)).catch(() => null);
      if (!p || !p.exists() || p.data().fid || !p.data().join) continue;
      await pairDevice(code, v.name).catch(() => null);
      delete left[code]; changed = true; joined = v.name || p.data().model || 'Peranti anak';
    }
    if (changed) await updateDoc(doc(db, 'families', S.user.uid), { invites: left });
    if (joined) { if (S.modal === 'invite') S.invJoined = joined; toast(`✅ ${joined} sudah bersambung`); render(); }
  } finally { invBusy = false; }
}
setInterval(() => { if (document.visibilityState === 'visible') checkInvites(); }, 15000);
// While the Tambah peranti sheet is open: look every 3 seconds, and keep the countdown and code fresh.
setInterval(() => { if (S.modal === 'invite' && document.visibilityState === 'visible') { checkInvites(); if (!liveInvite()) ensureInvite(); } }, 3000);
setInterval(() => { if (S.modal === 'invite' && !S.invJoined) render(); }, 30000);

// ---- Tambah peranti: scan a QR code, tap a link, or sign in with the parent's email on the child's phone.
const PAIR_URL = (c) => `https://perisaikids.ktlabs.my/p/?c=${c}`;
const liveInvite = () => Object.entries(S.family?.invites || {}).filter(([, v]) => (v.exp || 0) > Date.now() + 60000).sort((a, b) => b[1].at - a[1].at)[0];
// A code is made as soon as the sheet opens (30 minutes, a new one after that): nothing to fill in first.
async function ensureInvite() {
  if (S.invMaking || liveInvite() || !S.user) return;
  S.invMaking = true;
  try {
    const inv = { ...(S.family?.invites || {}) };
    for (const k of Object.keys(inv)) if ((inv[k].exp || 0) + 24 * 3600000 < Date.now()) delete inv[k];
    const a = new Uint32Array(1); crypto.getRandomValues(a);
    const code = String(100000 + (a[0] % 900000));
    inv[code] = { name: '', at: Date.now(), exp: Date.now() + 30 * 60000 };
    await updateDoc(doc(db, 'families', S.user.uid), { invites: inv });
    S.family = { ...S.family, invites: inv };
  } catch (e) { toast(errMsg(e)); }
  S.invMaking = false;
  if (S.modal === 'invite') render();
}
function qrSvg(text) {
  try { const q = window.qrcode(0, 'M'); q.addData(text); q.make(); return q.createSvgTag({ cellSize: 6, margin: 2, scalable: true, alt: 'Kod QR PerisaiKids' }); } catch { return ''; }
}
function addSheet() {
  const iv = liveInvite();
  if (!iv) setTimeout(ensureInvite, 0);
  const tab = S.addTab || 'qr', code = iv?.[0] || '', url = code ? PAIR_URL(code) : '';
  const left = iv ? Math.max(1, Math.round((iv[1].exp - Date.now()) / 60000)) : 0;
  const codeBox = `<div class="add-code"><span>Kod</span><b>${code ? code.slice(0, 3) + ' ' + code.slice(3) : '••• •••'}</b></div>`;
  const status = S.invJoined
    ? `<div class="add-ok" role="status">✅ <b>${esc(S.invJoined)}</b> sudah bersambung</div><button class="cta" data-addmore>Tambah peranti lain</button>`
    : code ? `<div class="add-wait" role="status"><span class="add-dot"></span>Menunggu telefon anak…</div>` : '';
  const tabs = [['qr', 'Imbas QR'], ['link', 'Hantar pautan'], ['email', 'Emel penjaga']];
  const seg = `<div class="add-tabs" role="tablist">${tabs.map(([k, l]) => `<button role="tab" aria-selected="${tab === k}" class="${tab === k ? 'on' : ''}" data-addtab="${k}">${l}</button>`).join('')}</div>`;
  let body = '';
  if (tab === 'qr') body = `
    <div class="add-qr">${code ? qrSvg(url) || codeBox : '<div class="spin"></div>'}</div>
    ${codeBox}<small class="add-exp">${code ? `Sah ${left} minit · kod baharu dijana automatik` : 'Menjana kod…'}</small>
    ${status}
    <ol class="add-steps"><li>Pasang <b>PerisaiKids</b> di telefon anak dari Play Store.</li><li>Buka app, kemudian tekan <b>Imbas kod QR</b>.</li><li>Halakan kamera ke kod QR ini. Telefon bersambung sendiri.</li></ol>`;
  if (tab === 'link') body = `
    <p class="add-p">Untuk telefon yang <b>jauh dari anda</b>. Hantar pautan ini. Bila dibuka di telefon anak, PerisaiKids dipasang (jika belum) dan kod diisi sendiri.</p>
    <a class="cta add-wa" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent(`Sambung telefon ini ke PerisaiKids:\n${url}\n\nAtau buka app PerisaiKids, tekan "Ada kod 6 digit?" dan masukkan kod ${code}.`)}"${code ? '' : ' aria-disabled="true"'}>Hantar melalui WhatsApp</a>
    <button class="cta add-alt" data-copylink="${url}">Salin pautan</button>
    ${codeBox}<small class="add-exp">${code ? `Sah ${left} minit` : 'Menjana kod…'}</small>
    ${status}
    <small class="add-note">Telefon akan muncul dalam senarai peranti bila dashboard ini dibuka.</small>`;
  if (tab === 'email') body = `
    <p class="add-p">Kalau telefon anak ada dengan anda, boleh juga log masuk dengan akaun penjaga.</p>
    <ol class="add-steps"><li>Pasang <b>PerisaiKids</b> di telefon anak dari Play Store.</li><li>Buka app. Di bahagian <b>Log masuk akaun penjaga</b>, masukkan emel${S.user?.email ? ` <b>${esc(S.user.email)}</b>` : ''} dan kata laluan akaun ini.</li><li>Tekan <b>Sambung</b>. Telefon muncul di sini.</li></ol>
    <a class="cta add-alt" href="/pasang/?ok=1" target="_blank" rel="noopener">Buka panduan pasang</a>
    <button class="link" data-modal="pair">PC Windows atau peranti yang memaparkan kod? Masukkan kod di sini</button>`;
  return `<h2>Tambah peranti</h2>${seg}${body}`;
}

async function pairDevice(code, name) {
  const pref = doc(db, 'pairings', code);
  const p = await getDoc(pref);
  if (!p.exists()) throw new Error('Kod tidak dijumpai. Semak semula kod pada peranti anak.');
  const d = p.data();
  if (d.fid) throw new Error('Kod ini sudah digunakan. Minta kod baru pada peranti anak.');
  if ((d.expiresAt || 0) < Date.now()) throw new Error('Kod sudah tamat tempoh. Tekan "Kod baru" pada peranti anak.');
  await setDoc(devRef(d.did), { name: name || d.model || 'Peranti anak', model: d.model || '', pairedAt: serverTimestamp(), cmd: {} });
  await updateDoc(pref, { fid: S.user.uid, claimedAt: Date.now() });
}

// ---------------------------------------------------------------- password reset (link from email)
// Firebase "action URL" points here: ?mode=resetPassword&oobCode=…
function resetView() {
  const r = S.reset;
  return `<div class="authwrap">
    <div class="logo"><i>${shield}</i><span>Perisai<em>Kids</em></span></div>
    <h1 style="margin:8px 0 0;font-size:26px;font-weight:800">Set kata laluan baru</h1>
    ${r.err ? `<div class="err">${esc(r.err)}</div>` : ''}
    ${r.email ? `<div class="info">Akaun: <b>${esc(r.email)}</b><br>Kata laluan baru ini akan jadi <b>kata laluan utama</b> untuk semua peranti anak.</div>
    <form id="resetform" style="display:flex;flex-direction:column;gap:14px">
      <div class="field"><label for="rp">Kata laluan baru</label><input id="rp" type="password" autocomplete="new-password" minlength="8" required><small>Sekurang-kurangnya 8 aksara.</small></div>
      <div class="field"><label for="rp2">Taip semula</label><input id="rp2" type="password" autocomplete="new-password" required></div>
      <button class="cta" type="submit" ${S.busy ? 'disabled' : ''}>${S.busy ? 'Sila tunggu…' : 'Simpan &amp; masuk dashboard'}</button>
    </form>` : r.err ? '<button class="cta" data-endreset>Ke halaman log masuk</button>' : '<div class="center" style="min-height:120px"><div class="spin"></div></div>'}
  </div>`;
}
async function startReset(code) {
  S.reset = { code, email: null, err: '' };
  render();
  try { S.reset.email = await verifyPasswordResetCode(auth, code); }
  catch (e) { S.reset.err = 'Pautan ini sudah digunakan atau tamat tempoh. Minta pautan baru melalui "Lupa kata laluan".'; }
  render();
}
async function submitReset() {
  const pw = $('#rp').value;
  if (pw !== $('#rp2').value) { S.reset.err = 'Kata laluan tidak sama.'; return render(); }
  S.busy = true; S.reset.err = ''; render();
  try {
    await confirmPasswordReset(auth, S.reset.code, pw);
    const cred = await signInWithEmailAndPassword(auth, S.reset.email, pw);
    await syncMaster(cred.user, pw, false);
    S.reset = null; history.replaceState(null, '', location.pathname);
    toast('Kata laluan utama ditukar untuk semua peranti');
  } catch (e) { S.reset.err = errMsg(e); }
  S.busy = false; render();
}

// ---------------------------------------------------------------- views
function needPinView() {
  return `<div class="authwrap">
    <div class="logo"><i>${shield}</i><span>Perisai<em>Kids</em></span></div>
    ${stepHead(2, 'PIN keluarga', 'Pasang PerisaiKids di peranti anak')}
    <h1 style="margin:8px 0 0;font-size:24px;font-weight:800">Tetapkan PIN keluarga</h1>
    <div class="info">Satu PIN untuk <b>semua peranti anak</b>. PIN hanya untuk <b>buka semua aplikasi yang disekat selama 30 minit</b> (boleh diulang). Tukar PIN bila-bila masa untuk kunci semula semua peranti. Tetapan PerisaiKids, OFF dan buang app pada peranti perlukan <b>kata laluan utama</b>.</div>
    <form id="pinform" style="display:flex;flex-direction:column;gap:14px;align-items:center">
      <div class="field" style="align-items:center"><label for="np">PIN (4–6 nombor)</label><input id="np" class="pin" inputmode="numeric" pattern="[0-9]{4,6}" maxlength="6" required></div>
      <button class="cta" type="submit">Simpan PIN & teruskan →</button>
    </form>
  </div>`;
}

// ---------- "Minta masa tambahan" (the child asks from the block screen) ----------
const askOpen = (d) => { const a = d?.status?.ask; return a && a.at && Date.now() - a.at < 30 * 60000 && !(S.askDone || {})[d.id + ':' + a.at] ? a : null; };
function askBox(d) {
  const a = askOpen(d); if (!a) return '';
  const t = a.min >= 60 ? (a.min / 60) + ' jam' : a.min + ' minit';
  return `<div style="background:#EEF2FF;border:1.5px solid #C7D2FE;border-radius:16px;padding:14px;margin:4px 0 8px;display:flex;flex-direction:column;gap:10px">
    <div style="font-size:15px;color:#1E1B4B;line-height:1.45">🙋 <b>${esc(d.name)}</b> minta <b>${t}</b> lagi${a.why ? `<br><span style="color:#475569">“${esc(a.why)}”</span>` : ''}<br><span style="font-size:12.5px;color:#64748B">${jam(a.at)}</span></div>
    <div style="display:flex;gap:8px"><button class="fl-btn" style="flex:1;background:#4338CA;color:#fff" data-askok="${d.id}">Benarkan ${t}</button>
    <button class="fl-btn" style="flex:1" data-askno="${d.id}">Tolak</button></div></div>`;
}
async function askAnswer(id, ok) {
  const x = S.devices.find((y) => y.id === id), a = askOpen(x); if (!a) return;
  S.askDone = { ...(S.askDone || {}), [id + ':' + a.at]: 1 }; render();
  const at = Date.now(), v = a.min, upd = { 'cmd.askAns': { ok, min: v, n: nonce(), at } };
  // Bonus always wins: a locked or scheduled device opens for the bonus; time up gets the full bonus from now.
  if (ok) {
    if (bonusOpens(x)) upd['cmd.pause'] = { min: v, keep: true, n: nonce(), at };
    else upd['cmd.extra'] = { min: bonusMin(x, v), fromNow: v, day: new Date().toISOString().slice(0, 10), n: nonce(), at };
  }
  try { await updateDoc(devRef(id), upd); wake([id]); toast(ok ? `✓ ${x.name} dibenarkan ${v >= 60 ? v / 60 + ' jam' : v + ' minit'}` : `Permintaan ${x.name} ditolak`); }
  catch (err) { toast(errMsg(err)); }
}

// Short line about a device for the child picker: what it is doing now, else its state.
function pickSub(d) {
  const n = d.status?.now, at = n?.at?.toMillis ? n.at.toMillis() : 0;
  // State with time left (e.g. "Bonus · baki 53m"), plus the app open right now when there is one.
  const state = cardState(d)[2];
  if (at && Date.now() - at < 4 * 60000 && !n.off && !n.home && !n.blk && (n.l || n.p)) return state + ' · sedang buka ' + (n.l || n.p);
  return state;
}
// Home "Semua peranti": one short card per device so the whole family fits on a screen; the full card stays
// on the device's own page (tap the card).
function compactCard(d) {
  const { st, seen, locked } = devState(d), [k, i] = cardState(d);
  const ws = devState(d);
  const warn = ws.webOff ? 'Penapis web OFF' : st.protected === false && !guardOff(d) ? missingShort(st) : st.battOk === false ? 'Penjimat bateri aktif' : '';
  const used = usedOf(st);
  return `<div class="cc s-${k}">
    <button class="cc-main" data-kid="${d.id}" aria-label="${esc(d.name)}: ${esc(pickSub(d))}">
      <span class="cc-ic">${ico(isPC(d) ? 'pc' : 'phone', '#334155', 22)}${connDot(d)}</span>
      <span class="cc-txt"><b>${esc(d.name)}${st.battery != null ? ` <small class="cc-bat${st.battery <= 15 ? ' low' : ''}">${st.battery}%</small>` : ''}</b>
        <small class="cc-st">${ST_ICON[i] || ''} ${esc(pickSub(d))}</small>
        ${warn ? `<small class="cc-warn">● ${esc(warn)}</small>` : ''}</span>
      <span class="cc-time"><b>${seen ? fmt(used) : '–'}</b><small>hari ini</small></span>
    </button>
    ${askBox(d)}
    ${seen ? `<div class="cc-act">${locked
      ? `<button class="cc-btn on" data-qmodal="unlock" data-id="${d.id}">${ico('unlock', '#fff', 16)}Buka kunci</button>`
      : `<button class="cc-btn" data-qmodal="lock" data-id="${d.id}">${ico('lock', '#3730A3', 16)}Kunci</button>`}
      <button class="cc-btn" data-qmodal="today" data-id="${d.id}">${ico('time', '#3730A3', 16)}Bonus</button></div>` : ''}
  </div>`;
}
// Active first: in use now, then reachable, then quiet for a while, then offline (most recently seen first).
function activeOrder(list) {
  const rank = (d) => { const n = d.status?.now, at = n?.at?.toMillis ? n.at.toMillis() : 0, [c] = conn(d);
    return c === 'on' ? (at && Date.now() - at < 4 * 60000 && !n.off ? 0 : 1) : c === 'late' ? 2 : 3; };
  return [...list].sort((a, b) => rank(a) - rank(b) || (devState(b).seen || 0) - (devState(a).seen || 0));
}
function home() {
  const all = S.devices, iph = S.iphones || [];
  if (S.pick === undefined) { try { S.pick = localStorage.getItem('pk_pick') || 'all'; } catch { S.pick = 'all'; } }
  const cur = S.pick !== 'all' ? all.find((d) => d.id === S.pick) : null;
  const ds = cur ? [cur] : all;
  const ok = ds.filter((d) => { const x = devState(d); return x.seen && x.online && x.protectedOk; }).length;
  const warn = ds.filter((d) => { const x = devState(d); return x.webOff || x.st.protected === false || (x.seen && !x.online); }).length;
  const total = ds.reduce((a, d) => a + usedOf(d.status || {}), 0);
  const h = new Date().getHours();
  const hi = h < 12 ? 'Selamat pagi' : h < 15 ? 'Selamat tengah hari' : h < 19 ? 'Selamat petang' : 'Selamat malam';
  const bat = (d) => (d.status?.battery != null ? `<em class="${d.status.battery <= 20 ? 'low' : ''}">${d.status.battery}%</em>` : '');
  const opt = (id, av, name, sub, on) => `<button class="pk-opt${on ? ' on' : ''}" data-pick="${id}"><span class="av">${av}</span><span class="grow"><b>${name}</b><small>${sub}</small></span>${on ? ico('check', '#6A4BD8', 20) : ''}</button>`;
  return `<div class="pk-hero">
    <span class="hi">${hi}</span>
    <div class="pk-top">
      ${all.length ? `<button class="pk-pick" data-pickopen aria-expanded="${S.pickOpen ? 'true' : 'false'}" aria-label="Pilih anak">
        <span class="av">${esc(((cur ? cur.name : 'Semua') || '?')[0].toUpperCase())}</span>
        <span class="grow"><b>${cur ? esc(cur.name) + bat(cur) : 'Semua peranti'}</b><small>${cur ? esc(pickSub(cur)) : (all.length + iph.length) + ' peranti · tekan untuk pilih anak'}</small></span>
        ${ico('down', '#FFFFFF', 20)}</button>` : '<div class="grow"><h1>Keluarga anda</h1></div>'}
      <button class="iconbtn" aria-label="Aktiviti" data-tab="act">${ico('bell', '#4C3A99', 20)}</button></div>
    ${S.pickOpen && all.length ? `<div class="pk-list" role="listbox" aria-label="Pilih anak">
      ${opt('all', String(all.length + iph.length), 'Semua peranti', (all.length + iph.length) + ' peranti', !cur)}
      ${iph.length ? '<span class="pk-grp">ANDROID &amp; PC</span>' : ''}
      ${activeOrder(all).map((d) => opt(d.id, esc((d.name || '?')[0].toUpperCase()), connDot(d) + esc(d.name) + bat(d), esc(pickSub(d)), cur === d)).join('')}
      ${[['IPHONE', iph.filter((p) => !isTv(p))], ['TV', iph.filter(isTv)]].map(([g, list]) => list.length ? `<span class="pk-grp">${g}</span>${list.map((p) => `<button class="pk-opt" data-ios="${p.id}"><span class="av">${esc((p.name || '?')[0].toUpperCase())}</span><span class="grow"><b>${esc(p.name || devWord(p))}</b><small>${esc(iosOff(p) ? 'Dikunci' : iosBonus(p) ? 'Bonus hingga ' + jam(p.bonusUntil) : 'Ikut peraturan')}</small></span>${ico('chev', '#8B84A8', 18)}</button>`).join('')}` : '').join('')}</div>` : ''}
    ${ds.length ? `<div class="stats"><div><b>${ok}</b><span>Dilindungi</span></div><div><b>${warn}</b><span>Perlu perhatian</span></div><div><b>${fmt(cur ? total : Math.round(total / Math.max(1, ds.filter((x) => x.status).length)))}</b><span>${cur ? 'Masa skrin hari ini' : 'Purata masa skrin setiap peranti'}</span></div></div>` : ''}
  </div>
    <div class="body pk-body">
    ${trialBanner()}
    ${trackCard()}
    ${installCard()}
    ${ds.length ? '' : `<div class="empty" style="align-items:stretch;text-align:left;gap:14px">${stepHead(3, 'Pasang di peranti anak', '')}<b style="font-size:19px">Pasang PerisaiKids di peranti anak</b>${installSteps()}</div>`}
    ${!cur ? activeOrder(ds).map(compactCard).join('') : ds.map((d, i) => {
      const { st, seen } = devState(d);
      const lim = st.limitMin || 0, used = st.usedMin || 0;
      const [rc, rt] = ringColors(d);
      const ws = devState(d), [k] = cardState(d);
      // Other warnings (web filter OFF, a permission besides Accessibility missing) stay as a line under the card.
      const extra = st.netCutUntil > Date.now() ? `<span class="pill bad">🚫 Internet off hingga ${jam(st.netCutUntil)}</span>` : ws.webOff ? '<span class="pill bad">● Penapis web OFF</span>' : (st.protected === false && !guardOff(d) ? `<span class="pill bad">● ${esc(missingShort(st))}</span>` : '');
      return `<div class="fl-card s-${k}">${stateChip(d)}${askBox(d)}${usageCard(d)}${deviceBox(d, true)}
        ${extra ? `<div style="padding:0 4px">${extra}</div>` : ''}</div>`;
    }).join('')}
    ${cur ? `<button class="add" data-pick="all">Lihat semua anak (${all.length} peranti)</button>` : `${(S.iphones || []).map(iosCard).join('')}
    <button class="add" data-modal="invite">+ Tambah peranti Android</button>
    <button class="add" data-modal="pc">+ Tambah PC Windows</button>
    <button class="add" data-modal="iphone">+ Tambah iPhone / iPad</button>
    <button class="add" data-modal="tvadd">+ Tambah Android TV</button>`}
    <div style="height:70px"></div>
  </div>
  ${!cur && ds.length > 1 ? `<button class="fab" data-modal="all">${ico('bolt', '#FBBF24', 20)}Semua peranti</button>` : ''}`;
}

function kid() {
  const d = S.devices.find((x) => x.id === S.kid);
  if (!d) { S.tab = 'home'; return home(); }
  const { st, seen, locked, webOff } = devState(d);
  const t = (ms) => jam(ms);
  const lim = st.limitMin || 0, used = st.usedMin || 0;
  const [rc, rt] = ringColors(d);
  const i = S.devices.indexOf(d);
  const banners = [
    !seen && ['#EEF2FF', '#3730A3', 'Menunggu peranti ini bersambung. Pastikan internet ON dan buka PerisaiKids sekali.'],
    // Lock and Mod Bebas show in the coloured status and the mode switch above.
    webOff && ['#FEE2E2', '#991B1B', st.webOffUntil > Date.now() + 365 * 864e5 ? 'Penapis web keluarga OFF sehingga anda tekan Web ON.' : 'Penapis web keluarga OFF hingga ' + t(st.webOffUntil) + '.'],
    st.netCutUntil > Date.now() && ['#FEE2E2', '#991B1B', `🚫 <b>Internet dimatikan ${st.netCutUntil > Date.now() + 365 * 864e5 ? 'sehingga anda ON semula' : 'hingga ' + t(st.netCutUntil)}</b>${st.netCutBy === 'parent' ? ' oleh anda' : ' kerana terlalu banyak cubaan buka app yang ditutup'}. Panggilan &amp; SMS biasa masih boleh.${(st.missing || []).includes('web') ? '<br><br>⚠️ <b>Tetapi penapis web (VPN) OFF di peranti ini</b>, jadi internet belum benar-benar terputus. Mulai v1.0.101, semua app yang guna internet ditutup sehingga penapis web dihidupkan semula.' : ''}<button class="fl-btn" style="margin-top:10px;width:100%;background:#DC2626;color:#fff" data-quick="netcutend" data-id="${d.id}">Hidupkan internet sekarang</button>`],
    guardOff(d) && ['#FEE2E2', '#991B1B', '⚠️ <b>Perlindungan dimatikan.</b> App tidak disekat sekarang. Ambil peranti anak, buka PerisaiKids dan tekan item yang merah (Kebolehcapaian). Peranti ini disemak setiap 15 minit.'],
    st.protected === false && !guardOff(d) && ['#FEF3C7', '#92400E', esc(missingText(st))],
    st.battOk === false && ['#FEF3C7', '#92400E', '🔋 <b>Penjimat bateri aktif untuk PerisaiKids.</b> Arahan dari dashboard mungkin lewat sampai. Di telefon anak: <b>Tetapan › Bateri › PerisaiKids › Tiada had</b> (atau Unrestricted).'],
  ].filter(Boolean);
  const week = Array.isArray(st.week) ? st.week.slice(-7) : [];
  const wmax = Math.max(lim, ...week.map((w) => w.min || 0), 1);
  const days = ['Ahd', 'Isn', 'Sel', 'Rab', 'Kha', 'Jum', 'Sab'];
  const tmax = Math.max(...(st.topApps || []).map((x) => x.min), 1);
  const TC = ['#EF4444', '#22C55E', '#6366F1', '#F59E0B', '#06B6D4'];
  return `<div class="v2bar"><button class="back" aria-label="Kembali" data-tab="home">${back}</button>
      <div class="av" style="width:40px;height:40px;border-radius:20px;background:${AVC[i % AVC.length]}">${esc((d.name || '?')[0].toUpperCase())}</div>
      <div class="grow"><h1>${esc(d.name)}</h1><small>${seenText(seen)}${st.battery != null ? ' · bateri ' + st.battery + '%' : ''}${st.appVersion ? ' · v' + esc(st.appVersion) : ''}</small></div>${pill(d)}</div>
  <div class="body">
    ${st.hard ? `<div class="banner" style="background:#FEE2E2;color:#991B1B">🔒 <b>Dikunci penuh.</b> Skrin, semua app dan internet ditutup. Hanya dibuka dengan butang <b>Buka kunci</b> di dashboard${st.hardUntil > Date.now() ? ', atau secara automatik pada ' + jam(st.hardUntil) : ''}.</div>` : ''}
    ${askBox(d)}
    ${banners.map((b) => `<div class="banner" style="background:${b[0]};color:${b[1]}">${b[2]}</div>`).join('')}
    <div class="pk-lbl">STATUS &amp; MOD</div>
    ${deviceBox(d, false)}
    ${nowLine(d, true)}
    ${st.err && st.errAt?.toMillis && Date.now() - st.errAt.toMillis() < 30 * 60000 ? `<small style="display:block;margin:0 8px;color:#94A3B8;font-size:11.5px">Nota teknikal (laporan penuh gagal): ${esc(st.err)}</small>` : ''}
    <div class="pk-lbl">MASA SKRIN HARI INI</div>
    ${timeBox(d)}
    <div class="pk-lbl">TETAPAN</div>
    ${(() => { const c = st.cfg || {}; const on = (c.sch || SCH_DEFAULT()).filter((r) => r.on);
      const row = (attr, icon, title, sub, color) => `<button class="li" ${attr}><span class="fl-ic">${ico(icon, color || '#4338CA', 20)}</span><span class="t"><b>${title}</b><span>${sub}</span></span>${ico('chev', '#94A3B8', 18)}</button>`;
      return `<div class="list">
      ${row(`data-sched="${d.id}"`, 'cal', 'Jadual', on.length ? on.map((r) => esc(schName(r)) + ' ' + jamS(r.start) + '–' + jamS(r.end)).join(' · ') : 'Tiada jadual ON')}
      ${row(`data-rules="${d.id}"`, 'apps', 'App', `${(c.blk || []).length} disekat · ${(c.alw || []).length} dibenarkan`)}
      ${row(`data-upd="${d.id}"`, 'down', 'Kemas kini aplikasi', st.appVersion ? 'v' + esc(st.appVersion) + (outdated(d) ? ' · versi baru tersedia, tekan untuk minta kemas kini' : ' · tekan untuk semak kemas kini') : 'Tekan untuk minta kemas kini', outdated(d) ? '#B45309' : '#64748B')}
      ${row(`data-modal="ytr"`, 'web', 'Mod Terhad YouTube', YTR_NAME[ytrOf(d)] + (ytrOf(d) ? ' · video tidak sesuai disembunyikan' : ' · tekan untuk hidupkan'), ytrOf(d) ? '#15803D' : '#64748B')}
      ${row(`data-modal="kw"`, 'ban', 'Kata kunci disekat', kwList(d).length ? esc(kwList(d).join(', ')) : 'Tiada · contoh: ultraman', '#7C3AED')}
      ${webOff ? row(`data-quick="webon" data-id="${d.id}"`, 'web', 'Penapis web OFF', 'Tekan untuk hidupkan semula sekarang', '#B91C1C')
        : row(`data-qmodal="weboff" data-id="${d.id}"`, 'web', 'Penapis web', 'ON · laman dewasa disekat', '#15803D')}
      ${/* The "Internet" switch is no longer offered; a device still cut off keeps a button to turn it back ON. */
        !isPC(d) && st.netCutUntil > Date.now() ? row(`data-quick="netcutend" data-id="${d.id}"`, 'web', 'Internet OFF', (st.netCutUntil > Date.now() + 365 * 864e5 ? 'Sehingga anda ON semula' : 'Hingga ' + t(st.netCutUntil)) + ' · tekan untuk ON sekarang', '#DC2626') : ''}
      ${isPC(d) ? '' : st.ringing ? row(`data-ring="stop" data-id="${d.id}"`, 'ring', 'Sedang berbunyi…', 'Tekan untuk hentikan bunyi', '#DC2626')
        : row(`data-ring="go" data-id="${d.id}"`, 'ring', 'Bunyikan peranti', 'Bunyi kuat 5 minit untuk cari peranti, walaupun dalam mod senyap', '#0891B2')}
      
      </div>`; })()}
    ${week.length ? `<div class="card"><div style="display:flex;justify-content:space-between;align-items:baseline"><b style="font-size:16px">Masa skrin 7 hari</b><span class="sub">Purata ${fmt(Math.round(week.reduce((a, w) => a + (w.min || 0), 0) / week.length))}</span></div>
      <div class="chart">${week.map((w, k) => `<div><i style="height:${Math.max(4, Math.round((w.min || 0) / wmax * 110))}px;background:${k === week.length - 1 ? '#4F46E5' : (lim && w.min > lim ? '#FCA5A5' : '#C7D2FE')}"></i><span${k === week.length - 1 ? ' style="font-weight:700;color:#1E1B4B"' : ''}>${days[new Date(w.d + 'T12:00').getDay()]}</span></div>`).join('')}</div>
      ${lim ? '<span class="sub">Merah = melebihi had harian</span>' : ''}</div>` : ''}
    ${(st.topApps || []).length ? `<div class="card"><b style="font-size:16px">App paling banyak digunakan hari ini</b>${st.topApps.map((a, k) => `<div class="tapp"><i style="background:${TC[k % 5]}22;color:${TC[k % 5]}"${a.p ? ` data-icp="${esc(a.p)}"` : ''}>${esc((a.label || '?')[0].toUpperCase())}</i>
      <div class="grow"><div class="l"><b>${esc(a.label)}</b><span>${fmt(a.min)}</span></div><div class="track" style="height:6px"><div class="fill" style="height:6px;width:${Math.round(a.min / tmax * 100)}%;background:${TC[k % 5]}"></div></div></div></div>`).join('')}</div>` : ''}
    <div class="list">
      <button class="li" data-go="pin">${ico('key', '#4338CA')}<span class="t"><b>Tukar PIN &amp; kunci semua peranti</b><span>Semua peranti kembali ke tetapan asal</span></span>${ico('chev', '#94A3B8', 18)}</button>
      <button class="li" data-cmd="relock">${ico('reset', '#4338CA')}<span class="t"><b>Reset peranti ini ke tetapan asal</b><span>Tutup sekatan yang dibuka &amp; batal masa tambahan</span></span></button>
      <button class="li" data-modal="rename">${ico('check', '#4338CA')}<span class="t"><b>Tukar nama</b><span>${esc(d.name)}</span></span></button>
      <button class="li" data-modal="remove">${ico('warn', '#B91C1C')}<span class="t"><b style="color:#991B1B">Benarkan buang PerisaiKids</b><span>Sah 10 minit · perlu kata laluan utama</span></span></button>
      <button class="li" data-modal="unpair">${ico('ban', '#B91C1C')}<span class="t"><b style="color:#991B1B">Putuskan dari dashboard</b><span>Peranti tidak lagi dikawal dari sini</span></span></button>
    </div>
  </div>`;
}

// ---------------------------------------------------------------- app rules editor (categories + daily limit)
const CAT = { ent: ['Hiburan', '#7C3AED', '#EDE9FE', 'time'], blk: ['Disekat', '#DC2626', '#FEE2E2', 'ban'], alw: ['Dibenarkan', '#15803D', '#DCFCE7', 'check'] };
function catsFrom(id) {
  const c = S.devices.find((x) => x.id === id)?.status?.cfg || {}; const cat = {};
  (c.alw || []).forEach((p) => (cat[p] = 'alw')); (c.ent || []).forEach((p) => (cat[p] = 'ent')); (c.blk || []).forEach((p) => (cat[p] = 'blk'));
  return cat;
}
function openRules(id) {
  const c = S.devices.find((x) => x.id === id)?.status?.cfg || {};
  S.rd = { id, cat: catsFrom(id), lim: c.lim ?? 60, entOn: c.entOn !== false, sel: new Set(), tab: 'all', q: '', dirty: false };
  S.kid = id; S.tab = 'rules'; window.scrollTo(0, 0);
}
// One app list for several phones: each phone keeps its own rules, and the apps picked here are moved on every ticked phone.
function openRulesMany(ids) {
  const cats = {}; ids.forEach((id) => (cats[id] = catsFrom(id)));
  S.rd = { multi: true, ids, cats, sel: new Set(), tab: 'all', q: '' };
  S.tab = 'rules'; window.scrollTo(0, 0);
}
// Apps and category for the rules page, whether it is for one phone or several.
function rulesData(R) {
  if (!R.multi) {
    const apps = S.devices.find((x) => x.id === R.id)?.status?.apps || [];
    return { apps, kOf: (p) => [R.cat[p] || ''] };
  }
  const seen = new Map();
  R.ids.forEach((id) => (S.devices.find((x) => x.id === id)?.status?.apps || []).forEach((a) => { if (!seen.has(a.p)) seen.set(a.p, a); }));
  // Apps already ruled on a phone but not installed there still count, so the list shows them too.
  R.ids.forEach((id) => Object.keys(R.cats[id] || {}).forEach((p) => { if (!seen.has(p)) seen.set(p, { p, l: p.split('.').pop() }); }));
  const apps = [...seen.values()].sort((a, b) => (a.l || '').localeCompare(b.l || ''));
  return { apps, kOf: (p) => R.ids.map((id) => R.cats[id]?.[p] || '') };
}
function inRulesTab(tab, ks) { return tab === 'all' || (tab === 'none' ? ks.every((k) => !k) : ks.includes(tab)); }
// ---------------------------------------------------------------- schedules (Jadual), applied to the phones the parent picks
const HARI = ['', 'Isn', 'Sel', 'Rab', 'Kha', 'Jum', 'Sab', 'Ahd'];
const SCH_DEFAULT = () => [
  { id: 'sleep', name: 'Waktu tidur', on: true, days: [1, 2, 3, 4, 5, 6, 7], start: '22:00', end: '06:00', all: true, ent: false },
  { id: 'school', name: 'Waktu sekolah', on: false, days: [1, 2, 3, 4, 5], start: '07:00', end: '13:30', all: true, ent: false },
  { id: 'study', name: 'Waktu belajar', on: false, days: [7, 1, 2, 3, 4], start: '20:00', end: '21:30', all: true, ent: false },
];
function jamHM(hm) { const [h, m] = hm.split(':').map(Number); const d = new Date(); d.setHours(h, m, 0, 0); return jam(d.getTime()); }
function hariText(days) {
  const k = [...days].sort().join('');
  if (k === '1234567') return 'Setiap hari';
  if (k === '12345') return 'Isnin – Jumaat';
  if (k === '67') return 'Sabtu & Ahad';
  if (k === '1234' + '7' || k === '12347') return 'Ahad – Khamis (malam sekolah)';
  return [1, 2, 3, 4, 5, 6, 7].filter((x) => days.includes(x)).map((x) => HARI[x]).join(', ') || 'Tiada hari';
}
function sekatText(r) { return r.all ? 'Sekat semua app (kecuali penting & Dibenarkan)' : r.ent ? 'Sekat app Hiburan' : r.n ? `Sekat ${r.n} app pilihan` : 'Belum pilih app untuk disekat'; }
function openSched(ids) {
  ids = ids.filter((id) => S.devices.some((x) => x.id === id));
  const src = ids.map((id) => S.devices.find((x) => x.id === id)).find((x) => x?.status?.cfg?.sch);
  const list = src ? src.status.cfg.sch.map((r) => ({ ...r, days: [...(r.days || [])] })) : SCH_DEFAULT();
  S.sd = { ids, list, from: S.tab === 'kid' ? 'kid' : 'home' };
  S.tab = 'sched'; window.scrollTo(0, 0);
}
async function sendSched(ids, msg) {
  if (!ids.length) return toast('Tandakan sekurang-kurangnya satu peranti');
  const list = S.sd.list.map((r) => ({ id: r.id, name: schName(r), on: r.on, days: r.days, start: r.start, end: r.end, all: !!r.all, ent: !!r.ent }));
  try {
    const b = writeBatch(db); const v = { list, n: nonce(), at: Date.now() };
    ids.forEach((id) => b.update(devRef(id), { 'cmd.sched': v }));
    await b.commit(); wake(ids); toast(msg);
  } catch (e) { toast(errMsg(e)); }
}
// Names set on the phone in English: show them in Malay.
const SCH_NAME = { sleep: 'Waktu tidur', school: 'Waktu sekolah', study: 'Waktu belajar' };
const SCH_EN = /^(sleep|school|study|bedtime|homework)$/i;
const schName = (r) => (SCH_EN.test(r.name || '') && SCH_NAME[r.id]) ? SCH_NAME[r.id] : (r.name || 'Jadual');
const schIcon = (r) => r.id === 'sleep' || /tidur/i.test(schName(r)) ? '🌙' : r.id === 'school' || /sekolah/i.test(schName(r)) ? '🏫' : r.id === 'study' || /belajar|mengaji/i.test(schName(r)) ? '📖' : '⏰';
const jamS = (hm) => jamHM(hm);
function schedView() {
  const D = S.sd; if (!D) { S.tab = 'home'; return home(); }
  const old = D.ids.map((id) => S.devices.find((x) => x.id === id)).filter((x) => x && !x.status?.cfg?.sch);
  return `<div class="v2bar"><button class="back" aria-label="Kembali" data-tab="${D.from}">${back}</button><div class="grow"><h1>Jadual</h1><small>Sekat app secara automatik pada waktu tertentu</small></div></div>
  <div class="body" style="padding-bottom:120px">
    <div class="card" style="gap:10px"><div style="display:flex;justify-content:space-between;align-items:baseline"><b style="font-size:15px">Guna pada peranti</b><span class="sub" style="margin:0">${D.ids.length} dipilih</span></div>
      <div class="sch-chips">${S.devices.map((x) => { const on = D.ids.includes(x.id); return `<button aria-pressed="${on}" data-sdev="${x.id}">${on ? '✓ ' : ''}${esc(x.name)}</button>`; }).join('')}</div>
      <span class="sub" style="margin:0;font-size:13px">Perubahan terus dihantar ke peranti yang ditanda.</span>
      ${old.length ? `<div class="banner" style="background:#FEF3C7;color:#92400E;font-size:13px">${old.map((x) => esc(x.name)).join(', ')}: perlu PerisaiKids versi terkini untuk terima jadual dari dashboard.</div>` : ''}</div>
    <div class="list">${D.list.map((r, i) => `<div class="li sch-row${r.on ? '' : ' off'}">
      <button class="sch-main" data-sedit="${i}"><span class="sch-ic">${schIcon(r)}</span>
        <span class="t"><b>${esc(schName(r))}</b><span class="sch-time">${jamS(r.start)} – ${jamS(r.end)}</span><span>${hariText(r.days)} · ${r.all ? 'semua app ditutup' : r.ent ? 'app Hiburan ditutup' : r.n ? r.n + ' app ditutup' : 'belum pilih app'}</span></span></button>
      <button class="sw" role="switch" aria-label="${esc(schName(r))}" aria-checked="${!!r.on}" data-son="${i}"><i></i></button></div>`).join('')}
    </div>
    <button class="cta" data-sedit="-1" style="background:#fff;color:#4338CA;border:1.5px dashed #A5B4FC">+ Tambah jadual</button>
    <p class="sub" style="margin:0 6px;line-height:1.5">Semasa jadual berjalan, hanya app penting (panggilan, SMS) dan app Dibenarkan boleh dibuka. Tekan jadual untuk ubah masa dan hari.</p>
  </div>`;
}
function schedEditor() {
  const D = S.sd, r = D.edit;
  const opt = (v, on, title, sub) => `<button type="button" data-skind="${v}" style="display:flex;align-items:flex-start;gap:12px;width:100%;text-align:left;padding:12px;border-radius:14px;cursor:pointer;font:inherit;border:${on ? '2px solid #4338CA' : '1.5px solid #CBD5E1'};background:${on ? '#EEF2FF' : '#fff'}">
    <span style="flex:none;width:22px;height:22px;border-radius:50%;display:flex;align-items:center;justify-content:center;${on ? 'background:#4338CA' : 'border:2px solid #94A3B8'}">${on ? ico('check', '#fff', 14) : ''}</span>
    <span><b style="display:block;font-size:15px;color:#1E1B4B">${title}</b><span style="display:block;font-size:13px;color:#64748B;line-height:1.4">${sub}</span></span></button>`;
  const kind = r.all ? 'all' : r.ent ? 'ent' : 'pick';
  return `<h2>${D.editIdx < 0 ? 'Tambah jadual' : 'Ubah jadual'}</h2>
    <div class="field"><label for="sname">Nama</label><input id="sname" maxlength="40" value="${esc(schName(r))}" placeholder="Contoh: Waktu mengaji"></div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px"><div class="field"><label for="sstart">Mula</label><input id="sstart" type="time" value="${r.start}"></div>
      <div class="field"><label for="send">Tamat</label><input id="send" type="time" value="${r.end}"></div></div>
    <b style="font-size:14px">Hari</b><div class="kids" style="flex-wrap:wrap">${[1, 2, 3, 4, 5, 6, 7].map((x) => `<button aria-pressed="${r.days.includes(x)}" data-sday="${x}">${HARI[x]}</button>`).join('')}</div>
    <b style="font-size:14px">Apa yang disekat?</b>
    ${opt('all', kind === 'all', 'Semua app', 'Hanya app penting (panggilan, SMS) dan app Dibenarkan boleh dibuka. Tambah app seperti Quran atau app sekolah ke Dibenarkan.')}
    ${kind === 'ent' ? opt('ent', true, 'App Hiburan sahaja', 'App dalam kategori Hiburan ditutup. App lain boleh digunakan.') : ''}
    ${kind === 'pick' && r.n ? opt('pick', true, `App pilihan (${r.n} app)`, 'Dipilih di peranti anak. Kekal seperti sedia ada.') : ''}
    <div id="serr" class="err" style="display:none"></div>
    <button class="cta" data-ssave>Simpan &amp; hantar ke ${D.ids.length} peranti</button>
    ${D.editIdx >= 0 ? '<button class="link" style="color:#DC2626" data-sdel>Padam jadual ini</button>' : ''}`;
}
function grabSched() {
  const r = S.sd?.edit; if (!r) return;
  const v = (id) => document.getElementById(id)?.value;
  if (v('sname') !== undefined) r.name = v('sname');
  if (v('sstart')) r.start = v('sstart');
  if (v('send')) r.end = v('send');
}

function rulesView() {
  const R = S.rd, d = R && !R.multi && S.devices.find((x) => x.id === R.id);
  if (!R || (!R.multi && !d)) { S.tab = 'home'; return home(); }
  const { apps, kOf } = rulesData(R);
  const n = (k) => apps.filter((a) => inRulesTab(k === '' ? 'none' : k, kOf(a.p))).length;
  const q = R.q.trim().toLowerCase();
  const inTab = apps.filter((a) => inRulesTab(R.tab, kOf(a.p)));
  const list = inTab.filter((a) => !q || (a.l || '').toLowerCase().includes(q));
  const allSel = list.length && list.every((a) => R.sel.has(a.p));
  const tab = (k, label) => `<button aria-pressed="${R.tab === k}" data-rtab="${k}">${label} (${k === 'all' ? apps.length : n(k === 'none' ? '' : k)})</button>`;
  const LIMS = [30, 60, 90, 120, 180, 240, 300];
  const badge = (p) => {
    const ks = kOf(p), set = [...new Set(ks)];
    if (set.length === 1) return set[0] ? `<span class="badge" style="color:${CAT[set[0]][1]};background:${CAT[set[0]][2]}">${CAT[set[0]][0]}</span>` : '';
    const top = ['blk', 'ent', 'alw'].find((k) => ks.includes(k));
    return `<span class="badge" style="color:${CAT[top][1]};background:${CAT[top][2]}">${CAT[top][0]} · ${ks.filter((k) => k === top).length}/${ks.length}</span>`;
  };
  const head = R.multi
    ? `<div class="v2bar"><button class="back" aria-label="Kembali" data-tab="home">${back}</button><div class="grow"><h1>Sekat app</h1><small>Untuk beberapa peranti sekaligus</small></div></div>
  <div class="body" style="padding-bottom:120px">
    <div class="card"><b style="font-size:16px">Guna pada peranti</b>
      <div class="kids" style="flex-wrap:wrap">${S.devices.map((x) => { const on = R.ids.includes(x.id); return `<button aria-pressed="${on}" data-rdev="${x.id}">${on ? '✓ ' : ''}${esc(x.name)}</button>`; }).join('')}</div>
      <span class="sub">Tandakan app, kemudian pilih <b>Disekat</b>. Sekatan kekal sehingga anda tukar ke <b>Ikut had</b>. Label "2/3" bermaksud app itu disekat pada 2 daripada 3 peranti.</span></div>
    ${apps.length ? '' : '<div class="banner" style="background:#FEF3C7;color:#92400E">Senarai app belum diterima dari peranti yang ditanda.</div>'}`
    : `<div class="v2bar"><button class="back" aria-label="Kembali" data-tab="kid">${back}</button><div class="grow"><h1>Peraturan app</h1><small>${esc(d.name)}</small></div></div>
  <div class="body" style="padding-bottom:120px">
    ${apps.length ? '' : '<div class="banner" style="background:#FEF3C7;color:#92400E">Senarai app belum diterima. Kemas kini PerisaiKids pada peranti ini ke versi terkini dan buka app sekali (perlu internet).</div>'}`;
  return `${head}
    ${R.multi ? '' : `<div class="card"><div style="display:flex;align-items:center;gap:10px"><b style="flex:1;font-size:16px">Had masa skrin sehari</b>
      <button class="sw" role="switch" aria-label="Had hiburan" aria-checked="${R.entOn}" data-rent><i></i></button></div>
      ${R.entOn ? `<div class="kids" style="flex-wrap:wrap">${LIMS.map((m) => `<button aria-pressed="${R.lim === m}" data-rlim="${m}">${fmt(m)}</button>`).join('')}</div>
      <span class="sub">Dikira untuk <b>semua app</b> kecuali app penting (peranti, SMS) dan <b>Dibenarkan</b>. Bila masa habis, app ditutup sehingga esok. App <b>Disekat</b> sentiasa tertutup. App <b>Ikut had</b> dikira dalam had masa dan ditutup semasa jadual.</span>` : '<span class="sub">Tiada had masa skrin. Jadual dan app Disekat tetap berjalan.</span>'}</div>`}
    <div class="kids" style="flex-wrap:wrap">${tab('all', 'Semua')}${tab('blk', 'Disekat')}${tab('alw', 'Dibenarkan')}${n('ent') ? tab('ent', 'Hiburan') : ''}${tab('none', 'Ikut had')}</div>
    <input class="search" id="rq" placeholder="Cari app…" value="${esc(R.q)}" style="height:46px;border:1.5px solid #CBD5E1;border-radius:12px;padding:0 14px;font:500 15px Inter,sans-serif">
    ${inTab.length ? `<div style="display:flex;justify-content:space-between;align-items:center"><span class="sub" id="rcount">${list.length} app</span><button class="link" style="min-height:36px;font-size:13px" data-rselall>${allSel ? 'Nyahpilih semua' : 'Pilih semua'}</button></div>` : ''}
    <div class="list">${inTab.map((a) => { const on = R.sel.has(a.p); const hit = !q || (a.l || '').toLowerCase().includes(q);
      return `<button class="li rapp${on ? ' sel' : ''}" data-rsel="${esc(a.p)}" data-name="${esc((a.l || '').toLowerCase())}"${hit ? '' : ' style="display:none"'}><span class="cbx">${on ? ico('check', '#fff', 16) : ''}</span>
        <span class="ai" data-icp="${esc(a.p)}">${esc((a.l || '?')[0].toUpperCase())}</span><span class="t"><b>${esc(a.l)}</b>${a.e ? '<span>App penting</span>' : ''}</span>
        ${badge(a.p)}</button>`; }).join('')}
      <div class="li" id="rnone"${list.length ? ' style="display:none"' : ''}><span class="t"><span>Tiada app.</span></span></div></div>
  </div>
  <div class="rbar">${R.sel.size ? `<div class="sub" style="text-align:center"><b>${R.sel.size}</b> app dipilih · pindah ke:</div>
    <div class="qas">${Object.entries(CAT).filter(([k]) => k !== 'ent' || n('ent')).map(([k, v]) => `<button class="qa" data-rcat="${k}">${ico(v[3], v[1])}<span>${v[0]}</span></button>`).join('')}
      <button class="qa" data-rcat="">${ico('reset', '#475569')}<span>Ikut had</span></button></div>`
    : `<div class="sub" style="text-align:center;padding:6px 0">${R.saving ? '⏳ Menghantar ke peranti…' : R.multi ? `✓ Perubahan terus dihantar ke ${R.ids.length} peranti yang ditanda. Tandakan app untuk ubah.` : '✓ Setiap perubahan dihantar ke peranti secara automatik. Tandakan app untuk ubah.'}</div>`}</div>`;
}

// ---------------------------------------------------------------- time limits (Had masa)
function limitsView() {
  const d = S.devices.find((x) => x.id === S.kid);
  if (!d) { S.tab = 'home'; return home(); }
  const st = d.status || {}, c = st.cfg || {}, on = c.entOn !== false;
  return `<div class="v2bar"><button class="back" aria-label="Kembali" data-tab="kid">${back}</button><div class="grow"><h1>Had masa</h1><small>${esc(d.name)}</small></div></div>
  <div class="body">
    <div class="list">
      <div class="li" style="flex-direction:column;align-items:stretch;gap:8px;padding:16px">
        <div style="display:flex;justify-content:space-between;align-items:center"><span class="fl-ic">${ico('time', '#4338CA', 20)}</span>
          <button class="sw" role="switch" aria-label="Had sehari" aria-checked="${on}" data-lon><i></i></button></div>
        <b style="font-size:16px">Had sehari</b><span class="sub" style="margin:0">Jumlah masa ${esc(d.name)} boleh guna peranti setiap hari</span></div>
      ${on ? `<button class="li" data-modal="today"><span class="t"><b>Hari ini</b><span>${st.usedMin != null ? 'Sudah guna ' + fmt(st.usedMin || 0) + ' · ' + leftText(st).toLowerCase() : 'Ubah untuk hari ini sahaja'}</span></span><b style="font-size:16px">${st.limitMin ? fmt(st.limitMin) : '–'}</b></button>
      <button class="li" data-modal="week"><span class="t"><b>Jadual mingguan</b><span>${weekText(c)}</span></span>${ico('chev', '#94A3B8', 18)}</button>` : ''}
    </div>
    <button class="li" style="border-radius:18px;background:#fff" data-rulesalw="${d.id}"><span class="fl-ic">${ico('apps', '#4338CA', 20)}</span><span class="t"><b>App tanpa had</b><span>${(c.alw || []).length} app Dibenarkan (contoh: Quran, app sekolah) tidak dikira</span></span>${ico('chev', '#94A3B8', 18)}</button>
    <p class="sub" style="margin:0 6px;line-height:1.55">Bila had sehari tamat, semua app ditutup sehingga esok. Panggilan, SMS dan app Dibenarkan masih boleh digunakan. App Disekat sentiasa tertutup.</p>
  </div>`;
}
// Scroll wheel of minutes to add or take away today: −2 jam … −5 min, +5 min … +3 jam.
const WHEEL = [...Array.from({ length: 24 }, (_, i) => -(120 - i * 5)), ...Array.from({ length: 36 }, (_, i) => (i + 1) * 5)];
const wLabel = (v) => (v > 0 ? '+ ' : '− ') + (Math.abs(v) >= 60 ? fmt(Math.abs(v)) : Math.abs(v) + ' minit');
function wheel(list = WHEEL, lab = wLabel) {
  if (S.wv == null || !list.includes(S.wv)) S.wv = list.includes(15) ? 15 : list[0];
  return `<div class="wheel" id="wheel" tabindex="0" aria-label="Pilih masa">${list.map((v) => `<div class="wi${v === S.wv ? ' on' : ''}${v < 0 ? ' neg' : ''}" data-wv="${v}">${lab(v)}</div>`).join('')}</div>`;
}
// iPhone wheels: Bonus +5 min … +4 jam, Kunci 15 min … 8 jam.
const IOS_BONUS = Array.from({ length: 48 }, (_, i) => (i + 1) * 5);
const IOS_LOCK = Array.from({ length: 32 }, (_, i) => (i + 1) * 15);
const lockLabel = (v) => (v >= 60 ? fmt(v) : v + ' minit');
// Text under the wheel for one phone: what today's limit becomes.
function wheelNote() {
  const d = S.devices.find((x) => x.id === S.kid), st = d?.status || {};
  if (!d || S.modal !== 'today') return '';
  const lim = st.limitMin || 0, used = st.usedMin || 0, nl = Math.max(0, lim + bonusMin(d, S.wv || 0)), left = nl - used;
  if ((S.wv || 0) > 0 && bonusOpens(d)) return `App <b>dibuka sekarang</b> selama <b>${fmt(S.wv)}</b>, kemudian ditutup semula`;
  if ((S.wv || 0) > 0 && lim && used >= lim) return `Masa dah habis, jadi app <b>dibuka sekarang</b> selama <b>${fmt(S.wv)}</b> · had hari ini jadi ${fmt(nl)}`;
  return `Had hari ini jadi <b>${fmt(nl)}</b> · ${left > 0 ? 'baki ' + fmt(left) : '<span style="color:#B91C1C">masa habis, app ditutup</span>'}`;
}
function setupWheel() {
  const w = document.getElementById('wheel'); if (!w) return;
  const items = [...w.children], h = items[0].offsetHeight;
  const vals = items.map((el) => +el.dataset.wv);
  // A button with data-wset="data-x" always carries the wheel's value in data-x.
  const sync = () => document.querySelectorAll('[data-wset]').forEach((b) => b.setAttribute(b.dataset.wset, S.wv));
  w.scrollTop = Math.max(0, vals.indexOf(S.wv)) * h; sync();
  let t;
  w.addEventListener('scroll', () => {
    clearTimeout(t);
    t = setTimeout(() => {
      const i = Math.max(0, Math.min(vals.length - 1, Math.round(w.scrollTop / h)));
      S.wv = vals[i]; sync();
      items.forEach((el, k) => el.classList.toggle('on', k === i));
      const n = document.getElementById('wnote'); if (n) n.innerHTML = wheelNote();
    }, 80);
  });
  items.forEach((el, k) => el.addEventListener('click', () => w.scrollTo({ top: k * h, behavior: 'smooth' })));
}
// Weekly limits editor: same every day / school days + weekend / each day. key = 'wk' (one phone) or 'wkAll'.
const DAYS = ['Isnin', 'Selasa', 'Rabu', 'Khamis', 'Jumaat', 'Sabtu', 'Ahad'];
// Weekend: Saturday & Sunday (most states) or Friday & Saturday (Kedah, Kelantan, Terengganu). Indexes are Monday = 0.
const WE = { ss: [5, 6], js: [4, 5] };
const weDays = (k) => WE[k] || WE.ss;
const famWe = () => (S.family?.weekend === 'js' ? 'js' : 'ss');
// Week order shown to parents: Monday first, or Sunday first when the weekend is Friday & Saturday.
const weekOrder = () => (famWe() === 'js' ? [6, 0, 1, 2, 3, 4, 5] : [0, 1, 2, 3, 4, 5, 6]);
function splitOk(a, k) { const we = weDays(k), wd = [0, 1, 2, 3, 4, 5, 6].filter((i) => !we.includes(i)); return wd.every((i) => a[i] === a[wd[0]]) && a[we[0]] === a[we[1]]; }
function weekMode(a, key) {
  S[key + 'We'] = famWe();
  if (a.every((x) => x === a[0])) return 'same';
  return splitOk(a, famWe()) ? 'split' : 'each';
}
function weekEditor(key) {
  const a = S[key], mk = key + 'Mode';
  if (!S[mk]) S[mk] = weekMode(a, key);
  const wk = famWe(); S[key + 'We'] = wk; const we = weDays(wk), wd = [0, 1, 2, 3, 4, 5, 6].filter((i) => !we.includes(i));
  const m = S[mk];
  const st = (idx, label, sub, v) => `<div class="wk-row"><div class="wk-l"><b>${label}</b>${sub ? `<span>${sub}</span>` : ''}</div>
    <div class="wk-step"><button data-wkstep="${key}:${idx}:-15" aria-label="Tolak 15 minit ${label}">−</button><output>${fmt(v)}</output><button data-wkstep="${key}:${idx}:15" aria-label="Tambah 15 minit ${label}">+</button></div></div>`;
  const tabs = [['same', 'Sama setiap hari'], ['split', 'Sekolah & cuti'], ['each', 'Ikut hari']];
  return `<div class="wk-tabs" role="tablist">${tabs.map(([k, l]) => `<button role="tab" aria-selected="${m === k}" data-wkmode="${key}:${k}">${l}</button>`).join('')}</div>
    <div class="wk-box">${m === 'same' ? st('all', 'Setiap hari', wk === 'js' ? 'Ahad – Sabtu' : 'Isnin – Ahad', a[0])
      : m === 'split' ? st('wd', 'Hari sekolah', wk === 'js' ? 'Ahad – Khamis' : 'Isnin – Jumaat', a[wd[0]]) + st('we', 'Hujung minggu', wk === 'js' ? 'Jumaat & Sabtu' : 'Sabtu & Ahad', a[we[0]]) + `<div class="wk-hint">Hujung minggu ditetapkan di <b>Akaun</b>.</div>`
      : (() => { const pk = S[key + 'Pick'] || (S[key + 'Pick'] = [weekOrder()[0]]);
          return `<div class="wk-days">${weekOrder().map((i) => [DAYS[i], i]).map(([n, i]) => `<button aria-pressed="${pk.includes(i)}" data-wkpick="${key}:${i}"><b>${HARI[i + 1]}</b><span>${fmt(a[i])}</span></button>`).join('')}</div>`
            + st('pick', pk.length === 1 ? DAYS[pk[0]] : pk.length + ' hari dipilih', 'Tekan hari di atas untuk pilih', a[pk[0]]); })()}</div>
`;
}
function stepper(attr, v) {
  return `<div class="fl-step"><button data-${attr}="-15" aria-label="Tolak 15 minit">−</button><div>${v}</div><button data-${attr}="15" aria-label="Tambah 15 minit">+</button></div>`;
}

function pinView() {
  const n = S.devices.length;
  return `<div class="bar"><button class="back" aria-label="Kembali" data-tab="${S.kid ? 'kid' : 'acc'}">${back}</button><h1>Tukar PIN keluarga</h1></div>
  <div class="body"><p style="margin:0;font-size:14px;line-height:1.5;color:#475569">Satu PIN untuk <b>semua peranti anak</b>${n ? ` (${n} peranti)` : ''}. Anak dah tahu PIN? Set PIN baru di sini. Bila menerima PIN baru, semua peranti <b>dikunci semula dan kembali ke tetapan asal</b>: sekatan app yang dibuka ditutup, masa tambahan dibatalkan dan penapis web keluarga ON.</p>
  <form id="pinform" style="display:flex;flex-direction:column;gap:14px">
    <div class="card" style="align-items:center"><label for="np" class="lbl" style="margin:0">PIN BARU (4–6 NOMBOR)</label><input id="np" class="pin" inputmode="numeric" pattern="[0-9]{4,6}" maxlength="6" required>
    <button type="button" class="sec" style="border:1px solid #E2E8F0;background:#fff;color:#4338CA;padding:0 18px" data-rand>Jana PIN rawak</button></div>
    <button class="cta" type="submit">Simpan &amp; hantar ke semua peranti</button></form></div>`;
}

function act() {
  const names = Object.fromEntries(S.devices.map((d) => [d.id, d.name]));
  const ev = S.events.filter((e) => S.actKid === 'all' || e.did === S.actKid);
  const TY = { remove: ['warn', '#DC2626', '#FEE2E2'], tamper: ['warn', '#DC2626', '#FEE2E2'], off: ['unlock', '#D97706', '#FEF3C7'],
    pin: ['key', '#D97706', '#FEF3C7'], adult: ['ban', '#2563EB', '#DBEAFE'], limit: ['time', '#7C3AED', '#EDE9FE'], netcut: ['web', '#DC2626', '#FEE2E2'], guard: ['warn', '#DC2626', '#FEE2E2'], on: ['check', '#16A34A', '#DCFCE7'] };
  const dayKey = (dt) => dt ? dt.toDateString() : '';
  const today = new Date().toDateString(), yest = new Date(Date.now() - DAY).toDateString();
  const groups = [];
  ev.forEach((e) => { const dt = e.at?.toDate?.(); const k = dayKey(dt); let g = groups.find((x) => x.k === k); if (!g) groups.push(g = { k, dt, items: [] }); g.items.push(e); });
  const label = (g) => g.k === today ? 'HARI INI' : g.k === yest ? 'SEMALAM' : g.dt ? g.dt.toLocaleDateString('ms-MY', { weekday: 'long', day: 'numeric', month: 'short' }).toUpperCase() : '';
  return `<div class="v2h" style="flex-direction:column;align-items:stretch;gap:14px"><h1 style="font-size:26px">Aktiviti</h1>
    <div class="kids"><button aria-pressed="${S.actKid === 'all'}" data-act="all">Semua</button>${S.devices.map((d) => `<button aria-pressed="${d.id === S.actKid}" data-act="${d.id}">${esc(d.name)}</button>`).join('')}</div></div>
  <div class="body" style="padding-top:4px">
    ${groups.length ? groups.map((g) => `<div class="lbl">${label(g)}</div><div class="list">${g.items.map((e) => { const [ic, c, bg] = TY[e.type] || ['check', '#64748B', '#F1F5F9'];
      return `<div class="li"><span class="evi" style="background:${bg}">${ico(ic, c, 20)}</span><span class="t"><b>${esc(e.text)}</b><span>${esc(names[e.did] || 'Peranti')} · ${e.at?.toDate ? e.at.toDate().toLocaleTimeString('ms-MY', { hour: '2-digit', minute: '2-digit' }) : ''}</span></span></div>`; }).join('')}</div>`).join('')
      : '<div class="empty"><p>Belum ada aktiviti. Cubaan buang app, PIN digunakan dan laman disekat akan dipaparkan di sini.</p></div>'}
  </div>`;
}

function acc() {
  const pin = S.family?.pin;
  // "PIN bertukar sendiri" is no longer offered: a family that had it on goes back to its fixed PIN (once).
  if (rotCfg() && !S.rotOff) {
    S.rotOff = true;
    setRotation(0).then(() => { if (S.family) S.family.pinRot = { every: 0, key: '' }; toast('PIN bertukar sendiri dimatikan. PIN keluarga kini PIN tetap: tekan Tunjuk untuk melihat, atau Tukar.'); render(); }).catch((e) => toast(errMsg(e)));
  }
  const rot = null;
  return `<div class="bar" style="padding:20px 16px"><div class="av" style="width:56px;height:56px;border-radius:28px;background:#E0E7FF;color:#4338CA;font-size:22px">${esc((S.user.email || '?')[0].toUpperCase())}</div><div style="margin-left:8px"><h1>Akaun saya</h1><small>${esc(S.user.email)}</small></div></div>
  <div class="body">
    ${acct().status === 'trial' ? premiumCard(false) : acct().status === 'approved' ? `<div class="card" style="flex-direction:row;align-items:center;gap:12px"><span class="prem-tag" style="background:#15803D;color:#fff">AKTIF</span><div class="grow"><b>Langganan tahunan</b><div style="font-size:13px;color:#64748B">${acct().end ? 'Aktif hingga ' + new Date(acct().end).toLocaleDateString('ms-MY', { day: 'numeric', month: 'long', year: 'numeric' }) : 'Akses penuh'}</div></div>${acct().end ? '<button class="link" style="padding:0" data-modal="pay">Perbaharui</button>' : ''}</div>` : ''}
    ${pinCard(pin, rot)}
    ${allowCard()}
    ${popupCard()}
    <div class="card" style="gap:10px"><b style="font-size:16px">Hujung minggu keluarga</b>
      <span style="font-size:13px;line-height:1.5;color:#475569">Digunakan untuk had masa <b>Sekolah &amp; cuti</b> semua peranti.</span>
      <div class="wk-we" style="padding:0;border:0;background:none;justify-content:flex-start"><div>${[['ss', 'Sabtu & Ahad'], ['js', 'Jumaat & Sabtu']].map(([k, l]) => `<button aria-pressed="${famWe() === k}" data-famwe="${k}">${l}</button>`).join('')}</div></div>
      <span class="sub" style="margin:0;font-size:12.5px">Hari sekolah: ${famWe() === 'js' ? 'Ahad – Khamis' : 'Isnin – Jumaat'}</span></div>
    <div class="card" style="background:#EEF2FF"><b style="font-size:16px">Kata laluan utama</b><span style="font-size:13px;line-height:1.5;color:#3730A3">Kata laluan akaun ini. Diperlukan untuk <b>buka tetapan PerisaiKids, OFF dan buang app</b> pada peranti anak. Jangan beri kepada anak.</span>
      <button class="sec" style="border:0;background:#4338CA;color:#fff" data-modal="master">Tukar kata laluan utama</button>
      <button class="sec" style="border:0;background:none;color:#4338CA;height:44px" data-resetpw>Lupa? Hantar pautan reset ke emel</button></div>
    <div class="card"><b style="font-size:16px">Elak terkunci</b>
      <div style="font-size:14px;line-height:1.6;color:#334155">
      • <b>Lupa PIN?</b> Lihat di atas (Tunjuk). Tukar bila-bila masa.<br>
      • <b>Lupa kata laluan utama?</b> Tekan "Lupa? Hantar pautan reset ke emel". Selepas set kata laluan baru, semua peranti menerimanya dalam 1 minit.<br>
      • <b>Peranti terkunci?</b> Buka peranti itu di Utama dan tekan <b>Buka kunci sekarang</b>. Kunci juga tamat sendiri bila cukup masa.<br>
      • Pastikan anda sentiasa boleh buka emel <b>${esc(S.user.email)}</b>. Benarkan browser <b>simpan kata laluan</b> ini.<br>
      • Jangan pasang PerisaiKids pada peranti anda sendiri.</div></div>
    ${(S.user.email || '').toLowerCase() === 'uruspay.sistem@gmail.com' ? `<a class="cta" href="/admin/" style="display:flex;align-items:center;justify-content:center;text-decoration:none">Buka panel admin (kelulusan pelanggan)</a>` : ''}
    <div class="list"><a class="li" href="/privacy/"><span class="t"><b>Dasar Privasi</b></span></a><button class="li" data-logout><span class="t"><b style="color:#B91C1C">Log keluar</b></span></button></div>
  </div>`;
}

// −/+ time buttons for today's screen time.
function timeBtns(attr) {
  const b = (v, label, minus) => `<button data-${attr}="${v}" style="${minus ? 'background:#FEF2F2;color:#B91C1C;border-color:#FECACA' : ''}">${label}</button>`;
  return `<div class="opts" style="grid-template-columns:repeat(2,minmax(0,1fr))">${b(-30, '− 30 min', 1)}${b(30, '+ 30 min')}${b(-15, '− 15 min', 1)}${b(15, '+ 15 min')}${b(-60, '− 1 jam', 1)}${b(60, '+ 1 jam')}</div>`;
}
function modalView() {
  const m = S.modal; if (!m) return '';
  const d = S.devices.find((x) => x.id === S.kid);
  let inner = '';
  if (m === 'install') inner = `<h2>Pasang pada peranti baru</h2>${installSteps()}`;
  // Bonus for one device: opens it now for that long in every case (Kunci, jadual), then what was there comes back.
  if (m === 'today' && d) { const left = bonusLeft(d);
    inner = `<h2>Bonus · ${esc(d.name)}</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Peranti <b>terus dibuka sekarang</b> untuk tempoh yang dipilih, walaupun sedang dikunci atau dalam waktu jadual. App Disekat kekal tertutup. Selepas Bonus tamat, peranti kembali seperti sebelumnya.</p>
      ${left ? `<div class="info" style="font-size:14px">Bonus sedang berjalan, baki <b>${fmt(left)}</b>. Bonus baharu akan <b>ditambah</b> pada baki ini.</div>` : ''}
      <div class="wheelbox">${wheel(IOS_BONUS)}<button class="cta" style="background:#D97706" data-tdone>Beri bonus</button></div>`; }
  if (m === 'week' && d) { const c = d.status?.cfg || {};
    if (!S.wk) { S.wk = Array.isArray(c.wk) && c.wk.length === 7 ? [...c.wk] : Array(7).fill(c.lim ?? 60); S.wkMode = null; S.wkWe = null; S.wkPick = null; }
    inner = `<h2>Jadual mingguan</h2><p style="margin:0;color:#475569;font-size:14px">${esc(d.name)} · had masa skrin untuk setiap hari</p>
      ${weekEditor('wk')}
      <button class="cta stick" data-wdone>Simpan &amp; hantar ke peranti</button>`; }
  if (m === 'sched' && S.sd?.edit) inner = schedEditor();
  if (m === 'iphone') inner = S.iosNew ? `<h2>Pasang di ${esc(S.iosNew.name)}</h2>${iosProfileBox(S.iosNew.id)}<button class="cta" data-close>Siap</button>`
    : `<h2>Tambah iPhone / iPad</h2>
    <p style="margin:0;color:#475569;font-size:14px;line-height:1.55">Kawal iPhone atau iPad anak dari dashboard ini: sekat app seperti TikTok, YouTube dan Roblox, matikan internet, dan tapis laman tidak sesuai untuk kanak-kanak. Tiada app perlu dipasang, hanya satu profil.</p>
    <form id="iosform" style="display:flex;flex-direction:column;gap:10px"><input id="iosname" placeholder="Nama, contoh: iPhone Aisyah" maxlength="40" autocomplete="off" required>
    <button class="cta" type="submit">Seterusnya</button></form>`;
  if (m === 'ios') inner = iosView();
  // Android TV: the TV app shows a code (its Smart DNS token); typing it here adds the TV.
  if (m === 'tvadd') inner = `<h2>Tambah Android TV</h2>
    <p style="margin:0;color:#475569;font-size:14px;line-height:1.55">Kawal internet TV anak dari dashboard ini: kunci internet TV, beri bonus, sekat app seperti YouTube dan Netflix, dan tapis laman tidak sesuai untuk kanak-kanak.</p>
    <ol style="margin:0;padding-left:20px;color:#334155;font-size:14px;line-height:1.7">
      <li>Di TV, pasang app <b>Downloader</b> dari Play Store TV.</li>
      <li>Buka Downloader dan taip <b>perisaikids.ktlabs.my/tv.apk</b>, kemudian pasang <b>PerisaiKids TV</b>.</li>
      <li>Buka PerisaiKids TV. Masukkan <b>kod TV</b> yang dipaparkan ke dalam ruangan di bawah.</li>
      <li>Di TV, tekan <b>Hidupkan perlindungan</b>, kemudian <b>OK</b>.</li></ol>
    <form id="tvform" style="display:flex;flex-direction:column;gap:12px">
      <div class="field"><label for="tvcode">Kod TV</label><input id="tvcode" placeholder="contoh: abcd-efgh-jkmn" autocomplete="off" autocapitalize="none" spellcheck="false" required></div>
      <div class="field"><label for="tvname">Nama TV</label><input id="tvname" placeholder="Contoh: TV ruang tamu" maxlength="40" autocomplete="off" required></div>
      <button class="cta" type="submit">Tambah TV</button></form>`;
  if (m === 'pc') inner = `<h2>Pasang di PC Windows</h2>
    <p style="margin:0;color:#475569;font-size:14px;line-height:1.55">Kawal PC Windows 10/11 anak dari dashboard ini: kunci PC, sekat Chrome dan program lain, jadual waktu tidur, had masa dan penapis laman dewasa.</p>
    <ol style="margin:0;padding-left:20px;color:#334155;font-size:14px;line-height:1.7">
      <li>Di PC anak, log masuk dengan <b>akaun Windows penjaga (Administrator)</b>.</li>
      <li>Muat turun dan buka fail pemasang di bawah. Jika Windows tunjuk "Windows protected your PC", tekan <b>More info › Run anyway</b>.</li>
      <li>Selepas siap, PC paparkan <b>kod 6 digit</b>. Tekan <b>Sambung dengan kod</b> di sini dan masukkan kod itu.</li>
      <li>Pastikan anak guna <b>akaun Windows biasa (bukan Administrator)</b>, supaya PerisaiKids tidak boleh ditutup atau dibuang.</li>
    </ol>
    <a href="${PC_URL}" download style="display:flex;align-items:center;justify-content:center;min-height:50px;border-radius:14px;font-weight:700;font-size:16px;text-decoration:none;background:linear-gradient(100deg,#4F46E5,#7C6CF0);color:#fff">Muat turun pemasang PC (2 MB)</a>
    <button class="cta" style="background:#EEF2FF;color:#3730A3" data-modal="pair">Sambung dengan kod</button>
    <div class="info" style="font-size:13px">Jadual <b>Waktu tidur (10 malam – 6 pagi)</b> ON secara automatik: PC dikunci pada waktu itu. Ubah di halaman PC › Jadual. Penjaga boleh buka PC dengan PIN keluarga untuk 30 minit.</div>`;
  if (m === 'rot') {
    const cur = S.rotPick || rotCfg()?.every || 45;
    inner = `<h2>PIN bertukar setiap…</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Pilih kekerapan PIN keluarga bertukar sendiri.</p>
    <div class="rot-grid">${ROT_MORE.map((m) => `<button aria-pressed="${cur === m}" data-rotpick="${m}"><b>${m < 60 ? m : m % 60 ? (m / 60).toFixed(1).replace('.', ',') : m / 60}</b><span>${m < 60 ? 'minit' : 'jam'}</span></button>`).join('')}</div>
    <div class="rot-prev">PIN seterusnya bertukar pada <b>${hhmm(Date.now() + rotLeftMin(cur) * 60000)}</b>, kemudian setiap <b>${rotLabel(cur)}</b>.</div>
    <button class="cta" data-rot="${cur}">Guna setiap ${rotLabel(cur)}</button>`;
  }
  if (m === 'ios-install') inner = `<h2>Pasang di iPhone</h2><ol style="margin:0;padding-left:20px;color:#475569;font-size:15px;line-height:1.8">
    <li>Buka halaman ini dalam <b>Safari</b>.</li><li>Tekan butang <b>Share</b> (kotak dengan anak panah ke atas).</li><li>Pilih <b>Add to Home Screen</b>, kemudian <b>Add</b>.</li></ol>`;
  if (m === 'pay') inner = `<h2>${acct().status === 'approved' ? 'Perbaharui langganan' : 'Langganan tahunan'}</h2>${payCard()}`;
  if (m === 'invite') inner = addSheet();
  if (m === 'invite-old') {
    const iv = Object.entries(S.family?.invites || {}).filter(([, v]) => (v.exp || 0) > Date.now()).sort((a, b) => b[1].at - a[1].at)[0];
    inner = iv ? `<h2>Kod untuk peranti jauh</h2>
    <div style="text-align:center;font-size:44px;font-weight:800;letter-spacing:10px;color:#3730A3;background:#EEF2FF;border-radius:16px;padding:16px 0">${iv[0]}</div>
    <p style="margin:0;color:#475569;font-size:14px;line-height:1.55">Untuk: <b>${esc(iv[1].name || 'Peranti anak')}</b> · sah sehingga <b>${new Date(iv[1].exp).toLocaleString('ms-MY', { weekday: 'short', hour: 'numeric', minute: '2-digit' })}</b><br>
    Hantar kod ini kepada anak atau penjaga. Di peranti anak: pasang PerisaiKids › pada langkah sambung, tekan <b>Guna kod pengaktifan</b> › masukkan kod.<br>
    Peranti akan muncul di sini sendiri. Tak perlu tunggu di skrin ini.</p>
    <a class="cta" style="display:flex;align-items:center;justify-content:center;text-decoration:none;background:#16A34A" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent(`Kod PerisaiKids: ${iv[0]}\n1. Pasang app: https://perisaikids.ktlabs.my/pasang/?ok=1\n2. Pada langkah sambung, tekan "Guna kod pengaktifan"\n3. Masukkan kod ${iv[0]}`)}">Hantar melalui WhatsApp</a>
    <button class="cta" style="background:#EEF2FF;color:#3730A3" data-copyinv="${iv[0]}">Salin kod</button>
    <button class="cta" style="background:#fff;color:#B91C1C;border:1.5px solid #FECACA" data-delinv="${iv[0]}">Batal kod ini</button>`
    : `<h2>Tambah peranti</h2>
    <div style="font-weight:700;color:#1E1B4B;font-size:15px">Peranti anak ada dengan anda</div>
    <ol style="margin:0;padding-left:20px;color:#475569;font-size:14px;line-height:1.6">
      <li>Di peranti anak, pasang PerisaiKids: <b>perisaikids.ktlabs.my/pasang</b></li>
      <li>Buka app dan ikut langkah. Di skrin <b>Log masuk akaun penjaga</b>, masukkan <b>emel</b> dan <b>kata laluan</b> akaun ini${S.user?.email ? ` (<b>${esc(S.user.email)}</b>)` : ''}, serta <b>nama peranti</b>.</li>
      <li>Tekan <b>Sambung</b>. Peranti akan muncul di sini.</li></ol>
    <a class="cta" href="/pasang/?ok=1" target="_blank" rel="noopener" style="display:flex;align-items:center;justify-content:center;text-decoration:none">Buka panduan pasang</a>
    <div style="border-top:1px solid #E2E8F0;margin:4px 0 0;padding-top:14px;font-weight:700;color:#1E1B4B;font-size:15px">Peranti anak jauh dari anda?</div>
    <p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Jana kod 6 digit dan hantar melalui WhatsApp. Di peranti anak, tekan <b>Guna kod pengaktifan</b> dan masukkan kod. Tak perlu emel dan kata laluan anda.</p>
    <form id="inviteform" style="display:flex;flex-direction:column;gap:12px"><div class="field"><label for="ivn">Nama peranti</label><input id="ivn" placeholder="Contoh: Peranti Abbas" maxlength="30"></div><button class="cta" type="submit" style="background:#EEF2FF;color:#3730A3">Jana kod</button></form>`;
  }
  if (m === 'pair') inner = `<h2>Sambung dengan kod</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5"><b>Peranti anak baru:</b> masa pemasangan, tekan <b>Guna kod pengaktifan</b>.<br><b>Peranti yang dah dipasang:</b> buka PerisaiKids › masukkan PIN › <b>Tetapan › Sambung ke dashboard</b>.<br>Anak boleh hantar kod kepada anda melalui WhatsApp, jadi peranti tak perlu berada dekat dengan anda.<br><b>PC Windows:</b> kod dipaparkan sendiri selepas PerisaiKids dipasang (atau klik kanan ikon PerisaiKids di bawah kanan skrin).<br>Masukkan kod 6 digit yang dipaparkan.</p><div class="info" style="font-size:13px">Selepas disambung, PIN lama pada peranti digantikan dengan <b>PIN keluarga (${esc(S.family?.pin || '')})</b>, dan tetapan app hanya dibuka dengan <b>kata laluan utama</b>.</div>
    <form id="pairform" style="display:flex;flex-direction:column;gap:12px"><div class="field"><label for="pc">Kod 6 digit</label><input id="pc" class="pin" style="width:100%" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required></div>
    <div class="field"><label for="pn">Nama peranti / PC</label><input id="pn" placeholder="Contoh: Peranti Abbas atau PC bilik" maxlength="30"></div><button class="cta" type="submit">Sambung</button></form>`;
  // What a pause opens: by default every app except those on the Blocked list.
  const keep = S.pkeep !== false;
  const choice = (v, on, title, sub) => `<button type="button" data-pkeep="${v}" aria-pressed="${on}" style="display:flex;align-items:flex-start;gap:12px;width:100%;text-align:left;padding:14px;border-radius:14px;cursor:pointer;font:inherit;
      border:${on ? '2px solid #4338CA' : '1.5px solid #CBD5E1'};background:${on ? '#EEF2FF' : '#fff'}">
      <span style="flex:none;width:24px;height:24px;margin-top:1px;border-radius:50%;display:flex;align-items:center;justify-content:center;${on ? 'background:#4338CA' : 'border:2px solid #94A3B8'}">${on ? ico('check', '#fff', 15) : ''}</span>
      <span style="display:block"><b style="display:block;font-size:15px;color:${on ? '#1E1B4B' : '#334155'}">${title}</b><span style="display:block;font-size:13px;line-height:1.45;margin-top:2px;color:${on ? '#4338CA' : '#64748B'}">${sub}</span></span></button>`;
  const pick = `<div style="display:grid;gap:10px"><b style="font-size:14px">Apa yang dibuka?</b>
    ${choice(1, keep, 'Semua app kecuali yang Disekat <span style="font-size:11px;font-weight:600;color:#15803D;background:#DCFCE7;border-radius:999px;padding:2px 8px;margin-left:4px">Disyorkan</span>', 'Had masa dan jadual dibuka. App dalam senarai Disekat kekal disekat.')}
    ${choice(0, !keep, 'Semua app, termasuk yang Disekat', 'Semua sekatan app dibuka buat sementara.')}</div>`;
  const opts = (attr) => `<div class="opts"><button ${attr}="30">30 minit</button><button ${attr}="60">1 jam</button><button ${attr}="120">2 jam</button><button ${attr}="-1">Sehingga ON semula</button></div>`;
  if (m === 'paired') inner = `<h2>Peranti disambung ✓</h2>
    <div class="info" style="font-size:15px">Mulai sekarang, peranti ini guna:<br>• <b>PIN keluarga: ${esc(S.family?.pin || '')}</b> (PIN lama pada peranti tidak lagi berfungsi)<br>• <b>Kata laluan utama</b> = kata laluan akaun dashboard ini, untuk buka tetapan PerisaiKids dan buang app</div>
    <p style="margin:0;color:#475569;font-size:13px;line-height:1.5">PIN keluarga sentiasa boleh dilihat dan ditukar di Akaun.</p><button class="cta" data-close>Faham</button>`;
  if (m === 'extra') { const st = d?.status || {}, lim = st.limitMin || 0, used = st.usedMin || 0;
    inner = `<h2>Masa skrin hari ini · ${esc(d?.name)}</h2>
    ${lim ? `<div class="stats" style="grid-template-columns:repeat(3,minmax(0,1fr))"><div><b>${fmt(lim)}</b><span>Had hari ini</span></div><div><b>${fmt(used)}</b><span>Digunakan</span></div><div><b style="color:${lim - used > 0 ? '#15803D' : '#DC2626'}">${fmt(Math.max(0, lim - used))}</b><span>Baki</span></div></div>`
      : '<div class="info" style="font-size:13px">Had masa skrin sehari belum ON untuk peranti ini. Hidupkan di <b>Peraturan app</b>.</div>'}
    ${timeBtns('extra')}<span class="sub">Untuk hari ini sahaja. Semua app dikira kecuali app penting dan Dibenarkan; app Disekat kekal tertutup.</span>`; }
  if (m === 'limitsall') { const sel = selected();
    if (!S.wkAll) { const c = sel[0]?.status?.cfg || {}; S.wkAll = Array.isArray(c.wk) && c.wk.length === 7 ? [...c.wk] : Array(7).fill(c.lim ?? 120); S.onAll = true; S.wkAllMode = null; S.wkAllWe = null; S.wkAllPick = null; }
    inner = `<h2>Had masa · ${sel.length} peranti</h2>
      <p style="margin:0;color:#475569;font-size:14px;line-height:1.5">${esc(sel.map((x) => x.name).join(', '))}</p>
      <div class="wk-box"><div class="wk-row"><div class="wk-l"><b>Had sehari</b><span>${S.onAll ? 'Semua app dikira kecuali penting dan Dibenarkan' : 'Tiada had masa skrin'}</span></div><button class="sw" role="switch" aria-label="Had sehari" aria-checked="${S.onAll}" data-lonall><i></i></button></div></div>
      ${S.onAll ? weekEditor('wkAll') : ''}
      <button class="cta stick" data-wadone>Simpan &amp; hantar ke ${sel.length} peranti</button>
      <span class="sub" style="text-align:center">App Disekat dan Dibenarkan setiap peranti tidak berubah.</span>`; }
  if (m === 'extraall') { const n = selected().length; inner = `<h2>Bonus · ${n} peranti</h2>
    <p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Bonus <b>terus membuka</b> setiap peranti yang dipilih untuk tempoh itu, walaupun sedang dikunci atau dalam waktu jadual. Peranti yang sedang dalam Bonus mendapat tambahan pada bakinya. Selepas Bonus tamat, peranti kembali seperti sebelumnya.</p>
    <div class="wheelbox">${wheel(IOS_BONUS)}<button class="cta" style="background:#D97706" data-wapply>Beri bonus kepada ${n} peranti</button></div><span class="sub">App Disekat kekal tertutup.</span>`; }
  // Buka kunci for the selected devices, with the same time left today for all of them (or no daily limit today).
  if (m === 'unlockall') { const n = selected().length; inner = `<h2>Buka kunci · ${n} peranti</h2>
    <p style="margin:0;color:#475569;font-size:14px;line-height:1.5"><b>${selected().map((x) => esc(x.name)).join(', ')}</b>. Kunci dibuka sekarang. Pilih <b>berapa lama</b>, sama untuk semua peranti dipilih. Bila masa tamat, peranti <b>dikunci semula</b> sehingga anda membukanya.</p>
    <div class="wheelbox">${wheel(IOS_BONUS, (v) => 'Buka ' + lockLabel(v))}<button class="cta" data-uapply>Buka kunci</button></div>
    <button class="cta" style="background:#fff;color:#1E1B4B;border:1.5px solid #C7D2FE" data-unolimit>Buka kunci terus (tanpa had masa)</button>
    <span class="sub">Panggilan, SMS dan app Dibenarkan sentiasa boleh digunakan. App Disekat dan jadual kekal seperti biasa.</span>`; }
  if (m === 'all') { const sel = selected(), ds = S.devices, off = sel.length ? '' : ' disabled';
    const mode = (attr, icon, color, bg, title, sub) => `<button class="am-mode" ${attr}${off}><span class="am-mi" style="background:${bg}">${ico(icon, color, 22)}</span><b>${title}</b><small>${sub}</small></button>`;
    // Same rows, icons and order as one device's TETAPAN list.
    const row = (attr, icon, title, sub, color) => `<button class="li" ${attr}${off}><span class="fl-ic">${ico(icon, color || '#4338CA', 20)}</span><span class="t"><b>${title}</b><span>${sub}</span></span>${ico('chev', '#94A3B8', 18)}</button>`;
    const kwN = new Set(sel.flatMap((x) => kwList(x))).size;
    inner = `<h2>Semua peranti</h2>${trackCard()}
    <div class="card" style="gap:10px;padding:14px;background:#F8FAFC;box-shadow:none;border:1px solid #EEF0F6">
      <div style="display:flex;justify-content:space-between;align-items:center"><b style="font-size:14px">${sel.length} daripada ${ds.length} peranti dipilih</b><button class="link" style="min-height:32px;font-size:13px;padding:0" data-selall>${sel.length === ds.length ? 'Kosongkan' : 'Pilih semua'}</button></div>
      <div class="sch-chips">${ds.map((x) => `<button aria-pressed="${sel.includes(x)}" data-sel="${x.id}">${sel.includes(x) ? '✓ ' : ''}${connDot(x)}${esc(x.name)}</button>`).join('')}</div></div>
    <b class="am-h">Mod peranti</b>
    <div class="am-modes">
      ${sel.length && sel.every((x) => devState(x).locked) /* all selected are locked: this card opens them */
        ? mode('data-modal="unlockall"', 'unlock', '#fff', '#1E1B4B', 'Buka kunci', sel.length + ' peranti dikunci')
        : mode('data-modal="lockall"', 'lock', '#fff', '#1E1B4B', 'Kunci', 'peranti dikunci')}
      ${mode('data-cmdall="normal"', 'set', '#fff', '#4F46E5', 'Ikut peraturan', 'jadual &amp; app')}
      ${mode('data-modal="extraall"', 'time', '#fff', '#D97706', 'Bonus', 'buka sekarang')}
    </div>
    ${(() => {
      // Buka kunci for the selected devices that are locked (Kunci or Kunci penuh), like one device's Buka kunci.
      const locked = sel.filter((x) => devState(x).locked);
      return locked.length ? `<button class="cta" style="background:#1E1B4B" data-modal="unlockall"${off}>${ico('unlock', '#fff', 20)} Buka kunci · ${locked.length} peranti dikunci</button>
        <span style="font-size:12.5px;color:#64748B;margin-top:-6px">${esc(locked.map((x) => x.name).join(', '))}</span>` : '';
    })()}
    <b class="am-h">Tetapan</b>
    <div class="list" style="border:1px solid #EEF0F6">
      ${row('data-sched="all"', 'cal', 'Jadual', 'Waktu tidur, sekolah, belajar')}
      ${row('data-rulesall', 'apps', 'App', 'Sekat atau benarkan app')}
      ${row('data-modal="ytrall"', 'web', 'Mod Terhad YouTube', 'Tutup, Sederhana atau Ketat', '#64748B')}
      ${row('data-modal="kwall"', 'ban', 'Kata kunci disekat', kwN ? kwN + ' perkataan disekat' : 'Tiada · contoh: ultraman', '#7C3AED')}
      ${row('data-modal="weball"', 'web', 'Penapis web', 'ON · laman dewasa disekat', '#15803D')}
      ${row('data-updall', 'down', 'Kemas kini aplikasi', sel.some(outdated) ? sel.filter(outdated).length + ' peranti guna versi lama · tekan untuk minta kemas kini' : 'Minta peranti dipilih semak kemas kini', sel.some(outdated) ? '#B45309' : '#64748B')}
      ${row('data-modal="ringall"', 'ring', 'Bunyikan peranti', 'Bunyi kuat 5 minit untuk cari peranti, walaupun dalam mod senyap', '#0891B2')}

    </div>`; }
  if (m === 'ytrall') { const sel = selected(), vs = [...new Set(sel.map(ytrOf))];
    inner = `<h2>Mod Terhad YouTube · ${sel.length} peranti</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.55">${YTR_INFO} Perlukan PerisaiKids v1.0.110 dan penapis web ON.</p>${ytrBtns(vs.length === 1 ? vs[0] : -1, 'data-ytrall')}`; }
  if (m === 'kwall') { const sel = selected(), all = [...new Set(sel.flatMap((x) => kwList(x)))];
    inner = `<h2>Kata kunci disekat · ${sel.length} peranti</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.55">Perkataan yang ditambah di sini disekat di semua peranti dipilih. Video, carian atau laman yang memaparkannya ditutup serta-merta (YouTube, TikTok, Facebook, Instagram dan pelayar web). Perlukan PerisaiKids v1.0.108.</p>
    <form id="kwallform" style="display:flex;flex-direction:column;gap:10px"><div class="field"><label for="kwain">Tambah perkataan</label><input id="kwain" maxlength="60" placeholder="Contoh: ultraman" autocomplete="off" required></div><button class="cta" type="submit">Tambah pada ${sel.length} peranti</button></form>
    ${all.length ? `<div style="display:flex;flex-wrap:wrap;gap:8px">${all.map((w) => `<button data-kwdelall="${esc(w)}" aria-label="Buang ${esc(w)}" style="min-height:40px;padding:0 12px;border-radius:12px;border:1px solid #C7D2FE;background:#EEF2FF;color:#3730A3;font:inherit;font-size:14px;font-weight:600;cursor:pointer">${esc(w)} ✕</button>`).join('')}</div>
    <small style="color:#64748B;font-size:12.5px;line-height:1.5">Tekan perkataan untuk membuangnya dari semua peranti dipilih.</small>` : '<small style="color:#64748B;font-size:13px">Belum ada perkataan disekat.</small>'}`; }
  if (m === 'weball') inner = `<h2>Penapis web · ${selected().length} peranti</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Penapis web keluarga sentiasa ON dan menyekat laman dewasa. Untuk matikannya sementara pada peranti dipilih, pilih tempoh dan masukkan kata laluan utama.</p>
    <form id="weballform" style="display:flex;flex-direction:column;gap:12px"><div class="field"><label for="wpa">Kata laluan utama</label><input id="wpa" type="password" autocomplete="current-password" required></div>
    <div class="opts" style="grid-template-columns:repeat(3,minmax(0,1fr))"><button type="submit" data-webmin="15">15 min</button><button type="submit" data-webmin="30">30 min</button><button type="submit" data-webmin="60">1 jam</button></div></form>
    <button data-cmdall="webon" style="min-height:48px;border-radius:14px;font-weight:700;font-size:15px;background:#DCFCE7;border:0;color:#14532D;font-family:inherit;cursor:pointer">Hidupkan semula penapis web</button>`;
  if (m === 'ringall') inner = `<h2>Bunyikan ${selected().length} peranti</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Bunyi kuat selama 5 minit untuk mencari peranti, walaupun dalam mod senyap.</p>
    <button class="cta" data-ringall="go">Bunyikan sekarang</button><button class="cta" style="background:#EEF2FF;color:#3730A3" data-ringall="stop">Hentikan bunyi</button>`;
  if (m === 'pause') inner = `<h2>Mod Bebas · ${esc(d?.name)}</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Penapis web keluarga kekal ON.</p>${pick}<b style="font-size:14px">Sekatan ON semula secara automatik selepas:</b>${opts('data-pause')}`;
  const lockTxt = 'Semua app ditutup kecuali panggilan, SMS dan app Dibenarkan. Boleh dibuka dari dashboard, atau dengan PIN penjaga di peranti (30 minit). Kunci dibuka secara automatik selepas tempoh yang dipilih.';
  // "Kunci pada jam…": empty = lock now; a time = the lock starts then (today, or tomorrow if that time has passed).
  // Step 1: when the lock starts (optional). Step 2: tap how long it lasts: that tap sends it.
  const lockAtFor = (hard) => `<div class="field"><label for="lockat">1. Mula kunci pada jam (pilihan)</label><input id="lockat" type="time"><small>Biarkan kosong untuk kunci sekarang. ${hard ? `Jam mula dan tempoh Kunci penuh perlukan PerisaiKids v${HARD_TIMED}.` : 'Perlukan PerisaiKids v1.0.113 (telefon) atau v1.0.7 (PC).'}</small></div>
    <b style="font-size:15px">2. Tekan tempoh kunci untuk hantar:</b>`;
  const lockAt = lockAtFor(false);
  const lockOpts = (attr, extra = '') => `<div class="opts"><button ${attr}="30"${extra}>Kunci 30 minit</button><button ${attr}="60"${extra}>Kunci 1 jam</button><button ${attr}="120"${extra}>Kunci 2 jam</button><button ${attr}="-1"${extra}>Kunci sehingga dibuka</button></div>`;
  if (m === 'unlock') inner = `<h2>Buka kunci ${esc(d?.name)}</h2>
    <button class="cta" data-quick="unlock" data-id="${d?.id}">Buka sekarang</button>` + (d?.status?.hard ? '<p style="margin:0;color:#475569;font-size:13.5px">Peranti ini dalam <b>Kunci penuh</b>. Buka sekarang membuka kunci penuh dan kunci biasa.</p>' : `
    <div class="field"><label for="unlockat">Atau buka pada jam</label><input id="unlockat" type="time"><small>Peranti kekal dikunci dan dibuka sendiri pada jam ini (hari ini, atau esok jika jam itu sudah lepas).</small></div>
    <button class="cta" style="background:#EEF2FF;color:#3730A3" data-unlockat>Tetapkan jam buka kunci</button>`);
  // One Kunci sheet with two kinds: ordinary Kunci, or Kunci penuh (dark screen, every app and the internet off).
  // One kind of lock only (Kunci penuh is no longer offered).
  const full = false;
  const kinds = () => '';
  const fullTxt = 'Skrin gelap. Semua app (termasuk app Dibenarkan) dan internet ditutup. Panggilan dan SMS masih boleh. Hanya dibuka oleh penjaga melalui dashboard (butang Buka kunci), atau secara automatik selepas tempoh yang dipilih. PIN di peranti dan Bonus tidak membukanya.';
  if (m === 'lock') inner = `<h2>Kunci ${esc(d?.name)}</h2>${kinds(!isPC(d))}<p style="margin:0;color:#475569;font-size:14px;line-height:1.5">${full && !isPC(d) ? fullTxt : lockTxt}</p>`
    + (full && !isPC(d) ? lockAtFor(true) + lockOpts('data-hard', ` data-id="${d?.id}"`) : lockAt + lockOpts('data-lock'));
  const selNames = selected().map((x) => esc(x.name)).join(', ');
  const anyPhone = selected().some((x) => !isPC(x));
  if (m === 'lockall') inner = `<h2>Kunci ${selected().length} peranti</h2>${kinds(anyPhone)}<p style="margin:0;color:#475569;font-size:14px;line-height:1.5"><b>${selNames}</b>. ${full && anyPhone ? fullTxt + ' PC tidak terlibat.' : lockTxt}</p>`
    + (full && anyPhone ? lockAtFor(true) + lockOpts('data-hardall') : lockAt + lockOpts('data-lockall'));
  // iPhone: Kunci and Bonus open their own sheet, like the Android device sheet.
  const ip = S.iphones?.find((x) => x.id === S.ios);
  if (m === 'iosapps' && ip) { const apps = ip.apps || [];
    inner = `<h2>Sekat app · ${esc(ip.name)}</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Tekan untuk sekat atau benarkan. Berkuat kuasa dalam 1 hingga 3 minit.</p>
    <div class="kids" style="flex-wrap:wrap">${IOS_APPS.map(([k, l]) => { const on = apps.includes(k); return `<button aria-pressed="${on}" data-iosapp="${k}" style="${on ? 'background:#FEE2E2;color:#991B1B;border-color:#FCA5A5' : ''}">${on ? '🚫 ' : ''}${l}</button>`; }).join('')}</div>
    <button class="cta" data-close>Siap</button>`; }
  if (m === 'iosytr' && ip) inner = `<h2>Mod Terhad YouTube · ${esc(ip.name)}</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">${YTR_INFO}</p>${ytrBtns(ip.ytr || 0, 'data-iosytr')}`;
  if (m === 'iosqr' && ip) inner = `<h2>Profil · ${esc(ip.name)}</h2>${iosProfileBox(ip.id)}`;
  if (m === 'ioslock') inner = `<h2>Kunci ${esc(ip?.name)}</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Internet ${devWord(ip)} ditutup. ${isTv(ip) ? 'App di TV tidak dapat memuatkan kandungan.' : 'WhatsApp, panggilan dan perkhidmatan Apple masih boleh digunakan.'} Kunci dibuka secara automatik selepas tempoh yang dipilih, atau apabila anda tekan Ikut peraturan.</p>
    <div class="wheelbox">${wheel(IOS_LOCK, lockLabel)}<button class="cta" style="background:#1E1B4B" data-wset="data-iosnet" data-iosnet="${S.wv}">Kunci sekarang</button></div>
    <button class="cta" style="background:#fff;color:#1E1B4B;border:1.5px solid #C7D2FE" data-iosnet="0">Kunci sehingga dibuka</button>`;
  if (m === 'iosbonus') inner = `<h2>Bonus · ${esc(ip?.name)}</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Anak dibenarkan menggunakan internet sepenuhnya buat sementara: kunci dibuka dan app dalam senarai Sekat app (contohnya TikTok atau YouTube) boleh digunakan. Laman tidak sesuai untuk kanak-kanak tetap disekat. Selepas bonus tamat, peraturan biasa berjalan semula.</p>
    <div class="wheelbox">${wheel(IOS_BONUS)}<button class="cta" style="background:#D97706" data-wset="data-iosbonus" data-iosbonus="${S.wv}">Beri bonus</button></div>`;
  if (m === 'bonus1') inner = `<h2>Bonus · ${esc(d?.name)}</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Peranti terus dibuka selama masa bonus, walaupun sedang dikunci, dalam waktu jadual atau had harian telah tamat. App Disekat kekal tertutup. Selepas bonus tamat, peraturan biasa berjalan semula.</p>
    <div class="opts" style="grid-template-columns:repeat(2,minmax(0,1fr))">${[[15, '+15 minit'], [30, '+30 minit'], [60, '+1 jam'], [120, '+2 jam']].map(([v, l]) => `<button data-bonus1="${v}">${l}</button>`).join('')}</div>`;
  // Bonus for the selected devices: always opens them for that long (Kunci, jadual or time up), then the rules come back.
  if (m === 'bonusall') inner = `<h2>Bonus · ${selected().length} peranti</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5"><b>${selNames}</b>. Peranti terus dibuka selama masa bonus, walaupun sedang dikunci, dalam waktu jadual atau had harian telah tamat. App Disekat kekal tertutup. Selepas bonus tamat, peraturan biasa berjalan semula.</p>
    <div class="opts" style="grid-template-columns:repeat(2,minmax(0,1fr))">${[[15, '+15 minit'], [30, '+30 minit'], [60, '+1 jam'], [120, '+2 jam']].map(([v, l]) => `<button data-extraall="${v}">${l}</button>`).join('')}</div>`;
  if (m === 'pauseall') inner = `<h2>Mod Bebas · ${selected().length} peranti</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5"><b>${selNames}</b>. Penapis web keluarga kekal ON.</p>${pick}<b style="font-size:14px">Sekatan ON semula secara automatik selepas:</b>${opts('data-pauseall')}`;
  if (m === 'weboff') inner = `<h2>Matikan penapis web keluarga</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Hanya pada <b>${esc(d?.name)}</b>. Pilih tempoh (penapis ON semula sendiri), atau biarkan OFF sehingga anda tekan <b>Web ON</b>. Masukkan kata laluan utama untuk sahkan.</p>
    <form id="webform" style="display:flex;flex-direction:column;gap:12px"><div class="field"><label for="wp">Kata laluan utama</label><input id="wp" type="password" autocomplete="current-password" required></div>
    <div class="opts" style="grid-template-columns:repeat(3,minmax(0,1fr))"><button type="submit" data-webmin="15">15 min</button><button type="submit" data-webmin="30">30 min</button><button type="submit" data-webmin="60">1 jam</button></div>
    <button type="submit" data-webmin="${WEB_FOREVER}" style="min-height:48px;border-radius:14px;font-weight:700;font-size:15px;background:#fff;border:1.5px solid #C7D2FE;color:#3730A3;font-family:inherit;cursor:pointer">Sehingga saya ON semula</button></form>`;
  if (m === 'netall') inner = `<h2>Internet · ${selected().length} peranti</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.55">Semua app di peranti dipilih tiada internet, termasuk WhatsApp. Panggilan telefon &amp; SMS biasa masih boleh, dan anda masih boleh kawal peranti itu. Perlukan PerisaiKids v1.0.76.</p>
    <b style="font-size:14px">Matikan internet selama:</b>
    <div class="opts" style="grid-template-columns:repeat(2,minmax(0,1fr))">${[[15, '15 min'], [30, '30 min'], [60, '1 jam'], [120, '2 jam']].map(([v, l]) => `<button data-netall="${v}">${l}</button>`).join('')}</div>
    <button data-netall="0" style="min-height:48px;border-radius:14px;font-weight:700;font-size:15px;background:#fff;border:1.5px solid #FCA5A5;color:#B91C1C;font-family:inherit;cursor:pointer">Sehingga saya ON semula</button>
    <button data-netall="on" style="min-height:48px;border-radius:14px;font-weight:700;font-size:15px;background:#DCFCE7;border:0;color:#14532D;font-family:inherit;cursor:pointer">🌐 Hidupkan semula internet</button>`;
  if (m === 'netoff') inner = `<h2>Matikan internet</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.55">Semua app di <b>${esc(d?.name)}</b> tiada internet, termasuk WhatsApp. Panggilan telefon &amp; SMS biasa masih boleh, dan anda masih boleh kawal peranti ini.</p>
    <div class="opts" style="grid-template-columns:repeat(2,minmax(0,1fr))">${[[15, '15 min'], [30, '30 min'], [60, '1 jam'], [120, '2 jam']].map(([v, l]) => `<button data-netoff="${v}" data-id="${d?.id}">${l}</button>`).join('')}</div>
    <button data-netoff="0" data-id="${d?.id}" style="min-height:48px;border-radius:14px;font-weight:700;font-size:15px;background:#fff;border:1.5px solid #FCA5A5;color:#B91C1C;font-family:inherit;cursor:pointer">Sehingga saya ON semula</button>`;
  if (m === 'ytr') inner = `<h2>Mod Terhad YouTube</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.55">${YTR_INFO} ${isPC(d) ? `Berfungsi di Chrome, Edge dan Brave pada <b>${esc(d?.name)}</b>. Perlukan PerisaiKids PC v1.0.5; muat semula tab YouTube selepas ditukar.` : `Berfungsi di aplikasi YouTube dan YouTube dalam pelayar pada <b>${esc(d?.name)}</b>. Perlukan PerisaiKids v1.0.110 dan penapis web ON.`}</p>${ytrBtns(ytrOf(d), 'data-ytr')}`;
  if (m === 'kw') { const list = kwList(d);
    inner = `<h2>Kata kunci disekat</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.55">Video, carian atau laman yang memaparkan perkataan ini akan ditutup serta-merta di <b>${esc(d?.name)}</b>. ${isPC(d) ? 'Di PC: tab pelayar (Chrome, Edge, Firefox, Brave) yang tajuknya mengandungi perkataan ini ditutup, contohnya video YouTube atau hasil carian. Perlukan PerisaiKids PC v1.0.5.' : 'Berfungsi di YouTube, YouTube Kids, TikTok, Facebook, Instagram dan pelayar web. Perlukan PerisaiKids v1.0.108.'}</p>
    <form id="kwform" style="display:flex;flex-direction:column;gap:10px"><div class="field"><label for="kwin">Tambah perkataan</label><input id="kwin" maxlength="60" placeholder="Contoh: ultraman" autocomplete="off" required></div><button class="cta" type="submit">Tambah</button></form>
    ${list.length ? `<div style="display:flex;flex-wrap:wrap;gap:8px">${list.map((w) => `<button data-kwdel="${esc(w)}" aria-label="Buang ${esc(w)}" style="min-height:40px;padding:0 12px;border-radius:12px;border:1px solid #C7D2FE;background:#EEF2FF;color:#3730A3;font:inherit;font-size:14px;font-weight:600;cursor:pointer">${esc(w)} ✕</button>`).join('')}</div>
    <small style="color:#64748B;font-size:12.5px;line-height:1.5">Tekan perkataan untuk membuangnya. Ejaan berbeza seperti "ultra man" dan "ultra-man" turut disekat.</small>` : '<small style="color:#64748B;font-size:13px">Belum ada perkataan disekat.</small>'}`; }
  if (m === 'rename') inner =`<h2>Tukar nama</h2><form id="renameform" style="display:flex;flex-direction:column;gap:12px"><div class="field"><label for="rn">Nama peranti</label><input id="rn" value="${esc(d?.name)}" maxlength="30" required></div><button class="cta" type="submit">Simpan</button></form>`;
  if (m === 'remove') inner = `<h2>Benarkan buang PerisaiKids</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Selepas ini, PerisaiKids boleh dibuang dari <b>${esc(d?.name)}</b> dalam masa 10 minit (Tetapan › Buang PerisaiKids). Peranti perlu ada internet.</p>
    <form id="removeform" style="display:flex;flex-direction:column;gap:12px"><div class="field"><label for="mp">Kata laluan utama</label><input id="mp" type="password" autocomplete="current-password" required></div><button class="cta" style="background:#B91C1C" type="submit">Benarkan 10 minit</button></form>`;
  if (m === 'unpair') inner = `<h2>Putuskan ${esc(d?.name)}?</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Peranti ini tidak lagi dikawal dari dashboard. Perlindungan pada peranti tetap berjalan dengan tetapan terakhir.</p><button class="cta" style="background:#B91C1C" data-unpair>Putuskan</button>`;
  if (m === 'master') inner = `<h2>Tukar kata laluan utama</h2><form id="masterform" style="display:flex;flex-direction:column;gap:12px">
    <div class="field"><label for="op">Kata laluan sekarang</label><input id="op" type="password" autocomplete="current-password" required></div>
    <div class="field"><label for="nw">Kata laluan baru</label><input id="nw" type="password" autocomplete="new-password" minlength="8" required><small>Sekurang-kurangnya 8 aksara.</small></div>
    <div class="field"><label for="nw2">Taip semula</label><input id="nw2" type="password" autocomplete="new-password" required></div><button class="cta" type="submit">Simpan</button></form>`;
  return `<div class="modal" data-close><div class="sheet" role="dialog" aria-modal="true"><div class="sheet-top"><button class="sheet-x" data-close aria-label="Tutup">${ico('x', '#334155', 22)}</button></div>${inner}<button class="link" data-close>Tutup</button></div></div>`;
}

let lastHtml = '';
// Live data arrives while a form may be open: never wipe what the parent is typing.
function liveRender() { if (S.modal || S.tab === 'pin' || S.tab === 'rules' || (S.family && !S.family.pin && !S.welcomePay)) return; render(); }

function render() {
  const nav = $('#nav');
  if (S.reset) { nav.hidden = true; $('#view').innerHTML = resetView(); lastHtml = ''; return; }
  if (S.user === null) { nav.hidden = true; $('#view').innerHTML = authView(); lastHtml = ''; return; }
  if (S.family && !S.family.simpleV1 && S.devices.length) setTimeout(migrateSimple, 0);
  if (S.loadErr && S.family === null) {
    nav.hidden = true;
    $('#view').innerHTML = `<div class="authwrap"><div class="logo"><i>${shield}</i><span>Perisai<em>Kids</em></span></div><div class="err">${esc(S.loadErr)}</div>
      <p style="margin:0;color:#475569;font-size:14px;line-height:1.5">${S.slowLoad ? 'Semak sambungan internet anda (cuba tukar Wi-Fi ↔ data), tutup tab dashboard lain yang terbuka, kemudian tekan Cuba lagi.' : 'Data akaun tidak dapat dibaca. Jika anda pemilik sistem: pastikan peraturan Firestore (Rules) sudah diterbitkan.'}</p>
      <button class="cta" onclick="location.reload()">Cuba lagi</button><button class="link" data-logout>Log keluar</button></div>`;
    lastHtml = '';
    return;
  }
  if (S.user === undefined || S.family === null) return;
  if (!acct().ok) { nav.hidden = true; $('#view').innerHTML = blockedView(); lastHtml = ''; return; }
  if (S.welcomePay) { nav.hidden = true; $('#view').innerHTML = welcomePayView(); lastHtml = ''; return; }
  if (!S.family.pin) { nav.hidden = true; $('#view').innerHTML = needPinView(); lastHtml = ''; return; }
  nav.hidden = false;
  listenEvents(S.tab === 'act');
  const v = S.tab === 'limits' ? limitsView() : S.tab === 'sched' ? schedView() : S.tab === 'rules' ? rulesView() : S.tab === 'kid' ? kid() : S.tab === 'pin' ? pinView() : S.tab === 'ios' ? iosPage() : S.tab === 'act' ? act() : S.tab === 'acc' ? acc() : home();
  const html = v + modalView();
  if (html === lastHtml) return; // nothing changed: no repaint, no flicker
  lastHtml = html;
  const focus = document.activeElement?.id;
  $('#view').innerHTML = html;
  if (focus && document.getElementById(focus)) document.getElementById(focus).focus();
  const cur = ['act', 'acc'].includes(S.tab) ? S.tab : 'home';
  nav.querySelectorAll('button').forEach((b) => (b.dataset.tab === cur ? b.setAttribute('aria-current', 'page') : b.removeAttribute('aria-current')));
  hydrateIcons();
  setupWheel();
}

// ---------------------------------------------------------------- app icons
// Phones put each app's icon once in icons/{package} (shared by every family). Letters show first;
// the icon replaces them when it arrives, and is kept in this browser so next time it is instant.
const ICONS = new Map(); // package -> data URL, or '' when there is none yet
function iconFor(p) {
  if (ICONS.has(p)) return ICONS.get(p);
  try { const v = localStorage.getItem('ic:' + p); if (v) { ICONS.set(p, v); return v; } } catch (e) {}
  return null;
}
function paintIcon(el, url) { el.innerHTML = `<img src="${url}" alt="" loading="lazy">`; el.classList.add('hasic'); }
function hydrateIcons() {
  const want = new Set();
  document.querySelectorAll('[data-icp]').forEach((el) => {
    const p = el.dataset.icp; const url = iconFor(p);
    if (url) paintIcon(el, url); else if (url === null) want.add(p);
  });
  want.forEach((p) => {
    ICONS.set(p, '');
    getDoc(doc(db, 'icons', p)).then((s) => {
      const d = s.exists() && s.data().d;
      if (!d) { setTimeout(() => ICONS.delete(p), 10 * 60000); return; } // look again later
      const url = 'data:image/webp;base64,' + d;
      ICONS.set(p, url);
      try { localStorage.setItem('ic:' + p, url); } catch (e) {}
      document.querySelectorAll(`[data-icp="${CSS.escape(p)}"]`).forEach((el) => paintIcon(el, url));
    }).catch(() => setTimeout(() => ICONS.delete(p), 10 * 60000));
  });
}

// ---------------------------------------------------------------- events
document.addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = e.target.id;
  try {
    if (id === 'authform') return submitAuth();
    if (id === 'resetform') return submitReset();
    if (id === 'iosform') {
      const name = $('#iosname').value.trim().slice(0, 40); if (!name) return;
      const t = newToken();
      await setDoc(doc(db, 'idns', t), { fid: S.user.uid, name, apps: [], off: false, offUntil: 0, allow: S.family?.webAllow || [], at: Date.now() });
      S.iosNew = { id: t, name }; render(); return;
    }
    if (id === 'tvform') {
      const t = $('#tvcode').value.toLowerCase().replace(/[^a-z0-9]/g, ''), name = $('#tvname').value.trim() || 'TV';
      if (!/^[a-z0-9]{12}$/.test(t)) return toast('Kod TV mesti 12 huruf dan nombor, seperti yang dipaparkan di TV');
      if ((S.iphones || []).some((x) => x.id === t)) return toast('TV ini sudah ada di dashboard');
      try {
        // Created like an iPhone, then marked as a TV (the update rule accepts extra fields).
        await setDoc(doc(db, 'idns', t), { fid: S.user.uid, name, apps: [], off: false, offUntil: 0, allow: S.family?.webAllow || [], at: Date.now() });
        await updateDoc(doc(db, 'idns', t), { kind: 'tv' });
      } catch (e) { return toast(String(e?.code).includes('permission') ? 'Kod TV ini tidak boleh digunakan. Semak semula kod di TV.' : errMsg(e)); }
      S.modal = null; S.ios = t; S.tab = 'ios'; render();
      return toast(`✓ ${name} ditambah. Dalam 1 minit, TV akan tunjuk "Disambung ke dashboard".`);
    }
    if (id === 'pinform') {
      const v = $('#np').value.trim();
      if (!/^\d{4,6}$/.test(v)) return toast('PIN mesti 4 hingga 6 nombor');
      await setFamilyPin(v); S.tab = S.kid ? 'kid' : 'home'; render(); toast('PIN keluarga disimpan dan dihantar ke semua peranti');
    }
    if (id === 'allowform') {
      const h = cleanHost($('#allowin').value);
      if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(h)) return toast('Masukkan alamat laman yang betul, contoh: sekolahku.edu.my');
      const list = [...new Set([...(S.family?.webAllow || []), h])].slice(0, 50);
      await saveAllow(list); render();
      return toast(`${h} dibenarkan di semua peranti`);
    }
    if (id === 'inviteform') {
      const inv = { ...(S.family?.invites || {}) };
      for (const k of Object.keys(inv)) if ((inv[k].exp || 0) < Date.now()) delete inv[k];
      const a = new Uint32Array(1); crypto.getRandomValues(a);
      const code = String(100000 + (a[0] % 900000));
      inv[code] = { name: $('#ivn').value.trim(), at: Date.now(), exp: Date.now() + 24 * 3600000 };
      await updateDoc(doc(db, 'families', S.user.uid), { invites: inv });
      S.modal = 'invite'; render();
    }
    if (id === 'pairform') {
      const code = $('#pc').value.trim();
      if (!/^\d{6}$/.test(code)) return toast('Kod mesti 6 nombor');
      await pairDevice(code, $('#pn').value.trim()); S.modal = 'paired'; render();
    }
    if (id === 'webform') {
      const min = +(e.submitter?.dataset.webmin || 15);
      await reauthenticateWithCredential(auth.currentUser, EmailAuthProvider.credential(S.user.email, $('#wp').value));
      S.modal = null; render();
      await sendCmd(S.kid, 'web', { min }, min >= WEB_FOREVER ? 'Penapis web keluarga OFF sehingga anda tekan Web ON' : `Penapis web keluarga OFF ${min} minit pada peranti ini`);
    }
    if (id === 'kwallform') {
      const add = $('#kwain').value.split(',').map((w) => w.trim().toLowerCase()).filter((w) => w.length >= 2);
      if (!add.length) return toast('Masukkan sekurang-kurangnya 2 huruf');
      return saveKwAll((l) => [...new Set([...l, ...add])], `✓ "${add.join(', ')}" disekat pada peranti dipilih`);
    }
    if (id === 'weballform') {
      const min = +(e.submitter?.dataset.webmin || 15);
      await reauthenticateWithCredential(auth.currentUser, EmailAuthProvider.credential(S.user.email, $('#wpa').value));
      S.modal = null; render();
      return sendCmdAll('web', { min }, `Penapis web keluarga OFF ${min >= 60 ? '1 jam' : min + ' minit'} pada peranti dipilih`);
    }
    if (id === 'kwform') {
      const d = S.devices.find((x) => x.id === S.kid); if (!d) return;
      const add = $('#kwin').value.split(',').map((w) => w.trim().toLowerCase()).filter((w) => w.length >= 2);
      if (!add.length) return toast('Masukkan sekurang-kurangnya 2 huruf');
      const list = [...new Set([...kwList(d), ...add])].slice(0, 100);
      return saveKw(d, list, `✓ "${add.join(', ')}" disekat di ${d.name}`);
    }
    if (id === 'renameform') { await updateDoc(devRef(S.kid), { name: $('#rn').value.trim() }); S.modal = null; render(); }
    if (id === 'removeform') {
      await reauthenticateWithCredential(auth.currentUser, EmailAuthProvider.credential(S.user.email, $('#mp').value));
      await syncMaster(auth.currentUser, $('#mp').value, false);
      S.modal = null; render();
      await sendCmd(S.kid, 'allowRemove', {}, 'Dibenarkan 10 minit. Buang PerisaiKids dari Tetapan dalam app pada peranti anak.');
    }
    if (id === 'masterform') {
      const nw = $('#nw').value;
      if (nw !== $('#nw2').value) return toast('Kata laluan baru tidak sama');
      await reauthenticateWithCredential(auth.currentUser, EmailAuthProvider.credential(S.user.email, $('#op').value));
      await updatePassword(auth.currentUser, nw);
      await syncMaster(auth.currentUser, nw, false);
      S.modal = null; render(); toast('Kata laluan utama ditukar untuk semua peranti');
    }
  } catch (err) { toast(err.code ? errMsg(err) : err.message); }
});

// Search filters the list in place: re-drawing the page on every key would move the cursor and scramble the typing.
document.addEventListener('input', (e) => {
  if (e.target.id !== 'rq' || !S.rd) return;
  S.rd.q = e.target.value; const q = S.rd.q.trim().toLowerCase(); let n = 0;
  document.querySelectorAll('.rapp').forEach((b) => { const ok = !q || (b.dataset.name || '').includes(q); b.style.display = ok ? '' : 'none'; if (ok) n++; });
  const c = $('#rcount'); if (c) c.textContent = n + ' app';
  const none = $('#rnone'); if (none) none.style.display = n ? 'none' : '';
});

document.addEventListener('click', async (e) => {
  const b = e.target.closest('button,[data-close]');
  if (!b) return;
  if (b.matches('.modal') && e.target !== b) return;
  const d = b.dataset;
  if ('close' in d) { S.modal = null; S.iosNew = null; return render(); }
  if (d.modal === 'iphone') S.iosNew = null;
  if (d.ios) { S.ios = d.ios; S.iosDelAsk = false; S.modal = null; S.pickOpen = false; S.tab = 'ios'; window.scrollTo(0, 0); return render(); }
  if (d.iosqr) { S.iosShowQr = d.iosqr === '1'; return render(); }
  if (d.iosapp && S.ios) { const p = S.iphones.find((x) => x.id === S.ios); if (!p) return;
    const on = !(p.apps || []).includes(d.iosapp), apps = on ? [...(p.apps || []), d.iosapp] : (p.apps || []).filter((k) => k !== d.iosapp);
    p.apps = apps; render(); return iosSave({ apps }, `✓ ${iosName(d.iosapp)} ${on ? 'disekat' : 'dibenarkan'} di ${p.name}`); }
  if (d.iosmode && d.iosid) S.ios = d.iosid;
  if (d.iosmode && S.ios) { const p = S.iphones.find((x) => x.id === S.ios); if (!p) return;
    if (d.iosmode !== 'normal') { const lk = d.iosmode === 'lock'; S.modal = lk ? 'ioslock' : 'iosbonus'; S.wv = lk ? 60 : 30; return render(); }
    S.iosMode = null; p.off = false; p.offUntil = 0; p.bonusUntil = 0; render();
    return iosSave({ off: false, offUntil: 0, bonusUntil: 0 }, `✓ ${p.name} kini ikut peraturan`); }
  if (d.iosbonus && S.ios) { const p = S.iphones.find((x) => x.id === S.ios); if (!p) return;
    const m = +d.iosbonus, until = Date.now() + m * 60000; S.iosMode = null; S.modal = null; p.off = false; p.offUntil = 0; p.bonusUntil = until; render();
    return iosSave({ off: false, offUntil: 0, bonusUntil: until }, `✓ Bonus ${m >= 60 ? m / 60 + ' jam' : m + ' minit'} untuk ${p.name}: app yang disekat dibuka hingga ${jam(until)}`); }
  if (d.iosnet && S.ios) { const p = S.iphones.find((x) => x.id === S.ios); if (!p) return; S.iosMode = null; S.modal = null; p.bonusUntil = 0;
    if (d.iosnet === 'on') { p.off = false; p.offUntil = 0; render(); return iosSave({ off: false, offUntil: 0 }, `✓ Internet ${p.name} dihidupkan`); }
    const m = +d.iosnet, until = m ? Date.now() + m * 60000 : 0; p.off = true; p.offUntil = until; render();
    return iosSave({ off: true, offUntil: until, bonusUntil: 0 }, `✓ ${p.name} dikunci${m ? ' hingga ' + jam(until) : ' sehingga dibuka'}`); }
  if (d.iosdel && S.ios) { if (d.iosdel === 'ask') { S.iosDelAsk = true; return render(); }
    const t = S.ios, tv = isTv((S.iphones || []).find((x) => x.id === t)); S.modal = null; S.ios = null; S.tab = 'home'; render();
    try { await deleteDoc(doc(db, 'idns', t)); toast(tv ? '✓ TV dibuang. Buang juga app PerisaiKids TV di TV itu.' : '✓ iPhone dibuang. Buang juga profil di iPhone itu (Settings › General › VPN & Device Management).'); } catch (e) { toast(errMsg(e)); }
    return; }
  // Child picker on the home page: show all children or just one.
  if (d.iosytr != null && S.ios) { const p = S.iphones.find((x) => x.id === S.ios); if (!p) return; const v = +d.iosytr;
    p.ytr = v; render(); return iosSave({ ytr: v }, `✓ Mod Terhad YouTube ${YTR_NAME[v]} di ${p.name}`); }
  if (d.ytr != null && S.kid) { const dv = S.devices.find((x) => x.id === S.kid); if (!dv) return; const v = +d.ytr;
    S.ytrPend = { ...(S.ytrPend || {}), [dv.id]: v }; S.modal = null; render();
    return sendCmd(dv.id, 'rules', { ytr: v }, `✓ Mod Terhad YouTube ${YTR_NAME[v]} di ${dv.name}` + offNote([dv.id])); }
  if (d.kwdel && S.kid) { const dv = S.devices.find((x) => x.id === S.kid); if (!dv) return;
    return saveKw(dv, kwList(dv).filter((w) => w !== d.kwdel), `✓ "${d.kwdel}" tidak lagi disekat`); }
  if ('pickopen' in d) { S.pickOpen = !S.pickOpen; return render(); }
  if (d.pick) { S.pick = d.pick; S.pickOpen = false; try { localStorage.setItem('pk_pick', d.pick); } catch {} window.scrollTo(0, 0); return render(); }
  if (d.auth) { S.authMode = d.auth; S.authErr = ''; return render(); }
  if ('endreset' in d) { S.reset = null; history.replaceState(null, '', location.pathname); return render(); }
  if (d.tab) { S.tab = d.tab; if (d.tab !== 'kid') S.kid = d.tab === 'home' ? null : S.kid; window.scrollTo(0, 0); return render(); }
  if (d.rules) { openRules(d.rules); return render(); }
  if (d.ring) { const stop = d.ring === 'stop';
    return sendCmd(d.id, 'ring', { stop }, stop ? '✓ Arahan henti bunyi dihantar' : '🔔 Peranti akan berbunyi dalam beberapa saat (sehingga 5 minit)'); }
  if (d.limits) { S.kid = d.limits; S.tab = 'limits'; window.scrollTo(0, 0); return render(); }
  if (d.rulesalw) { openRules(d.rulesalw); S.rd.tab = 'alw'; return render(); }
  if ('lon' in d && S.kid) { const c = S.devices.find((x) => x.id === S.kid)?.status?.cfg || {}; const on = c.entOn === false; S.modal = null;
    if (c) c.entOn = on; render(); return sendRules(S.kid, { entOn: on }, on ? '✓ Had sehari ON dan dihantar ke peranti' : '✓ Had sehari OFF dan dihantar ke peranti'); }
  if (d.tstep) { S.td = Math.max(0, Math.min(720, (S.td || 0) + +d.tstep)); return render(); }
  if ('tdone' in d && S.kid) { const dv = S.devices.find((x) => x.id === S.kid); const v = IOS_BONUS.includes(S.wv) ? S.wv : 30, left = bonusLeft(dv); S.modal = null; S.wv = null; render();
    const [k, val] = bonusPlan(dv, v);
    return sendCmd(S.kid, k, val, left ? `✓ Bonus ditambah ${fmt(v)} · baki kini ${fmt(left + v)}` : `✓ Bonus ${fmt(v)}: ${dv?.name || 'peranti'} dibuka sekarang hingga ${jam(Date.now() + v * 60000)}`); }
  if ('uapply' in d || 'unolimit' in d) {
    // Open every selected device now, for v minutes (then locked again until opened), or for good (-1).
    const v = 'unolimit' in d ? -1 : (IOS_BONUS.includes(S.wv) ? S.wv : 30), sel = selected(), at = Date.now();
    S.modal = null; S.wv = null; render();
    try {
      const b = writeBatch(db), skip = [];
      sel.forEach((x) => {
        const ch = { 'cmd.lock': { min: 0, n: nonce(), at } };
        if (x.status?.hard) ch['cmd.hard'] = { on: false, n: nonce(), at };
        if (v > 0) { if (lockAtOk(x)) ch['cmd.lock'] = { min: -1, from: at + v * 60000, n: nonce(), at }; else skip.push(x.name); }
        // A Bonus still running would show as "baki" and hold its own end time: it ends, unless a schedule is on now.
        if (bonusLeft(x) && !activeSched(x.status || {})) ch['cmd.pause'] = { min: 0, n: nonce(), at };
        b.update(devRef(x.id), ch);
      });
      await b.commit(); wake(sel.map((x) => x.id));
      toast(`🔓 Kunci dibuka · ${sel.length} peranti` + (v > 0 ? ` · dikunci semula pada ${jam(at + v * 60000)}` : '')
        + (skip.length ? `. ${skip.join(', ')}: versi app lama, jadi dibuka tanpa dikunci semula.` : '') + offNote(sel.map((x) => x.id)));
    } catch (err) { toast(errMsg(err)); }
    return; }
  if ('wapply' in d) { const v = IOS_BONUS.includes(S.wv) ? S.wv : 30, ds = selected(), n = ds.length; S.modal = null; S.wv = null; render();
    if (!n) return toast('Tandakan sekurang-kurangnya satu peranti');
    // Every selected device opens now for v minutes (added to a bonus already running).
    try {
      const b = writeBatch(db), at = Date.now(), day = new Date().toISOString().slice(0, 10);
      let opened = 0;
      ds.forEach((x) => {
        if (v > 0 && bonusOpens(x)) { opened++; b.update(devRef(x.id), { 'cmd.pause': { min: v, keep: true, n: nonce(), at } }); }
        else b.update(devRef(x.id), { 'cmd.extra': { min: bonusMin(x, v), ...(v > 0 ? { fromNow: v } : {}), day, n: nonce(), at } });
      });
      await b.commit(); wake(ds.map((x) => x.id));
      toast(`✓ ${wLabel(v)} untuk ${n} peranti` + (opened ? ` · ${opened} dibuka sekarang (jadual/Kunci aktif)` : ' (hari ini sahaja)'));
    } catch (err) { toast(errMsg(err)); }
    return; }
  if (d.wkpick) { const [k, i] = d.wkpick.split(':'), j = +i, pk = S[k + 'Pick'] || [weekOrder()[0]], ord = weekOrder();
    S[k + 'Pick'] = (pk.includes(j) ? (pk.length > 1 ? pk.filter((x) => x !== j) : pk) : [...pk, j]).sort((x, y) => ord.indexOf(x) - ord.indexOf(y));
    return render(); }
  if (d.famwe) { if (d.famwe === famWe()) return; S.family.weekend = d.famwe; render();
    try { await updateDoc(doc(db, 'families', S.user.uid), { weekend: d.famwe }); toast(d.famwe === 'js' ? '✓ Hujung minggu: Jumaat & Sabtu' : '✓ Hujung minggu: Sabtu & Ahad'); } catch (err) { toast(errMsg(err)); }
    return; }
  if (d.wkwe) { const [k, w] = d.wkwe.split(':'); const a = S[k], oldWe = weDays(S[k + 'We']), x = a.find((v, i) => !oldWe.includes(i)), y = a[oldWe[0]];
    S[k + 'We'] = w; const we = weDays(w); S[k] = a.map((v, i) => (we.includes(i) ? y : x)); return render(); }
  if (d.wkmode) { const [k, m] = d.wkmode.split(':'); S[k + 'Mode'] = m;
    if (m === 'same') S[k] = Array(7).fill(S[k][0]);
    if (m === 'split') { const we = weDays(S[k + 'We']); const a = S[k], x = a.find((v, i) => !we.includes(i)), y = a[we[0]]; S[k] = a.map((v, i) => (we.includes(i) ? y : x)); }
    return render(); }
  if (d.wkstep) { const [k, i, v] = d.wkstep.split(':'); const a = S[k], n = +v, f = (x) => Math.max(15, Math.min(720, x + n));
    if (i === 'all') S[k] = Array(7).fill(f(a[0]));
    else if (i === 'wd' || i === 'we') { const we = weDays(S[k + 'We']), idx = [0, 1, 2, 3, 4, 5, 6].filter((j) => (i === 'we') === we.includes(j)), x = f(a[idx[0]]); idx.forEach((j) => (a[j] = x)); }
    else if (i === 'pick') { const pk = S[k + 'Pick'] || [weekOrder()[0]], x = f(a[pk[0]]); pk.forEach((j) => (a[j] = x)); }
    else a[+i] = f(a[+i]);
    return render(); }
  if (d.wstep) { const [i, v] = d.wstep.split(':').map(Number); S.wk[i] = Math.max(15, Math.min(720, S.wk[i] + v)); return render(); }
  if ('lonall' in d) { S.onAll = !S.onAll; return render(); }
  if (d.wastep) { const [i, v] = d.wastep.split(':').map(Number); S.wkAll[i] = Math.max(15, Math.min(720, S.wkAll[i] + v)); return render(); }
  if ('wasame' in d) { S.wkAll = Array(7).fill(S.wkAll[0]); return render(); }
  if ('wadone' in d) {
    const ids = selected().map((x) => x.id), wk = [...S.wkAll], on = S.onAll; S.modal = null; S.wkAll = null; render();
    try {
      const b = writeBatch(db), at = Date.now();
      // Only the time limits: each device keeps its own Disekat / Dibenarkan lists (a stale copy here could wipe them).
      ids.forEach((id) => b.update(devRef(id), { 'cmd.rules': { lim: wk[0], entOn: on, all: true, wk, n: nonce(), at } }));
      await b.commit(); wake(ids);
      toast((on ? `✓ Had masa (${weekText({ wk })}) dihantar ke ${ids.length} peranti` : `✓ Had sehari OFF pada ${ids.length} peranti`) + offNote(ids));
    } catch (err) { toast(errMsg(err)); }
    return;
  }
  if ('wsame' in d) { S.wk = Array(7).fill(S.wk[0]); return render(); }
  if ('wdone' in d && S.kid) { const wk = [...S.wk]; S.modal = null; S.wk = null; render();
    return sendRules(S.kid, { wk, lim: wk[0] }, '✓ Jadual mingguan dihantar ke peranti'); }
  if ('rulesall' in d) { S.modal = null; openRulesMany(selected().map((x) => x.id)); return render(); }
  if (d.sched !== undefined) { S.modal = null; openSched(d.sched === 'all' ? selected().map((x) => x.id) : [d.sched]); return render(); }
  if (S.sd && S.tab === 'sched') {
    const D = S.sd, n = () => `${D.ids.length} peranti`;
    if (d.sdev) {
      const on = D.ids.includes(d.sdev);
      D.ids = on ? D.ids.filter((x) => x !== d.sdev) : [...D.ids, d.sdev]; render();
      if (!on) { const nm = S.devices.find((x) => x.id === d.sdev)?.name || 'peranti'; return sendSched([d.sdev], `✓ Jadual dihantar ke ${nm}`); }
      return;
    }
    if (d.son) { const r = D.list[+d.son]; r.on = !r.on; render(); return sendSched(D.ids, `✓ ${schName(r)} ${r.on ? 'ON' : 'OFF'} pada ${n()}`); }
    if (d.sedit) {
      const i = +d.sedit;
      D.editIdx = i;
      D.edit = i < 0 ? { id: 's' + Date.now().toString(36), name: '', on: true, days: [1, 2, 3, 4, 5], start: '15:00', end: '17:00', all: true, ent: false }
        : { ...D.list[i], days: [...D.list[i].days] };
      S.modal = 'sched'; return render();
    }
    if (D.edit && S.modal === 'sched') {
      const r = D.edit;
      if (d.sday) { grabSched(); const x = +d.sday; r.days = r.days.includes(x) ? r.days.filter((y) => y !== x) : [...r.days, x].sort(); return render(); }
      if (d.skind) { grabSched(); r.all = d.skind === 'all'; r.ent = d.skind === 'ent'; return render(); }
      if ('ssave' in d) {
        grabSched();
        const err = !r.name.trim() ? 'Masukkan nama jadual' : !r.days.length ? 'Pilih sekurang-kurangnya satu hari' : r.start === r.end ? 'Waktu mula dan tamat tidak boleh sama' : '';
        if (err) { const el = document.getElementById('serr'); el.textContent = err; el.style.display = ''; return; }
        r.name = r.name.trim();
        if (D.editIdx < 0) D.list.push(r); else D.list[D.editIdx] = r;
        D.edit = null; S.modal = null; render();
        return sendSched(D.ids, `✓ ${r.name} disimpan dan dihantar ke ${n()}`);
      }
      if ('sdel' in d) { const nm = D.list[D.editIdx].name; D.list.splice(D.editIdx, 1); D.edit = null; S.modal = null; render(); return sendSched(D.ids, `✓ ${nm} dipadam pada ${n()}`); }
    }
  }
  if (S.rd && S.tab === 'rules') {
    const R = S.rd, { apps, kOf } = rulesData(R);
    if (d.rtab) { R.tab = d.rtab; R.sel.clear(); return render(); }
    if (R.multi && d.rdev) {
      if (R.ids.includes(d.rdev)) R.ids = R.ids.filter((x) => x !== d.rdev); else { R.ids = [...R.ids, d.rdev]; R.cats[d.rdev] = catsFrom(d.rdev); }
      return render();
    }
    if (R.multi && d.rcat !== undefined) {
      if (!R.ids.length) return toast('Tandakan sekurang-kurangnya satu peranti');
      const k = R.sel.size, ids = [...R.ids];
      ids.forEach((id) => R.sel.forEach((p) => { if (d.rcat) R.cats[id][p] = d.rcat; else delete R.cats[id][p]; }));
      R.sel.clear(); R.saving = true; render();
      try {
        const b = writeBatch(db), at = Date.now();
        // Only the app lists: each device keeps its own daily and weekly time limits.
        ids.forEach((id) => {
          const cat = R.cats[id], pick = (x) => Object.keys(cat).filter((p) => cat[p] === x);
          b.update(devRef(id), { 'cmd.rules': { ent: pick('ent'), blk: pick('blk'), alw: pick('alw'), n: nonce(), at } });
        });
        await b.commit(); wake(ids);
        toast(`✓ ${k} app dipindah ke ${d.rcat ? CAT[d.rcat][0] : 'Ikut had'} pada ${ids.length} peranti` + offNote(ids));
      } catch (err) { toast(errMsg(err)); }
      R.saving = false; return render();
    }
    if (d.rsel) { R.sel.has(d.rsel) ? R.sel.delete(d.rsel) : R.sel.add(d.rsel); return render(); }
    if ('rselall' in d) {
      const q = R.q.trim().toLowerCase();
      const list = apps.filter((a) => inRulesTab(R.tab, kOf(a.p))).filter((a) => !q || (a.l || '').toLowerCase().includes(q));
      const all = list.every((a) => R.sel.has(a.p)); list.forEach((a) => (all ? R.sel.delete(a.p) : R.sel.add(a.p))); return render();
    }
    // Every change is sent to the phone at once: no separate Save step for parents to forget.
    const saveRules = async (msg) => {
      const pick = (k) => Object.keys(R.cat).filter((p) => R.cat[p] === k);
      R.saving = true; render();
      await sendCmd(R.id, 'rules', { ent: pick('ent'), blk: pick('blk'), alw: pick('alw'), lim: R.lim, entOn: R.entOn, all: true }, msg);
      R.saving = false; R.dirty = false; render();
    };
    if (d.rcat !== undefined) { R.sel.forEach((p) => { if (d.rcat) R.cat[p] = d.rcat; else delete R.cat[p]; }); const k = R.sel.size; R.sel.clear();
      return saveRules(`✓ ${k} app dipindah ke ${d.rcat ? CAT[d.rcat][0] : 'Ikut had'} dan dihantar ke peranti`); }
    if (d.rlim) { R.lim = +d.rlim; return saveRules('✓ Had masa skrin ' + fmt(R.lim) + ' sehari dihantar ke peranti'); }
    if ('rent' in d) { R.entOn = !R.entOn; return saveRules(R.entOn ? '✓ Had masa skrin ON dan dihantar ke peranti' : '✓ Had masa skrin OFF dan dihantar ke peranti'); }
  }
  if (d.kid) { S.kid = d.kid; S.tab = 'kid'; window.scrollTo(0, 0); return render(); }
  if (d.qmodal) { S.kid = d.id; S.modal = d.qmodal; S.lockKind = null; S.wv = null; S.wk = null; render(); if (d.qmodal !== 'unlock' && d.qmodal !== 'lock') setTimeout(() => document.querySelector('.sheet input')?.focus(), 50); return; }
  // "Buka kunci pada jam…": the lock now ends at that time (works on every app version: it is a lock that ends then).
  if ('unlockat' in d && S.kid) {
    const v = document.getElementById('unlockat')?.value;
    if (!v) return toast('Pilih jam untuk buka kunci');
    const [h, mi] = v.split(':').map(Number), t = new Date(); t.setHours(h, mi, 0, 0);
    if (t.getTime() <= Date.now() + 30000) t.setDate(t.getDate() + 1);
    S.modal = null; render();
    return sendCmd(S.kid, 'lock', { min: Math.ceil((t.getTime() - Date.now()) / 60000) }, `Kunci akan dibuka pada ${jam(t.getTime())}`);
  }
  if (d.quick) {
    S.kid = d.id;
    if (d.quick === 'unlock') { if (S.modal === 'unlock') { S.modal = null; render(); }
      // Buka kunci opens a Kunci penuh too.
      const dv = S.devices.find((x) => x.id === d.id);
      if (dv?.status?.hard) sendCmd(d.id, 'hard', { on: false }, '🔓 Kunci penuh dibuka');
      // Open for good: a Bonus still running has nothing left to open, so it ends too (no "baki" left behind),
      // unless a schedule is on now (then the Bonus is what keeps the device open).
      const endBonus = bonusLeft(dv) && !activeSched(dv?.status || {});
      return sendCmd(d.id, 'lock', { min: 0 }, 'Kunci peranti dibuka', endBonus ? { pause: { min: 0 } } : {}); }
    if (d.quick === 'normal') {
      const at = Date.now();
      try {
        const dv = S.devices.find((x) => x.id === d.id), ex = dv?.status?.extraMin || 0;
        await updateDoc(devRef(d.id), { 'cmd.lock': { min: 0, n: nonce(), at }, 'cmd.pause': { min: 0, n: nonce(), at },
          ...(dv?.status?.hard ? { 'cmd.hard': { on: false, n: nonce(), at } } : {}),
          ...(ex > 0 ? { 'cmd.extra': { min: -ex, day: new Date().toISOString().slice(0, 10), n: nonce(), at } } : {}) });
        wake([d.id]); toast('✓ Ikut peraturan: had masa, jadual & app Disekat berjalan semula');
      } catch (err) { toast(errMsg(err)); }
      return;
    }
    if (d.quick === 'resume') return sendCmd(d.id, 'pause', { min: 0 }, 'Sekatan aplikasi ON semula');
    if (d.quick === 'netcutend') return sendCmd(d.id, 'netcut', { stop: true }, '🌐 Internet dihidupkan semula');
    if (d.quick === 'netcut') { const on = d.ncon === '1'; return sendCmd(d.id, 'netcut', { on }, on ? 'Internet off jika banyak cubaan: ON' : 'Internet off jika banyak cubaan: OFF'); }
    if (d.quick === 'webon') return sendCmd(d.id, 'web', { min: 0 }, 'Penapis web keluarga ON semula');
  }
  if (d.go === 'pin') { S.tab = 'pin'; return render(); }
  if (d.lockkind) { S.lockKind = d.lockkind; return render(); }
  if (d.modal) { S.lockKind = null; if (d.modal === 'invite') { S.invJoined = null; S.addTab = S.addTab || 'qr'; } if (d.modal === 'today' || d.modal === 'extraall') S.wv = null; if (d.modal === 'week') S.wk = null; if (d.modal === 'limitsall') S.wkAll = null; S.modal = d.modal; render(); if (d.modal !== 'lockall') setTimeout(() => document.querySelector('.sheet input')?.focus(), 50); return; }
  if (d.act) { S.actKid = d.act; return render(); }
  if (d.sel) { const ids = selected().map((x) => x.id); S.sel = ids.includes(d.sel) ? ids.filter((x) => x !== d.sel) : [...ids, d.sel]; saveSel(); return render(); }
  if (d.addtab) { S.addTab = d.addtab; return render(); }
  if ('copylink' in d) { if (!d.copylink) return; try { await navigator.clipboard.writeText(d.copylink); toast('Pautan disalin'); } catch { toast(d.copylink); } return; }
  if ('addmore' in d) { S.invJoined = null; return render(); }
  if ('trackclose' in d) { S.track = null; saveTrack(); return render(); }
  if ('trackretry' in d) {
    const t = S.track, left = t ? t.ids.filter((id) => { const x = S.devices.find((y) => y.id === id); return x && trackState(x, t.since) !== 'ok'; }) : [];
    pushWake(left);
    return toast(left.length ? `Isyarat dihantar semula ke ${left.length} peranti. Peranti luar talian akan menerima arahan bila ada internet.` : 'Semua peranti sudah menerima arahan');
  }
  if ('selall' in d) { S.sel = selected().length === S.devices.length ? [] : null; saveSel(); return render(); }
  if ('install' in d) {
    if (installEvt) { installEvt.prompt(); const c = await installEvt.userChoice.catch(() => null); installEvt = null; if (c?.outcome !== 'accepted') render(); return; }
    S.modal = 'ios-install'; return render();
  }
  if (d.unallow) {
    await saveAllow((S.family?.webAllow || []).filter((x) => x !== d.unallow)); render();
    return toast(`${d.unallow} dibuang dari senarai`);
  }
  // "Kunci penuh": parent-only, separate from the ordinary Kunci. Two taps to turn on.
  if (d.hard && d.id) {
    if (d.hard === 'ask') { S.hardAsk = d.id; render(); setTimeout(() => { if (S.hardAsk === d.id) { S.hardAsk = null; render(); } }, 8000); return; }
    if (/^-?\d+$/.test(d.hard)) {
      // From the Kunci sheet: a start time (optional) and a length, like Kunci.
      const p = hardPlan(+d.hard), dv = S.devices.find((x) => x.id === d.id);
      if (p.timed && verNum(dv?.status?.appVersion) < verNum(HARD_TIMED)) return toast(`Jam mula dan tempoh Kunci penuh perlukan PerisaiKids v${HARD_TIMED}. ${dv?.name || 'Peranti ini'} masih v${dv?.status?.appVersion || '?'}: kemas kini app dahulu, atau pilih "Kunci sehingga dibuka" tanpa jam.`);
      S.hardAsk = null; S.modal = null; S.lockKind = null; render();
      return sendCmd(d.id, 'hard', p.cmd, p.msg + (p.cmd.from ? `. Boleh digunakan hingga ${jam(p.cmd.from)}` : ''), p.cmd.from ? { pause: openTill(p.cmd.from) } : {});
    }
    S.hardAsk = null; S.modal = null; S.lockKind = null; render();
    return d.hard === 'on' ? sendCmd(d.id, 'hard', { on: true }, '🔒 Kunci penuh: skrin dipadam, semua app dan internet ditutup')
      : sendCmd(d.id, 'hard', { on: false }, '🔓 Kunci penuh dibuka');
  }
  // Bonus for one device: always opens it (Kunci, jadual or time up) for that long.
  if (d.bonus1 && S.kid) {
    const v = +d.bonus1, dv = S.devices.find((x) => x.id === S.kid), t = v >= 60 ? v / 60 + ' jam' : v + ' minit'; S.modal = null; render();
    const [k, val] = bonusPlan(dv, v), left = bonusLeft(dv);
    return sendCmd(S.kid, k, val, left ? `✓ Bonus ditambah ${t}: baki kini ${fmt(left + v)}` : `✓ Bonus ${t}: ${dv?.name || 'peranti'} dibuka sekarang`);
  }
  if (d.askok) return askAnswer(d.askok, true);
  if (d.askno) return askAnswer(d.askno, false);
  if ('installno' in d) { try { localStorage.setItem('pk_app_done', '1'); } catch {} return render(); }
  if ('paid' in d) {
    window.open(waLink(), '_blank', 'noopener');
    notifyPaid();
    return toast('Terima kasih. Hantar resit di WhatsApp, admin akan aktifkan akaun anda.');
  }
  if (d.hpop) { const on = d.hpop === 'on', uid = S.user.uid;
    try {
      const b = writeBatch(db);
      b.set(doc(db, 'families', uid), { headsPopup: on }, { merge: true });
      b.set(doc(db, 'families', uid, 'meta', 'lock'), { headsPopup: on }, { merge: true });
      await b.commit(); S.family = { ...(S.family || {}), headsPopup: on }; render();
      return toast(on ? 'Popup makluman ON di peranti anak' : 'Popup makluman OFF · hanya notifikasi biasa');
    } catch (e) { return toast(errMsg(e)); } }
  if ('welcomedone' in d) { S.welcomePay = false; return render(); }
  if ('showpin' in d) { S.showPin = !S.showPin; return render(); }
  if (d.rotpick) { S.rotPick = Number(d.rotpick); return render(); }
  if (d.rot !== undefined) {
    const v = Number(d.rot);
    S.modal = null; S.rotPick = 0;
    await setRotation(v); S.rotPin = ''; await refreshRot(); render();
    return toast(v ? `PIN keluarga kini bertukar setiap ${rotLabel(v)}` : 'PIN automatik OFF · PIN tetap digunakan semula');
  }
  if ('rand' in d) { $('#np').value = String(Math.floor(1000 + Math.random() * 9000)); return; }
  if (d.pkeep) { S.pkeep = d.pkeep === '1'; return render(); }
  const pmsg = (m, where) => { const k = S.pkeep !== false; const what = k ? 'Semua app (kecuali Disekat) dibuka' : 'Semua app dibuka';
    return `✓ ${what}${where} ${m < 0 ? 'sehingga ON semula' : m >= 60 ? 'selama ' + (m / 60) + ' jam' : 'selama ' + m + ' minit'}`; };
  if (d.netoff !== undefined) { const m = +d.netoff; S.modal = null; render();
    return sendCmd(d.id, 'netcut', { off: true, min: m }, m ? `🚫 Internet dimatikan ${m >= 60 ? m / 60 + ' jam' : m + ' minit'}` : '🚫 Internet dimatikan sehingga anda ON semula'); }
  if (d.pausefor) { const m = +d.pausefor; S.modal = null; render();
    return sendCmd(d.id, 'pause', { min: m, keep: true }, `Bonus ${m === 60 ? '1 jam' : m + ' minit'}: peranti dibuka (kecuali app Disekat), kemudian peraturan biasa berjalan semula`); }
  if (d.pause) { const m = +d.pause; S.modal = null; render(); return sendCmd(S.kid, 'pause', { min: m, keep: S.pkeep !== false }, pmsg(m, '')); }
  if (d.cmd === 'resume') return sendCmd(S.kid, 'pause', { min: 0 }, 'Sekatan aplikasi ON semula');
  if (d.cmd === 'webon') return sendCmd(S.kid, 'web', { min: 0 }, 'Penapis web keluarga ON semula');
  if (d.pauseall) { const m = +d.pauseall; S.modal = null; render(); return sendCmdAll('pause', { min: m, keep: S.pkeep !== false }, pmsg(m, ' pada peranti dipilih')); }
  if (d.lock) { const m = +d.lock, from = lockFromInput();
    const dv1 = S.devices.find((x) => x.id === S.kid);
    if (from && !lockAtOk(dv1)) return toast(`Mula kunci pada jam perlukan PerisaiKids ${isPC(dv1) ? 'PC v' + LOCK_AT_PC : 'v' + LOCK_AT_PHONE}. ${dv1?.name || 'Peranti ini'} masih v${dv1?.status?.appVersion || '?'} dan akan terus dikunci sekarang. Kemas kini app dahulu, atau kosongkan jam.`);
    S.modal = null; render();
    return sendCmd(S.kid, 'lock', { min: m, ...(from ? { from } : {}) }, (from ? `Peranti akan dikunci pada ${jam(from)}` : 'Peranti dikunci') + (m < 0 ? ' sehingga anda buka' : ` ${m} minit`)
      + (from ? `. Boleh digunakan hingga ${jam(from)}` : ''), from ? { pause: openTill(from) } : {}); }
  if (d.lockall) { const m = +d.lockall, from = lockFromInput();
    const msg = (from ? `Peranti dipilih akan dikunci pada ${jam(from)}` : 'Peranti dipilih dikunci') + (m < 0 ? ' sehingga anda buka' : ` ${m} minit`);
    if (!from) { S.modal = null; render(); return sendCmdAll('lock', { min: m }, msg); }
    // A start time only goes to devices that understand it: older apps would ignore it and lock at once.
    const ok = selected().filter(lockAtOk), skip = selected().filter((x) => !ok.includes(x)).map((x) => x.name);
    if (!ok.length) return toast(`Mula kunci pada jam perlukan PerisaiKids v${LOCK_AT_PHONE} (telefon) atau PC v${LOCK_AT_PC}. Kemas kini app dahulu, atau kosongkan jam.`);
    S.modal = null; render();
    try {
      const b = writeBatch(db), at = Date.now(), v = { min: m, from, n: nonce(), at }, open = { ...openTill(from), n: nonce(), at };
      ok.forEach((x) => b.update(devRef(x.id), { 'cmd.lock': v, 'cmd.pause': open }));
      await b.commit(); wake(ok.map((x) => x.id));
      toast(msg + ` · ${ok.length} peranti · boleh digunakan hingga ${jam(from)}` + (skip.length ? `. Tidak dihantar ke ${skip.join(', ')}: versi app lama akan terus dikunci sekarang, kemas kini dahulu.` : '') + offNote(ok.map((x) => x.id)));
    } catch (err) { toast(errMsg(err)); }
    return; }
  if (d.cmd === 'unlock') { if (S.devices.find((x) => x.id === S.kid)?.status?.hard) sendCmd(S.kid, 'hard', { on: false }, '🔓 Kunci penuh dibuka');
    return sendCmd(S.kid, 'lock', { min: 0 }, 'Kunci peranti dibuka'); }
  if (d.okseen) { try { localStorage.setItem('pk_ok_seen', d.okseen); } catch {} return render(); }
  if (d.copyinv) { try { await navigator.clipboard.writeText(d.copyinv); toast('Kod disalin'); } catch { toast('Kod: ' + d.copyinv); } return; }
  if (d.delinv) { const inv = { ...(S.family?.invites || {}) }; delete inv[d.delinv]; await updateDoc(doc(db, 'families', S.user.uid), { invites: inv }); S.modal = null; render(); return toast('Kod dibatalkan'); }
  if (d.netall !== undefined) { const v = d.netall; S.modal = null; render();
    if (v === 'on') return sendCmdAll('netcut', { stop: true }, '🌐 Internet dihidupkan semula untuk peranti dipilih');
    const m = +v; return sendCmdAll('netcut', { off: true, min: m }, m ? `🚫 Internet dimatikan ${m >= 60 ? m / 60 + ' jam' : m + ' minit'} untuk peranti dipilih` : '🚫 Internet dimatikan sehingga anda ON semula'); }
  if (d.cmdall && S.modal) { S.modal = null; render(); }
  if (d.cmdall === 'unlock') { if (selected().some((x) => x.status?.hard)) sendCmdAll('hard', { on: false }, '🔓 Kunci penuh dibuka pada peranti dipilih');
    return sendCmdAll('lock', { min: 0 }, 'Kunci peranti dipilih dibuka'); }
  if (d.cmdall === 'webon') return sendCmdAll('web', { min: 0 }, 'Penapis web keluarga ON semula pada peranti dipilih');
  if (d.ytrall != null) { const v = +d.ytrall; S.ytrPend = { ...(S.ytrPend || {}) }; selected().forEach((x) => { S.ytrPend[x.id] = v; }); S.modal = null; render();
    return sendCmdAll('rules', { ytr: v }, `✓ Mod Terhad YouTube ${YTR_NAME[v]} pada peranti dipilih`); }
  const updMsg = ' Skrin kemas kini Google Play akan terbuka di telefon anak: tekan "Kemas kini" di sana. Perlukan v1.0.111; versi lebih lama perlu dikemas kini sendiri dari Play Store.';
  if (d.upd) { const dv = S.devices.find((x) => x.id === d.upd);
    return sendCmd(d.upd, 'update', {}, `✓ Permintaan kemas kini dihantar ke ${dv?.name || 'peranti'}.` + (isPC(dv) ? ' PC akan memuat turun dan memasang versi terkini sendiri dalam beberapa minit (perlukan PerisaiKids PC v1.0.6).' : updMsg)); }
  if ('updall' in d) { S.modal = null; render(); return sendCmdAll('update', {}, '✓ Permintaan kemas kini dihantar ke peranti dipilih.' + updMsg); }
  if (d.kwdelall) { const w = d.kwdelall; return saveKwAll((l) => l.filter((x) => x !== w), `✓ "${w}" tidak lagi disekat pada peranti dipilih`); }
  if (d.ringall) { const stop = d.ringall === 'stop'; S.modal = null; render();
    return sendCmdAll('ring', { stop }, stop ? '✓ Arahan henti bunyi dihantar' : '🔔 Peranti dipilih akan berbunyi dalam beberapa saat (sehingga 5 minit)'); }
  if (d.hardall) {
    if (d.hardall === 'ask') { S.hardAllAsk = true; render(); setTimeout(() => { if (S.hardAllAsk) { S.hardAllAsk = false; render(); } }, 8000); return; }
    if (/^-?\d+$/.test(d.hardall)) {
      const p = hardPlan(+d.hardall), phones = selected().filter((x) => !isPC(x));
      // A start time or length only goes to phones that understand it (older apps would lock at once, until opened).
      const ok = p.timed ? phones.filter((x) => verNum(x.status?.appVersion) >= verNum(HARD_TIMED)) : phones;
      const skip = phones.filter((x) => !ok.includes(x)).map((x) => x.name);
      if (!ok.length) return toast(`Jam mula dan tempoh Kunci penuh perlukan PerisaiKids v${HARD_TIMED}. Kemas kini app di telefon anak dahulu, atau pilih "Kunci sehingga dibuka" tanpa jam.`);
      S.hardAllAsk = false; S.modal = null; S.lockKind = null; render();
      try {
        const b = writeBatch(db), at = Date.now();
        ok.forEach((x) => b.update(devRef(x.id), { 'cmd.hard': { ...p.cmd, n: nonce(), at },
          ...(p.cmd.from ? { 'cmd.pause': { ...openTill(p.cmd.from), n: nonce(), at } } : {}) }));
        await b.commit(); wake(ok.map((x) => x.id));
        toast(p.msg + ` · ${ok.length} peranti` + (skip.length ? `. Tidak dihantar ke ${skip.join(', ')} (perlukan v${HARD_TIMED}).` : ''));
      } catch (err) { toast(errMsg(err)); }
      return;
    }
    S.hardAllAsk = false; S.modal = null; render();
    return d.hardall === 'on' ? sendCmdAll('hard', { on: true }, '🔒 Kunci penuh pada peranti dipilih: skrin dipadam, semua app dan internet ditutup')
      : sendCmdAll('hard', { on: false }, '🔓 Kunci penuh dibuka pada peranti dipilih');
  }
  // Back to normal: lock off and app restrictions on again, in one go.
  if (d.cmdall === 'normal') {
    const ids = selected().map((x) => x.id), at = Date.now();
    try {
      const b = writeBatch(db);
      // Strictly the rules again: lock off, Bebas off, and today's bonus cancelled, so a device over its limit closes.
      let bonus = 0;
      ids.forEach((id) => {
        const dv = S.devices.find((x) => x.id === id), ex = dv?.status?.extraMin || 0, ch = { 'cmd.lock': { min: 0, n: nonce(), at }, 'cmd.pause': { min: 0, n: nonce(), at } };
        if (dv?.status?.hard) ch['cmd.hard'] = { on: false, n: nonce(), at }; // a Kunci penuh ends too
        if (ex > 0) { ch['cmd.extra'] = { min: -ex, day: new Date().toISOString().slice(0, 10), n: nonce(), at }; bonus++; }
        b.update(devRef(id), ch);
      });
      await b.commit(); wake(ids);
      toast(`✓ ${ids.length} peranti kini ikut peraturan semula` + (bonus ? ` · bonus hari ini dibatalkan pada ${bonus} peranti` : '') + offNote(ids));
    } catch (err) { toast(errMsg(err)); }
    return;
  }
  if (d.cmdall === 'resume') return sendCmdAll('pause', { min: 0 }, 'Sekatan aplikasi ON semula pada peranti dipilih');
  if (d.cmd === 'relock') return sendCmd(S.kid, 'relock', {}, 'Peranti dikunci semula');
  if (d.extra && S.modal) { S.modal = null; render(); }
  const tText = (v) => (v > 0 ? '+' : '−') + (Math.abs(v) === 60 ? '1 jam' : Math.abs(v) + ' min');
  if (d.extraall) { const sel = selected(), n = sel.length, v = +d.extraall, at = Date.now(), day = new Date().toISOString().slice(0, 10); S.modal = null; render();
    // Bonus always wins: a locked or scheduled device opens for the bonus; one whose time is up gets the full bonus from now.
    try {
      const b = writeBatch(db);
      sel.forEach((x) => { const [k, val] = bonusPlan(x, v); b.update(devRef(x.id), { ['cmd.' + k]: { ...val, n: nonce(), at } }); });
      await b.commit(); wake(sel.map((x) => x.id));
      toast(`✓ Bonus ${tText(v)} untuk ${n} peranti · dibuka sekarang, termasuk yang dikunci`);
    } catch (err) { toast(errMsg(err)); }
    return; }
  if (d.extra) { const v = +d.extra; S.modal = null; render();
    return sendCmd(S.kid, 'extra', { min: bonusMin(S.devices.find((x) => x.id === S.kid), v), ...(v > 0 ? { fromNow: v } : {}), day: new Date().toISOString().slice(0, 10) }, `✓ ${tText(v)} masa skrin hari ini`); }
  if ('unpair' in d) { try { await deleteDoc(devRef(S.kid)); S.modal = null; S.tab = 'home'; S.kid = null; render(); toast('Peranti diputuskan'); } catch (err) { toast(errMsg(err)); } return; }
  if ('resetpw' in d) { try { await sendPasswordResetEmail(auth, S.user.email, RESET_SETTINGS); toast('Pautan reset dihantar ke ' + S.user.email); } catch (err) { toast(errMsg(err)); } return; }
  if ('logout' in d) { try { localStorage.removeItem('pk_in'); } catch (e) {} stopListeners(); await signOut(auth); }
});

{
  const q = new URLSearchParams(location.search);
  if (q.get('mode') === 'resetPassword' && q.get('oobCode')) startReset(q.get('oobCode'));
  // Link from a "Minta masa" e-mail: open that child once, then drop it from the address so a refresh opens the home page.
  if (q.get('ask')) {
    S.askLink = q.get('ask');
    q.delete('ask');
    try { history.replaceState(null, '', location.pathname + (q.toString() ? '?' + q : '') + location.hash); } catch (e) {}
  }
}

onAuthStateChanged(auth, (u) => {
  if (!u || u.isAnonymous) { stopListeners(); S.user = null; S.family = null; S.devices = []; S.tab = 'home'; render(); return; }
  S.user = u; S.family = null; listen(u.uid); loadPrice(); render();
  try { localStorage.setItem('pk_email', u.email || ''); localStorage.setItem('pk_in', '1'); } catch (e) {}
});
// Refresh "dilihat x min lalu" labels.
setInterval(() => { if (S.user && ['home', 'kid', 'ios'].includes(S.tab)) { loadSeen(); liveRender(); } }, 60000);

// ---------------------------------------------------------------- show / hide password
// Every password box gets an eye button so parents can check what they typed.
const EYE = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.9 17.9A10.4 10.4 0 0 1 12 19c-6.5 0-10-7-10-7a18.4 18.4 0 0 1 5.1-5.9M9.9 5.2A9.6 9.6 0 0 1 12 5c6.5 0 10 7 10 7a18.6 18.6 0 0 1-2.2 3.2M14.1 14.1a3 3 0 1 1-4.2-4.2M2 2l20 20"/></svg>';
const pwShown = new Set();
function pwSet(inp, btn, show) {
  inp.type = show ? 'text' : 'password';
  btn.innerHTML = show ? EYE_OFF : EYE;
  btn.setAttribute('aria-label', show ? 'Sorok kata laluan' : 'Tunjuk kata laluan');
  btn.title = show ? 'Sorok' : 'Tunjuk';
  if (inp.id) { if (show) pwShown.add(inp.id); else pwShown.delete(inp.id); }
}
function addPwToggles(root) {
  root.querySelectorAll('input[type="password"]:not([data-pw])').forEach((inp) => {
    inp.setAttribute('data-pw', '1');
    const wrap = document.createElement('span');
    wrap.style.cssText = 'position:relative;display:block;width:100%';
    inp.parentNode.insertBefore(wrap, inp);
    wrap.appendChild(inp);
    inp.style.paddingRight = '48px';
    inp.style.width = '100%';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'pwt';
    btn.style.cssText = 'position:absolute;right:6px;top:50%;transform:translateY(-50%);width:38px;height:38px;border:0;border-radius:10px;background:transparent;color:#64748B;display:flex;align-items:center;justify-content:center;cursor:pointer;padding:0';
    btn.addEventListener('click', (e) => { e.preventDefault(); e.stopPropagation(); pwSet(inp, btn, inp.type === 'password'); inp.focus(); });
    wrap.appendChild(btn);
    pwSet(inp, btn, !!(inp.id && pwShown.has(inp.id)));
  });
}
{
  const v = document.getElementById('view');
  if (v) { addPwToggles(v); new MutationObserver(() => addPwToggles(v)).observe(v, { childList: true, subtree: true }); }
}
