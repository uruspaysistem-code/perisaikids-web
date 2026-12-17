/**
 * PerisaiKids – customer e-mails (Google Apps Script, sent from the admin Gmail).
 *
 * Setup (once): script.google.com › New project › paste this file › Deploy › New deployment ›
 * type "Web app", Execute as "Me", Who has access "Anyone" › Deploy › allow access › copy the Web app URL.
 *
 * Every request carries the caller's Firebase sign-in token; the script checks it with Google, so:
 *  - "welcome" is only ever sent to the signed-in parent's own e-mail;
 *  - "approve" / "extend" are only accepted from the admin account.
 */
var FIREBASE_KEY = 'AIzaSyCXjxI5ggY9YLukZh_qon1AHzCCjKwCrX0';
var ADMIN = 'uruspay.sistem@gmail.com';
var SITE = 'https://perisaikids.ktlabs.my';
var WA = '60149645969';

function doPost(e) {
  var out = function (o) { return ContentService.createTextOutput(JSON.stringify(o)).setMimeType(ContentService.MimeType.JSON); };
  try {
    var d = JSON.parse(e.postData.contents);
    if (d.kind === 'ask') return out(askMail(d));
    var caller = whoIs(d.idToken);
    if (!caller) return out({ ok: false, err: 'token' });
    var to;
    if (d.kind === 'welcome') to = caller;
    else if (d.kind === 'approve' || d.kind === 'extend') {
      if (caller !== ADMIN) return out({ ok: false, err: 'admin' });
      to = String(d.to || '').trim();
    } else return out({ ok: false, err: 'kind' });
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(to)) return out({ ok: false, err: 'to' });
    var m = buildEmail(d.kind, { name: clean(d.name), price: Number(d.price) || 30, until: Number(d.until) || 0, trialEnds: Number(d.trialEnds) || 0, email: to });
    var opts = { name: 'PerisaiKids', htmlBody: m.html, replyTo: ADMIN };
    if (m.qr) opts.inlineImages = { qr: UrlFetchApp.fetch(SITE + '/img/duitnow-qr.png').getBlob().setName('duitnow-qr.png') };
    MailApp.sendEmail(to, m.subject, m.text, opts);
    return out({ ok: true });
  } catch (err) { return out({ ok: false, err: String(err) }); }
}

// Firebase sign-in token → the account's e-mail (or null).
function whoIs(idToken) {
  if (!idToken) return null;
  var r = UrlFetchApp.fetch('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + FIREBASE_KEY, {
    method: 'post', contentType: 'application/json', payload: JSON.stringify({ idToken: idToken }), muteHttpExceptions: true });
  if (r.getResponseCode() !== 200) return null;
  var u = (JSON.parse(r.getContentText()).users || [])[0];
  return u && u.email ? String(u.email).toLowerCase() : null;
}
/*
 * "Minta masa tambahan" from a child's phone. The phone signs in anonymously; the script checks its token,
 * reads that phone's own device record (which only the parent can write) for the parent's e-mail and the
 * phone's name, and sends at most one e-mail every 15 minutes and 5 every 6 hours per phone.
 */
function askMail(d) {
  var tok = String(d.idToken || ''), fid = String(d.fid || ''), did = String(d.did || '');
  if (!/^[A-Za-z0-9]{10,40}$/.test(fid) || !/^[A-Za-z0-9]{10,40}$/.test(did)) return { ok: false, err: 'id' };
  var r = UrlFetchApp.fetch('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + FIREBASE_KEY, {
    method: 'post', contentType: 'application/json', payload: JSON.stringify({ idToken: tok }), muteHttpExceptions: true });
  if (r.getResponseCode() !== 200) return { ok: false, err: 'token' };
  var u = (JSON.parse(r.getContentText()).users || [])[0];
  if (!u || u.localId !== did) return { ok: false, err: 'device' };
  var cache = CacheService.getScriptCache(), gapKey = 'askgap_' + did, nKey = 'askn_' + did;
  if (cache.get(gapKey)) return { ok: false, err: 'wait' };
  var n = Number(cache.get(nKey) || 0);
  if (n >= 5) return { ok: false, err: 'limit' };
  var dev = UrlFetchApp.fetch('https://firestore.googleapis.com/v1/projects/perisaikids/databases/(default)/documents/families/' + fid + '/devices/' + did,
    { headers: { Authorization: 'Bearer ' + tok }, muteHttpExceptions: true });
  if (dev.getResponseCode() !== 200) return { ok: false, err: 'record' };
  var f = JSON.parse(dev.getContentText()).fields || {};
  var to = f.pe && f.pe.stringValue ? String(f.pe.stringValue).trim() : '';
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(to)) return { ok: false, err: 'to' };
  var name = clean(f.name && f.name.stringValue ? f.name.stringValue : 'Anak');
  var min = Math.max(5, Math.min(180, Number(d.min) || 30));
  var why = String(d.why || '').replace(/[<>&"\r\n]/g, ' ').trim().slice(0, 80);
  cache.put(gapKey, '1', 15 * 60);
  cache.put(nKey, String(n + 1), 6 * 3600);
  var m = askEmail(name, min, why, SITE + '/dashboard/?ask=' + did);
  MailApp.sendEmail(to, m.subject, m.text, { name: 'PerisaiKids', htmlBody: m.html, replyTo: ADMIN });
  return { ok: true };
}
function askEmail(name, min, why, link) {
  var t = min >= 60 ? (min / 60) + ' jam' : min + ' minit';
  var html = '<div style="font-family:Arial,Helvetica,sans-serif;max-width:520px;margin:0 auto;color:#1E1B4B">' +
    '<div style="background:#4338CA;color:#fff;padding:22px;border-radius:16px 16px 0 0;font-size:20px;font-weight:700">🙋 ' + name + ' minta masa tambahan</div>' +
    '<div style="background:#fff;border:1px solid #E5E7EB;border-top:0;padding:22px;border-radius:0 0 16px 16px;font-size:15px;line-height:1.6">' +
    '<p style="margin:0 0 12px"><b>' + name + '</b> minta <b>' + t + '</b> lagi di peranti.</p>' +
    (why ? '<p style="margin:0 0 16px;background:#F5F5FB;border-radius:10px;padding:12px 14px">Sebab: “' + why + '”</p>' : '') +
    '<a href="' + link + '" style="display:block;background:#4338CA;color:#ffffff;text-decoration:none;font-weight:700;font-size:16px;text-align:center;padding:15px 18px;border-radius:12px">Buka dashboard untuk jawab</a>' +
    '<p style="margin:16px 0 0;font-size:13px;color:#64748B">Di dashboard, tekan <b>Benarkan</b> atau <b>Tolak</b>. Kalau tiada jawapan, permintaan ini tamat sendiri selepas 30 minit.</p>' +
    '</div></div>';
  var text = name + ' minta ' + t + ' masa tambahan.' + (why ? ' Sebab: ' + why + '.' : '') + ' Jawab di dashboard: ' + link;
  return { subject: '🙋 ' + name + ' minta ' + t + ' masa tambahan', html: html, text: text };
}

function clean(s) { return String(s || '').replace(/[<>&"]/g, '').slice(0, 60); }

/* ------------------------------------------------------------------ templates (also used for the preview) */
function fmtDate(t) {
  var b = ['Januari', 'Februari', 'Mac', 'April', 'Mei', 'Jun', 'Julai', 'Ogos', 'September', 'Oktober', 'November', 'Disember'];
  var x = new Date(t + 8 * 3600000); // Malaysia time
  return x.getUTCDate() + ' ' + b[x.getUTCMonth()] + ' ' + x.getUTCFullYear();
}
function buildEmail(kind, d) {
  var hi = 'Assalamualaikum dan salam sejahtera' + (d.name ? ' <b>' + d.name + '</b>' : '') + ',';
  var btn = function (href, label, bg) {
    return '<a href="' + href + '" style="display:block;background:' + bg + ';color:#ffffff;text-decoration:none;font-weight:700;font-size:16px;text-align:center;padding:15px 18px;border-radius:12px;margin:10px 0">' + label + '</a>';
  };
  var steps = function (rows) {
    return rows.map(function (r, i) {
      return '<tr><td style="vertical-align:top;padding:7px 12px 7px 0"><div style="width:28px;height:28px;border-radius:50%;background:#EEF2FF;color:#4338CA;font-weight:800;font-size:14px;line-height:28px;text-align:center">' + (i + 1) + '</div></td>' +
        '<td style="padding:7px 0;color:#334155;font-size:15px;line-height:1.5">' + r + '</td></tr>';
    }).join('');
  };
  var priceBox = '<div style="background:linear-gradient(120deg,#1E1B4B,#4338CA 60%,#6D28D9);background-color:#312E81;border-radius:16px;padding:22px;color:#ffffff;margin:22px 0 8px">' +
    '<div style="display:inline-block;background:#FBBF24;color:#1E1B4B;font-weight:800;font-size:12px;letter-spacing:2px;padding:5px 12px;border-radius:999px">LANGGANAN TAHUNAN</div>' +
    '<div style="margin-top:12px"><span style="font-size:44px;font-weight:800;letter-spacing:-1px">RM' + d.price + '</span><span style="font-size:16px;opacity:.85"> / setahun</span></div>' +
    '<div style="font-size:14px;opacity:.9;margin-top:4px;line-height:1.6">✓ Telefon anak tanpa had<br>✓ Kunci, had masa skrin &amp; jadual dari jauh<br>✓ Penapis web, kawalan internet &amp; app live<br>✓ Kemas kini &amp; sokongan WhatsApp</div></div>';
  var qrBox = '<div style="text-align:center;margin:22px 0 6px">' +
    '<div style="font-weight:800;font-size:18px;color:#1E1B4B;margin-bottom:4px">Bayar dengan DuitNow QR</div>' +
    '<div style="color:#64748B;font-size:14px;margin-bottom:12px">Imbas dengan mana-mana app bank atau e-wallet</div>' +
    '<img src="cid:qr" alt="DuitNow QR · AHMAD KHAIRI BIN MAT ALI" width="260" style="width:260px;max-width:80%;border-radius:14px;border:1px solid #E2E8F0">' +
    '<div style="color:#64748B;font-size:13px;margin-top:8px">Penerima: <b>AHMAD KHAIRI BIN MAT ALI</b> (Bank Rakyat)<br>Jumlah: <b>RM' + d.price + '</b></div></div>';
  var waPay = 'https://wa.me/' + WA + '?text=' + encodeURIComponent('Assalamualaikum, saya telah membuat bayaran langganan PerisaiKids RM' + d.price + ' setahun. Resit dilampirkan.\n\nEmel akaun: ' + d.email);
  var help = '<p style="color:#64748B;font-size:14px;line-height:1.6;margin:22px 0 0">Ada soalan? WhatsApp kami di <a href="https://wa.me/' + WA + '" style="color:#4338CA;font-weight:700">014-964 5969</a> atau balas emel ini.</p>';

  var subject, body, text, qr = false;
  if (kind === 'welcome') {
    qr = true;
    subject = 'Selamat datang ke PerisaiKids · percubaan percuma 7 hari';
    body = '<h1 style="margin:0 0 6px;font-size:24px;color:#1E1B4B">Selamat datang ke PerisaiKids 👋</h1>' +
      '<p style="color:#334155;font-size:15px;line-height:1.6;margin:0 0 14px">' + hi + '</p>' +
      '<p style="color:#334155;font-size:15px;line-height:1.6;margin:0">Terima kasih kerana mendaftar. Akaun anda kini dalam <b>percubaan percuma 7 hari</b>' + (d.trialEnds ? ' (hingga ' + fmtDate(d.trialEnds) + ')' : '') + '. Semua fungsi boleh digunakan sepenuhnya.</p>' +
      '<h2 style="font-size:17px;color:#1E1B4B;margin:24px 0 6px">Mula dalam 3 langkah</h2><table role="presentation" cellpadding="0" cellspacing="0">' +
      steps(['Log masuk dashboard dan tetapkan <b>PIN keluarga</b>.', 'Pasang PerisaiKids di telefon anak: <a href="' + SITE + '/pasang/?ok=1" style="color:#4338CA;font-weight:700">perisaikids.ktlabs.my/pasang</a>', 'Buka app di telefon anak. Di skrin <b>Log masuk akaun ibu bapa</b>, masukkan <b>emel dan kata laluan akaun ini</b> serta <b>nama telefon</b>, kemudian tekan <b>Sambung</b>.']) + '</table>' +
      '<p style="color:#64748B;font-size:13px;line-height:1.6;margin:6px 0 0">Telefon anak jauh dari anda? Di dashboard, tekan <b>+ Tambah telefon › Jana kod</b>, hantar kod melalui WhatsApp, dan masukkan kod di telefon anak (pilihan <b>Guna kod pengaktifan</b>).</p>' +
      btn(SITE + '/dashboard/', 'Buka dashboard', '#4338CA') +
      '<h2 style="font-size:17px;color:#1E1B4B;margin:26px 0 0">Selepas percubaan</h2>' + priceBox + qrBox +
      '<table role="presentation" cellpadding="0" cellspacing="0" style="margin-top:8px">' + steps(['Imbas QR di atas dan bayar <b>RM' + d.price + '</b>.', 'Hantar resit melalui WhatsApp (butang di bawah).', 'Akaun diaktifkan untuk <b>1 tahun</b> dalam masa 24 jam. Anda akan terima emel pengesahan.']) + '</table>' +
      btn(waPay, 'Hantar resit melalui WhatsApp', '#16A34A') + help;
    text = 'Selamat datang ke PerisaiKids. Percubaan percuma 7 hari. Langganan RM' + d.price + ' setahun, telefon anak tanpa had. Bayar dengan DuitNow QR (AHMAD KHAIRI BIN MAT ALI): ' + SITE + '/img/duitnow-qr.png, kemudian WhatsApp resit ke 014-964 5969. Dashboard: ' + SITE + '/dashboard/';
  } else if (kind === 'approve') {
    subject = 'Langganan PerisaiKids anda telah aktif ✓';
    body = '<div style="text-align:center;font-size:44px">🎉</div><h1 style="margin:4px 0 6px;font-size:24px;color:#14532D;text-align:center">Langganan anda telah aktif</h1>' +
      '<p style="color:#334155;font-size:15px;line-height:1.6;margin:16px 0 0">' + hi + '</p>' +
      '<p style="color:#334155;font-size:15px;line-height:1.6">Terima kasih atas pembayaran dan sokongan anda. Langganan tahunan PerisaiKids untuk akaun <b>' + d.email + '</b> kini aktif.</p>' +
      '<div style="background:#DCFCE7;border-radius:14px;padding:16px 18px;margin:18px 0;color:#14532D;font-size:15px;line-height:1.8">' +
      '<b>Pelan:</b> Langganan tahunan · RM' + d.price + '<br><b>Aktif hingga:</b> ' + (d.until ? fmtDate(d.until) : '-') + '<br><b>Telefon anak:</b> tanpa had</div>' +
      '<p style="color:#334155;font-size:15px;line-height:1.6">Kami akan ingatkan anda 30 hari sebelum langganan tamat.</p>' +
      btn(SITE + '/dashboard/', 'Buka dashboard', '#4338CA') + help;
    text = 'Langganan PerisaiKids anda telah aktif hingga ' + (d.until ? fmtDate(d.until) : '-') + '. Dashboard: ' + SITE + '/dashboard/';
  } else {
    qr = true;
    subject = 'Percubaan PerisaiKids anda dilanjutkan 7 hari';
    body = '<h1 style="margin:0 0 6px;font-size:24px;color:#1E1B4B">Percubaan dilanjutkan 7 hari</h1>' +
      '<p style="color:#334155;font-size:15px;line-height:1.6;margin:0 0 14px">' + hi + '</p>' +
      '<p style="color:#334155;font-size:15px;line-height:1.6">Tempoh percubaan percuma akaun <b>' + d.email + '</b> telah dilanjutkan' + (d.trialEnds ? ' hingga <b>' + fmtDate(d.trialEnds) + '</b>' : ' 7 hari lagi') + '. Semua fungsi boleh terus digunakan.</p>' +
      priceBox + qrBox + btn(waPay, 'Hantar resit melalui WhatsApp', '#16A34A') + help;
    text = 'Percubaan PerisaiKids anda dilanjutkan 7 hari. Langganan RM' + d.price + ' setahun. QR: ' + SITE + '/img/duitnow-qr.png';
  }
  var html = '<!DOCTYPE html><html><body style="margin:0;padding:0;background:#F1F5F9;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif">' +
    '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#F1F5F9;padding:24px 12px"><tr><td align="center">' +
    '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px">' +
    '<tr><td style="padding:4px 6px 16px"><img src="' + SITE + '/img/icon-512.png" width="40" height="40" alt="" style="border-radius:10px;vertical-align:middle"> <span style="font-size:22px;font-weight:800;color:#1E1B4B;vertical-align:middle">Perisai<span style="color:#F59E0B">Kids</span></span></td></tr>' +
    '<tr><td style="background:#ffffff;border-radius:20px;padding:28px 24px;box-shadow:0 2px 10px rgba(15,23,42,.06)">' + body + '</td></tr>' +
    '<tr><td style="padding:18px 6px;color:#94A3B8;font-size:12px;line-height:1.6;text-align:center">PerisaiKids oleh KT Labs · <a href="' + SITE + '" style="color:#94A3B8">perisaikids.ktlabs.my</a><br>Anda menerima emel ini kerana mendaftar akaun PerisaiKids.</td></tr>' +
    '</table></td></tr></table></body></html>';
  return { subject: subject, html: html, text: text, qr: qr };
}
