// CEASER WEB PAIR RELAY
// This service never stores WhatsApp credentials. It queues short-lived pairing
// requests and accepts only signed, verified WebPay events.
const express = require('express');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '64kb', verify: (req, _res, buf) => { req.rawBody = Buffer.from(buf); } }));
app.use(express.urlencoded({ extended: false, limit: '64kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});
// Every page: inject the site's real address into its link-preview (thumbnail) tags.
// og:image must be an absolute URL, so it is filled in per request. Set PUBLIC_URL to force a domain.
const PUBLIC_DIR = path.join(__dirname, 'public');
const INDEX_FILE = path.join(PUBLIC_DIR, 'index.html');
const PUBLIC_URL = String(process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || '').replace(/\/+$/, '');
function originFor(req) {
  const host = String(req.get('host') || '');
  return PUBLIC_URL || (/^[a-z0-9.\-:]+$/i.test(host) ? req.protocol + '://' + host : '');
}
function sendHtmlFile(filePath, req, res, next) {
  let html;
  try { html = fs.readFileSync(filePath, 'utf8'); } catch (_) { return next(); }
  res.set({ 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' }).send(html.split('__ORIGIN__').join(originFor(req)));
}
app.get(['/', '/index.html'], (req, res, next) => sendHtmlFile(INDEX_FILE, req, res, next));
// Any other top-level .html page in /public gets the same __ORIGIN__ substitution,
// so every page's thumbnail (og:image) resolves to a real, absolute URL.
app.get(/^\/([a-zA-Z0-9\-_]+)\.html$/, (req, res, next) => {
  const name = req.params[0] + '.html';
  const filePath = path.join(PUBLIC_DIR, name);
  if (!filePath.startsWith(PUBLIC_DIR)) return next();
  sendHtmlFile(filePath, req, res, next);
});
app.use(express.static(PUBLIC_DIR, { extensions: ['html'], maxAge: '1h', index: false }));

// ---- secrets: bot and bug are fully separate ----
const POLL_SECRET = process.env.WEBPAIR_SECRET || 'change-me';          // bot host -> relay
const BUG_POLL_SECRET = process.env.BUG_POLL_SECRET || '';              // bug host -> relay
const ADMIN_CODE = process.env.ADMIN_CODE || process.env.ADMIN_PASSCODE || '';   // username "admin" + this code = see everyone
const BUG_PIN = process.env.BUG_PIN || '';                              // bug login PIN (server side only)
const TOKEN_SECRET = {
  bot: process.env.BOT_TOKEN_SECRET || crypto.createHash('sha256').update('bot:' + POLL_SECRET).digest('hex'),
  bug: process.env.BUG_TOKEN_SECRET || crypto.createHash('sha256').update('bug:' + (BUG_POLL_SECRET || POLL_SECRET)).digest('hex')
};
const WEBPAY_SECRET = process.env.WEBPAY_WEBHOOK_SECRET || '';
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || process.env.BOT_TOKEN || '';
const OWNER_TG_ID = process.env.OWNER_TG_ID || process.env.ADMIN_TG_ID || '';
const TELEGRAM_BOT_USERNAME = process.env.TELEGRAM_BOT_USERNAME || 'your_bot';
const DEV_TELEGRAM_USERNAME = process.env.DEV_TELEGRAM_USERNAME || 'your_username';
const JOB_TTL_MS = 5 * 60 * 1000;
const jobs = new Map();
const payments = new Map();

function cleanup() {
  const now = Date.now();
  for (const [id, j] of jobs) if (now - j.createdAt > JOB_TTL_MS) jobs.delete(id);
  for (const [id, p] of payments) if (now - p.createdAt > 90 * 24 * 60 * 60 * 1000) payments.delete(id);
}
setInterval(cleanup, 30000).unref?.();

function safeEqual(a, b) {
  const x = Buffer.from(String(a || ''));
  const y = Buffer.from(String(b || ''));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function verifyWebPay(req) {
  if (!WEBPAY_SECRET) return false;
  const supplied = req.get('x-webpay-signature') || req.get('x-webpay-secret');
  if (req.get('x-webpay-secret')) return safeEqual(supplied, WEBPAY_SECRET);
  const expected = crypto.createHmac('sha256', WEBPAY_SECRET).update(req.rawBody || Buffer.from(JSON.stringify(req.body || {}))).digest('hex');
  return safeEqual(supplied?.replace(/^sha256=/i, ''), expected);
}
function riskFor(body) {
  let score = 0;
  const sessions = Number(body.sessions ?? body.sessionCount ?? body.quantity ?? 0);
  const amount = Number(body.amount ?? body.total ?? 0);
  if (!body.paymentId && !body.id && !body.reference) score += 30;
  if (sessions > 3) score += Math.min(35, (sessions - 3) * 10);
  if (sessions > 10) score += 20;
  if (!Number.isFinite(amount) || amount <= 0) score += 20;
  if (body.email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(String(body.email))) score += 10;
  if (body.verified !== true && body.status !== 'paid' && body.status !== 'success') score += 25;
  score = Math.min(100, score);
  return { score, level: score >= 70 ? 'high' : score >= 35 ? 'medium' : 'low', sessions: Number.isFinite(sessions) ? sessions : 0 };
}
async function alertOwner(data) {
  if (!TELEGRAM_BOT_TOKEN || !OWNER_TG_ID || typeof fetch !== 'function') return;
  const text = `<b>💳 WEBPAY EVENT</b>\n<blockquote>🧾 Payment <code>${esc(data.paymentId)}</code>\n👤 Customer <code>${esc(data.customerId)}</code>\n📱 Sessions <b>${data.sessions}</b>\n🛡 Risk <b>${data.riskLevel}</b> (${data.riskScore}/100)\n✅ Verified <b>${data.verified ? 'yes' : 'no'}</b></blockquote>`;
  try {
    await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ chat_id: OWNER_TG_ID, text, parse_mode: 'HTML' })
    });
  } catch (e) { console.log('[webpay->owner]', e.message); }
}
function esc(value) { return String(value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

// ================= accounts, sessions, relay =================
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');   // mount a Render disk here to keep accounts
try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch (_) {}
function store(file, def) {
  const p = path.join(DATA_DIR, file); let d = def;
  try { d = JSON.parse(fs.readFileSync(p, 'utf8')); } catch (_) {}
  let t;
  return { d, save() { clearTimeout(t); t = setTimeout(() => { try { fs.writeFileSync(p + '.tmp', JSON.stringify(this.d)); fs.renameSync(p + '.tmp', p); } catch (e) { console.log('[store]', e.message); } }, 200); } };
}
const users  = { bot: store('users_bot.json', {}),  bug: store('users_bug.json', {}) };    // separate username databases
const owners = { bot: store('owners_bot.json', {}), bug: store('owners_bug.json', {}) };
const licenses = store('licenses_bug.json', {});
const bugAccess = store('bug_access.json', { enabled:false, openedAt:0, expiresAt:0 });
const keyHash = value => crypto.createHash('sha256').update(String(value || '')).digest('hex');
function closeTemporaryBugAccess() {
  let changed = false;
  for (const [name, rec] of Object.entries(users.bug.d)) {
    if (!rec.openAccess) continue;
    delete users.bug.d[name]; changed = true;
    for (const [sessionName, owner] of Object.entries(owners.bug.d)) if (owner.user === name) {
      delete owners.bug.d[sessionName]; tombs.bug.set(sessionName, Date.now());
      commands.bug.push({ id: crypto.randomBytes(6).toString('hex'), type:'delete', sessionName });
    }
  }
  if (changed) { users.bug.save(); owners.bug.save(); }
  bugAccess.d = { enabled:false, openedAt:0, expiresAt:0 };
  bugAccess.save();
}
function expireBugAccessIfNeeded() {
  if (bugAccess.d.enabled && bugAccess.d.expiresAt <= Date.now()) closeTemporaryBugAccess();
}
setInterval(expireBugAccessIfNeeded, 10000).unref?.();

function purgeExpiredLicenses() {
  const now = Date.now(); let changed = false;
  for (const [id, rec] of Object.entries(licenses.d)) if (rec.expiresAt <= now) {
    delete licenses.d[id]; changed = true;
    if (rec.claimedBy) {
      delete users.bug.d[rec.claimedBy];
      for (const [sessionName, owner] of Object.entries(owners.bug.d)) if (owner.user === rec.claimedBy) {
        delete owners.bug.d[sessionName]; tombs.bug.set(sessionName, now);
        commands.bug.push({ id: crypto.randomBytes(6).toString('hex'), type: 'delete', sessionName });
      }
      users.bug.save(); owners.bug.save();
    }
  }
  if (changed) licenses.save();
}
setInterval(purgeExpiredLicenses, 30000).unref?.();  // sessionName -> {user,phone,createdAt,seen}
const snaps = { bot: null, bug: null };           // latest session snapshot reported by each host
const commands = { bot: [], bug: [] };            // delete commands waiting for each host
const tombs = { bot: new Map(), bug: new Map() }; // deleted names -> last re-queue time
const SNAP_FRESH_MS = 45 * 1000, UNSEEN_GRACE_MS = 10 * 60 * 1000;

const b64 = s => Buffer.from(s).toString('base64url');
function sign(kind, username, admin) {
  const p = b64(JSON.stringify({ u: username, k: kind, a: admin ? 1 : 0, exp: Date.now() + 30 * 24 * 3600 * 1000 }));
  return p + '.' + crypto.createHmac('sha256', TOKEN_SECRET[kind]).update(p).digest('base64url');
}
function readToken(tok) {
  try {
    const [p, sig] = String(tok || '').split('.');
    const k = JSON.parse(Buffer.from(p, 'base64url').toString()).k;
    if (k !== 'bot' && k !== 'bug') return null;
    if (!safeEqual(sig, crypto.createHmac('sha256', TOKEN_SECRET[k]).update(p).digest('base64url'))) return null;
    const d = JSON.parse(Buffer.from(p, 'base64url').toString());
    if (!d.exp || d.exp < Date.now()) return null;
    if (d.a) { if (!ADMIN_CODE && !BUG_PIN) return null; return { name: 'admin', kind: k, admin: true }; }
    if (!users[k].d[d.u]) return null;
    if (k === 'bug' && users[k].d[d.u].openAccess && (!bugAccess.d.enabled || bugAccess.d.expiresAt <= Date.now())) return null;
    if (users[k].d[d.u].expiresAt && users[k].d[d.u].expiresAt <= Date.now()) return null;
    return { name: d.u, kind: k, admin: false };
  } catch (_) { return null; }
}
function requireUser(req, res, next) {
  const u = readToken((req.get('authorization') || '').replace(/^Bearer\s+/i, ''));
  if (!u) return res.status(401).json({ error: 'please log in' });
  req.user = u; next();
}
function requireAdmin(req, res, next) { if (!req.user.admin) return res.status(403).json({ error: 'admin only' }); next(); }
function requireHost(req, res, next) {
  const s = req.get('x-poll-secret') || '';
  if (POLL_SECRET && safeEqual(s, POLL_SECRET)) req.kind = 'bot';
  else if (BUG_POLL_SECRET && safeEqual(s, BUG_POLL_SECRET)) req.kind = 'bug';
  else return res.status(401).json({ error: 'bad secret' });
  next();
}
const tries = new Map();
function limited(req, res) {
  const now = Date.now(), t = tries.get(req.ip) || { n: 0, reset: now + 10 * 60 * 1000 };
  if (now > t.reset) { t.n = 0; t.reset = now + 10 * 60 * 1000; }
  tries.set(req.ip, t);
  if (t.n >= 10) { res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' }); return true; }
  return false;
}
const fail = req => { const t = tries.get(req.ip); if (t) t.n++; };
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const validName = u => /^[a-z0-9_]{3,20}$/.test(u);
const cleanName = v => String(v || '').trim().toLowerCase();

app.get('/health', (_req, res) => res.json({ ok: true, service: 'ceaser-web-pair', jobs: jobs.size }));

app.post('/api/auth/register', (req, res) => {
  if (limited(req, res)) return;
  const u = cleanName(req.body.username), pw = String(req.body.password || '');
  if (!validName(u)) return res.status(400).json({ error: 'Username: 3-20 letters, numbers or _' });
  if (pw.length < 6 || pw.length > 64) return res.status(400).json({ error: 'Password must be 6-64 characters.' });
  if (u === 'admin' || users.bot.d[u]) return res.status(409).json({ error: 'Username already taken.' });
  const salt = crypto.randomBytes(16).toString('hex');
  users.bot.d[u] = { salt, hash: hashPw(pw, salt), createdAt: Date.now() }; users.bot.save();
  res.json({ token: sign('bot', u), username: u });
});
app.post('/api/auth/login', (req, res) => {
  if (limited(req, res)) return;
  const u = cleanName(req.body.username), pw = String(req.body.password || ''), rec = users.bot.d[u];
  if (u === 'admin') {
    if (ADMIN_CODE && safeEqual(pw, ADMIN_CODE)) return res.json({ token: sign('bot', 'admin', true), username: 'admin', admin: true });
    fail(req); return res.status(401).json({ error: 'Wrong username or password.' });
  }
  if (!rec || !safeEqual(hashPw(pw, rec.salt), rec.hash)) { fail(req); return res.status(401).json({ error: 'Wrong username or password.' }); }
  res.json({ token: sign('bot', u), username: u });
});
app.get('/api/bug/access-status', (_req, res) => { expireBugAccessIfNeeded(); res.set('Cache-Control','no-store').json({ enabled:!!bugAccess.d.enabled && bugAccess.d.expiresAt>Date.now(), expiresAt:bugAccess.d.expiresAt || 0 }); });
app.post('/api/bug/login', (req, res) => {
  if (limited(req, res)) return;
  const u = cleanName(req.body.username), supplied = String(req.body.pin || '');
  if (!validName(u)) return res.status(400).json({ error: 'Username: 3-20 letters, numbers or _' });
  // The private admin PIN is accepted only for the exact admin username.
  if (u === 'admin') {
    const adminPin = BUG_PIN || ADMIN_CODE;
    if (adminPin && safeEqual(supplied, adminPin)) return res.json({ token: sign('bug', 'admin', true), username: 'admin', admin: true });
    fail(req); return res.status(401).json({ error: 'Unauthorized. Wrong admin PIN.' });
  }
  // Existing members sign in with the same username and password used when
  // they first claimed their access key. Logging out never consumes the account.
  const existing = users.bug.d[u];
  if (existing) {
    if (existing.expiresAt && existing.expiresAt <= Date.now()) {
      fail(req);
      return res.status(401).json({ error: 'Your access has expired.' });
    }
    if (existing.salt && existing.hash) {
      if (!safeEqual(hashPw(supplied, existing.salt), existing.hash)) {
        fail(req);
        return res.status(401).json({ error: 'Wrong username or password.' });
      }
    } else {
      // Migrate accounts created before reusable password hashes were stored.
      const oldLicense = licenses.d[existing.licenseId];
      if (!oldLicense || oldLicense.claimedBy !== u || !safeEqual(oldLicense.keyHash, keyHash(supplied))) {
        fail(req);
        return res.status(401).json({ error: 'Wrong username or password.' });
      }
      const salt = crypto.randomBytes(16).toString('hex');
      existing.salt = salt;
      existing.hash = hashPw(supplied, salt);
      users.bug.save();
    }
    return res.json({ token: sign('bug', u), username: u, expiresAt: existing.expiresAt || null });
  }

  // During an admin-open window, any valid new username/password can create a temporary account.
  if (bugAccess.d.enabled && bugAccess.d.expiresAt > Date.now()) {
    if (supplied.length < 6 || supplied.length > 64) return res.status(400).json({ error:'Password must be 6-64 characters.' });
    const salt = crypto.randomBytes(16).toString('hex');
    users.bug.d[u] = { createdAt:Date.now(), expiresAt:bugAccess.d.expiresAt, salt, hash:hashPw(supplied,salt), openAccess:true };
    users.bug.save();
    return res.json({ token:sign('bug',u), username:u, expiresAt:bugAccess.d.expiresAt, temporary:true });
  }

  // A new username can claim an unused generated access password only once.
  const license = Object.values(licenses.d).find(x => x.keyHash === keyHash(supplied) && !x.claimedBy && x.expiresAt > Date.now());
  if (!license) {
    const taken = Object.values(licenses.d).some(x => x.keyHash === keyHash(supplied) && x.claimedBy);
    fail(req);
    return res.status(401).json({ error: taken ? 'Password already taken.' : 'Invalid or expired access password.' });
  }
  const salt = crypto.randomBytes(16).toString('hex');
  license.claimedBy = u; license.claimedAt = Date.now();
  users.bug.d[u] = {
    createdAt: Date.now(),
    licenseId: license.id,
    expiresAt: license.expiresAt,
    salt,
    hash: hashPw(supplied, salt)
  };
  licenses.save(); users.bug.save();
  res.json({ token: sign('bug', u), username: u, expiresAt: license.expiresAt });
});
app.post('/api/auth/logout', (_req, res) => res.json({ ok: true }));

// Pairing is open: no account needed. Rate limited per IP; job ids are random and unguessable.
const pairTries = new Map();
function pairLimited(req, res) {
  const now = Date.now(), t = pairTries.get(req.ip) || { n: 0, reset: now + 10 * 60 * 1000 };
  if (now > t.reset) { t.n = 0; t.reset = now + 10 * 60 * 1000; }
  t.n++; pairTries.set(req.ip, t);
  if (t.n > 8) { res.status(429).json({ error: 'Too many requests. Please wait a few minutes.' }); return true; }
  return false;
}
setInterval(() => { const now = Date.now(); for (const [ip, t] of pairTries) if (now > t.reset) pairTries.delete(ip); }, 60000).unref?.();
app.post('/api/request-pair', (req, res) => {
  if (pairLimited(req, res)) return;
  const phone = String(req.body.phone || '').replace(/\D/g, '');
  if (!/^\d{10,15}$/.test(phone)) return res.status(400).json({ error: 'Enter a valid number with country code, digits only.' });
  for (const [id, j] of jobs) if (j.kind === 'bot' && j.phone === phone && (j.status === 'pending' || j.status === 'sent') && Date.now() - j.createdAt < 60000) return res.json({ id, expiresIn: JOB_TTL_MS });
  const id = crypto.randomBytes(12).toString('hex');
  jobs.set(id, { phone, kind: 'bot', user: 'guest', status: 'pending', createdAt: Date.now() });
  res.json({ id, expiresIn: JOB_TTL_MS });
});

// Pair Bug is private: authenticated bug users may own exactly one session.
app.post('/api/bug/request-pair', requireUser, (req, res) => {
  if (req.user.kind !== 'bug') return res.status(403).json({ error: 'Pair Bug access required.' });
  if (pairLimited(req, res)) return;
  const name = req.user.name;
  if (Object.values(owners.bug.d).some(r => r.user === name)) return res.status(409).json({ error: 'You already have a linked number. Delete that session before pairing another.' });
  const phone = String(req.body.phone || '').replace(/\D/g, '');
  if (!/^\d{10,15}$/.test(phone)) return res.status(400).json({ error: 'Enter a valid number with country code, digits only.' });
  const active = [...jobs].find(([, j]) => j.kind === 'bug' && j.user === name && ['pending', 'sent'].includes(j.status) && Date.now() - j.createdAt < JOB_TTL_MS);
  if (active) return res.json({ id: active[0], expiresIn: JOB_TTL_MS });
  const id = crypto.randomBytes(12).toString('hex');
  jobs.set(id, { phone, kind: 'bug', user: name, status: 'pending', createdAt: Date.now() });
  res.json({ id, expiresIn: JOB_TTL_MS });
});
app.get('/api/job/:id', (req, res) => {
  const j = jobs.get(req.params.id);
  if (!j || j.kind !== 'bot') return res.status(404).json({ error: 'expired, please try again' });
  res.json({ status: j.status, displayCode: j.displayCode || null, error: j.error || null, sessionName: j.sessionName || null });
});

app.get('/api/bug/job/:id', requireUser, (req, res) => {
  const j = jobs.get(req.params.id);
  if (req.user.kind !== 'bug' || !j || j.kind !== 'bug' || j.user !== req.user.name) return res.status(404).json({ error: 'expired, please try again' });
  res.json({ status: j.status, displayCode: j.displayCode || null, error: j.error || null, sessionName: j.sessionName || null });
});

// Authenticated Pair Bug command queue. Commands are limited to one ordinary text send,
// group-list retrieval, or one ordinary "ban GC" text send to a selected group.
app.post('/api/bug/command', requireUser, (req, res) => {
  if (req.user.kind !== 'bug') return res.status(403).json({ error: 'Pair Bug access required.' });
  const action = String(req.body.action || '').replace(/[^a-z]/gi, '').toLowerCase();
  const sessionName = String(req.body.sessionName || '');
  const owner = owners.bug.d[sessionName];
  if (!owner || owner.user !== req.user.name) return res.status(404).json({ error: 'Linked session not found.' });
  const snap = snaps.bug;
  if (!snap || Date.now() - snap.at >= SNAP_FRESH_MS || snap.map.get(sessionName) !== 'online')
    return res.status(409).json({ error: 'Your WhatsApp session is not online. Reconnect it and try again.' });

  const job = { kind: 'bug', user: req.user.name, jobType: 'command', action, sessionName, status: 'pending', createdAt: Date.now() };
  const platform = String(req.body.platform || '').trim();
  const targetType = String(req.body.targetType || '').toLowerCase();

  if (['blank','crash','invis','delay'].includes(action)) {
    if (targetType === 'group' || platform.toLowerCase() === 'group') {
      const groupJid = String(req.body.groupJid || '').trim();
      if (!/^[0-9]{1,30}(?:-[0-9]{1,30})?@g\.us$/.test(groupJid))
        return res.status(400).json({ error: 'Enter a valid group JID ending in @g.us.' });
      job.targetType = 'group'; job.platform = 'Group'; job.groupJid = groupJid;
    } else {
      const phone = String(req.body.phone || '').replace(/\D/g, '');
      if (!/^\d{9,15}$/.test(phone)) return res.status(400).json({ error: 'Enter a valid phone number with country code.' });
      if (!['ios','android'].includes(platform.toLowerCase())) return res.status(400).json({ error: 'Choose iOS, Android, or Group JID.' });
      job.targetType = 'phone'; job.platform = platform; job.phone = phone;
    }
  } else if (action === 'findgid') {
    const inviteLink = String(req.body.inviteLink || req.body.groupJid || '').trim();
    const isJid = /^[0-9]{1,30}(?:-[0-9]{1,30})?@g\.us$/.test(inviteLink);
    const isInvite = inviteLink.length <= 500 && /^(?:https?:\/\/)?chat\.whatsapp\.com\/[A-Za-z0-9_-]{10,}(?:[?#].*)?$/i.test(inviteLink);
    if (!isJid && !isInvite) return res.status(400).json({ error: 'Paste a WhatsApp group invite link or a valid group JID.' });
    job.inviteLink = inviteLink;
  } else if (action === 'bangc') {
    const groupJid = String(req.body.groupJid || '').trim();
    if (!/^[0-9]{1,30}(?:-[0-9]{1,30})?@g\.us$/.test(groupJid))
      return res.status(400).json({ error: 'Enter a valid group JID ending in @g.us.' });
    job.targetType = 'group'; job.platform = 'Group'; job.groupJid = groupJid;
  } else if (action !== 'groupjid') {
    return res.status(400).json({ error: 'Unsupported command.' });
  }

  const id = crypto.randomBytes(12).toString('hex');
  jobs.set(id, { ...job, id });
  res.status(202).json({ id, status: 'pending' });
});
app.get('/api/bug/command/:id', requireUser, (req, res) => {
  const j = jobs.get(req.params.id);
  if (req.user.kind !== 'bug' || !j || j.kind !== 'bug' || j.user !== req.user.name || j.jobType !== 'command')
    return res.status(404).json({ error: 'Command not found or expired.' });
  res.json({ status: j.status, result: j.result || null, error: j.error || null });
});

// ---- host side (WhatsApp process polls these with its secret) ----
app.get('/api/pending-jobs', requireHost, (req, res) => {
  const out = [];
  for (const [id, j] of jobs) if (j.status === 'pending' && j.kind === req.kind) {
    j.status = 'sent'; j.sentAt = Date.now();
    if (j.jobType === 'command') out.push({ id, type: 'command', action: j.action, sessionName: j.sessionName, targetType: j.targetType || '', platform: j.platform || '', phone: j.phone || '', groupJid: j.groupJid || '', inviteLink: j.inviteLink || '' });
    else out.push({ id, type: 'pair', phone: j.phone });
  }
  for (const c of commands[req.kind].splice(0)) out.push(c);
  res.json(out);
});
app.post('/api/job/:id/result', requireHost, (req, res) => {
  const j = jobs.get(req.params.id);
  if (!j || j.kind !== req.kind) return res.status(404).json({ error: 'job gone' });
  if (req.body.error || req.body.success === false) {
    j.status = 'error'; j.error = String(req.body.error || 'Command failed.').slice(0, 200);
  } else {
    j.status = 'done';
    if (j.jobType === 'command') j.result = req.body.result || { success: true, message: 'Command completed by bot host.' };
    else {
      j.displayCode = String(req.body.displayCode || ''); j.sessionName = String(req.body.sessionName || '');
      if (j.sessionName) { owners[j.kind].d[j.sessionName] = { user: j.user, phone: j.phone, createdAt: Date.now(), seen: false }; owners[j.kind].save(); }
    }
  }
  j.updatedAt = Date.now();
  res.json({ ok: true });
});
// Host reports the sessions it really has. Anything missing here (folder deleted) disappears from the website.
app.post('/api/host/sessions', requireHost, (req, res) => {
  const kind = req.kind, now = Date.now(), list = Array.isArray(req.body.sessions) ? req.body.sessions : [];
  const map = new Map(list.map(s => [String(s.name), s.status === 'online' ? 'online' : s.status === 'connecting' ? 'connecting' : 'offline']));
  snaps[kind] = { at: now, map };
  const o = owners[kind].d; let dirty = false;
  for (const [name, rec] of Object.entries(o)) {
    if (map.has(name)) { if (!rec.seen) { rec.seen = true; dirty = true; } }
    else if (rec.seen || now - rec.createdAt > UNSEEN_GRACE_MS) { delete o[name]; dirty = true; }
  }
  for (const [name, last] of tombs[kind]) {            // make sure deletes really happen
    if (!map.has(name)) tombs[kind].delete(name);
    else if (now - last > 10000) { tombs[kind].set(name, now); commands[kind].push({ id: crypto.randomBytes(6).toString('hex'), type: 'delete', sessionName: name }); }
  }
  if (dirty) owners[kind].save();
  res.json({ ok: true });
});

// ---- admin: temporary public Pair Bug access window ----
app.get('/api/admin/bug-access', requireUser, requireAdmin, (req,res) => {
  if (req.user.kind !== 'bug') return res.status(403).json({error:'Pair Bug admin access required.'});
  expireBugAccessIfNeeded();
  res.json({enabled:!!bugAccess.d.enabled, openedAt:bugAccess.d.openedAt||0, expiresAt:bugAccess.d.expiresAt||0});
});
app.post('/api/admin/bug-access', requireUser, requireAdmin, (req,res) => {
  if (req.user.kind !== 'bug') return res.status(403).json({error:'Pair Bug admin access required.'});
  const action=String(req.body.action||'');
  if(action==='close'){closeTemporaryBugAccess();return res.json({enabled:false,removed:true});}
  if(action!=='open')return res.status(400).json({error:'Choose open or close.'});
  const amount=Number(req.body.amount),unit=String(req.body.unit||'');
  const multipliers={hours:3600000,days:86400000,weeks:604800000,months:2592000000};
  if(!Number.isInteger(amount)||amount<1||amount>30||!multipliers[unit])return res.status(400).json({error:'Choose a duration from 1 to 30 hours, days, weeks or months.'});
  bugAccess.d={enabled:true,openedAt:Date.now(),expiresAt:Date.now()+amount*multipliers[unit]};
  bugAccess.save();
  res.json({enabled:true,openedAt:bugAccess.d.openedAt,expiresAt:bugAccess.d.expiresAt});
});

// ---- admin: see every user + session for this side (bot or bug) ----
app.get('/api/admin/overview', requireUser, requireAdmin, (req, res) => {
  purgeExpiredLicenses();
  const kind = req.user.kind, snap = snaps[kind], fresh = !!(snap && Date.now() - snap.at < SNAP_FRESH_MS), by = {};
  for (const [name, r] of Object.entries(users[kind].d)) by[name] = { username:name, createdAt:r.createdAt, expiresAt:r.expiresAt || null, sessions:[] };
  for (const [id, r] of Object.entries(owners[kind].d)) {
    (by[r.user] || (by[r.user] = { username:r.user, createdAt:r.createdAt, expiresAt:null, sessions:[] })).sessions.push({
      id, phone:r.phone, createdAt:r.createdAt, status:fresh ? (snap.map.get(id) || 'connecting') : 'offline' });
  }
  const list = Object.values(by).sort((a,b)=>b.sessions.length-a.sessions.length || b.createdAt-a.createdAt);
  res.json({ users:list, hostOnline:fresh, kind });
});
app.post('/api/admin/licenses', requireUser, requireAdmin, (req, res) => {
  purgeExpiredLicenses();
  const amount = Number(req.body.amount), unit = String(req.body.unit || '');
  const multipliers = { hours: 3600000, days: 86400000, weeks: 604800000, months: 2592000000 };
  if (!Number.isInteger(amount) || amount < 1 || amount > 24 || !multipliers[unit]) return res.status(400).json({ error: 'Choose a valid duration.' });
  const durationMs = amount * multipliers[unit], password = crypto.randomBytes(6).toString('base64url').replace(/[-_]/g,'').slice(0, 8);
  const id = crypto.randomBytes(10).toString('hex'), createdAt = Date.now(), expiresAt = createdAt + durationMs;
  licenses.d[id] = { id, keyHash: keyHash(password), createdAt, expiresAt, durationMs, claimedBy: null, claimedAt: null };
  licenses.save();
  res.status(201).json({ id, password, createdAt, expiresAt, durationMs });
});
app.get('/api/admin/licenses', requireUser, requireAdmin, (req, res) => {
  purgeExpiredLicenses();
  const rows = Object.values(licenses.d).map(x => ({ id:x.id, createdAt:x.createdAt, expiresAt:x.expiresAt, claimedBy:x.claimedBy, claimedAt:x.claimedAt, status:x.claimedBy?'claimed':'available' }));
  res.json({ licenses: rows });
});
app.delete('/api/admin/users/:username', requireUser, requireAdmin, (req, res) => {
  const name = cleanName(req.params.username);
  if (!users.bug.d[name]) return res.status(404).json({ error: 'User not found.' });
  delete users.bug.d[name];
  for (const [id, rec] of Object.entries(owners.bug.d)) if (rec.user === name) {
    delete owners.bug.d[id]; tombs.bug.set(id, Date.now());
    commands.bug.push({ id: crypto.randomBytes(6).toString('hex'), type: 'delete', sessionName: id });
  }
  for (const [id, rec] of Object.entries(licenses.d)) if (rec.claimedBy === name) delete licenses.d[id];
  users.bug.save(); owners.bug.save(); licenses.save();
  res.json({ ok: true });
});
app.delete('/api/admin/sessions/:id', requireUser, requireAdmin, (req, res) => {
  const kind = req.user.kind, id = req.params.id;
  if (!owners[kind].d[id]) return res.status(404).json({ error: 'Session not found.' });
  delete owners[kind].d[id]; owners[kind].save();
  tombs[kind].set(id, Date.now());
  commands[kind].push({ id: crypto.randomBytes(6).toString('hex'), type: 'delete', sessionName: id });
  res.json({ ok: true });
});

// ---- user side ----
app.get('/api/sessions', requireUser, (req, res) => {
  const { name, kind } = req.user, snap = snaps[kind], fresh = snap && Date.now() - snap.at < SNAP_FRESH_MS;
  const sessions = Object.entries(owners[kind].d).filter(([, r]) => r.user === name).map(([id, r]) => ({
    id, phone: r.phone, createdAt: r.createdAt, status: fresh ? (snap.map.get(id) || 'connecting') : 'offline'
  })).sort((x, y) => y.createdAt - x.createdAt);
  res.json({ sessions, limit: kind === 'bug' ? 1 : null, hostOnline: !!fresh, expiresAt: users[kind].d[name]?.expiresAt || null });
});
app.delete('/api/sessions/:id', requireUser, (req, res) => {
  const { name, kind } = req.user, id = req.params.id, rec = owners[kind].d[id];
  if (!rec || rec.user !== name) return res.status(404).json({ error: 'Session not found.' });
  delete owners[kind].d[id]; owners[kind].save();
  tombs[kind].set(id, Date.now());
  commands[kind].push({ id: crypto.randomBytes(6).toString('hex'), type: 'delete', sessionName: id });
  res.json({ ok: true });
});

// Provider-neutral WebPay webhook. Configure WEBPAY_WEBHOOK_SECRET and send
// either X-WebPay-Signature: sha256=<HMAC> or X-WebPay-Secret.
app.post('/api/webpay/webhook', (req, res) => {
  if (!verifyWebPay(req)) return res.status(401).json({ error: 'invalid webhook signature' });
  const paymentId = String(req.body.paymentId || req.body.id || req.body.reference || '').trim();
  if (!paymentId) return res.status(400).json({ error: 'payment id is required' });
  if (payments.has(paymentId)) return res.status(200).json({ ok: true, duplicate: true, payment: payments.get(paymentId) });
  const risk = riskFor(req.body);
  const verified = req.body.verified === true || ['paid', 'success', 'completed'].includes(String(req.body.status || '').toLowerCase());
  const record = { paymentId, customerId: String(req.body.customerId || req.body.customer || req.body.email || 'unknown'), sessions: risk.sessions, riskScore: risk.score, riskLevel: risk.level, verified, createdAt: Date.now() };
  payments.set(paymentId, record);
  alertOwner(record).catch(() => {});
  res.status(202).json({ ok: true, payment: record });
});

// ---- CEASER BAN CHECKER: server-side Baron API proxy -------------------
const BARON_API_URL = String(process.env.BARON_API_URL || 'https://baron0.com/api/v2/check').trim();
const BARON_API_KEY = String(process.env.BARON_API_KEY || process.env.BANCHECK_API_KEY || '').trim();
const banCheckAttempts = new Map();

function banPick(obj, aliases) {
  const wanted = new Set(aliases.map(k => String(k).toLowerCase().replace(/[^a-z0-9]/g, '')));
  const queue = [obj], seen = new Set();
  while (queue.length) {
    const cur = queue.shift();
    if (!cur || typeof cur !== 'object' || seen.has(cur)) continue;
    seen.add(cur);
    for (const [key, value] of Object.entries(cur)) {
      if (wanted.has(key.toLowerCase().replace(/[^a-z0-9]/g, '')) &&
          value !== undefined && value !== null && value !== '' &&
          (typeof value !== 'object')) return value;
    }
    for (const value of Object.values(cur)) {
      if (value && typeof value === 'object') queue.push(value);
    }
  }
  return undefined;
}
function banBool(value) {
  if (value === true || value === 1) return true;
  if (value === false || value === 0) return false;
  if (typeof value === 'string') {
    if (/^(true|yes|y|1)$/i.test(value.trim())) return true;
    if (/^(false|no|n|0)$/i.test(value.trim())) return false;
  }
  return null;
}
function banDateMs(value) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value === 'number' || /^\d+(?:\\.\d+)?$/.test(String(value))) {
    const n = Number(value);
    if (!Number.isFinite(n) || n <= 0) return null;
    return n < 1e12 ? n * 1000 : n;
  }
  const parsed = Date.parse(String(value));
  return Number.isFinite(parsed) ? parsed : null;
}
function banFormatDate(value) {
  const ms = banDateMs(value);
  return ms ? new Date(ms).toISOString().replace('T', ' ').slice(0, 16) + ' UTC' : null;
}
function banRemainingMs(value) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value === 'number' || /^\d+(?:\\.\d+)?$/.test(String(value))) {
    const n = Number(value);
    return Number.isFinite(n) && n > 0 ? n * 1000 : null;
  }
  const s = String(value).toLowerCase();
  let total = 0, found = false;
  const re = /(\d+(?:\\.\d+)?)\s*(days?|d|hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s)\\b/g;
  let match;
  while ((match = re.exec(s))) {
    found = true;
    const unit = match[2];
    const factor = /^d/.test(unit) ? 86400000 : /^(h|hr)/.test(unit) ? 3600000 : /^(m|min)/.test(unit) ? 60000 : 1000;
    total += Number(match[1]) * factor;
  }
  return found && total > 0 ? total : null;
}
function normalizeBanResult(number, payload) {
  const statusRaw = banPick(payload, ['status','ban_status','state','result']);
  const status = String(statusRaw ?? '').toLowerCase();
  const bannedRaw = banPick(payload, ['banned','is_banned','isbanned','isBan']);
  const invalidRaw = banPick(payload, ['invalid','is_invalid','invalid_number']);
  const permanentRaw = banPick(payload, ['permanent','is_permanent','permanently_banned']);
  const temporaryRaw = banPick(payload, ['temporary','is_temporary','temp']);
  const typeRaw = banPick(payload, ['ban_type','duration_type','ban_kind']);
  const expiryRaw = banPick(payload, ['expires_at','expiry','expiration','unban_at','unban_time','ban_until','banned_until','ends_at','ban_end','ban_expires_at','expires']);
  const remainingRaw = banPick(payload, ['remaining_seconds','remaining','time_left','ban_remaining']);
  const invalid = banBool(invalidRaw) === true || /invalid|not[\s_-]?valid|malformed/.test(status);
  const statusSaysClean = /not[\s_-]?banned|unbanned|clean|active|no[\s_-]?ban|safe/.test(status);
  const statusSaysBanned = /banned|blocked|restricted|suspended/.test(status) && !statusSaysClean;
  const bannedFlag = banBool(bannedRaw);
  const banned = invalid ? false : bannedFlag !== null ? bannedFlag : statusSaysBanned ? true : statusSaysClean ? false : null;

  const expiryMs = banDateMs(expiryRaw);
  const remainingMs = banRemainingMs(remainingRaw);
  const typeText = String(typeRaw ?? '').toLowerCase();
  const saysPermanent = banBool(permanentRaw) === true || /permanent|forever|lifetime|indefinite/.test(typeText) || /permanent|forever|lifetime|indefinite/.test(status);
  const saysTemporary = banBool(temporaryRaw) === true || /temporary|timed|soft/.test(typeText) || /temporary|timed|soft/.test(status);
  let kind = null;
  if (banned === true) {
    const hasFutureExpiry = expiryMs !== null && expiryMs > Date.now();
    const hasPositiveRemaining = remainingMs !== null && remainingMs > 0;
    if (saysPermanent && !saysTemporary && !hasFutureExpiry && !hasPositiveRemaining) kind = 'PERMANENT';
    else if (saysTemporary && !saysPermanent) kind = 'TEMPORARY';
    else if ((hasFutureExpiry || hasPositiveRemaining) && !saysPermanent) kind = 'TEMPORARY';
  }
  const conflicting = saysPermanent && (saysTemporary || (expiryMs !== null && expiryMs > Date.now()) || (remainingMs !== null && remainingMs > 0));
  if (conflicting) kind = null;

  const violation = banPick(payload, ['violation','violation_type','violation_name','policy_violation']);
  const reason = banPick(payload, ['violation_reason','ban_reason','reason','message','detail','description']);
  const category = banPick(payload, ['violation_category','category','ban_category']);
  const bannedAt = banPick(payload, ['ban_time','banned_at','ban_date','banned_on','ban_timestamp']);
  const review = banPick(payload, ['review_status','appeal_status','review','under_review','in_review','review_requested']);
  const timeLeftMs = kind === 'TEMPORARY'
    ? (expiryMs !== null ? expiryMs - Date.now() : remainingMs)
    : null;
  const timeLeft = timeLeftMs === null ? null : timeLeftMs <= 0 ? 'Expired' : (() => {
    const mins = Math.floor(timeLeftMs / 60000);
    const days = Math.floor(mins / 1440), hours = Math.floor((mins % 1440) / 60), rest = mins % 60;
    return [days ? days + 'd' : '', hours ? hours + 'h' : '', rest + 'm'].filter(Boolean).join(' ');
  })();

  return {
    number, invalid, banned, known: banned !== null,
    verdict: invalid ? 'INVALID' : banned === true ? 'DEFEATED' : banned === false ? 'SPARED' : 'UNKNOWN',
    kind: kind || 'UNCONFIRMED',
    banTypeSource: kind ? (saysPermanent || saysTemporary ? 'API classification' : 'Expiry/remaining time') : 'Insufficient or conflicting API evidence',
    violation: violation === undefined ? null : String(violation).replace(/<[^>]*>/g, '').slice(0, 120),
    reason: reason === undefined ? null : String(reason).replace(/<[^>]*>/g, '').slice(0, 180),
    category: category === undefined ? null : String(category).slice(0, 80),
    bannedAt: banFormatDate(bannedAt),
    expiresAt: kind === 'TEMPORARY' ? (banFormatDate(expiryRaw) || null) : null,
    timeLeft,
    review: review === undefined ? null : (typeof review === 'boolean' ? review : String(review).slice(0, 80)),
    checkedAt: new Date().toISOString()
  };
}

app.post('/api/ban-check', async (req, res) => {
  const now = Date.now();
  const ip = String(req.ip || req.socket?.remoteAddress || 'unknown');
  const recent = (banCheckAttempts.get(ip) || []).filter(t => now - t < 60_000);
  if (recent.length >= 8) return res.status(429).json({ error: 'Too many checks. Please wait a minute and try again.' });
  recent.push(now); banCheckAttempts.set(ip, recent);

  const number = String(req.body?.number || '').replace(/\D/g, '');
  if (!/^\d{8,15}$/.test(number)) return res.status(400).json({ error: 'Enter a valid phone number with country code (8–15 digits).' });
  if (!BARON_API_KEY) return res.status(503).json({ error: 'Ban Checker API is not configured. Add BARON_API_KEY in the Render environment.' });

  try {
    const headers = {
      accept: 'application/json',
      'content-type': 'application/json',
      authorization: 'Bearer ' + BARON_API_KEY,
      'x-api-key': BARON_API_KEY
    };
    const attempts = [
      { method: 'POST', body: { number: '+' + number } },
      { method: 'POST', body: { number } },
      { method: 'GET', url: BARON_API_URL + (BARON_API_URL.includes('?') ? '&' : '?') + 'number=' + encodeURIComponent('+' + number) }
    ];
    let response = null, data = null, lastStatus = 0;
    for (const attempt of attempts) {
      const url = attempt.url || BARON_API_URL;
      const upstream = await fetch(url, {
        method: attempt.method, headers,
        body: attempt.body ? JSON.stringify(attempt.body) : undefined,
        signal: AbortSignal.timeout(20000)
      });
      lastStatus = upstream.status;
      const raw = await upstream.text();
      try { data = JSON.parse(raw); } catch { data = null; }
      if (upstream.ok && data && typeof data === 'object') { response = upstream; break; }
      if (upstream.status === 401 || upstream.status === 403) {
        return res.status(502).json({ error: 'Baron rejected the API key. Check BARON_API_KEY in Render.' });
      }
      if (upstream.status === 429) return res.status(503).json({ error: 'The Ban Checker API rate limit has been reached. Try again shortly.' });
      if (![404,405,400,415,422].includes(upstream.status)) break;
    }
    if (!response || !data) {
      console.error('[ban-check] Baron API request failed with HTTP', lastStatus);
      return res.status(502).json({ error: lastStatus === 404 ? 'Ban Checker endpoint not found. Check BARON_API_URL in Render.' : 'The Ban Checker API did not return a valid result.' });
    }
    const result = normalizeBanResult(number, data);
    if (!result.known && !result.invalid) {
      return res.status(502).json({ error: 'The API response did not contain a recognizable ban status. Check the configured Baron endpoint and response format.' });
    }
    return res.json({ ok: true, result });
  } catch (error) {
    console.error('[ban-check] Request failed:', String(error?.message || error).slice(0, 180));
    return res.status(502).json({ error: 'Could not reach the Ban Checker API. Try again shortly.' });
  }
});

app.get('/api/config', (_req, res) => res.json({ telegramBot: TELEGRAM_BOT_USERNAME, devHandle: DEV_TELEGRAM_USERNAME }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`✅ Web pair server listening on ${PORT}`));
