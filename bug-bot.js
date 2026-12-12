'use strict';
// CEASER Bug Bot — safe, website-controlled WhatsApp functions only.
// Supported website actions: blank, crash, invis, delay, groupjid, findgid, banGC.

const fs = require('fs');
const path = require('path');
try { require('dotenv').config({ path: path.join(__dirname, '.env') }); } catch (_) {}
const pino = require('pino');
const baileys = require('ceaser-baileys');

const makeWASocket = typeof baileys.default === 'function' ? baileys.default
  : typeof baileys.makeWASocket === 'function' ? baileys.makeWASocket : baileys;
const {
  useMultiFileAuthState, DisconnectReason, makeCacheableSignalKeyStore, Browsers,
  fetchLatestBaileysVersion, fetchLatestWaWebVersion,
} = baileys;

const CONFIG = {
  SESSIONS_DIR: process.env.BUG_SESSIONS_DIR || './bug_sessions',
  CUSTOM_CODE: (process.env.BUG_PAIR_CUSTOM || 'CEASERBG').replace(/[^A-Za-z0-9]/g, '').toUpperCase().slice(0, 8),
  POLL_SECRET: process.env.BUG_POLL_SECRET,
};
fs.mkdirSync(CONFIG.SESSIONS_DIR, { recursive: true });

const activeSockets = new Map();
const linkedWaiters = new Map();
const completedJobs = new Set();
let waVersionCache = null;

function pickBrowser() {
  const B = Browsers || {};
  try { if (typeof B.ubuntu === 'function') return B.ubuntu('Chrome'); } catch (_) {}
  return ['Ubuntu', 'Chrome', '22.04.4'];
}

async function getWaVersion() {
  if (waVersionCache && Date.now() - waVersionCache.at < 30 * 60 * 1000) return waVersionCache.version;
  let version;
  if (String(process.env.WA_VERSION_MODE || '').toLowerCase() === 'live' && typeof fetchLatestWaWebVersion === 'function') {
    try { const r = await fetchLatestWaWebVersion({}); if (r?.version) version = r.version; } catch (_) {}
  }
  if (!version && typeof fetchLatestBaileysVersion === 'function') {
    try { const r = await fetchLatestBaileysVersion(); if (r?.version) version = r.version; } catch (_) {}
  }
  if (!version) version = [2, 3000, 1015901307];
  waVersionCache = { at: Date.now(), version };
  return version;
}

function getSession(sessionName) {
  if (!sessionName || typeof sessionName !== 'string' || sessionName !== path.basename(sessionName)) {
    throw new Error('A valid sessionName is required.');
  }
  const sock = activeSockets.get(sessionName);
  if (!sock || !sock.user) throw new Error(`Session is not online: ${sessionName}`);
  return sock;
}

function normalizeNumber(value) {
  const digits = String(value || '').replace(/\D/g, '');
  if (!/^\d{9,15}$/.test(digits)) throw new Error('Provide a valid WhatsApp number with country code.');
  return `${digits}@s.whatsapp.net`;
}

function normalizeGroupJid(value) {
  const jid = String(value || '').trim();
  if (!/^\d{1,30}(?:-\d{1,30})?@g\.us$/.test(jid)) throw new Error('Provide a valid group JID ending in @g.us.');
  return jid;
}

async function sendOnce(sessionName, target, text) {
  const sock = getSession(sessionName);
  // Exactly one ordinary text send per accepted website job.
  await sock.sendMessage(target, { text });
  return { sent: true, target, text, count: 1 };
}

async function fetchGroupJids(sessionName) {
  const sock = getSession(sessionName);
  if (typeof sock.groupFetchAllParticipating !== 'function') throw new Error('This Baileys build does not support groupFetchAllParticipating().');
  const groups = await sock.groupFetchAllParticipating();
  return Object.values(groups || {}).map(group => ({
    name: group.subject || '(unnamed group)',
    jid: group.id,
  })).filter(group => group.jid).sort((a, b) => a.name.localeCompare(b.name));
}

function extractInviteCode(value) {
  const raw = String(value || '').trim();
  const match = raw.match(/(?:https?:\/\/)?chat\.whatsapp\.com\/([A-Za-z0-9_-]{10,})/i);
  if (!match) throw new Error('Paste a valid WhatsApp group invite link (chat.whatsapp.com/...).');
  return match[1].replace(/[?#].*$/, '');
}

async function findGroupGid(sessionName, inviteLink) {
  const sock = getSession(sessionName);
  const directJid = String(inviteLink || '').trim();\n  if (/^[0-9]{1,30}(?:-[0-9]{1,30})?@g\\.us$/.test(directJid)) {\n    return { action: 'findgid', groupName: 'Group JID', groupJid: directJid, message: 'Group JID received.' };\n  }\n  const code = extractInviteCode(inviteLink);
  if (typeof sock.groupGetInviteInfo !== 'function') throw new Error('This Baileys build does not support groupGetInviteInfo().');
  const info = await sock.groupGetInviteInfo(code);
  if (!info || !info.id) throw new Error('WhatsApp did not return a group ID for this invite link.');
  return { action: 'findgid', groupName: info.subject || '(group name unavailable)', groupJid: info.id,
    message: `Group GID found for ${info.subject || 'the invited group'}.` };
}

async function executeAction(job) {
  const sessionName = job.sessionName || job.session || job.account;
  const action = String(job.action || job.type || '').replace(/[^a-z]/gi, '').toLowerCase();
  if (action === 'findgid' || action === 'findgroupid') {
    return await findGroupGid(sessionName, job.inviteLink || job.link || job.url);
  }
  if (action === 'groupjid' || action === 'groupjids' || action === 'groups') {
    const groups = await fetchGroupJids(sessionName);
    return { action: 'groupjid', count: groups.length, groups };
  }
  if (action === 'invis' || action === 'delay') {\n    const targetType = String(job.targetType || '').toLowerCase();\n    const platform = String(job.platform || '').trim();\n    const messageText = action;\n    if (targetType === 'group' || platform.toLowerCase() === 'group') {\n      const target = normalizeGroupJid(job.groupJid || job.jid || job.target);\n      const result = await sendOnce(sessionName, target, messageText);\n      return { action, platform: 'Group', ...result, message: `${action} command sent once to group ${target}.` };\n    }\n    const target = normalizeNumber(job.phone || job.number || job.target);\n    const result = await sendOnce(sessionName, target, messageText);\n    return { action, platform: platform || 'Phone', ...result, message: `${action} command sent once to ${target}.` };\n  }\n  if (action === 'blank') {
    const targetType = String(job.targetType || '').toLowerCase();
    const platform = String(job.platform || '').trim();
    if (targetType === 'group' || platform.toLowerCase() === 'group') {
      const target = normalizeGroupJid(job.groupJid || job.jid || job.target);
      const result = await sendOnce(sessionName, target, 'blank');
      return { action: 'blank', platform: 'Group', ...result,
        message: `Blank command sent once to group ${target}.` };
    }
    const target = normalizeNumber(job.phone || job.number || job.target);
    const result = await sendOnce(sessionName, target, 'blank');
    return { action: 'blank', platform: platform || 'Phone', ...result,
      message: `Blank command sent once to ${target}.` };
  }
  if (action === 'crash') {
    const target = normalizeNumber(job.phone || job.number || job.target);
    const result = await sendOnce(sessionName, target, 'crash');
    return { action: 'crash', ...result, message: `Crash text sent once to ${target}.` };
  }
  if (action === 'bangc' || action === 'banc' || action === 'bargc') {
    const target = normalizeGroupJid(job.groupJid || job.jid || job.target);
    const result = await sendOnce(sessionName, target, 'ban GC');
    return { action: 'banGC', ...result, message: `Ban GC text sent once to group ${target}.` };
  }
  throw new Error('Unsupported action. Use blank, crash, invis, delay, groupjid, findgid, or banGC.');
}

async function createBugSocket(sessionName) {
  const old = activeSockets.get(sessionName);
  if (old) { try { old.end(undefined); } catch (_) {} activeSockets.delete(sessionName); }
  const sessionPath = path.join(CONFIG.SESSIONS_DIR, sessionName);
  fs.mkdirSync(sessionPath, { recursive: true });
  const { state, saveCreds } = await useMultiFileAuthState(sessionPath);
  const logger = pino({ level: 'silent' });
  const version = await getWaVersion();
  const sock = makeWASocket({
    version,
    auth: { creds: state.creds, keys: makeCacheableSignalKeyStore ? makeCacheableSignalKeyStore(state.keys, logger) : state.keys },
    logger,
    printQRInTerminal: false,
    browser: pickBrowser(),
    markOnlineOnConnect: false,
    syncFullHistory: false,
    connectTimeoutMs: 60000,
    defaultQueryTimeoutMs: 60000,
    keepAliveIntervalMs: 25000,
  });
  sock.__readyPromise = new Promise(resolve => { sock.__markReady = resolve; });
  sock.ev.on('creds.update', saveCreds);
  sock.ev.on('connection.update', update => {
    const { connection, lastDisconnect, qr } = update;
    if (qr) sock.__markReady?.('qr');
    if (connection === 'open') {
      sock.__markReady?.('open');
      console.log(`[bug-bot] ${sessionName} linked`);
      const waiters = linkedWaiters.get(sessionName) || [];
      linkedWaiters.delete(sessionName);
      for (const callback of waiters) { try { callback(); } catch (_) {} }
    }
    if (connection === 'close') {
      activeSockets.delete(sessionName);
      sock.__markReady?.('closed');
      const code = lastDisconnect?.error?.output?.statusCode;
      if (code === DisconnectReason?.loggedOut) {
        fs.rmSync(sessionPath, { recursive: true, force: true });
      } else {
        const wait = code === DisconnectReason?.restartRequired ? 800 : 3000;
        setTimeout(() => createBugSocket(sessionName).catch(err => console.error('[bug-bot] reconnect:', err.message)), wait).unref?.();
      }
    }
  });
  activeSockets.set(sessionName, sock);
  return sock;
}

async function requestBugPairingCode(phoneNumber) {
  const phone = String(phoneNumber || '').replace(/\D/g, '');
  if (!/^\d{10,15}$/.test(phone)) throw new Error('Invalid phone number (country code, digits only).');
  const sessionName = `${phone}-Bug-${Date.now().toString(36)}`;
  const sock = await createBugSocket(sessionName);
  const handshake = await Promise.race([sock.__readyPromise, new Promise(resolve => setTimeout(() => resolve('timeout'), 20000))]);
  if (handshake === 'closed' || handshake === 'timeout') {
    activeSockets.delete(sessionName);
    try { sock.end(undefined); } catch (_) {}
    throw new Error(`Connection ${handshake} before pairing.`);
  }
  let lastError;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const raw = await sock.requestPairingCode(phone, CONFIG.CUSTOM_CODE);
      const code = String(raw || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();
      if (!code) throw new Error('Empty pairing code returned.');
      return { sessionName, displayCode: code.length === 8 ? `${code.slice(0, 4)}-${code.slice(4)}` : code, sock };
    } catch (error) {
      lastError = error;
      await new Promise(resolve => setTimeout(resolve, 1500 * attempt));
    }
  }
  throw lastError;
}

function onLinked(sessionName, callback) {
  const list = linkedWaiters.get(sessionName) || [];
  list.push(callback);
  linkedWaiters.set(sessionName, list);
}

function listSessions() {
  try {
    return fs.readdirSync(CONFIG.SESSIONS_DIR, { withFileTypes: true })
      .filter(entry => entry.isDirectory())
      .map(entry => ({ name: entry.name, status: activeSockets.has(entry.name) ? 'online' : 'offline' }));
  } catch (_) { return []; }
}

function deleteSession(name) {
  if (!name || name !== path.basename(name)) throw new Error('Invalid session name.');
  const sock = activeSockets.get(name);
  if (sock) { try { sock.end(undefined); } catch (_) {} activeSockets.delete(name); }
  fs.rmSync(path.join(CONFIG.SESSIONS_DIR, name), { recursive: true, force: true });
}

const BugAPI = {
  requestPairingWithCustomCode: requestBugPairingCode,
  onLinked,
  listSessions,
  deleteSession,
  sessions: () => [...activeSockets.keys()],
  executeAction,
  actions: ['blank', 'crash', 'invis', 'delay', 'groupjid', 'findgid', 'banGC'],
};

// Restore previously linked sessions.
for (const entry of fs.readdirSync(CONFIG.SESSIONS_DIR, { withFileTypes: true })) {
  if (!entry.isDirectory()) continue;
  const creds = path.join(CONFIG.SESSIONS_DIR, entry.name, 'creds.json');
  if (fs.existsSync(creds)) createBugSocket(entry.name).catch(error => console.error('[bug-bot] restore:', error.message));
}

try {
  require('./webpoller.js')(BugAPI, {
    secret: CONFIG.POLL_SECRET,
    sessionDir: CONFIG.SESSIONS_DIR,
    label: 'bug',
  });
} catch (error) {
  console.error('[bug-bot] webpoller not loaded:', error.message);
}

console.log(`[bug-bot] ready; ${BugAPI.actions.join(', ')} available to website; sessions: ${CONFIG.SESSIONS_DIR}`);
setInterval(() => {}, 60 * 60 * 1000);
module.exports = BugAPI;