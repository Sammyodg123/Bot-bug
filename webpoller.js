'use strict';
// CEASER web-pair bridge: pairing, session sync/deletion, and safe bot actions.
const fs = require('fs');
const path = require('path');
const DEFAULT_INTERVAL = 4000;

module.exports = function initWebPoller(api, opts = {}) {
  const label = opts.label || 'bot';
  const base = String(opts.url || process.env.WEBPAIR_URL || process.env.WEB_PAIR_URL || '').replace(/\/$/, '');
  const secret = String(opts.secret || process.env.WEBPAIR_SECRET || '');
  const sessionDir = path.resolve(opts.sessionDir || process.env.WEBPAIR_SESSION_DIR || './sessions');
  if (!base || !secret) {
    console.log(`[webpair:${label}] disabled: set WEBPAIR_URL and BUG_POLL_SECRET/WEBPAIR_SECRET`);
    return;
  }

  const interval = Math.max(2000, Number(process.env.WEBPAIR_POLL_MS || DEFAULT_INTERVAL));
  let busy = false;
  let stopped = false;
  const headers = { 'x-poll-secret': secret, 'content-type': 'application/json' };

  async function postResult(id, body) {
    const response = await fetch(`${base}/api/job/${encodeURIComponent(id)}/result`, {
      method: 'POST', headers, body: JSON.stringify(body), signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) throw new Error(`relay result HTTP ${response.status}`);
  }

  async function listSessions() {
    if (typeof api.listSessions === 'function') return (await api.listSessions()) || [];
    try {
      return fs.readdirSync(sessionDir, { withFileTypes: true }).filter(entry => entry.isDirectory())
        .map(entry => ({ name: entry.name, status: 'online' }));
    } catch (_) { return []; }
  }

  async function deleteSession(name) {
    if (typeof api.deleteSession === 'function') return api.deleteSession(name);
    if (!name || name !== path.basename(name)) throw new Error('Invalid session name.');
    fs.rmSync(path.join(sessionDir, name), { recursive: true, force: true });
  }

  async function syncSessions() {
    const response = await fetch(`${base}/api/host/sessions`, {
      method: 'POST', headers, body: JSON.stringify({ sessions: await listSessions() }),
      signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) throw new Error(`relay sync HTTP ${response.status}`);
  }

  async function processJob(job) {
    if (!job || !job.id) return;
    // Ignore duplicate polls in this process so one queued action is not sent twice.
    if (job.id && completed.has(job.id)) return;
    if (job.type === 'delete') {
      try {
        await deleteSession(job.sessionName);
        completed.add(job.id);
        await postResult(job.id, { success: true, deleted: job.sessionName });
      } catch (error) {
        await postResult(job.id, { error: String(error.message || error).slice(0, 200) }).catch(() => {});
      }
      return;
    }

    const action = String(job.action || job.type || '').replace(/[^a-z]/gi, '').toLowerCase();
    const actionNames = ['blank', 'crash', 'invis', 'delay', 'findgid', 'findgroupid', 'groupjid', 'groupjids', 'groups', 'bangc', 'banc', 'bargc'];
    if (actionNames.includes(action)) {
      try {
        if (typeof api.executeAction !== 'function') throw new Error('Action handler is unavailable on this host.');
        const result = await api.executeAction(job);
        completed.add(job.id);
        await postResult(job.id, { success: true, result });
      } catch (error) {
        completed.add(job.id);
        await postResult(job.id, { success: false, error: String(error.message || error).slice(0, 300) }).catch(err => {
          console.error(`[webpair:${label}] action result update failed:`, err.message);
        });
      }
      return;
    }

    // Existing website pairing jobs remain supported.
    try {
      const result = await api.requestPairingWithCustomCode(job.phone);
      completed.add(job.id);
      await postResult(job.id, { displayCode: result.displayCode, sessionName: result.sessionName });
      const notify = global.CeaserTelegram && global.CeaserTelegram.notifyWebPairing;
      if (typeof notify === 'function') await notify('code_ready', { phone: job.phone, sessionName: result.sessionName, source: 'website' }).catch(() => {});
      api.onLinked(result.sessionName, async () => {
        const linked = global.CeaserTelegram && global.CeaserTelegram.notifyWebPairing;
        if (typeof linked === 'function') await linked('linked', { phone: job.phone, sessionName: result.sessionName, source: 'website' }).catch(() => {});
        syncSessions().catch(() => {});
      });
    } catch (error) {
      completed.add(job.id);
      await postResult(job.id, { error: String(error.message || error).slice(0, 200) }).catch(err => {
        console.error(`[webpair:${label}] pairing result update failed:`, err.message);
      });
    }
  }

  const completed = new Set();
  async function poll() {
    if (stopped || busy) return;
    busy = true;
    try {
      const response = await fetch(`${base}/api/pending-jobs`, { headers, signal: AbortSignal.timeout(30000) });
      if (!response.ok) throw new Error(`relay queue HTTP ${response.status}`);
      const jobs = await response.json();
      for (const job of Array.isArray(jobs) ? jobs : []) await processJob(job);
      await syncSessions();
    } catch (error) {
      console.log(`[webpair:${label}] poll failed:`, error.message);
    } finally {
      busy = false;
      if (!stopped) setTimeout(poll, interval).unref?.();
    }
  }

  process.once('SIGINT', () => { stopped = true; });
  process.once('SIGTERM', () => { stopped = true; });
  console.log(`web pairing poller [${label}] enabled -> ${base} every ${interval}ms`);
  poll();
};