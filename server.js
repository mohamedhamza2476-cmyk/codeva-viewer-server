'use strict';
/**
 * Codeva Viewer – signaling server
 *
 * The server never sees the screen, the keyboard or the files: it only introduces two
 * devices to each other (by their 9-digit ID) and relays the small WebRTC handshake
 * messages. Passwords never reach it either – the devices authenticate each other with a
 * challenge/response, and the media itself flows peer-to-peer (or through TURN) encrypted.
 *
 * Environment variables:
 *   PORT              port to listen on (default 8080)
 *   HOST              interface to bind (default 0.0.0.0)
 *   DATA_DIR          folder where ID ownership is persisted (default ./data)
 *   STUN_URLS         comma separated STUN urls (default Google + Cloudflare)
 *   TURN_URLS         comma separated TURN urls, e.g. "turn:turn.example.com:3478,turns:turn.example.com:5349"
 *   TURN_USERNAME     static TURN username            (use either these two…)
 *   TURN_CREDENTIAL   static TURN password
 *   TURN_SECRET       coturn "static-auth-secret"     (…or this one: time-limited credentials)
 *   TURN_TTL          lifetime of time-limited credentials in seconds (default 86400)
 *   CF_TURN_KEY_ID    Cloudflare Realtime TURN key ID     (…or Cloudflare's managed TURN,
 *   CF_TURN_API_TOKEN Cloudflare TURN key API token        1,000 GB/month free)
 *   TRUST_PROXY       "1" to read the client IP from X-Forwarded-For (behind nginx / Render / Railway)
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = Number(process.env.PORT) || 8080;
const HOST = process.env.HOST || '0.0.0.0';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const VERSION = '1.0.0';

const LIMITS = {
  maxMessageBytes: 256 * 1024,          // offers with many candidates can be ~10-20 KB
  connectPerMinutePerIp: 30,
  connectPerMinutePerClient: 12,
  messagesPerSecondPerClient: 200,
  maxSessionsPerClient: 16,
  idClaimTtlMs: 1000 * 60 * 60 * 24 * 180, // an unused ID is released after 180 days
  sessionIdleMs: 1000 * 60 * 2,           // sessions that never progress are removed
};

/* ----------------------------------------------------------------------------------------
 * ID ownership – an ID is bound to the device key that first registered it, so nobody can
 * "steal" a device's ID while it is offline.
 * ------------------------------------------------------------------------------------- */
const claimsFile = path.join(DATA_DIR, 'ids.json');
let claims = {};
try {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (fs.existsSync(claimsFile)) claims = JSON.parse(fs.readFileSync(claimsFile, 'utf8')) || {};
} catch (e) {
  console.warn('[codeva] could not read ID claims:', e.message);
  claims = {};
}
let claimsDirty = false;
function saveClaimsSoon() {
  if (claimsDirty) return;
  claimsDirty = true;
  setTimeout(() => {
    claimsDirty = false;
    const now = Date.now();
    for (const [id, c] of Object.entries(claims)) {
      if (now - (c.seen || 0) > LIMITS.idClaimTtlMs) delete claims[id];
    }
    const tmp = claimsFile + '.tmp';
    fs.promises
      .writeFile(tmp, JSON.stringify(claims))
      .then(() => fs.promises.rename(tmp, claimsFile))
      .catch((e) => console.warn('[codeva] could not save ID claims:', e.message));
  }, 2000).unref();
}
const hashKey = (key) => crypto.createHash('sha256').update(String(key)).digest('hex');

/* ----------------------------------------------------------------------------------------
 * Cloudflare managed TURN: the key stays here; we mint short-lived credentials from it and
 * hand those to the apps. Refreshed in the background so a handed-out credential always has
 * at least a day left.
 * ------------------------------------------------------------------------------------- */
const CF = {
  keyId: process.env.CF_TURN_KEY_ID || '',
  token: process.env.CF_TURN_API_TOKEN || '',
  api: process.env.CF_TURN_API_BASE || 'https://rtc.live.cloudflare.com/v1/turn/keys',
  ttl: 48 * 3600,
  servers: null, // TURN entries (with username/credential)
  expires: 0,
  lastError: '',
  busy: null,
};

function refreshCloudflareTurn(force) {
  if (!CF.keyId || !CF.token) return Promise.resolve();
  const fresh = CF.servers && CF.expires - Date.now() > 24 * 3600 * 1000;
  if (fresh && !force) return Promise.resolve();
  if (CF.busy) return CF.busy;
  CF.busy = (async () => {
    try {
      const res = await fetch(`${CF.api}/${encodeURIComponent(CF.keyId)}/credentials/generate-ice-servers`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${CF.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ttl: CF.ttl }),
        signal: AbortSignal.timeout(10000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await res.json();
      const list = Array.isArray(body.iceServers) ? body.iceServers : body.iceServers ? [body.iceServers] : [];
      const turn = list
        .filter((s) => s && s.username && s.credential)
        .map((s) => ({
          // port 53 is blocked by browsers and would only cause a timeout
          urls: (Array.isArray(s.urls) ? s.urls : [s.urls]).filter((u) => typeof u === 'string' && !/:53(\?|$)/.test(u)),
          username: s.username,
          credential: s.credential,
        }))
        .filter((s) => s.urls.length);
      if (!turn.length) throw new Error('no TURN servers in response');
      CF.servers = turn;
      CF.expires = Date.now() + CF.ttl * 1000;
      CF.lastError = '';
      console.log(`[codeva] Cloudflare TURN credentials refreshed (${turn[0].urls.length} urls)`);
    } catch (e) {
      CF.lastError = e.message;
      console.warn('[codeva] Cloudflare TURN refresh failed:', e.message);
    } finally {
      CF.busy = null;
    }
  })();
  return CF.busy;
}
if (CF.keyId && CF.token) {
  refreshCloudflareTurn(true);
  setInterval(() => refreshCloudflareTurn(false), 30 * 60 * 1000).unref();
}

/* ----------------------------------------------------------------------------------------
 * ICE servers handed to every client on login and with every new session
 * ------------------------------------------------------------------------------------- */
function csv(v) {
  return String(v || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}
function iceServersFor(clientId) {
  const list = [];
  const stun = csv(process.env.STUN_URLS);
  list.push({
    urls: stun.length
      ? stun
      : ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302', 'stun:stun.cloudflare.com:3478'],
  });
  if (CF.servers && CF.expires > Date.now()) list.push(...CF.servers);
  const turn = csv(process.env.TURN_URLS);
  if (turn.length) {
    if (process.env.TURN_SECRET) {
      const ttl = Number(process.env.TURN_TTL) || 86400;
      const username = `${Math.floor(Date.now() / 1000) + ttl}:${clientId}`;
      const credential = crypto.createHmac('sha1', process.env.TURN_SECRET).update(username).digest('base64');
      list.push({ urls: turn, username, credential });
    } else if (process.env.TURN_USERNAME) {
      list.push({ urls: turn, username: process.env.TURN_USERNAME, credential: process.env.TURN_CREDENTIAL || '' });
    } else {
      list.push({ urls: turn });
    }
  }
  return list;
}

/* ----------------------------------------------------------------------------------------
 * State
 * ------------------------------------------------------------------------------------- */
/** id -> client */
const clients = new Map();
/** sid -> { sid, viewer, host, created, lastActivity, established } */
const sessions = new Map();
/** ip -> number[] (timestamps of recent connect requests) */
const ipConnects = new Map();

const stats = { started: Date.now(), totalSessions: 0, totalLogins: 0 };

function now() {
  return Date.now();
}
function isId(v) {
  return typeof v === 'string' && /^[0-9]{9}$/.test(v);
}
function isSid(v) {
  return typeof v === 'string' && /^[a-f0-9]{16,64}$/.test(v);
}
function cleanText(v, max) {
  if (typeof v !== 'string') return '';
  // eslint-disable-next-line no-control-regex
  return v.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, max);
}
function send(ws, obj) {
  if (ws && ws.readyState === 1) {
    try {
      ws.send(JSON.stringify(obj));
    } catch {
      /* socket closing */
    }
  }
}
function rateOk(bucket, limit, windowMs) {
  const t = now();
  while (bucket.length && t - bucket[0] > windowMs) bucket.shift();
  if (bucket.length >= limit) return false;
  bucket.push(t);
  return true;
}

function endSession(sid, reason, initiator) {
  const s = sessions.get(sid);
  if (!s) return;
  sessions.delete(sid);
  for (const id of [s.viewer, s.host]) {
    if (id === initiator) continue;
    const c = clients.get(id);
    if (c) {
      c.sessions.delete(sid);
      send(c.ws, { t: 'ended', sid, reason });
    }
  }
  const ini = clients.get(initiator);
  if (ini) ini.sessions.delete(sid);
}

/* ----------------------------------------------------------------------------------------
 * HTTP – health check + a tiny status page
 * ------------------------------------------------------------------------------------- */
const server = http.createServer((req, res) => {
  if (req.url === '/health' || req.url === '/healthz') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        ok: true,
        version: VERSION,
        online: clients.size,
        sessions: sessions.size,
        uptimeSec: Math.round((now() - stats.started) / 1000),
        turn: !!((CF.servers && CF.expires > now()) || process.env.TURN_URLS),
      })
    );
    return;
  }
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
  res.end(`<!doctype html><meta charset="utf-8"><title>Codeva Viewer Server</title>
<style>body{font:16px system-ui;background:#0d1020;color:#e8eaf6;display:grid;place-items:center;height:100vh;margin:0}
.c{padding:32px 40px;border-radius:16px;background:#161a33;box-shadow:0 10px 40px #0006;text-align:center}
b{color:#7ef0e0}</style><div class="c"><h2>Codeva Viewer – Signaling Server</h2>
<p>Status: <b>running</b> · v${VERSION}</p><p>Devices online: <b>${clients.size}</b> · Active sessions: <b>${sessions.size}</b></p>
<p style="opacity:.6">Point the app's <i>Settings → Server</i> to <code>ws(s)://this-host</code></p></div>`);
});

const wss = new WebSocketServer({ server, maxPayload: LIMITS.maxMessageBytes, perMessageDeflate: false });

wss.on('connection', (ws, req) => {
  const ip =
    (TRUST_PROXY && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) ||
    req.socket.remoteAddress ||
    'unknown';
  ws.isAlive = true;
  ws.on('pong', () => {
    ws.isAlive = true;
  });

  /** @type {null | {id:string, ws:any, name:string, platform:string, version:string, ip:string, sessions:Set<string>, connects:number[], msgs:number[]}} */
  let me = null;

  ws.on('message', (raw, isBinary) => {
    if (isBinary) return;
    let m;
    try {
      m = JSON.parse(raw.toString('utf8'));
    } catch {
      return;
    }
    if (!m || typeof m.t !== 'string') return;

    if (me && !rateOk(me.msgs, LIMITS.messagesPerSecondPerClient, 1000)) {
      send(ws, { t: 'error', code: 'rate-limited' });
      return;
    }

    switch (m.t) {
      case 'hello': {
        if (me) return; // already registered on this socket
        const id = m.id;
        const key = typeof m.key === 'string' ? m.key : '';
        if (!isId(id) || key.length < 16 || key.length > 256) {
          send(ws, { t: 'error', code: 'bad-hello' });
          return;
        }
        const kh = hashKey(key);
        const claim = claims[id];
        if (claim && claim.kh !== kh && now() - (claim.seen || 0) < LIMITS.idClaimTtlMs) {
          send(ws, { t: 'id-taken' });
          return;
        }
        const existing = clients.get(id);
        if (existing && existing.ws !== ws) {
          // Same device reconnecting (e.g. network change) – drop the stale socket.
          send(existing.ws, { t: 'error', code: 'replaced' });
          existing.replaced = true;
          try {
            existing.ws.close(4000, 'replaced');
          } catch {
            /* ignore */
          }
        }
        claims[id] = { kh, seen: now() };
        saveClaimsSoon();
        // Re-attach sessions that survived a signaling reconnect.
        const mine = new Set();
        for (const s of sessions.values()) if (s.viewer === id || s.host === id) mine.add(s.sid);
        me = {
          id,
          ws,
          ip,
          name: cleanText(m.name, 64) || 'Device',
          platform: cleanText(m.platform, 16),
          version: cleanText(m.version, 16),
          sessions: mine,
          connects: [],
          msgs: [],
        };
        clients.set(id, me);
        stats.totalLogins++;
        send(ws, { t: 'welcome', id, iceServers: iceServersFor(id), serverTime: now(), serverVersion: VERSION });
        return;
      }

      case 'ping':
        send(ws, { t: 'pong', ts: m.ts });
        return;
    }

    if (!me) {
      send(ws, { t: 'error', code: 'not-registered' });
      return;
    }

    switch (m.t) {
      case 'connect': {
        const { to, sid } = m;
        if (!isId(to) || !isSid(sid)) {
          send(ws, { t: 'connect-error', sid, reason: 'bad-request' });
          return;
        }
        if (!rateOk(me.connects, LIMITS.connectPerMinutePerClient, 60000)) {
          send(ws, { t: 'connect-error', sid, reason: 'rate-limited' });
          return;
        }
        let bucket = ipConnects.get(ip);
        if (!bucket) ipConnects.set(ip, (bucket = []));
        if (!rateOk(bucket, LIMITS.connectPerMinutePerIp, 60000)) {
          send(ws, { t: 'connect-error', sid, reason: 'rate-limited' });
          return;
        }
        if (to === me.id) {
          send(ws, { t: 'connect-error', sid, reason: 'self' });
          return;
        }
        if (sessions.has(sid)) {
          send(ws, { t: 'connect-error', sid, reason: 'bad-request' });
          return;
        }
        const host = clients.get(to);
        if (!host) {
          send(ws, { t: 'connect-error', sid, reason: 'offline' });
          return;
        }
        if (me.sessions.size >= LIMITS.maxSessionsPerClient || host.sessions.size >= LIMITS.maxSessionsPerClient) {
          send(ws, { t: 'connect-error', sid, reason: 'busy' });
          return;
        }
        sessions.set(sid, { sid, viewer: me.id, host: to, created: now(), lastActivity: now(), established: false });
        me.sessions.add(sid);
        host.sessions.add(sid);
        stats.totalSessions++;
        // fresh ICE servers with every session, so long-running apps never hold expired TURN credentials
        send(host.ws, {
          t: 'incoming',
          sid,
          from: me.id,
          name: cleanText(m.name, 64) || me.name,
          platform: me.platform,
          iceServers: iceServersFor(host.id),
        });
        send(ws, { t: 'connect-ok', sid, hostName: host.name, hostPlatform: host.platform, iceServers: iceServersFor(me.id) });
        return;
      }

      case 'relay': {
        const s = sessions.get(m.sid);
        if (!s || (s.viewer !== me.id && s.host !== me.id)) {
          send(ws, { t: 'ended', sid: m.sid, reason: 'unknown-session' });
          return;
        }
        if (m.data === null || typeof m.data !== 'object') return;
        s.lastActivity = now();
        if (m.data.type === 'auth-ok') s.established = true;
        const other = clients.get(s.viewer === me.id ? s.host : s.viewer);
        if (!other) {
          // Peer's signaling dropped; the P2P link may still be alive, so only tell the sender.
          send(ws, { t: 'peer-offline', sid: m.sid });
          return;
        }
        send(other.ws, { t: 'relay', sid: m.sid, from: me.id, data: m.data });
        return;
      }

      case 'end': {
        const s = sessions.get(m.sid);
        if (!s || (s.viewer !== me.id && s.host !== me.id)) return;
        endSession(m.sid, cleanText(m.reason, 32) || 'closed', me.id);
        return;
      }

      default:
        send(ws, { t: 'error', code: 'unknown-type' });
    }
  });

  ws.on('close', () => {
    if (!me) return;
    if (clients.get(me.id) === me && !me.replaced) {
      clients.delete(me.id);
      // Tell partners the signaling path is gone. Sessions whose P2P link is already
      // established keep working; the apps decide what to do.
      for (const sid of me.sessions) {
        const s = sessions.get(sid);
        if (!s) continue;
        if (!s.established) {
          endSession(sid, 'peer-offline', me.id);
        } else {
          const other = clients.get(s.viewer === me.id ? s.host : s.viewer);
          if (other) send(other.ws, { t: 'peer-offline', sid });
        }
      }
    }
  });
  ws.on('error', () => {});
});

/* Heartbeats + housekeeping */
const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    try {
      ws.ping();
    } catch {
      /* ignore */
    }
  }
  const t = now();
  for (const [sid, s] of sessions) {
    const bothGone = !clients.has(s.viewer) && !clients.has(s.host);
    const stale = !s.established && t - s.lastActivity > LIMITS.sessionIdleMs;
    if (bothGone || stale) endSession(sid, stale ? 'timeout' : 'peer-offline');
  }
  for (const [ip, b] of ipConnects) {
    while (b.length && t - b[0] > 60000) b.shift();
    if (!b.length) ipConnects.delete(ip);
  }
}, 25000);
heartbeat.unref();

server.listen(PORT, HOST, () => {
  console.log(`[codeva] signaling server v${VERSION} listening on ${HOST}:${PORT}`);
});

function shutdown() {
  console.log('[codeva] shutting down');
  for (const ws of wss.clients) {
    try {
      ws.close(1001, 'server-restart');
    } catch {
      /* ignore */
    }
  }
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1500).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

module.exports = { server, wss };
