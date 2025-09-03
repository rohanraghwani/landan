// server.js
require('dotenv').config();
const fs = require('fs');
const path = require('path');
const express = require('express');
const bodyParser = require('body-parser');
const WebSocket = require('ws');
const admin = require('firebase-admin');

// ----------------- CONFIG from env -----------------
const PORT = parseInt(process.env.PORT || '8080', 10);
const HTTP_PORT = parseInt(process.env.HTTP_PORT || String(PORT + 1), 10);
const DATABASE_URL = process.env.DATABASE_URL || process.env.FIREBASE_DATABASE_URL || '';
const SERVICE_ACCOUNT_PATH = process.env.SERVICE_ACCOUNT_PATH || '';
let FIREBASE_CONFIG_ENV = process.env.FIREBASE_CONFIG || '';
const FIREBASE_CONFIG_BASE64 = process.env.FIREBASE_CONFIG_BASE64 || '';

// timings / behaviour
const PING_INTERVAL_MS = parseInt(process.env.PING_INTERVAL_MS || '3000', 10);
const ACTIVE_WINDOW_MS = parseInt(process.env.ACTIVE_WINDOW_MS || String(30 * 1000), 10);
const PAUSE_MS = parseInt(process.env.PAUSE_MS || String(3 * 60 * 1000), 10);
const OFFLINE_AGG_MS = parseInt(process.env.OFFLINE_AGG_MS || '2000', 10);
const ANDROID_TTL_MS = parseInt(process.env.ANDROID_TTL_MS || String(60 * 60 * 1000), 10);
const MAX_CYCLES = parseInt(process.env.MAX_CYCLES || '0', 10); // 0 = infinite

// ----------------- logging helpers -----------------
function log(...a) { console.log(new Date().toISOString(), ...a); }
function warn(...a) { console.warn(new Date().toISOString(), ...a); }
function errlog(...a) { console.error(new Date().toISOString(), ...a); }

function maskToken(t) {
  if (!t || typeof t !== 'string') return '<null>';
  if (t.length <= 12) return t;
  return `${t.slice(0,4)}...${t.slice(-6)}`;
}

// safe JSON parse
function tryParseJson(str) {
  if (!str || typeof str !== 'string') return null;
  try { return JSON.parse(str); } catch (e) { return null; }
}

// Attempt to extract multiline FIREBASE_CONFIG block from raw .env if necessary
function extractFirebaseConfigFromDotEnv() {
  try {
    const envPath = path.join(process.cwd(), '.env');
    if (!fs.existsSync(envPath)) return null;
    const raw = fs.readFileSync(envPath, 'utf8');
    const key = 'FIREBASE_CONFIG';
    const idx = raw.indexOf(key + '=');
    if (idx === -1) return null;

    let i = idx + (key + '=').length;
    while (i < raw.length && (raw[i] === ' ' || raw[i] === '\t')) i++;

    const firstBrace = raw.indexOf('{', i);
    if (firstBrace === -1) return null;

    // find matching brace
    let depth = 0;
    let j = firstBrace;
    let found = -1;
    for (; j < raw.length; j++) {
      const ch = raw[j];
      if (ch === '{') depth++;
      else if (ch === '}') {
        depth--;
        if (depth === 0) { found = j; break; }
      }
    }
    if (found === -1) return null;

    const jsonText = raw.slice(firstBrace, found + 1);

    // try direct parse
    let parsed = tryParseJson(jsonText);
    if (parsed) return parsed;

    // try fixing private_key newlines -> replace actual newlines with \n for JSON
    const begin = '-----BEGIN PRIVATE KEY-----';
    const end = '-----END PRIVATE KEY-----';
    let fixed = jsonText;
    const beginIdx = fixed.indexOf(begin);
    const endIdx = fixed.indexOf(end, beginIdx + begin.length);
    if (beginIdx !== -1 && endIdx !== -1) {
      const pkStart = beginIdx;
      const pkEnd = endIdx + end.length;
      const pkSegment = fixed.slice(pkStart, pkEnd);
      const pkFixed = pkSegment.replace(/\r?\n/g, '\\n');
      fixed = fixed.slice(0, pkStart) + pkFixed + fixed.slice(pkEnd);
      parsed = tryParseJson(fixed);
      if (parsed) return parsed;
    }

    // fallback: collapse newlines
    const collapsed = jsonText.replace(/\r?\n/g, '\\n');
    parsed = tryParseJson(collapsed);
    if (parsed) return parsed;

    return null;
  } catch (e) {
    log('[env-extract] error', e && e.message);
    return null;
  }
}

// ----------------- load service account from various envs -----------------
let SERVICE_ACCOUNT = null;

// 1) direct FIREBASE_CONFIG JSON in env
if (FIREBASE_CONFIG_ENV) {
  SERVICE_ACCOUNT = tryParseJson(FIREBASE_CONFIG_ENV);
  if (SERVICE_ACCOUNT) log('[init] Loaded service account from FIREBASE_CONFIG env (direct)');
}

// 2) Try replacing real newlines with escaped \n and parse
if (!SERVICE_ACCOUNT && FIREBASE_CONFIG_ENV) {
  try {
    const replaced = FIREBASE_CONFIG_ENV.replace(/\r?\n/g, '\\n');
    SERVICE_ACCOUNT = tryParseJson(replaced);
    if (SERVICE_ACCOUNT) log('[init] Loaded service account from FIREBASE_CONFIG env (after newline escape)');
  } catch (e) { /* ignore */ }
}

// 3) Try base64 env
if (!SERVICE_ACCOUNT && FIREBASE_CONFIG_BASE64) {
  try {
    const raw = Buffer.from(FIREBASE_CONFIG_BASE64, 'base64').toString('utf8');
    SERVICE_ACCOUNT = tryParseJson(raw) || tryParseJson(raw.replace(/\r?\n/g, '\\n'));
    if (SERVICE_ACCOUNT) log('[init] Loaded service account from FIREBASE_CONFIG_BASE64 env');
  } catch (e) { /* ignore */ }
}

// 4) scan raw .env for multiline block
if (!SERVICE_ACCOUNT) {
  const parsed = extractFirebaseConfigFromDotEnv();
  if (parsed) {
    SERVICE_ACCOUNT = parsed;
    log('[init] Loaded service account by scanning raw .env (multiline support)');
  } else {
    log('[init] No FIREBASE_CONFIG parsed from .env scan');
  }
}

// 5) fallback: service account file path
if (!SERVICE_ACCOUNT && SERVICE_ACCOUNT_PATH) {
  try {
    const saPath = path.isAbsolute(SERVICE_ACCOUNT_PATH) ? SERVICE_ACCOUNT_PATH : path.join(process.cwd(), SERVICE_ACCOUNT_PATH);
    if (fs.existsSync(saPath)) {
      SERVICE_ACCOUNT = require(saPath);
      log('[init] Loaded service account from SERVICE_ACCOUNT_PATH file:', saPath);
    } else {
      log('[init] SERVICE_ACCOUNT_PATH set but file missing at', saPath);
    }
  } catch (e) {
    log('[init] require SERVICE_ACCOUNT_PATH failed:', e && e.message);
  }
}

if (!SERVICE_ACCOUNT) {
  errlog('[init] Could not load Firebase service account. Please set FIREBASE_CONFIG (JSON) or FIREBASE_CONFIG_BASE64 or SERVICE_ACCOUNT_PATH in .env');
  process.exit(1);
}

if (!DATABASE_URL) {
  errlog('[init] DATABASE_URL is required in .env (your RTDB URL).');
  process.exit(1);
}

// ensure private_key has proper newline sequences if stored escaped
if (SERVICE_ACCOUNT && SERVICE_ACCOUNT.private_key && SERVICE_ACCOUNT.private_key.indexOf('\\n') !== -1) {
  SERVICE_ACCOUNT.private_key = SERVICE_ACCOUNT.private_key.replace(/\\n/g, '\n');
  log('[init] Fixed escaped newlines in private_key');
}

// ----------------- initialize firebase-admin -----------------
try {
  admin.initializeApp({
    credential: admin.credential.cert(SERVICE_ACCOUNT),
    databaseURL: DATABASE_URL
  });
  log('[init] firebase-admin initialized for project:', SERVICE_ACCOUNT.project_id || '(unknown)');
} catch (e) {
  errlog('[init] firebase-admin initialization failed:', e && e.message);
  process.exit(1);
}

// ----------------- DB refs and in-memory maps -----------------
const db = admin.database();
const statusRef = db.ref('status');
const tokensRef = db.ref('fcmTokens');

const clients = new Map(); // deviceId -> ws
const wsBySocket = new Map(); // ws -> deviceId
const jobs = new Map(); // deviceId -> job

// ----------------- helper to read fcm token from DB (with logs) -----------------
async function getFcmTokenForDevice(deviceId) {
  try {
    const snap = await tokensRef.child(deviceId).once('value');
    if (!snap.exists()) {
      log('[token-read]', deviceId, '=> no token found in DB');
      return null;
    }
    const val = snap.val();
    let token = null;
    if (typeof val === 'string') token = val;
    else if (val && val.token) token = val.token;
    // Support case where object may include token + metadata or plain mapping
    else if (val && typeof val === 'object') {
      // try to find first string property that looks like a token
      for (const k of Object.keys(val)) {
        if (typeof val[k] === 'string' && val[k].length > 50) { token = val[k]; break; }
      }
    }

    if (token) log('[token-read]', deviceId, '=> token found', maskToken(token));
    else log('[token-read]', deviceId, '=> token node exists but no token field (raw=', JSON.stringify(val).slice(0,200), ')');
    return token;
  } catch (err) {
    errlog('[fcm] token read error', deviceId, err && err.message);
    return null;
  }
}

// ----------------- build + send FCM (with logging of token targeted) -----------------
function buildFcmMessage(token, deviceId, attempt) {
  return {
    token,
    android: { priority: 'high', collapseKey: `server_offline_ping_${deviceId}`, ttl: ANDROID_TTL_MS },
    data: { type: 'server_offline_ping', deviceId: String(deviceId), attempt: String(attempt), ts: String(Date.now()) }
  };
}

async function sendFcm(token, deviceId, attempt) {
  const msg = buildFcmMessage(token, deviceId, attempt);
  log('[fcm-send] attempting -> device=', deviceId, 'token=', maskToken(token), 'attempt=', attempt);
  try {
    const res = await admin.messaging().send(msg);
    log('[fcm-send] SUCCESS -> device=', deviceId, 'token=', maskToken(token), 'attempt=', attempt, 'messageId=', res);
    return { ok: true, res };
  } catch (err) {
    const code = (err && (err.code || (err.errorInfo && err.errorInfo.code))) || (err && err.message) || 'unknown';
    errlog('[fcm-send] ERROR -> device=', deviceId, 'token=', maskToken(token), 'attempt=', attempt, 'code=', code);
    return { ok: false, err, code };
  }
}

// ----------------- revive job control (with extra logs) -----------------
function stopJobFor(deviceId) {
  const j = jobs.get(deviceId);
  if (!j) {
    log('[job-stop] no job for', deviceId);
    return;
  }
  j.stopped = true;
  if (j.activeInterval) clearInterval(j.activeInterval);
  if (j.pauseTimeout) clearTimeout(j.pauseTimeout);
  jobs.delete(deviceId);
  log('[job] stopped', deviceId);
}

async function startJobFor(deviceId, statusVal = {}) {
  log('[job] startJobFor called for', deviceId, 'statusVal=', JSON.stringify(statusVal).slice(0,200));
  if (jobs.has(deviceId)) { log('[job] already running for', deviceId); return; }

  let token = statusVal.fcmToken || null;
  if (!token) {
    token = await getFcmTokenForDevice(deviceId);
  } else {
    log('[job] token provided from statusVal for', deviceId, maskToken(token));
  }

  if (!token) {
    log('[job] NO TOKEN -> skipping revive job for', deviceId);
    return;
  }

  log('[job] starting revive job for', deviceId, 'using token', maskToken(token));

  let cycleCount = 0;
  const job = { deviceId, token, activeInterval: null, pauseTimeout: null, stopped: false };
  jobs.set(deviceId, job);

  const runActiveWindow = async () => {
    if (job.stopped) return;
    cycleCount += 1;
    let attempts = 0;
    const myCycle = cycleCount;
    log('[job] active window start', deviceId, 'cycle', myCycle);

    // immediate send
    attempts += 1;
    const s0 = await sendFcm(job.token, deviceId, `${myCycle}-${attempts}`);
    if (!s0.ok) {
      const c0 = s0.code || (s0.err && s0.err.code);
      if (c0 === 'messaging/registration-token-not-registered' || c0 === 'messaging/invalid-registration-token') {
        warn('[job] initial send token invalid -> stopping job and removing token from DB for', deviceId);
        try {
          await tokensRef.child(deviceId).remove();
          log('[db] removed invalid token for', deviceId);
        } catch (e) { warn('[db] failed to remove token for', deviceId, e && e.message); }
        stopJobFor(deviceId);
        return;
      } else {
        warn('[job] initial send non-fatal error', deviceId, c0);
      }
    }

    const start = Date.now();
    job.activeInterval = setInterval(async () => {
      if (job.stopped) { clearInterval(job.activeInterval); job.activeInterval = null; return; }
      try {
        const snap = await statusRef.child(deviceId).once('value');
        const val = snap.val() || {};
        if (val.online) {
          log('[job] device came online during active window -> stopping job for', deviceId, 'uniqueid=', val.uniqueid || '(none)');
          stopJobFor(deviceId);
          return;
        }
      } catch (e) { errlog('[job] status read err', deviceId, e && e.message); }

      if (Date.now() - start >= ACTIVE_WINDOW_MS) {
        clearInterval(job.activeInterval); job.activeInterval = null;
        log('[job] active window ended for', deviceId, 'cycle', myCycle);
        schedulePauseAndRepeat();
        return;
      }

      attempts += 1;
      const sent = await sendFcm(job.token, deviceId, `${myCycle}-${attempts}`);
      if (!sent.ok) {
        const c = sent.code || (sent.err && sent.err.code);
        if (c === 'messaging/registration-token-not-registered' || c === 'messaging/invalid-registration-token') {
          warn('[job] invalid token detected -> removing token and stopping job for', deviceId, 'code=', c);
          try {
            await tokensRef.child(deviceId).remove();
            log('[db] removed invalid token for', deviceId);
          } catch (e) { warn('[db] failed to remove token for', deviceId, e && e.message); }
          stopJobFor(deviceId);
          return;
        } else {
          warn('[job] non-token error while sending FCM to', deviceId, c);
        }
      }
    }, PING_INTERVAL_MS);
  };

  const schedulePauseAndRepeat = () => {
    if (MAX_CYCLES > 0 && cycleCount >= MAX_CYCLES) { log('[job] MAX_CYCLES reached -> stop for', deviceId); stopJobFor(deviceId); return; }
    log('[job] pausing', PAUSE_MS, 'ms for', deviceId, 'after cycle', cycleCount);
    job.pauseTimeout = setTimeout(async () => {
      try {
        const snap = await statusRef.child(deviceId).once('value');
        if (snap.exists() && snap.val().online) {
          log('[job] device became online during pause -> stopping job for', deviceId);
          stopJobFor(deviceId);
          return;
        }
        runActiveWindow().catch(e => { errlog('[job] runActiveWindow err', e && e.message); stopJobFor(deviceId); });
      } catch (e) {
        errlog('[job] check err before next cycle for', deviceId, e && e.message);
        runActiveWindow().catch(err => { errlog('[job] fallback err', err && err.message); stopJobFor(deviceId); });
      }
    }, PAUSE_MS);
  };

  const offlineSince = Date.now() - (statusVal.timestamp || 0);
  if (offlineSince < OFFLINE_AGG_MS) {
    const wait = OFFLINE_AGG_MS - offlineSince;
    log('[job] aggregating for', wait, 'ms before starting job for', deviceId);
    job.pauseTimeout = setTimeout(() => {
      runActiveWindow().catch(e => { errlog('[job] initial run err', e && e.message); stopJobFor(deviceId); });
    }, wait);
  } else {
    runActiveWindow().catch(e => { errlog('[job] initial run err', e && e.message); stopJobFor(deviceId); });
  }
}

// ----------------- WebSocket server (ws) -----------------
const wss = new WebSocket.Server({ port: PORT }, () => log('[ws] listening on', PORT));

wss.on('connection', (ws, req) => {
  const remote = req.socket.remoteAddress || 'unknown';
  log('[ws] client connected from', remote, 'socketId=', ws._socket && ws._socket.remotePort ? ws._socket.remotePort : '(n/a)');

  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', async (data) => {
    let msg;
    try { msg = JSON.parse(data.toString()); } catch (e) { warn('[ws] invalid JSON from', remote, data.toString()); return; }

    log('[ws] message from', remote, 'payload=', JSON.stringify(msg).slice(0,500));

    if (msg.type === 'register' && msg.deviceId) {
      const deviceId = String(msg.deviceId);
      const fcmToken = msg.fcmToken || null;

      if (fcmToken) {
        // store token in DB with metadata (makes debugging easier)
        try {
          // store both ways: if client sends string we store string; if we prefer object (token+meta) change here
          // To be compatible with existing DB which might have plain strings, we store as object with token by default:
          await tokensRef.child(deviceId).set({ token: fcmToken, updatedAt: admin.database.ServerValue.TIMESTAMP });
          log('[db] stored token for', deviceId, maskToken(fcmToken));
        } catch (e) {
          warn('[db] failed to store token for', deviceId, e && e.message);
        }
      } else {
        log('[ws-register] no fcmToken provided by client', deviceId);
      }

      clients.set(deviceId, ws);
      wsBySocket.set(ws, deviceId);

      // write status online (explicit log of uniqueid + timestamp)
      try {
        await statusRef.child(deviceId).set({
          online: true,
          timestamp: admin.database.ServerValue.TIMESTAMP,
          uniqueid: deviceId
        });
        log('[db] wrote status online for', deviceId, 'uniqueid=', deviceId);
      } catch (e) {
        warn('[db] failed to write status online for', deviceId, e && e.message);
      }

      log('[ws] registered', deviceId, 'tokenPresent=', !!fcmToken);
      try { ws.send(JSON.stringify({ type: 'registered', deviceId, ts: Date.now() })); } catch (e) { warn('[ws] send ack failed for', deviceId, e && e.message); }

      // stop any existing revive job (we are online now)
      if (jobs.has(deviceId)) {
        log('[ws] device returned online -> stopping revive job for', deviceId);
        stopJobFor(deviceId);
      }
      return;
    }

    // handle more message types if needed
    if (msg.type === 'ping') {
      try { ws.send(JSON.stringify({ type: 'pong', ts: Date.now() })); } catch (e) {}
    }
  });

  ws.on('close', async (code, reason) => {
    log('[ws] close from', remote, 'code=', code, 'reason=', reason);
    const deviceId = wsBySocket.get(ws);
    if (deviceId) {
      clients.delete(deviceId);
      wsBySocket.delete(ws);

      // write offline status with uniqueid and timestamp
      try {
        await statusRef.child(deviceId).set({
          online: false,
          timestamp: admin.database.ServerValue.TIMESTAMP,
          uniqueid: deviceId
        });
        log('[db] wrote status offline for', deviceId, 'uniqueid=', deviceId);
      } catch (e) {
        warn('[db] failed to write status offline for', deviceId, e && e.message);
      }

      // start revive job
      try {
        const snap = await statusRef.child(deviceId).once('value');
        const val = snap.val() || {};
        log('[ws] starting revive job after close for', deviceId, 'statusSnapshot=', { online: val.online, timestamp: val.timestamp, uniqueid: val.uniqueid });
        const tokenFromDb = await getFcmTokenForDevice(deviceId);
        startJobFor(deviceId, { timestamp: val.timestamp || Date.now(), fcmToken: tokenFromDb }).catch(e => errlog('[job] start err', e && e.message));
      } catch (e) {
        errlog('[job] after-close start err', e && e.message);
      }
    } else {
      log('[ws] close for unknown ws (not registered)');
    }
  });

  ws.on('error', (err) => {
    warn('[ws] error from', remote, err && err.message ? err.message : err);
  });
});

// ----------------- health / cleanup -----------------
const healthInterval = setInterval(() => {
  wss.clients.forEach(ws => {
    if (!ws.isAlive) { try { ws.terminate(); } catch (e) {} ; return; }
    ws.isAlive = false;
    try { ws.ping(); } catch (e) {}
  });
}, 30000);

// ----------------- HTTP admin API (Express) -----------------
const app = express();
app.use(bodyParser.json());
app.get('/health', (req, res) => {
  res.json({ ok: true, ts: Date.now() });
});
app.get('/connected', (req, res) => {
  const keys = Array.from(clients.keys());
  log('[http] /connected ->', keys.length, 'clients');
  res.json({ connected: keys });
});
app.post('/trigger-revive', async (req, res) => {
  const deviceId = req.body.deviceId;
  if (!deviceId) return res.status(400).json({ error: 'deviceId required' });
  try {
    const snap = await statusRef.child(deviceId).once('value');
    const val = snap.val() || {};
    log('[http] trigger-revive for', deviceId, 'status=', val);
    const tokenFromDb = await getFcmTokenForDevice(deviceId);
    await startJobFor(deviceId, { timestamp: val.timestamp || 0, fcmToken: tokenFromDb });
    return res.json({ started: true });
  } catch (e) {
    errlog('[http] trigger-revive error', e && e.message);
    return res.status(500).json({ error: String(e) });
  }
});
app.post('/stop-revive', (req, res) => {
  const deviceId = req.body.deviceId;
  if (!deviceId) return res.status(400).json({ error: 'deviceId required' });
  log('[http] stop-revive for', deviceId);
  stopJobFor(deviceId);
  return res.json({ stopped: true });
});
const httpServer = app.listen(HTTP_PORT, () => log('[http] admin API running on', HTTP_PORT));

// ----------------- graceful shutdown -----------------
process.on('SIGINT', () => {
  log('[shutdown] SIGINT, cleaning up');
  healthInterval && clearInterval(healthInterval);
  try { httpServer.close(); } catch (e) {}
  try { wss.close(); } catch (e) {}
  for (const k of Array.from(jobs.keys())) stopJobFor(k);
  process.exit(0);
});

log('[init] started. DB=', DATABASE_URL, 'WS port=', PORT, 'HTTP port=', HTTP_PORT);
