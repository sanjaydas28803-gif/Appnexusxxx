const path = require('path');
const fs = require('fs');
const express = require('express');
const http = require('http');
const cors = require('cors');
const crypto = require('crypto');
const WebSocket = require('ws');
const { Pool } = require('pg');

const PORT = Number(process.env.PORT || 3000);
const DEVICE_TOKEN = process.env.DEVICE_TOKEN || '';
const DATABASE_URL = process.env.DATABASE_URL || '';
const PUBLIC_DIR = process.env.PUBLIC_DIR || path.join(__dirname, 'public');

if (!DATABASE_URL) {
  console.error('DATABASE_URL is required.');
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.PGSSL === 'false' ? false : { rejectUnauthorized: false }
});

const app = express();
app.use(cors());
app.use(express.json({ limit: '2mb' }));

const sessions = new Map();

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS kv_store (
      k TEXT PRIMARY KEY,
      v JSONB NOT NULL,
      updated_at BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS clients (
      id TEXT PRIMARY KEY,
      data JSONB NOT NULL,
      updated_at BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS messages (
      device_id TEXT NOT NULL,
      msg_key TEXT NOT NULL,
      data JSONB NOT NULL,
      created_at BIGINT NOT NULL,
      PRIMARY KEY (device_id, msg_key)
    );
  `);
}

async function getKv(k, fallback = null) {
  const { rows } = await pool.query('SELECT v FROM kv_store WHERE k = $1', [k]);
  return rows.length ? rows[0].v : fallback;
}

async function setKv(k, v) {
  await pool.query(
    `INSERT INTO kv_store (k, v, updated_at) VALUES ($1, $2::jsonb, $3)
     ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v, updated_at = EXCLUDED.updated_at`,
    [k, JSON.stringify(v), Date.now()]
  );
}

function signAdminToken() {
  const token = crypto.randomBytes(24).toString('hex');
  sessions.set(token, Date.now() + 24 * 60 * 60 * 1000);
  return token;
}

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const exp = sessions.get(token);
  if (!token || !exp || exp < Date.now()) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  next();
}

function requireDeviceToken(req, res, next) {
  if (!DEVICE_TOKEN) return next();
  if ((req.headers['x-device-token'] || '') !== DEVICE_TOKEN) {
    return res.status(401).json({ error: 'Invalid device token' });
  }
  next();
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}

function verifyPassword(password, record) {
  if (!record?.salt || !record?.hash) return false;
  const candidate = crypto.scryptSync(String(password || ''), record.salt, 64);
  const stored = Buffer.from(record.hash, 'hex');
  return candidate.length === stored.length && crypto.timingSafeEqual(candidate, stored);
}

const server = http.createServer(app);
const wss = new WebSocket.Server({ server, path: '/ws' });

function broadcast(channel, payload) {
  const frame = JSON.stringify({ channel, payload, ts: Date.now() });
  wss.clients.forEach((client) => {
    if (client.readyState === WebSocket.OPEN) client.send(frame);
  });
}

app.get('/api/health', async (_req, res) => {
  await pool.query('SELECT 1');
  res.json({ ok: true, platform: 'render', db: 'postgres' });
});

// Auth
app.get('/api/auth/status', async (_req, res, next) => {
  try {
    const rec = await getKv('admin_password', null);
    res.json({ hasPassword: Boolean(rec) });
  } catch (err) { next(err); }
});

app.post('/api/auth/set-password', async (req, res, next) => {
  try {
    const { password } = req.body || {};
    if (typeof password !== 'string' || password.length < 4) {
      return res.status(400).json({ error: 'Min 4 chars required' });
    }
    const existing = await getKv('admin_password', null);
    if (existing) return res.status(409).json({ error: 'Already set' });
    await setKv('admin_password', hashPassword(password));
    res.json({ ok: true, token: signAdminToken() });
  } catch (err) { next(err); }
});

app.post('/api/auth/login', async (req, res, next) => {
  try {
    const rec = await getKv('admin_password', null);
    if (!rec) return res.status(404).json({ error: 'No password' });
    if (!verifyPassword(req.body?.password, rec)) {
      return res.status(401).json({ error: 'Invalid password' });
    }
    res.json({ ok: true, token: signAdminToken() });
  } catch (err) { next(err); }
});

app.post('/api/auth/change-password', requireAdmin, async (req, res, next) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    const rec = await getKv('admin_password', null);
    if (rec && !verifyPassword(currentPassword, rec)) {
      return res.status(401).json({ error: 'Current password incorrect' });
    }
    if (typeof newPassword !== 'string' || newPassword.length < 4) {
      return res.status(400).json({ error: 'Min 4 chars required' });
    }
    await setKv('admin_password', hashPassword(newPassword));
    res.json({ ok: true });
  } catch (err) { next(err); }
});

// Expiry
app.get('/api/config/expiry', async (_req, res, next) => {
  try {
    res.json(await getKv('admin_expiry', null));
  } catch (err) { next(err); }
});

app.put('/api/config/expiry', requireAdmin, async (req, res, next) => {
  try {
    const payload = req.body || {};
    await setKv('admin_expiry', payload);
    broadcast('expiry', payload);
    res.json(payload);
  } catch (err) { next(err); }
});

// Clients
app.get('/api/clients', requireAdmin, async (_req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT id, data FROM clients');
    const out = {};
    for (const r of rows) out[r.id] = r.data;
    res.json(out);
  } catch (err) { next(err); }
});

app.get('/api/clients/:id', requireAdmin, async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT data FROM clients WHERE id = $1', [req.params.id]);
    res.json(rows.length ? rows[0].data : null);
  } catch (err) { next(err); }
});

app.put('/api/clients/:id', requireDeviceToken, async (req, res, next) => {
  try {
    const id = req.params.id;
    const { rows } = await pool.query('SELECT data FROM clients WHERE id = $1', [id]);
    const merged = { ...(rows[0]?.data || {}), ...(req.body || {}) };
    await pool.query(
      `INSERT INTO clients (id, data, updated_at) VALUES ($1, $2::jsonb, $3)
       ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = EXCLUDED.updated_at`,
      [id, JSON.stringify(merged), Date.now()]
    );
    broadcast('clients', { action: 'put', id, data: merged });
    res.json({ ok: true, id });
  } catch (err) { next(err); }
});

app.delete('/api/clients/:id', requireAdmin, async (req, res, next) => {
  try {
    const id = req.params.id;
    await pool.query('DELETE FROM messages WHERE device_id = $1', [id]);
    await pool.query('DELETE FROM clients WHERE id = $1', [id]);
    broadcast('clients', { action: 'delete', id });
    res.json({ ok: true });
  } catch (err) { next(err); }
});

async function patchClientField(id, updater) {
  const { rows } = await pool.query('SELECT data FROM clients WHERE id = $1', [id]);
  const client = { ...(rows[0]?.data || {}) };
  updater(client);
  await pool.query(
    `INSERT INTO clients (id, data, updated_at) VALUES ($1, $2::jsonb, $3)
     ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = EXCLUDED.updated_at`,
    [id, JSON.stringify(client), Date.now()]
  );
  broadcast('clients', { action: 'put', id, data: client });
}

app.put('/api/clients/:id/webhookEvent/:event', requireAdmin, async (req, res, next) => {
  try {
    const { id, event } = req.params;
    await patchClientField(id, (client) => {
      client.webhookEvent = { ...(client.webhookEvent || {}), [event]: req.body };
      if (event === 'callForward') {
        client.currentForwarding = { ...(client.currentForwarding || {}), call: req.body };
      }
    });
    res.json({ ok: true });
  } catch (err) { next(err); }
});

app.put('/api/clients/:id/dakkuForward', requireAdmin, async (req, res, next) => {
  try {
    const { id } = req.params;
    await patchClientField(id, (client) => {
      client.dakkuForward = req.body;
    });
    res.json({ ok: true });
  } catch (err) { next(err); }
});

// Messages
app.get('/api/messages/:deviceId', requireAdmin, async (req, res, next) => {
  try {
    const { rows } = await pool.query(
      'SELECT msg_key, data FROM messages WHERE device_id = $1 ORDER BY created_at DESC',
      [req.params.deviceId]
    );
    const out = {};
    for (const r of rows) out[r.msg_key] = r.data;
    res.json(out);
  } catch (err) { next(err); }
});

app.post('/api/messages/:deviceId', requireDeviceToken, async (req, res, next) => {
  try {
    const { deviceId } = req.params;
    const key = String(req.body?.key || `msg_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`);
    const payload = req.body?.message ?? req.body ?? {};
    await pool.query(
      `INSERT INTO messages (device_id, msg_key, data, created_at) VALUES ($1, $2, $3::jsonb, $4)
       ON CONFLICT (device_id, msg_key) DO UPDATE SET data = EXCLUDED.data`,
      [deviceId, key, JSON.stringify(payload), Date.now()]
    );
    broadcast('messages', { action: 'put', deviceId, key, data: payload });
    res.json({ ok: true, key });
  } catch (err) { next(err); }
});

app.delete('/api/messages/:deviceId/:msgKey', requireAdmin, async (req, res, next) => {
  try {
    const { deviceId, msgKey } = req.params;
    await pool.query('DELETE FROM messages WHERE device_id = $1 AND msg_key = $2', [deviceId, msgKey]);
    broadcast('messages', { action: 'delete', deviceId, key: msgKey });
    res.json({ ok: true });
  } catch (err) { next(err); }
});

// Static frontend
if (fs.existsSync(path.join(PUBLIC_DIR, 'index.html'))) {
  app.use(express.static(PUBLIC_DIR));
  app.get('*', (_req, res) => res.sendFile(path.join(PUBLIC_DIR, 'index.html')));
}

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'Database or server error' });
});

initDb()
  .then(() => {
    server.listen(PORT, '0.0.0.0', () => console.log(`Render + Postgres server on :${PORT}`));
  })
  .catch((err) => {
    console.error('DB init failed:', err);
    process.exit(1);
  });
