const path = require('path');
const fs = require('fs');
const express = require('express');
const http = require('http');
const cors = require('cors');
const crypto = require('crypto');
const WebSocket = require('ws');
const { Pool } = require('pg');

const PORT = Number(process.env.PORT || 3000);
const DEVICE_TOKEN = (process.env.DEVICE_TOKEN || '').trim();
const ADMIN_TOKEN = (process.env.ADMIN_TOKEN || '').trim();
const DATABASE_URL = (process.env.DATABASE_URL || '').trim();
const PUBLIC_DIR = process.env.PUBLIC_DIR || path.join(__dirname, 'public');
const STORE_FILE = process.env.STORE_FILE || path.join(__dirname, 'data', 'store.json');

const SESSION_TTL_MS = 1000 * 60 * 60 * 24; // 24 hours
const sessions = new Map();

let pool = null;
let usePostgres = false;
let dbMode = 'json-fallback';

const DEFAULT_STORE = {
  config: {
    expiry: {
      enabled: true,
      days: 15,
      expiresAt: 0
    }
  },
  clients: {},
  messages: {}
};

function ensureDirForFile(filePath) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
}

function readJsonStore() {
  try {
    if (!fs.existsSync(STORE_FILE)) {
      ensureDirForFile(STORE_FILE);
      fs.writeFileSync(STORE_FILE, JSON.stringify(DEFAULT_STORE, null, 2));
      return structuredClone(DEFAULT_STORE);
    }
    const raw = JSON.parse(fs.readFileSync(STORE_FILE, 'utf8'));
    return {
      config: {
        expiry: {
          enabled: raw?.config?.expiry?.enabled ?? true,
          days: Number(raw?.config?.expiry?.days ?? 15),
          expiresAt: Number(raw?.config?.expiry?.expiresAt ?? 0)
        }
      },
      clients: raw?.clients && typeof raw.clients === 'object' ? raw.clients : {},
      messages: raw?.messages && typeof raw.messages === 'object' ? raw.messages : {}
    };
  } catch (err) {
    console.error('JSON store read error:', err.message);
    return structuredClone(DEFAULT_STORE);
  }
}

function writeJsonStore(data) {
  ensureDirForFile(STORE_FILE);
  fs.writeFileSync(STORE_FILE, JSON.stringify(data, null, 2));
}

async function initDatabase() {
  if (!DATABASE_URL) {
    console.warn('DATABASE_URL not set; running in json-fallback mode.');
    return;
  }

  try {
    pool = new Pool({
      connectionString: DATABASE_URL,
      ssl: process.env.PGSSL === 'false' ? false : { rejectUnauthorized: false }
    });

    await pool.query(`
      CREATE TABLE IF NOT EXISTS app_config (
        key TEXT PRIMARY KEY,
        value JSONB NOT NULL
      );
      CREATE TABLE IF NOT EXISTS clients (
        id TEXT PRIMARY KEY,
        data JSONB NOT NULL,
        updated_at BIGINT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        data JSONB NOT NULL,
        created_at BIGINT NOT NULL
      );
    `);

    const existingExpiry = await pool.query(
      'SELECT value FROM app_config WHERE key = $1',
      ['expiry']
    );
    if (existingExpiry.rowCount === 0) {
      await pool.query(
        'INSERT INTO app_config (key, value) VALUES ($1, $2::jsonb)',
        ['expiry', JSON.stringify(DEFAULT_STORE.config.expiry)]
      );
    }

    usePostgres = true;
    dbMode = 'postgres';
    console.log('Connected to PostgreSQL.');
  } catch (err) {
    usePostgres = false;
    dbMode = 'json-fallback';
    console.error('PostgreSQL unavailable, using JSON fallback store:', err.message);
  }
}

async function getExpiryConfig() {
  if (usePostgres) {
    const res = await pool.query('SELECT value FROM app_config WHERE key = $1', ['expiry']);
    const val = res.rows[0]?.value || DEFAULT_STORE.config.expiry;
    return {
      enabled: Boolean(val.enabled),
      days: Number(val.days ?? 15),
      expiresAt: Number(val.expiresAt ?? 0)
    };
  }
  const store = readJsonStore();
  return store.config.expiry;
}

async function setExpiryConfig(expiry) {
  const clean = {
    enabled: Boolean(expiry.enabled),
    days: Number(expiry.days ?? 15),
    expiresAt: Number(expiry.expiresAt ?? 0)
  };
  if (usePostgres) {
    await pool.query(
      `INSERT INTO app_config (key, value) VALUES ($1, $2::jsonb)
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
      ['expiry', JSON.stringify(clean)]
    );
  } else {
    const store = readJsonStore();
    store.config.expiry = clean;
    writeJsonStore(store);
  }
  return clean;
}

async function listClients() {
  if (usePostgres) {
    const res = await pool.query('SELECT id, data FROM clients ORDER BY updated_at DESC');
    return res.rows.map((r) => ({ id: r.id, ...r.data }));
  }
  const store = readJsonStore();
  return Object.entries(store.clients).map(([id, data]) => ({ id, ...data }));
}

async function upsertClient(clientId, payload) {
  const now = Date.now();
  const cleanData = {
    ...(payload || {}),
    id: clientId,
    updatedAt: now
  };
  if (usePostgres) {
    await pool.query(
      `INSERT INTO clients (id, data, updated_at) VALUES ($1, $2::jsonb, $3)
       ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = EXCLUDED.updated_at`,
      [clientId, JSON.stringify(cleanData), now]
    );
  } else {
    const store = readJsonStore();
    store.clients[clientId] = cleanData;
    writeJsonStore(store);
  }
  return cleanData;
}

async function listMessages(clientId) {
  if (usePostgres) {
    const res = await pool.query(
      'SELECT id, data FROM messages WHERE client_id = $1 ORDER BY created_at DESC LIMIT 200',
      [clientId]
    );
    return res.rows.map((r) => ({ id: r.id, ...r.data }));
  }
  const store = readJsonStore();
  const items = store.messages[clientId] || [];
  return Array.isArray(items) ? items : [];
}

async function addMessage(clientId, payload) {
  const now = Date.now();
  const msgId = String(payload?.id || crypto.randomUUID());
  const cleanData = {
    ...(payload || {}),
    id: msgId,
    clientId,
    createdAt: Number(payload?.createdAt || now)
  };
  if (usePostgres) {
    await pool.query(
      'INSERT INTO messages (id, client_id, data, created_at) VALUES ($1, $2, $3::jsonb, $4)',
      [msgId, clientId, JSON.stringify(cleanData), cleanData.createdAt]
    );
  } else {
    const store = readJsonStore();
    const list = Array.isArray(store.messages[clientId]) ? store.messages[clientId] : [];
    list.unshift(cleanData);
    store.messages[clientId] = list.slice(0, 200);
    writeJsonStore(store);
  }
  return cleanData;
}

function signAdminToken() {
  const token = crypto.randomBytes(24).toString('hex');
  sessions.set(token, Date.now() + SESSION_TTL_MS);
  return token;
}

function extractToken(req) {
  const auth = req.headers.authorization || '';
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const headerToken = String(req.headers['x-admin-token'] || '').trim();
  return bearer || headerToken;
}

function isValidAdminToken(token) {
  if (!token) return false;
  if (ADMIN_TOKEN && crypto.timingSafeEqualSafe(token, ADMIN_TOKEN)) return true;
  const exp = sessions.get(token);
  if (!exp) return false;
  if (exp < Date.now()) {
    sessions.delete(token);
    return false;
  }
  return true;
}

crypto.timingSafeEqualSafe = function (a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
};

function requireAdmin(req, res, next) {
  const token = extractToken(req);
  if (!isValidAdminToken(token)) {
    return res.status(401).json({ error: 'Invalid or missing admin token' });
  }
  next();
}

function requireDeviceToken(req, res, next) {
  if (!DEVICE_TOKEN) return next();
  const incoming = String(req.headers['x-device-token'] || '').trim();
  if (!incoming || !crypto.timingSafeEqualSafe(incoming, DEVICE_TOKEN)) {
    return res.status(401).json({ error: 'Invalid X-Device-Token' });
  }
  next();
}

const app = express();
app.use(cors());
app.use(express.json({ limit: '2mb' }));

const server = http.createServer(app);
const wss = new WebSocket.Server({ server, path: '/ws' });

function broadcastWs(payload) {
  const raw = JSON.stringify(payload);
  wss.clients.forEach((client) => {
    if (client.readyState === WebSocket.OPEN) {
      client.send(raw);
    }
  });
}

wss.on('connection', (ws, req) => {
  try {
    const url = new URL(req.url || '/ws', `http://${req.headers.host || 'localhost'}`);
    const token = String(url.searchParams.get('token') || '').trim();
    if (!isValidAdminToken(token)) {
      ws.close(4001, 'Unauthorized');
      return;
    }
  } catch {
    ws.close(4001, 'Unauthorized');
    return;
  }
  ws.send(JSON.stringify({ type: 'connected', ts: Date.now() }));
});

// Health check
app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    platform: 'render',
    db: dbMode,
    tokenAuthRequired: true,
    adminTokenConfigured: Boolean(ADMIN_TOKEN)
  });
});

// Admin Token verification
app.post('/api/auth/verify-token', (req, res) => {
  if (!ADMIN_TOKEN) {
    return res.status(503).json({
      error: 'ADMIN_TOKEN environment variable is not set on Render.'
    });
  }

  const incoming = String(
    req.body?.token || req.headers['x-admin-token'] || ''
  ).trim();

  if (!incoming || !crypto.timingSafeEqualSafe(incoming, ADMIN_TOKEN)) {
    return res.status(401).json({ error: 'Invalid admin token' });
  }

  const sessionToken = signAdminToken();
  res.json({
    ok: true,
    token: sessionToken,
    expiresInMs: SESSION_TTL_MS
  });
});

app.post('/api/auth/logout', (req, res) => {
  const token = extractToken(req);
  if (token) sessions.delete(token);
  res.json({ ok: true });
});

// Expiry config
app.get('/api/config/expiry', requireAdmin, async (_req, res) => {
  try {
    const expiry = await getExpiryConfig();
    res.json({ expiry });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/config/expiry', requireAdmin, async (req, res) => {
  try {
    const expiry = await setExpiryConfig(req.body || {});
    broadcastWs({ type: 'expiry', expiry });
    res.json({ ok: true, expiry });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Admin clients & messages
app.get('/api/clients', requireAdmin, async (_req, res) => {
  try {
    const clients = await listClients();
    res.json({ clients });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/messages/:clientId', requireAdmin, async (req, res) => {
  try {
    const messages = await listMessages(req.params.clientId);
    res.json({ messages });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Android device sync endpoints
app.put('/api/clients/:clientId', requireDeviceToken, async (req, res) => {
  try {
    const client = await upsertClient(req.params.clientId, req.body || {});
    broadcastWs({ type: 'client_updated', client });
    res.json({ ok: true, client });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/messages/:clientId', requireDeviceToken, async (req, res) => {
  try {
    const message = await addMessage(req.params.clientId, req.body || {});
    broadcastWs({ type: 'message_added', clientId: req.params.clientId, message });
    res.json({ ok: true, message });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Static frontend serving (with root fallback)
const candidateIndex = [
  path.join(PUBLIC_DIR, 'index.html'),
  path.join(__dirname, 'index.html')
].find((p) => fs.existsSync(p));

if (candidateIndex) {
  const staticDir = path.dirname(candidateIndex);
  app.use(express.static(staticDir));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/')) return next();
    res.sendFile(candidateIndex);
  });
}

initDatabase().finally(() => {
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`AppNexusX running on :${PORT} (db=${dbMode})`);
  });
});
