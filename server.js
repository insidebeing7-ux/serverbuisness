const express = require('express');
const mysql = require('mysql2/promise');
const crypto = require('crypto');
const scrypt = require('util').promisify(crypto.scrypt);

async function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = await scrypt(pw, salt, 64);
  return salt + ':' + hash.toString('hex');
}
async function checkPassword(pw, stored) {
  const s = String(stored || '');
  if (s.startsWith('plain:')) {
    // manually-set password via SQL (admin convenience) — compared safely, not by ==
    const a = Buffer.from(pw);
    const b = Buffer.from(s.slice(6));
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  const [salt, hex] = s.split(':');
  if (!salt || !hex) return false;
  const hash = await scrypt(pw, salt, 64);
  const saved = Buffer.from(hex, 'hex');
  return saved.length === hash.length && crypto.timingSafeEqual(saved, hash);
}
const validPassword = pw => pw.length >= 8 && pw.length <= 100;

const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error('SESSION_SECRET (32+ characters) is required');
  console.error('Length found:', (SESSION_SECRET || '').length);
  console.error('Similar names:', JSON.stringify(Object.keys(process.env).filter(k => /sess|secret/i.test(k))));
  ['DB_HOST', 'DB_PORT', 'DB_USER', 'DB_PASSWORD', 'DB_NAME', 'DB_CA', 'AI_URL', 'AI_SERVICE_KEY', 'ALLOWED_ORIGINS']
    .forEach(k => console.error(k, process.env[k] ? 'OK' : 'MISSING'));  process.exit(1);
}
const app = express();
app.set('trust proxy', 1);                     // Render: real client IP in req.ip
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});
app.use(express.json({ limit: '2mb' }));

function makeToken(id) {
  const body = `${id}.${Date.now() + 7 * 24 * 3600 * 1000}`;       // valid 7 days
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('hex');
  return `${body}.${sig}`;
}
function requireAuth(req, res, next) {
  const h = String(req.headers.authorization || '');
  const [id, exp, sig] = h.startsWith('Bearer ') ? h.slice(7).split('.') : [];
  if (id && exp && sig) {
    const want = crypto.createHmac('sha256', SESSION_SECRET).update(`${id}.${exp}`).digest('hex');
    const a = Buffer.from(sig), b = Buffer.from(want);
    if (a.length === b.length && crypto.timingSafeEqual(a, b) && Number(exp) > Date.now()) {
      req.accountId = parseInt(id, 10);
      return next();
    }
  }
  res.status(401).json({ code: 'AUTH', error: 'Please log in again.' });
}
app.use((req, res, next) => {
  res.setHeader('X-Served-By', 'ledgerline-erp');
  console.log(req.method, req.path, req.headers.origin || '');
  next();
});

// CORS: before the routes
app.use((req, res, next) => {
  const ALLOWED = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  const origin = req.headers.origin;
  if (origin && ALLOWED.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || 'defaultdb',
  ssl: { ca: process.env.DB_CA, rejectUnauthorized: true },
  waitForConnections: true,
  connectionLimit: 5
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS erp_businesses (
      id INT AUTO_INCREMENT PRIMARY KEY,
      business_name VARCHAR(150) NOT NULL,
      owner_name VARCHAR(120) NOT NULL,
      email VARCHAR(150) NOT NULL UNIQUE,
      phone VARCHAR(40),
      business_type VARCHAR(40),
      country VARCHAR(80),
      city VARCHAR(80),
      address VARCHAR(255),
      tax_id VARCHAR(60),
      currency CHAR(3) NOT NULL DEFAULT 'USD',
      employees INT NOT NULL DEFAULT 1,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);
  try {
    await pool.query('ALTER TABLE erp_businesses ADD COLUMN password_hash VARCHAR(200) NULL');
  } catch (e) {
    if (e.code !== 'ER_DUP_FIELDNAME') throw e;
  }
  try {
    await pool.query('ALTER TABLE erp_businesses ADD COLUMN active TINYINT(1) NOT NULL DEFAULT 0');
    await pool.query('UPDATE erp_businesses SET active = 1');   // accounts that existed before this update stay active
  } catch (e) {
    if (e.code !== 'ER_DUP_FIELDNAME') throw e;
  }
  try {
    await pool.query('ALTER TABLE erp_businesses ADD COLUMN activated_at DATETIME NULL');
  } catch (e) {
    if (e.code !== 'ER_DUP_FIELDNAME') throw e;
  }
  try {
    await pool.query('ALTER TABLE erp_businesses ADD COLUMN is_admin TINYINT(1) NOT NULL DEFAULT 0');
  } catch (e) {
    if (e.code !== 'ER_DUP_FIELDNAME') throw e;
  }
    try {
    await pool.query('ALTER TABLE erp_businesses ADD COLUMN last_login_at DATETIME NULL');
  } catch (e) {
    if (e.code !== 'ER_DUP_FIELDNAME') throw e;
  }
  try {
    await pool.query('ALTER TABLE erp_businesses ADD COLUMN expires_at DATETIME NULL');   // NULL = no end date
  } catch (e) {
    if (e.code !== 'ER_DUP_FIELDNAME') throw e;
  }
  console.log('MySQL ready');
}
// turns off every account whose end date has passed (admins never expire)
// after
async function expireOld() {
  try {
    await pool.query(
      'UPDATE erp_businesses SET active = 0 WHERE active = 1 AND is_admin = 0 AND expires_at IS NOT NULL AND expires_at < NOW()');
    await pool.query(
      'UPDATE erp_businesses SET active = 1, activated_at = COALESCE(activated_at, NOW()) WHERE active = 0 AND is_admin = 0 AND expires_at IS NOT NULL AND expires_at >= NOW()');
  } catch (e) { console.error('expire error:', e.message); }
}
// activate / deactivate one account, with an optional period
//   { active:false }                          -> deactivate (end date kept)
//   { active:true, days:30 }                  -> active for 30 days from now
//   { active:true, hours:6 }                  -> active for 6 hours from now
//   { active:true, date:'2027-01-31' }        -> active until the end of that day (23:59:59)
//   { active:true, date:'2027-01-31 14:30' }  -> active until that exact hour and minute
//   { active:true }                           -> active, no end date
async function setAccess(id, { active, days, hours, minutes, seconds, date }) {
  if (active === false) {
await pool.execute('UPDATE erp_businesses SET active = 0, activated_at = NULL, expires_at = NOW() - INTERVAL 1 SECOND WHERE id = ?', [id]);    return;
  }
  const part = (v, mult) => Math.max(0, parseInt(v, 10) || 0) * mult;
  const total = Math.min(
    part(days, 86400) + part(hours, 3600) + part(minutes, 60) + part(seconds, 1),
    315360000);                                   // max 10 years
  const m = String(date || '').trim().match(/^(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}):(\d{2}))?$/);
  if (m) {
    const stamp = m[1] + ' ' + (m[2] ? m[2] + ':' + m[3] + ':00' : '23:59:59');
    await pool.execute(
      'UPDATE erp_businesses SET active = 1, activated_at = NOW(), expires_at = DATE_ADD(?, INTERVAL (TIMESTAMPDIFF(MINUTE, UTC_TIMESTAMP(), NOW()) - 60) MINUTE) WHERE id = ?', [stamp, id]);
  } else if (total > 0) {
    await pool.execute(
      'UPDATE erp_businesses SET active = 1, activated_at = NOW(), expires_at = DATE_ADD(NOW(), INTERVAL ? SECOND) WHERE id = ?', [total, id]);
  } else {
    await pool.execute(
      'UPDATE erp_businesses SET active = 1, activated_at = NOW(), expires_at = NULL WHERE id = ?', [id]);
  }
}
app.get('/health', (req, res) => res.send('ok'));
app.get('/api/register-check', (req, res) => res.json({ ok: true, route: 'register ready' }));
app.get('/api/ai-check', (req, res) => res.json({
  ai_url_set: !!process.env.AI_URL,
  ai_key_set: !!process.env.AI_SERVICE_KEY,
  ai_url: process.env.AI_URL || null
}));
app.post('/api/register', async (req, res) => {
  try {
    if (tooMany('reg:' + req.ip, 5, 3600000)) return res.status(429).json({ error: 'Too many registrations. Try later.' });
    const b = req.body || {};
    const clean = (v, max) => String(v ?? '').trim().slice(0, max);
    const email = clean(b.username ?? b.email, 150).toLowerCase();
    const nick = email.split('@')[0] || 'My business';   // temporary name, can be changed in Settings
    const row = {
      business_name: nick.slice(0, 150),
      owner_name: nick.slice(0, 120),
      email: email,
      phone: '',
      business_type: '',
      country: '',
      city: '',
      address: '',
      currency: 'TND'
    };
    if (!/^[a-z0-9._-]{3,40}$/.test(row.email))
  return res.status(400).json({ error: 'Username: 3 to 40 characters, letters, numbers, dot, dash or underscore.' });

    const password = String(b.password ?? '');
    if (!validPassword(password))
      return res.status(400).json({ error: 'Password must be 8 to 100 characters.' });
    const passwordHash = await hashPassword(password);

    const [result] = await pool.execute(
      `INSERT INTO erp_businesses
       (business_name, owner_name, email, phone, business_type, country, city, address, currency, password_hash)
       VALUES (?,?,?,?,?,?,?,?,?,?)`,
      [row.business_name, row.owner_name, row.email, row.phone, row.business_type,
       row.country, row.city, row.address, row.currency, passwordHash]
    );
    res.json({ ok: true, id: result.insertId, active: false });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY')
return res.status(409).json({ error: 'This username is already taken.' });
    console.error('register error:', err.message);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

const authHits = new Map();
function tooMany(key, max = 5, windowMs = 60000) {
  const now = Date.now();
  const recent = (authHits.get(key) || []).filter(t => now - t < windowMs);
  recent.push(now); authHits.set(key, recent);
  return recent.length > max;
}
setInterval(() => {                      // free memory
  const now = Date.now();
  for (const [k, v] of authHits) if (!v.some(t => now - t < 3600000)) authHits.delete(k);
}, 600000).unref();
let DUMMY_HASH = null;
hashPassword('dummy-password').then(h => { DUMMY_HASH = h; });

app.post('/api/login', async (req, res) => {
  try {
    const email = String(req.body?.username ?? req.body?.email ?? '').trim().toLowerCase();
    const password = String(req.body?.password ?? '').slice(0, 100);
    if (tooMany('login-ip:' + req.ip, 20) || tooMany('login:' + email))
      return res.status(429).json({ error: 'Too many tries. Wait a minute.' });
        await expireOld();
    const [rows] = await pool.execute(
      'SELECT *, (expires_at IS NOT NULL AND expires_at < NOW()) AS ended FROM erp_businesses WHERE email = ?', [email]);
    const u = rows[0];
    const passOk = await checkPassword(password, u ? u.password_hash : DUMMY_HASH);  // same time for unknown emails
    if (!u || !passOk) {
      return res.status(401).json({ error: 'Wrong email or password.' });
    }
    if (!u.active) {
      if (u.ended)
        return res.status(403).json({ code: 'EXPIRED', error: 'Your subscription has ended. Contact insidebeing7@gmail.com.' });
      return res.status(403).json({ code: 'PENDING', error: 'Your account is waiting for activation. Contact insidebeing7@gmail.com.' });
    }
    await pool.execute('UPDATE erp_businesses SET last_login_at = NOW() WHERE id = ?', [u.id]);
    res.json({ ok: true, token: makeToken(u.id), business: {
      id: u.id, business_name: u.business_name, currency: u.currency, business_type: u.business_type,
      country: u.country, city: u.city
    } });
  } catch (err) {
    console.error('login error:', err.message);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});
app.post('/api/subscription', requireAuth, async (req, res) => {
  try {
    await expireOld();
    const [rows] = await pool.execute(
      `SELECT active, is_admin, expires_at,
              TIMESTAMPDIFF(SECOND, NOW(), expires_at) AS seconds_left,
              (expires_at IS NOT NULL AND expires_at < NOW()) AS ended
       FROM erp_businesses WHERE id = ?`, [req.accountId]);
    const u = rows[0];
    if (!u) return res.status(401).json({ code: 'AUTH', error: 'Please log in again.' });
    if (!u.active) return res.status(403).json({ code: u.ended ? 'EXPIRED' : 'PENDING', error: 'Account not active.' });
    res.json({ ok: true, seconds_left: (u.is_admin || u.expires_at == null) ? null : Math.max(0, Number(u.seconds_left)) });
  } catch (err) {
    console.error('subscription error:', err.message);
    res.status(500).json({ error: 'Server error.' });
  }
});
app.post('/api/account-status', requireAuth, async (req, res) => {
  try {
    const id = req.accountId;
    const [rows] = await pool.execute('SELECT password_hash FROM erp_businesses WHERE id = ?', [id]);
    res.json({ hasPassword: !!rows[0]?.password_hash });
  } catch (err) {
    console.error('status error:', err.message);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

app.post('/api/set-password', requireAuth, async (req, res) => {
  try {
    const id = req.accountId;
    const current = String(req.body?.current ?? '').slice(0, 100);
    const password = String(req.body?.password ?? '');
    if (tooMany('pw:' + id)) return res.status(429).json({ error: 'Too many tries. Wait a minute.' });
    if (!validPassword(password)) return res.status(400).json({ error: 'Password must be 8 to 100 characters.' });
    const [rows] = await pool.execute('SELECT password_hash FROM erp_businesses WHERE id = ?', [id]);
    if (!rows.length) return res.status(401).json({ error: 'Unknown account.' });
    if (!(await checkPassword(current, rows[0].password_hash)))
      return res.status(401).json({ error: 'Current password is wrong.' });
    await pool.execute('UPDATE erp_businesses SET password_hash = ? WHERE id = ?', [await hashPassword(password), id]);
    res.json({ ok: true });
  } catch (err) {
    console.error('password error:', err.message);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

const AI_URL = process.env.AI_URL;
const AI_KEY = process.env.AI_SERVICE_KEY;
app.post('/api/ask', requireAuth, async (req, res) => {
  try {
    if (!AI_URL || !AI_KEY) return res.status(500).json({ error: 'AI is not configured on the server.' });
    const { message, history, context } = req.body || {};
    const id = req.accountId;

    if (tooMany('ai:' + id, 30)) return res.status(429).json({ error: 'Too many questions. Wait a minute.' });

    const [rows] = await pool.execute('SELECT business_name, active FROM erp_businesses WHERE id = ?', [id]);
    if (!rows.length) return res.status(401).json({ code: 'AUTH', error: 'Unknown business. Please log in again.' });
    if (!rows[0].active) return res.status(403).json({ code: 'PENDING', error: 'Your account is not activated yet.' });

    const msg = String(message ?? '').trim().slice(0, 1000);
    if (!msg) return res.status(400).json({ error: 'Type a question first.' });

    const r = await fetch(AI_URL + '/erp-chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': AI_KEY },
      body: JSON.stringify({
        company: rows[0].business_name,
        data: String(context ?? '').slice(0, 200000),
        history: Array.isArray(history)
          ? history.slice(-12).map(m => ({ role: m.role, content: String(m.content ?? '').slice(0, 2000) }))
          : [],
        message: msg
      }),
      signal: AbortSignal.timeout(60000)
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
      console.error('AI error:', r.status, JSON.stringify(j).slice(0, 300));
      return res.status(502).json({ error: 'The AI service is unavailable. Try again in a moment.' });
    }
    res.json({ reply: j.reply || '' });
    } catch (err) {
    console.error('ask error:', err.message, err.cause ? String(err.cause) : '');
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

app.post('/api/agent', requireAuth, async (req, res) => {
  try {
    if (!AI_URL || !AI_KEY) return res.status(500).json({ error: 'AI is not configured on the server.' });
    const { message, history, pages, data, page, needs } = req.body || {};
    const id = req.accountId;

    if (tooMany('ai:' + id, 30)) return res.status(429).json({ error: 'Too many questions. Wait a minute.' });

    await expireOld();
    const [rows] = await pool.execute('SELECT business_name, active, is_admin FROM erp_businesses WHERE id = ?', [id]);
    if (!rows.length) return res.status(401).json({ code: 'AUTH', error: 'Unknown business. Please log in again.' });
    if (!rows[0].active) return res.status(403).json({ code: 'PENDING', error: 'Your account is not activated yet. Contact insidebeing7@gmail.com.' });

    const msg = String(message ?? '').trim().slice(0, 2000);
    if (!msg) return res.status(400).json({ error: 'Type a message first.' });

    // Build the data sent to the AI. Only a verified admin gets the list of all client accounts.
        let parsed = {};
    try { parsed = JSON.parse(String(data ?? '{}')) || {}; } catch (e) { parsed = {}; }
    delete parsed.admin_clients;                       // a normal user can never inject this
let adminStr = '';
// the client list (up to 300 accounts) is only sent when the manager asks about users
const ADMIN_RE = /user|account|client|customer|registered|sign|activat|expire|subscription|renew|extend|pending|login|compte|utilisateur|abonnement|مستخدم|حساب|اشتراك|عملاء/i;
if (rows[0].is_admin && ADMIN_RE.test(msg)) {
      const [clients] = await pool.execute(
               `SELECT id, business_name, owner_name, email, phone, business_type, country, city,
                active, is_admin, created_at, activated_at, last_login_at, expires_at,
                (expires_at IS NOT NULL AND expires_at < NOW()) AS subscription_ended
         FROM erp_businesses ORDER BY created_at DESC LIMIT 300`);
      adminStr = JSON.stringify({
        total: clients.length,
        active_count: clients.filter(c => c.active).length,
        pending_count: clients.filter(c => !c.active).length,
        accounts: clients
      });
      console.log('agent: manager sees', clients.length, 'accounts');
    }
    const dataStr = JSON.stringify(parsed);

    const r = await fetch(AI_URL + '/erp-agent', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': AI_KEY },
      body: JSON.stringify({
      company: rows[0].business_name,
      needs: String(needs ?? '').slice(0, 40),
      pages: String(pages ?? '').slice(0, 60000),
      data: dataStr.slice(0, 60000),
      admin_clients: adminStr.slice(0, 150000),
        page: String(page ?? '').slice(0, 100),
        history: Array.isArray(history)
          ? history.slice(-12).map(m => ({ role: m.role, content: String(m.content ?? '').slice(0, 2000) }))
          : [],
        message: msg
      }),
      signal: AbortSignal.timeout(90000)
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
      console.error('Agent error:', r.status, JSON.stringify(j).slice(0, 300));
      return res.status(502).json({ error: 'The AI service is unavailable. Try again in a moment.' });
    }
        let acts = Array.isArray(j.actions) ? j.actions.slice(0, 40) : [];
    let reply = String(j.reply ?? '');
    const ADMIN_OPS = ['set_user_active', 'set_user_expiry'];
    const adminActs = acts.filter(a => a && ADMIN_OPS.includes(a.op));
    acts = acts.filter(a => !(a && ADMIN_OPS.includes(a.op)));   // the browser never sees these
    if (adminActs.length) {
      const lines = [];
      for (const a of adminActs.slice(0, 40)) {
        if (!rows[0].is_admin) { lines.push('Not allowed: admin only.'); break; }
        const email = String(a.email ?? '').trim().toLowerCase();
        const [t] = await pool.execute(
          'SELECT id, email FROM erp_businesses WHERE email = ? OR id = ?', [email, parseInt(a.id, 10) || 0]);
        if (!t.length) { lines.push(`No account found for ${email || a.id}.`); continue; }
        const on = a.op === 'set_user_expiry' ? true : (a.active === true || a.active === 'true');
        if (t[0].id === id && !on) { lines.push('You cannot deactivate your own admin account.'); continue; }
                await setAccess(t[0].id, { active: on, days: a.days, hours: a.hours, minutes: a.minutes, seconds: a.seconds, date: a.date });
        const parts = [['days', a.days], ['hours', a.hours], ['minutes', a.minutes], ['seconds', a.seconds]]
          .filter(([, v]) => parseInt(v, 10) > 0).map(([k, v]) => `${parseInt(v, 10)} ${k}`);
        const until = !on ? '' : a.date ? ` until ${a.date}` : parts.length ? ' for ' + parts.join(' ') : ' with no end date';
        lines.push(`${on ? 'Activated' : 'Deactivated'} ${t[0].email}${until}`);
      }
      reply = (reply + '\n' + lines.map(l => '- ' + l).join('\n')).trim();
    }
    res.json({ reply, actions: acts });
  } catch (err) {
    console.error('agent error:', err.message, err.cause ? String(err.cause) : '');
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

app.post('/api/import', requireAuth, async (req, res) => {
  try {
    if (!AI_URL || !AI_KEY) return res.status(500).json({ error: 'AI is not configured on the server.' });
    const { message, pages, tables, text, filename, part } = req.body || {};
    const id = req.accountId;

    if (tooMany('ai:' + id, 30)) return res.status(429).json({ error: 'Too many requests. Wait a minute.' });

    const [rows] = await pool.execute('SELECT business_name, active FROM erp_businesses WHERE id = ?', [id]);
    if (!rows.length) return res.status(401).json({ code: 'AUTH', error: 'Unknown business. Please log in again.' });
    if (!rows[0].active) return res.status(403).json({ code: 'PENDING', error: 'Your account is not activated yet.' });

    const r = await fetch(AI_URL + '/erp-import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': AI_KEY },
      body: JSON.stringify({
        company: rows[0].business_name,
        pages: String(pages ?? '[]').slice(0, 60000),
        tables: String(tables ?? '[]').slice(0, 60000),
        text: String(text ?? '').slice(0, 20000),
        filename: String(filename ?? '').slice(0, 150),
        part: String(part ?? '1/1').slice(0, 10),
        message: String(message ?? '').slice(0, 500)
      }),
      signal: AbortSignal.timeout(110000)
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
      console.error('Import error:', r.status, JSON.stringify(j).slice(0, 300));
      return res.status(502).json({ error: 'The AI service is unavailable. Try again in a moment.' });
    }
    res.json({
      reply: String(j.reply ?? ''),
      sheets: Array.isArray(j.sheets) ? j.sheets.slice(0, 30) : [],
      actions: Array.isArray(j.actions) ? j.actions.slice(0, 40) : []
    });
  } catch (err) {
    console.error('import error:', err.message, err.cause ? String(err.cause) : '');
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

const ADMIN_KEY = process.env.ADMIN_KEY;
app.post('/api/admin/activate', async (req, res) => {
  try {
    const given = Buffer.from(String(req.headers['x-admin-key'] || ''));
    const real = Buffer.from(ADMIN_KEY || '');
    if (tooMany('admin:' + req.ip, 10) || !ADMIN_KEY || given.length !== real.length || !crypto.timingSafeEqual(given, real))
      return res.status(401).json({ error: 'Unauthorized' });
    const email = String(req.body?.email ?? '').trim().toLowerCase();
    const on = req.body?.active === false ? 0 : 1;
    const [r] = await pool.execute(
'UPDATE erp_businesses SET active = ?, activated_at = IF(? = 1, NOW(), NULL), expires_at = IF(? = 1, expires_at, NOW() - INTERVAL 1 SECOND) WHERE email = ?', [on, on, on, email]);    if (!r.affectedRows) return res.status(404).json({ error: 'No account with this email.' });
    res.json({ ok: true, email, active: !!on });
  } catch (err) {
    console.error('activate error:', err.message);
    res.status(500).json({ error: 'Server error.' });
  }
});
/* ===== ADMIN PANEL (only accounts with is_admin = 1) ===== */
function requireAdmin(req, res, next) {
  requireAuth(req, res, async () => {
    try {
      const [rows] = await pool.execute('SELECT is_admin, active FROM erp_businesses WHERE id = ?', [req.accountId]);
      if (!rows.length || !rows[0].is_admin || !rows[0].active)
        return res.status(403).json({ error: 'Admin only.' });
      next();
    } catch (err) {
      console.error('admin check error:', err.message);
      res.status(500).json({ error: 'Server error.' });
    }
  });
}

app.post('/api/admin/me', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.execute('SELECT is_admin, active FROM erp_businesses WHERE id = ?', [req.accountId]);
    res.json({ admin: !!(rows[0] && rows[0].is_admin && rows[0].active) });
  } catch (err) {
    console.error('admin me error:', err.message);
    res.status(500).json({ error: 'Server error.' });
  }
});

// after
app.post('/api/admin/users', requireAdmin, async (req, res) => {
  try {
    await expireOld();
    const [rows] = await pool.execute(
      `SELECT id, business_name, owner_name, email, phone, business_type, country, city,
              active, is_admin, created_at, activated_at, last_login_at, expires_at,
              (expires_at IS NOT NULL AND expires_at < NOW()) AS ended
       FROM erp_businesses ORDER BY active ASC, created_at DESC`);
    res.json({ users: rows });
  } catch (err) {
    console.error('admin users error:', err.message);
    res.status(500).json({ error: 'Server error.' });
  }
});

app.post('/api/admin/set-active', requireAdmin, async (req, res) => {
  try {
    const id = parseInt(req.body?.id, 10);
    const on = req.body?.active === true ? 1 : 0;
    if (!id) return res.status(400).json({ error: 'Missing user id.' });
    if (id === req.accountId && !on) return res.status(400).json({ error: 'You cannot deactivate your own admin account.' });
    const [chk] = await pool.execute('SELECT id FROM erp_businesses WHERE id = ?', [id]);
    if (!chk.length) return res.status(404).json({ error: 'User not found.' });
    await setAccess(id, { active: !!on, days: req.body?.days, hours: req.body?.hours,
      minutes: req.body?.minutes, seconds: req.body?.seconds, date: req.body?.date });
    res.json({ ok: true, id, active: !!on });  } catch (err) {
    console.error('set-active error:', err.message);
    res.status(500).json({ error: 'Server error.' });
  }
});
app.listen(PORT, () => {  console.log(`Server running on port ${PORT}`);
  initDb()
    .then(() => { expireOld(); setInterval(expireOld, 60000).unref(); })
    .catch((e) => console.error('MySQL init failed:', e.message));
});
