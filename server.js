const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const scrypt = require('util').promisify(crypto.scrypt);

/* ================= passwords ================= */
async function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = await scrypt(pw, salt, 64);
  return salt + ':' + hash.toString('hex');
}
async function checkPassword(pw, stored) {
  const s = String(stored || '');
  if (s.startsWith('plain:')) {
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

/* ================= config ================= */
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error('SESSION_SECRET (32+ characters) is required');
  console.error('Length found:', (SESSION_SECRET || '').length);
  ['DATA_DIR', 'AI_URL', 'AI_SERVICE_KEY', 'ALLOWED_ORIGINS']
    .forEach(k => console.error(k, process.env[k] ? 'OK' : 'MISSING'));
  process.exit(1);
}
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});
app.use(express.json({ limit: '2mb' }));

function makeToken(id) {
  const body = `${id}.${Date.now() + 7 * 24 * 3600 * 1000}`;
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

/* =====================================================================
   JAVASCRIPT DATABASE (replaces MySQL)
   All accounts live in the `accounts` array and are saved to a JSON file.
   Dates are stored as milliseconds (Date.now()) and sent out as ISO text.
   ===================================================================== */
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'erp_businesses.json');
let accounts = [];
let nextId = 1;
let writing = Promise.resolve();

function loadDb() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (fs.existsSync(DB_FILE)) {
    const j = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    accounts = Array.isArray(j.accounts) ? j.accounts : [];
    nextId = j.nextId || Math.max(0, ...accounts.map(a => a.id)) + 1;
  }
  console.log('JS database ready:', DB_FILE, '-', accounts.length, 'account(s)');
}
// writes are queued and atomic (temp file, then rename) so the file never gets half-written
function saveDb() {
  const snapshot = JSON.stringify({ nextId, accounts });
  writing = writing.then(async () => {
    const tmp = DB_FILE + '.tmp';
    await fs.promises.writeFile(tmp, snapshot);
    await fs.promises.rename(tmp, DB_FILE);
  }).catch(e => console.error('db save error:', e.message));
  return writing;
}
const iso = ms => ms == null ? null : new Date(ms).toISOString();
const isEnded = u => u.expires_at != null && u.expires_at < Date.now();
const byEmail = email => accounts.find(a => a.email === email);
const byId = id => accounts.find(a => a.id === id);

/* ---------- FREE TRIAL (tokens per day) ---------- */
const TRIAL_DAILY = Number(process.env.TRIAL_DAILY_TOKENS || 50000);
const dayKey = () => new Date().toISOString().slice(0, 10);
// on trial = never paid/activated, not an admin, and not switched off by the admin
const trialOn = u => !u.is_admin && !u.active && u.expires_at == null && u.trial_on !== false;
function trialRoll(u) {                       // new day = counter back to zero
  if (u.trial_day !== dayKey()) { u.trial_day = dayKey(); u.trial_used = 0; u.trial_bonus = 0; }
}
function trialInfo(u) {
  trialRoll(u);
  const limit = (u.trial_limit ?? TRIAL_DAILY) + (u.trial_bonus || 0);
  const used = u.trial_used || 0;
  return { on: trialOn(u), limit, used, left: Math.max(0, limit - used) };
}
// null = allowed, otherwise { status, body } to send back
function aiGate(u) {
  if (u.active) return null;                  // paid: no limit
  if (trialOn(u)) {
    const t = trialInfo(u);
    if (t.left > 0) return null;
    return { status: 403, body: { code: 'TRIAL_END',
      error: `Free trial finished for today (${t.limit.toLocaleString('en-US')} tokens used). Upgrade to keep using the AI: contact insidebeing7@gmail.com.` } };
  }
  return { status: 403, body: { code: 'LIMITED',
    error: 'Your subscription has ended. Contact insidebeing7@gmail.com to renew.' } };
}
async function chargeTokens(u, n) {           // only trial accounts are counted
  if (!trialOn(u)) return;
  trialRoll(u);
  u.trial_used = (u.trial_used || 0) + Math.max(0, Math.round(n) || 0);
  await saveDb();
}
// admin control: { limit: daily limit, add: extra tokens for today, on: true/false }
async function applyTrial(u, { limit, add, on }) {
  trialRoll(u);
  if (on === false) { u.trial_on = false; }
  if (on === true || limit != null || add != null) {
    u.trial_on = true;
    if (!u.active) u.expires_at = null;       // lets an ended/deactivated account have a trial again
  }
  if (limit != null) u.trial_limit = Math.max(0, parseInt(limit, 10) || 0);
  if (add != null) u.trial_bonus = (u.trial_bonus || 0) + Math.max(0, parseInt(add, 10) || 0);
  await saveDb();
}

// turns off every account whose end date has passed (admins never expire)
async function expireOld() {
  let changed = false;
  const t = Date.now();
  for (const u of accounts) {
    if (u.is_admin || u.expires_at == null) continue;
    if (u.active && u.expires_at < t) { u.active = 0; changed = true; }
    else if (!u.active && u.expires_at >= t) { u.active = 1; u.activated_at = u.activated_at || t; changed = true; }
  }
  if (changed) await saveDb();
}
// activate / deactivate one account, with an optional period
async function setAccess(id, { active, days, hours, minutes, seconds, date }) {
  const u = byId(id); if (!u) return;
  if (active === false) {
    u.active = 0; u.activated_at = null; u.expires_at = Date.now() - 1000;
    return saveDb();
  }
  const part = (v, mult) => Math.max(0, parseInt(v, 10) || 0) * mult;
  const total = Math.min(part(days, 86400) + part(hours, 3600) + part(minutes, 60) + part(seconds, 1), 315360000);
  const m = String(date || '').trim().match(/^(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}):(\d{2}))?$/);
  u.active = 1; u.activated_at = Date.now();
  if (m) {   // the admin types Tunisia time (UTC+1): convert to UTC
    const stamp = m[1] + 'T' + (m[2] ? m[2] + ':' + m[3] + ':00' : '23:59:59') + 'Z';
    u.expires_at = Date.parse(stamp) - 3600000;
  } else if (total > 0) u.expires_at = Date.now() + total * 1000;
  else u.expires_at = null;
  return saveDb();
}
// creates the admin account from environment variables (replaces the SQL file)
async function seedAdmin() {
  const email = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const pw = String(process.env.ADMIN_PASSWORD || '');
  if (!email || !pw) {
    console.error('ADMIN_EMAIL or ADMIN_PASSWORD is MISSING on the server: no admin account can be created.');
    return;
  }
  let u = byEmail(email);
  if (!u) {
    u = { id: nextId++, business_name: 'Ledgerline Admin', owner_name: 'Manager', email, phone: '', business_type: '',
      country: '', city: '', address: '', currency: 'TND', created_at: Date.now(), password_hash: null,
      active: 1, activated_at: Date.now(), is_admin: 1, last_login_at: null, expires_at: null };
    accounts.push(u);
    console.log('Admin account created:', email);
  } else {
    u.is_admin = 1; u.active = 1; u.expires_at = null; u.activated_at = u.activated_at || Date.now();
    console.log('Admin account found, password synced from ADMIN_PASSWORD:', email);
  }
  u.password_hash = await hashPassword(pw);   // always matches the Render variable
  await saveDb();
}

/* ================= routes ================= */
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
    const nick = email.split('@')[0] || 'My business';
    if (!/^[a-z0-9._-]{3,40}$/.test(email))
      return res.status(400).json({ error: 'Username: 3 to 40 characters, letters, numbers, dot, dash or underscore.' });
    const password = String(b.password ?? '');
    if (!validPassword(password))
      return res.status(400).json({ error: 'Password must be 8 to 100 characters.' });
    if (byEmail(email)) return res.status(409).json({ error: 'This username is already taken.' });
    const passwordHash = await hashPassword(password);
    if (byEmail(email)) return res.status(409).json({ error: 'This username is already taken.' });   // re-check after the await
    const u = {
      id: nextId++, business_name: nick.slice(0, 150), owner_name: nick.slice(0, 120), email,
      phone: '', business_type: '', country: '', city: '', address: '', currency: 'TND',
      created_at: Date.now(), password_hash: passwordHash,
      active: 0, activated_at: null, is_admin: 0, last_login_at: null, expires_at: null,
      trial_on: true, trial_limit: TRIAL_DAILY, trial_day: dayKey(), trial_used: 0, trial_bonus: 0
    };
    accounts.push(u);
    await saveDb();
    res.json({ ok: true, id: u.id, active: false });
  } catch (err) {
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
setInterval(() => {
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
    const u = byEmail(email);
    const passOk = await checkPassword(password, u ? u.password_hash : DUMMY_HASH);
    if (!u || !passOk) return res.status(401).json({ error: 'Wrong email or password.' });
    u.last_login_at = Date.now();
    await saveDb();
    res.json({ ok: true, token: makeToken(u.id), business: {
      id: u.id, business_name: u.business_name, currency: u.currency, business_type: u.business_type,
      country: u.country, city: u.city, active: !!u.active || trialOn(u), ended: isEnded(u),
      trial: trialInfo(u)
    } });
  } catch (err) {
    console.error('login error:', err.message);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

app.post('/api/subscription', requireAuth, async (req, res) => {
  try {
    await expireOld();
    const u = byId(req.accountId);
    if (!u) return res.status(401).json({ code: 'AUTH', error: 'Please log in again.' });
       res.json({ ok: true, active: !!u.active || trialOn(u), trial: trialInfo(u),
      seconds_left: (u.is_admin || u.expires_at == null) ? null : Math.max(0, Math.floor((u.expires_at - Date.now()) / 1000)) });
  } catch (err) {
    console.error('subscription error:', err.message);
    res.status(500).json({ error: 'Server error.' });
  }
});

app.post('/api/account-status', requireAuth, async (req, res) => {
  try {
    const u = byId(req.accountId);
    res.json({ hasPassword: !!(u && u.password_hash) });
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
    const u = byId(id);
    if (!u) return res.status(401).json({ error: 'Unknown account.' });
    if (!(await checkPassword(current, u.password_hash)))
      return res.status(401).json({ error: 'Current password is wrong.' });
    u.password_hash = await hashPassword(password);
    await saveDb();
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

    const u = byId(id);
    if (!u) return res.status(401).json({ code: 'AUTH', error: 'Unknown business. Please log in again.' });
        const gate = aiGate(u);
    if (gate) return res.status(gate.status).json(gate.body);

    const msg = String(message ?? '').trim().slice(0, 1000);
    if (!msg) return res.status(400).json({ error: 'Type a question first.' });

    const r = await fetch(AI_URL + '/erp-chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': AI_KEY },
      body: JSON.stringify({
        company: u.business_name,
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
    const me = byId(id);
    if (!me) return res.status(401).json({ code: 'AUTH', error: 'Unknown business. Please log in again.' });
    const gate = aiGate(me);
    if (gate) return res.status(gate.status).json(gate.body);

    const msg = String(message ?? '').trim().slice(0, 2000);
    if (!msg) return res.status(400).json({ error: 'Type a message first.' });

    let parsed = {};
    try { parsed = JSON.parse(String(data ?? '{}')) || {}; } catch (e) { parsed = {}; }
    delete parsed.admin_clients;

    let adminStr = '';
    const ADMIN_RE = /\b(users?|accounts?|registered|activat\w*|deactivat\w*|expir\w*|subscriptions?|renew\w*|extend|pending|trial|tokens?)\b|compte|utilisateur|abonnement|essai|مستخدم|حساب|اشتراك|تجربة/i;
    if (me.is_admin && ADMIN_RE.test(msg)) {
      const clients = [...accounts]
        .sort((a, b) => (a.active - b.active) || (b.created_at - a.created_at))
        .slice(0, 100)
        .map(c => ({
          id: c.id, email: c.email, phone: c.phone, active: c.active,
          created_at: iso(c.created_at), last_login_at: iso(c.last_login_at), expires_at: iso(c.expires_at),
          subscription_ended: isEnded(c) ? 1 : 0,
          trial: c.is_admin ? null : trialInfo(c)     // { on, limit, used, left }
        }));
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
        company: me.business_name,
        needs: String(needs ?? '').slice(0, 40),
        pages: String(pages ?? '').slice(0, 20000),
        data: dataStr.slice(0, 20000),
        admin_clients: adminStr.slice(0, 40000),
        page: String(page ?? '').slice(0, 100),
        history: Array.isArray(history)
          ? history.slice(-6).map(m => ({ role: m.role, content: String(m.content ?? '').slice(0, 600) }))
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
    await chargeTokens(me, Number(j.tokens) || 2000);   // 2000 = fallback if the AI did not report tokens
    let acts = Array.isArray(j.actions) ? j.actions.slice(0, 40) : [];
    let reply = String(j.reply ?? '');
    const ADMIN_OPS = ['set_user_active', 'set_user_expiry', 'set_user_trial'];
    const adminActs = acts.filter(a => a && ADMIN_OPS.includes(a.op));
    acts = acts.filter(a => !(a && ADMIN_OPS.includes(a.op)));
    if (adminActs.length) {
      const lines = [];
      for (const a of adminActs.slice(0, 40)) {
        if (!me.is_admin) { lines.push('Not allowed: admin only.'); break; }
        const email = String(a.email ?? '').trim().toLowerCase();
        const aid = parseInt(a.id, 10) || 0;
        const t = accounts.find(x => (email && x.email === email) || (aid && x.id === aid));
                if (!t) { lines.push(`No account found for ${email || a.id}.`); continue; }
        if (a.op === 'set_user_trial') {
          await applyTrial(t, {
            limit: a.limit ?? null,
            add: a.add ?? null,
            on: a.on === false || a.on === 'false' ? false : (a.on === true || a.on === 'true' ? true : undefined)
          });
          const ti = trialInfo(t);
          lines.push(`Trial for ${t.email}: ${ti.on ? 'ON' : 'OFF'}, ${ti.used}/${ti.limit} tokens used today`);
          continue;
        }
        const on = a.op === 'set_user_expiry' ? true : (a.active === true || a.active === 'true');
        if (t.id === id && !on) { lines.push('You cannot deactivate your own admin account.'); continue; }
        await setAccess(t.id, { active: on, days: a.days, hours: a.hours, minutes: a.minutes, seconds: a.seconds, date: a.date });
        const parts = [['days', a.days], ['hours', a.hours], ['minutes', a.minutes], ['seconds', a.seconds]]
          .filter(([, v]) => parseInt(v, 10) > 0).map(([k, v]) => `${parseInt(v, 10)} ${k}`);
        const until = !on ? '' : a.date ? ` until ${a.date}` : parts.length ? ' for ' + parts.join(' ') : ' with no end date';
        lines.push(`${on ? 'Activated' : 'Deactivated'} ${t.email}${until}`);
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

    const u = byId(id);
    if (!u) return res.status(401).json({ code: 'AUTH', error: 'Unknown business. Please log in again.' });
        const gate = aiGate(u);
    if (gate) return res.status(gate.status).json(gate.body);
    const r = await fetch(AI_URL + '/erp-import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': AI_KEY },
      body: JSON.stringify({
        company: u.business_name,
        pages: String(pages ?? '[]').slice(0, 15000),
        tables: String(tables ?? '[]').slice(0, 20000),
        text: String(text ?? '').slice(0, 8000),          // <-- the missing comma was here in your old code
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
    const u = byEmail(email);
    if (!u) return res.status(404).json({ error: 'No account with this email.' });
    u.active = on;
    if (on) u.activated_at = Date.now();
    else { u.activated_at = null; u.expires_at = Date.now() - 1000; }
    await saveDb();
    res.json({ ok: true, email, active: !!on });
  } catch (err) {
    console.error('activate error:', err.message);
    res.status(500).json({ error: 'Server error.' });
  }
});

/* ===== ADMIN PANEL (only accounts with is_admin = 1) ===== */
function requireAdmin(req, res, next) {
  requireAuth(req, res, () => {
    const u = byId(req.accountId);
    if (!u || !u.is_admin || !u.active) return res.status(403).json({ error: 'Admin only.' });
    next();
  });
}

app.post('/api/admin/me', requireAuth, (req, res) => {
  const u = byId(req.accountId);
  res.json({ admin: !!(u && u.is_admin && u.active) });
});

app.post('/api/admin/users', requireAdmin, async (req, res) => {
  try {
    await expireOld();
    const users = [...accounts]
      .sort((a, b) => (a.active - b.active) || (b.created_at - a.created_at))
      .map(u => ({
        id: u.id, business_name: u.business_name, owner_name: u.owner_name, email: u.email, phone: u.phone,
        business_type: u.business_type, country: u.country, city: u.city,
        active: u.active, is_admin: u.is_admin,
        created_at: iso(u.created_at), activated_at: iso(u.activated_at),
        last_login_at: iso(u.last_login_at), expires_at: iso(u.expires_at),
        ended: isEnded(u) ? 1 : 0,
        trial: u.is_admin ? null : trialInfo(u)
      }));
    res.json({ users });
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
    if (!byId(id)) return res.status(404).json({ error: 'User not found.' });
    await setAccess(id, { active: !!on, days: req.body?.days, hours: req.body?.hours,
      minutes: req.body?.minutes, seconds: req.body?.seconds, date: req.body?.date });
    res.json({ ok: true, id, active: !!on });
  } catch (err) {
    console.error('set-active error:', err.message);
    res.status(500).json({ error: 'Server error.' });
  }
});
app.post('/api/admin/set-trial', requireAdmin, async (req, res) => {
  try {
    const id = parseInt(req.body?.id, 10);
    const t = byId(id);
    if (!t) return res.status(404).json({ error: 'User not found.' });
    if (t.is_admin) return res.status(400).json({ error: 'Admins have no trial.' });
    await applyTrial(t, {
      limit: req.body?.limit ?? null,
      add: req.body?.add ?? null,
      on: typeof req.body?.on === 'boolean' ? req.body.on : undefined
    });
    res.json({ ok: true, trial: trialInfo(t) });
  } catch (err) {
    console.error('set-trial error:', err.message);
    res.status(500).json({ error: 'Server error.' });
  }
});
/* ================= start ================= */
loadDb();
app.listen(PORT, async () => {
  console.log(`Server running on port ${PORT}`);
  try { await seedAdmin(); } catch (e) { console.error('seed admin failed:', e.message); }
  expireOld();
  setInterval(expireOld, 60000).unref();
});
