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
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim().replace(/\/+$/, '')).filter(Boolean);
console.log('Allowed origins:', ALLOWED_ORIGINS.length ? ALLOWED_ORIGINS.join(', ') : '(NONE: set ALLOWED_ORIGINS)');
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin) {
    if (ALLOWED_ORIGINS.includes(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
    } else {
      console.log('CORS blocked origin:', origin);
    }
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Max-Age', '600');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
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
      const acc = byId(parseInt(id, 10));
      const issued = Number(exp) - 7 * 24 * 3600 * 1000;
      if (acc && !(acc.token_after && issued < acc.token_after)) {
        req.accountId = acc.id;
        return next();
      }
    }
  }
  res.status(401).json({ code: 'AUTH', error: 'Please log in again.' });
}
app.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.path !== '/health') console.log(req.method, req.path, req.headers.origin || '');   // pings do not fill the logs
  next();
});


/* =====================================================================
   JAVASCRIPT DATABASE (replaces MySQL)
   All accounts live in the `accounts` array and are saved to a JSON file.
   Dates are stored as milliseconds (Date.now()) and sent out as ISO text.
   ===================================================================== */
const SUPABASE_URL = String(process.env.SUPABASE_URL || '').replace(/\/rest\/v1\/?$/, '').replace(/\/+$/, '');
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_KEY;
const sbHeaders = { apikey: SUPABASE_KEY, Authorization: 'Bearer ' + SUPABASE_KEY, 'Content-Type': 'application/json' };
let accounts = [];
let nextId = 1;
let writing = Promise.resolve();

async function loadDb() {
  if (!SUPABASE_URL || !SUPABASE_KEY) {
    console.error('SUPABASE_URL and SUPABASE_SERVICE_KEY are required');
    process.exit(1);
  }
  let role = 'unknown';
  if (SUPABASE_KEY.startsWith('sb_secret_')) role = 'service_role';
  else if (SUPABASE_KEY.startsWith('sb_publishable_')) role = 'anon';
  else { try { role = JSON.parse(Buffer.from(SUPABASE_KEY.split('.')[1], 'base64url').toString()).role; } catch (e) { /* keep unknown */ } }
  console.log('Supabase key role:', role);
  if (role === 'anon') {
    console.error('WRONG KEY: SUPABASE_SERVICE_KEY is the anon/publishable key. Use the service_role (secret) key, otherwise accounts cannot be saved.');
    process.exit(1);
  }
  const all = [];
  for (let from = 0; ; from += 1000) {          // Supabase returns at most 1000 rows per request
    const r = await fetch(`${SUPABASE_URL}/rest/v1/accounts?select=data&order=id&limit=1000&offset=${from}`, { headers: sbHeaders });
    if (!r.ok) throw new Error('Supabase load failed: ' + r.status + ' ' + await r.text());
    const rows = await r.json();
    all.push(...rows.map(x => x.data));
    if (rows.length < 1000) break;
  }
  accounts = all;
  nextId = Math.max(0, ...accounts.map(a => a.id)) + 1;
  accounts.forEach(a => {
    if (a.tokens == null) a.tokens = (a.active && !a.is_admin) ? 1000000 : 0;
    delete a.expires_at;
  });
  console.log('Supabase database ready -', accounts.length, 'account(s)');
}
// writes are queued so two saves never overlap
function saveDb(only) {
  const list = only ? [].concat(only) : accounts;      // saveDb(u) = just that account
  const rows = JSON.parse(JSON.stringify(list)).map(a => ({ id: a.id, data: a }));
  const job = writing.then(async () => {
    for (let i = 0; i < rows.length; i += 500) {
      const r = await fetch(`${SUPABASE_URL}/rest/v1/accounts?on_conflict=id`, {
        method: 'POST',
        headers: { ...sbHeaders, Prefer: 'resolution=merge-duplicates,return=minimal' },
        body: JSON.stringify(rows.slice(i, i + 500))
      });
      if (!r.ok) throw new Error('Supabase save failed: ' + r.status + ' ' + await r.text());
    }
  });
  writing = job.catch(e => console.error('db save error:', e.message));   // keeps the queue alive
  return job;                                                              // callers now see the error
}
const iso = ms => ms == null ? null : new Date(ms).toISOString();
const tokensLeft = u => Math.max(0, Math.round(u.tokens || 0));
const isEnded = u => !u.is_admin && !!u.active && tokensLeft(u) <= 0;   // paid, but out of tokens
const hasAccess = u => !!u.is_admin || (!!u.active && tokensLeft(u) > 0) || trialOn(u);
const byEmail = email => accounts.find(a => a.email === email);
const byId = id => accounts.find(a => a.id === id);

/* ---------- FREE TRIAL (tokens per day) ---------- */
const TRIAL_DAILY = Number(process.env.TRIAL_DAILY_TOKENS || 50000);
const NEW_USER_TOKENS = Number(process.env.NEW_USER_TOKENS || 50000);   // tokens every new account starts with
const dayKey = () => new Date().toISOString().slice(0, 10);
// on trial = never paid/activated, not an admin, and not switched off by the admin
const trialOn = u => !u.is_admin && !u.active && !u.deactivated && u.trial_on !== false;
function trialRoll(u) {                       // new day = counter back to zero
  if (u.trial_day !== dayKey()) { u.trial_day = dayKey(); u.trial_used = 0; u.trial_bonus = 0; }
}
function trialInfo(u) {
  trialRoll(u);
  const limit = Math.max(0, (u.trial_limit ?? TRIAL_DAILY) + (u.trial_bonus || 0));  const used = u.trial_used || 0;
  return { on: trialOn(u), limit, used, left: Math.max(0, limit - used) };
}
// null = allowed, otherwise { status, body } to send back
function aiGate(u) {
  if (u.is_admin) return null;
  if (u.active) {                             // paid: token balance
    if (tokensLeft(u) > 0) return null;
    return { status: 403, body: { code: 'TOKENS_END',
      error: 'Your tokens are finished. Contact insidebeing7@gmail.com to buy more.' } };
  }
  if (trialOn(u)) {
    const t = trialInfo(u);
    if (t.left > 0) return null;
    return { status: 403, body: { code: 'TRIAL_END',
      error: `Free trial finished for today (${t.limit.toLocaleString('en-US')} tokens used). Upgrade to keep using the AI: contact insidebeing7@gmail.com.` } };
  }
  return { status: 403, body: { code: 'LIMITED',
    error: 'Your subscription has ended. Contact insidebeing7@gmail.com to renew.' } };
}
async function chargeTokens(u, n) {
  const cost = Math.max(0, Math.round(n) || 0);
  if (u.is_admin) return;
  if (u.active) {                             // paid: subtract from the balance
    u.tokens = Math.max(0, tokensLeft(u) - cost);
  } else if (trialOn(u)) {                    // trial: daily counter
    trialRoll(u);
    u.trial_used = (u.trial_used || 0) + cost;
  } else return;
  try { await saveDb(u); }                    // the user already got the answer: never fail now
  catch (e) { console.error('charge save failed:', e.message); }
}
// admin control: { limit: daily limit, add: extra tokens for today, on: true/false }
async function applyTrial(u, { limit, add, sub, reset, clear, on, used }) {
  trialRoll(u);
  const n = v => Math.max(0, parseInt(v, 10) || 0);
  if (on === false) u.trial_on = false;
  if (on === true || limit != null || add != null) {
    u.trial_on = true;
    if (!u.active) u.deactivated = false;     // lets a deactivated account have a trial again
  }
  if (limit != null) { u.trial_limit = n(limit); u.trial_bonus = 0; }   // CHANGED
  if (used != null) u.trial_used = n(used);                              // NEW
  if (add != null) u.trial_bonus = (u.trial_bonus || 0) + n(add);
  if (sub != null) u.trial_bonus = (u.trial_bonus || 0) - n(sub);
  if (reset) u.trial_used = 0;                           // give the full day again
  if (clear) u.trial_used = trialInfo(u).limit;          // nothing left for today
  await saveDb();
}

// activate / deactivate one account. tokens = set the balance, add = add to the balance
async function setAccess(id, { active, tokens, add }) {
  const u = byId(id); if (!u) return;
  if (active === false) {
    u.active = 0; u.activated_at = null; u.deactivated = true;
    return saveDb();
  }
  u.active = 1; u.deactivated = false; u.activated_at = Date.now();
  if (tokens != null) u.tokens = Math.max(0, parseInt(tokens, 10) || 0);
  else if (add != null) u.tokens = tokensLeft(u) + Math.max(0, parseInt(add, 10) || 0);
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
      active: 1, activated_at: Date.now(), is_admin: 1, last_login_at: null, tokens: 0 };
    accounts.push(u);
    console.log('Admin account created:', email);
  } else {
    u.is_admin = 1; u.active = 1; u.activated_at = u.activated_at || Date.now();
    console.log('Admin account found, password synced from ADMIN_PASSWORD:', email);
  }
  u.password_hash = await hashPassword(pw);   // always matches the Render variable
  await saveDb();
}

/* ================= routes ================= */
app.get('/health', (req, res) => res.send('ok'));
app.get('/api/register-check', (req, res) => res.json({ ok: true, route: 'register ready' }));
app.get('/api/ai-check', requireAuth, (req, res) => res.json({
  ai_url_set: !!process.env.AI_URL,
  ai_key_set: !!process.env.AI_SERVICE_KEY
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
      active: 1, activated_at: Date.now(), is_admin: 0, last_login_at: null,
      tokens: NEW_USER_TOKENS, tokens_total: NEW_USER_TOKENS
    };
    accounts.push(u);
    try { await saveDb(); }
    catch (e) { accounts.splice(accounts.indexOf(u), 1); throw e; }
    res.json({ ok: true, id: u.id, active: true });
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
     const email = String(req.body?.username ?? req.body?.email ?? '').trim().toLowerCase().slice(0, 150);
    const password = String(req.body?.password ?? '').slice(0, 100);
    if (tooMany('login-ip:' + req.ip, 20) || tooMany('login:' + email))
      return res.status(429).json({ error: 'Too many tries. Wait a minute.' });
        const u = byEmail(email);
    const passOk = await checkPassword(password, u ? u.password_hash : DUMMY_HASH);
    if (!u || !passOk) return res.status(401).json({ error: 'Wrong email or password.' });
    u.last_login_at = Date.now();
    saveDb(u).catch(e => console.error('login save failed:', e.message));   // login must work even if the save fails
    res.json({ ok: true, token: makeToken(u.id), business: {
      id: u.id, business_name: u.business_name, currency: u.currency, business_type: u.business_type,
                      country: u.country, city: u.city, active: true, ai: !aiGate(u), ended: isEnded(u),
      tokens: u.is_admin ? null : tokensLeft(u),
      trial: trialInfo(u)
    } });
  } catch (err) {
    console.error('login error:', err.message);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

app.post('/api/subscription', requireAuth, async (req, res) => {
  try {
        const u = byId(req.accountId);
    if (!u) return res.status(401).json({ code: 'AUTH', error: 'Please log in again.' });
        res.json({ ok: true, active: true, ai: !aiGate(u), trial: trialInfo(u),
      tokens: (u.is_admin || !u.active) ? null : tokensLeft(u) });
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
    u.token_after = Date.now();                 // every older login token stops working
    await saveDb(u);
    res.json({ ok: true, token: makeToken(u.id) });   // the current browser gets a fresh one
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

    const msg = String(message ?? '').trim().slice(0, 20000);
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
        await chargeTokens(u, 2000);   // /erp-chat does not report tokens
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

    const me = byId(id);
    if (!me) return res.status(401).json({ code: 'AUTH', error: 'Unknown business. Please log in again.' });
    const gate = aiGate(me);
    if (gate) return res.status(gate.status).json(gate.body);

    const msg = String(message ?? '').trim().slice(0, 20000);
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
          created_at: iso(c.created_at), last_login_at: iso(c.last_login_at),
          tokens_left: c.is_admin ? null : tokensLeft(c),
          tokens_finished: isEnded(c) ? 1 : 0,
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
        data: dataStr.slice(0, 30000),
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
    const ADMIN_OPS = ['set_user_active', 'set_user_tokens', 'set_user_trial'];
    const adminActs = acts.filter(a => a && ADMIN_OPS.includes(a.op));
    acts = acts.filter(a => !(a && ADMIN_OPS.includes(a.op)));
    if (adminActs.length && !me.is_admin) reply += '\n- Not allowed: admin only.';
    // nothing is changed here: the manager must confirm first (see /api/admin/apply-actions)
    res.json({ reply, actions: acts, adminPending: me.is_admin ? adminActs : [], truncated: !!j.truncated });
  } catch (err) {
    console.error('agent error:', err.message, err.cause ? String(err.cause) : '');
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// runs the AI's account changes ONLY after the manager pressed OK
app.post('/api/admin/apply-actions', requireAdmin, async (req, res) => {
  try {
    const acts = (Array.isArray(req.body?.actions) ? req.body.actions : []).slice(0, 40)
      .filter(a => a && ['set_user_active', 'set_user_tokens', 'set_user_trial'].includes(a.op));
    const lines = [];
    for (const a of acts) {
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
      const on = a.op === 'set_user_tokens' ? true : (a.active === true || a.active === 'true');
      if (t.id === req.accountId && !on) { lines.push('You cannot deactivate your own admin account.'); continue; }
      await setAccess(t.id, { active: on, tokens: a.tokens ?? null, add: a.add ?? null });
      const n = v => Number(v).toLocaleString('en-US');
      const detail = !on ? '' : a.tokens != null ? ` with ${n(a.tokens)} tokens` : a.add != null ? ` +${n(a.add)} tokens` : '';
      lines.push(`${on ? 'Activated' : 'Deactivated'} ${t.email}${detail} (balance: ${n(tokensLeft(t))})`);
    }
    res.json({ reply: lines.map(l => '- ' + l).join('\n') || 'Nothing to change.' });
  } catch (err) {
    console.error('apply-actions error:', err.message);
    res.status(500).json({ error: 'Server error.' });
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
    await chargeTokens(u, Number(j.tokens) || 3000);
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
    if (on) { u.activated_at = Date.now(); u.deactivated = false; }
    else { u.activated_at = null; u.deactivated = true; }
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
    const users = [...accounts]
      .sort((a, b) => (a.active - b.active) || (b.created_at - a.created_at))
      .map(u => ({
        id: u.id, business_name: u.business_name, owner_name: u.owner_name, email: u.email, phone: u.phone,
        business_type: u.business_type, country: u.country, city: u.city,
        active: u.active, is_admin: u.is_admin,
        created_at: iso(u.created_at), activated_at: iso(u.activated_at),
        last_login_at: iso(u.last_login_at),
        tokens: u.is_admin ? null : tokensLeft(u),
        tokens_total: u.is_admin ? null : (u.tokens_total ?? tokensLeft(u)),   // NEW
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
    await setAccess(id, { active: !!on, tokens: req.body?.tokens ?? null, add: req.body?.add ?? null });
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
      used: req.body?.used ?? null,          // NEW
      add: req.body?.add ?? null,
      sub: req.body?.sub ?? null,
      reset: req.body?.reset === true,
      clear: req.body?.clear === true,
      on: typeof req.body?.on === 'boolean' ? req.body.on : undefined
    });
    res.json({ ok: true, trial: trialInfo(t) });
  } catch (err) {
    console.error('set-trial error:', err.message);
    res.status(500).json({ error: 'Server error.' });
  }
});
app.post('/api/admin/set-tokens', requireAdmin, async (req, res) => {
  try {
    const t = byId(parseInt(req.body?.id, 10));
    if (!t) return res.status(404).json({ error: 'User not found.' });
    if (t.is_admin) return res.status(400).json({ error: 'Admins have no token balance.' });
    const n = v => Math.max(0, parseInt(v, 10) || 0);
    let bal = tokensLeft(t);
    if (req.body?.total != null) {
      t.tokens_total = n(req.body.total);
    } else if (req.body?.left != null || req.body?.set != null || req.body?.clear === true
            || req.body?.add != null || req.body?.sub != null) {
      if (req.body?.clear === true) bal = 0;
      else if (req.body?.left != null) bal = n(req.body.left);
      else if (req.body?.set != null) bal = n(req.body.set);
      else if (req.body?.add != null) bal += n(req.body.add);
      else bal = Math.max(0, bal - n(req.body.sub));
      t.tokens = bal;
      if (t.tokens_total == null) t.tokens_total = bal;   // first time: balance = initial amount
    } else return res.status(400).json({ error: 'Nothing to change.' });
    await saveDb();
    res.json({ ok: true, tokens: tokensLeft(t), tokens_total: t.tokens_total ?? tokensLeft(t) });
  } catch (err) {
    console.error('set-tokens error:', err.message);
    res.status(500).json({ error: 'Server error.' });
  }
});
/* ================= crash guards ================= */
process.on('unhandledRejection', e => console.error('unhandledRejection:', (e && e.message) || e));
process.on('uncaughtException', e => console.error('uncaughtException:', (e && e.stack) || e));

app.use((req, res) => res.status(404).json({ error: 'Not found' }));
app.use((err, req, res, next) => {          // bad JSON, body too big, any thrown error: always JSON, never a crash
  if (res.headersSent) return next(err);
  const bad = err && (err.type === 'entity.parse.failed' || err.type === 'entity.too.large');
  console.error('express error:', err && err.message);
  res.status(bad ? 400 : 500).json({ error: bad ? 'Bad request.' : 'Server error.' });
});

/* ================= keep the AI server awake (Render free sleeps after ~15 min) ================= */
function keepAIAwake() {
  if (!AI_URL) return;
  const ping = () => fetch(AI_URL + '/health', { signal: AbortSignal.timeout(70000) })
    .then(r => console.log('AI ping:', r.status))
    .catch(e => console.log('AI ping failed:', e.message));
  ping();
  setInterval(ping, 10 * 60 * 1000);        // every 10 minutes
}

/* ================= start ================= */
(async () => {
  for (let i = 1; ; i++) {                  // Supabase may be slow for a moment: retry instead of dying
    try { await loadDb(); break; }
    catch (e) {
      console.error(`loadDb attempt ${i} failed:`, e.message);
      if (i >= 5) throw e;
      await new Promise(r => setTimeout(r, 3000 * i));
    }
  }
  await seedAdmin();                       // this writes to Supabase, so it doubles as a write test
  console.log('Supabase write test OK');
  app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
  keepAIAwake();
})().catch(e => { console.error('startup failed:', e.message); process.exit(1); });
