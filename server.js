const express = require('express');
const multer = require('multer');
const path = require('path');
const crypto = require('crypto');
const mysql = require('mysql2/promise');          // NEW

const PORT = process.env.PORT || 3000;
const AI_URL = process.env.AI_SERVICE_URL;
const AI_KEY = process.env.AI_SERVICE_KEY;
const VOICE = process.env.VOICE || 'youssef';
const MAX_KNOWLEDGE_CHARS = 30000;
const SESSION_TTL_MS = 60 * 60 * 1000;

// Keep-alive: Render sets RENDER_EXTERNAL_URL automatically on web services
const SELF_URL = process.env.SELF_URL || process.env.RENDER_EXTERNAL_URL;
const PING_MS = 10 * 60 * 1000; // every 10 minutes (Render sleeps after ~15)

const app = express();
app.use(express.json({ limit: '50kb' }));          // NEW: read JSON bodies

// CORS: must come BEFORE the routes
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// NEW: MySQL (Aiven) connection pool
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || 'defaultdb',
  // Aiven requires SSL. Paste the CA certificate text into DB_CA for full verification,
  // or leave DB_CA empty to connect with SSL without verifying the certificate.
  ssl: process.env.DB_CA
    ? { ca: process.env.DB_CA, rejectUnauthorized: true }
    : { rejectUnauthorized: false },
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
    ) CHARACTER SET utf8mb4
  `);
  console.log('MySQL ready');
}

// NEW: register a business
app.post('/api/register', async (req, res) => {
  try {
    const b = req.body || {};
    const clean = (v, max) => String(v ?? '').trim().slice(0, max);

    const row = {
      business_name: clean(b.business_name, 150),
      owner_name: clean(b.owner_name, 120),
      email: clean(b.email, 150).toLowerCase(),
      phone: clean(b.phone, 40),
      business_type: clean(b.business_type, 40),
      country: clean(b.country, 80),
      city: clean(b.city, 80),
      address: clean(b.address, 255),
      tax_id: clean(b.tax_id, 60),
      currency: clean(b.currency, 3).toUpperCase(),
      employees: Math.max(0, parseInt(b.employees, 10) || 0)
    };

    if (!row.business_name || !row.owner_name) {
      return res.status(400).json({ error: 'Business name and owner name are required.' });
    }
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(row.email)) {
      return res.status(400).json({ error: 'Please enter a valid email.' });
    }
    if (!/^[A-Z]{3}$/.test(row.currency)) {
      return res.status(400).json({ error: 'Currency must be a 3-letter code, like USD or TND.' });
    }

        const [result] = await pool.execute(
      `INSERT INTO erp_businesses
       (business_name, owner_name, email, phone, business_type, country, city, address, tax_id, currency, employees)
       VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
      [row.business_name, row.owner_name, row.email, row.phone, row.business_type,
       row.country, row.city, row.address, row.tax_id, row.currency, row.employees]
    );
    res.json({ ok: true, id: result.insertId });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ error: 'This email is already registered.' });
    }
        console.error('register error:', err.message);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024, files: 5 }
});

// In-memory call sessions                                   // ← NEW (start)
const sessions = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [id, s] of sessions) if (now - s.last > SESSION_TTL_MS) sessions.delete(id);
}, 5 * 60 * 1000).unref();                                   // ← NEW (end)

app.use(express.static(path.join(__dirname, 'public')));     // existing
app.get('/health', (req, res) => res.send('ok'));            // existing

// Turn an uploaded file into plain text for the AI
async function fileToText(file) {
  const name = file.originalname.toLowerCase();
  try {
    if (/\.(txt|md|csv|json)$/.test(name)) return file.buffer.toString('utf8');
    if (name.endsWith('.pdf')) {
      const pdfParse = require('pdf-parse');
      return (await pdfParse(file.buffer)).text;
    }
  } catch (err) {
    console.error('Could not read', file.originalname, err.message);
  }
  return ''; // other types (docx, xlsx...) are skipped for now
}

async function aiPost(route, body, isForm) {                 // ← NEW (start)
  const headers = { 'x-api-key': AI_KEY };
  if (!isForm) headers['Content-Type'] = 'application/json';
  const r = await fetch(AI_URL + route, {
    method: 'POST',
    headers,
    body: isForm ? body : JSON.stringify(body),
    signal: AbortSignal.timeout(60000)
  });
  if (!r.ok) throw new Error(`${route} failed (${r.status})`);
  return r;
}

async function reply(session, message) {
  const r = await aiPost('/chat', {
    prompt: session.prompt,
    knowledge: session.knowledge,
    history: session.history,
    message
  });
  const text = String((await r.json()).reply || '').trim();
  if (!text) throw new Error('The AI returned no text.');
  session.history.push({ role: 'user', content: message });
  session.history.push({ role: 'assistant', content: text });
  session.history = session.history.slice(-12);
  session.last = Date.now();
  return text;
}

async function speak(text) {
  const r = await aiPost('/speak', { text, voice: VOICE });
  return Buffer.from(await r.arrayBuffer()).toString('base64');
}

// Short phrases said while the AI is thinking (edit them to match your language)
const FILLER_TEXTS = [
  'لحظة من فضلك، نثبت في المعلومات.',
  'ثواني برك، نشوف في الملف.',
  'استنى شوية، نتأكد من المعلومة.'
];
let fillersPromise = null; // generated once, then kept in memory (Tapra bills only once)
function getFillers() {
  if (!fillersPromise) {
    fillersPromise = Promise.all(FILLER_TEXTS.map(speak)).catch((e) => {
      fillersPromise = null;
      throw e;
    });
  }
  return fillersPromise;
}

app.get('/api/fillers', async (req, res) => {
  try {
    res.json({ fillers: await getFillers() });
  } catch (err) {
    console.error('fillers error:', err.message);
    res.json({ fillers: [] });
  }
});

// Press "Call": store prompt + files, AI greets the client
app.post('/api/start', upload.array('files', 5), async (req, res) => {
  try {
    const prompt = String(req.body.prompt || '').trim();
    if (!prompt || prompt.length > 2000) {
      return res.status(400).json({ error: 'The prompt is required (max 2000 characters).' });
    }
    let knowledge = '';
    for (const file of req.files || []) {
      const text = await fileToText(file);
      if (text) knowledge += `--- FILE: ${file.originalname} ---\n${text}\n\n`;
    }
        knowledge = knowledge.slice(0, MAX_KNOWLEDGE_CHARS);
    console.log('files:', (req.files || []).length, 'knowledge chars:', knowledge.length);

    if ((req.files || []).length && !knowledge) {
      return res.status(400).json({
        error: 'Could not read the uploaded file. Use .txt, .md, .csv, .json or a text-based .pdf.'
      });
    }

    const session = { prompt, knowledge, history: [], last: Date.now() };
    const text = await reply(session, '[The call just connected. Greet the client and begin.]');
    const audio = await speak(text);

    const sid = crypto.randomUUID();
    sessions.set(sid, session);
    res.json({
      sid, reply: text, audio,
      loaded: (req.files || []).map((f) => f.originalname),
      chars: knowledge.length
    });
  } catch (err) {
    console.error('start error:', err.message);
    res.status(502).json({ error: 'Could not start the call: ' + err.message });
  }
});

// Every time the person finishes talking
app.post('/api/turn', upload.single('audio'), async (req, res) => {
  try {
    const session = sessions.get(String(req.body.sid || ''));
    if (!session) return res.status(404).json({ error: 'Call not found. Please start again.' });
    if (!req.file) return res.status(400).json({ error: 'No audio received.' });

    const fd = new FormData();
    fd.append('audio', new Blob([req.file.buffer], { type: req.file.mimetype }),
      req.file.originalname || 'speech.webm');
    const t = await aiPost('/transcribe', fd, true);
    const heard = String((await t.json()).text || '').trim();
    if (heard.length < 2) return res.json({ heard: '', reply: '', audio: '' });

    const text = await reply(session, heard);
    const audio = await speak(text);
    res.json({ heard, reply: text, audio });
  } catch (err) {
    console.error('turn error:', err.message);
    res.status(502).json({ error: 'The AI request failed: ' + err.message });
  }
});

// Quick check that this version of the code is the one deployed
app.get('/api/register-check', (req, res) => res.json({ ok: true, route: 'register ready' }));

// Unknown routes: answer in JSON so the browser shows which path was missing
app.use((req, res) => {
  res.status(404).json({ error: `Route not found: ${req.method} ${req.path}` });
});

// Upload or other request errors
app.use((err, req, res, next) => {
  res.status(400).json({ error: err.message });
});

// Ping this server and the AI service so neither goes to sleep
function keepAlive() {
  const targets = [SELF_URL, AI_URL]
    .filter(Boolean)
    .map((u) => u.replace(/\/$/, '') + '/health');
  for (const url of targets) {
    fetch(url, { signal: AbortSignal.timeout(60000) })
      .then((r) => console.log('ping', url, r.status))
      .catch((e) => console.error('ping failed', url, e.message));
  }
}
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  initDb().catch((e) => console.error('MySQL init failed:', e.message));   // NEW
  keepAlive();                       // wake the AI service right at startup
  setInterval(keepAlive, PING_MS);   // then every 10 minutes
  // generate the "one moment" fillers now, so they are ready before the first call
  setTimeout(() => getFillers().catch((e) => console.error('filler warmup:', e.message)), 15000);
});
