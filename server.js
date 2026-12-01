const express = require('express');
const mysql = require('mysql2/promise');

const PORT = process.env.PORT || 3000;
const app = express();

app.use(express.json({ limit: '50kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Served-By', 'ledgerline-erp');
  console.log(req.method, req.path, req.headers.origin || '');
  next();
});

// CORS: before the routes
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || 'defaultdb',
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
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);
  console.log('MySQL ready');
}

app.get('/health', (req, res) => res.send('ok'));
app.get('/api/register-check', (req, res) => res.json({ ok: true, route: 'register ready' }));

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
    if (!row.business_name || !row.owner_name)
      return res.status(400).json({ error: 'Business name and owner name are required.' });
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(row.email))
      return res.status(400).json({ error: 'Please enter a valid email.' });
    if (!/^[A-Z]{3}$/.test(row.currency))
      return res.status(400).json({ error: 'Currency must be a 3-letter code, like USD or TND.' });

    const [result] = await pool.execute(
      `INSERT INTO erp_businesses
       (business_name, owner_name, email, phone, business_type, country, city, address, tax_id, currency, employees)
       VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
      [row.business_name, row.owner_name, row.email, row.phone, row.business_type,
       row.country, row.city, row.address, row.tax_id, row.currency, row.employees]
    );
    res.json({ ok: true, id: result.insertId });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY')
      return res.status(409).json({ error: 'This email is already registered.' });
    console.error('register error:', err.message);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

app.use((req, res) => {
  res.status(404).json({ error: `Route not found: ${req.method} ${req.path}` });
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  initDb().catch((e) => console.error('MySQL init failed:', e.message));
});
