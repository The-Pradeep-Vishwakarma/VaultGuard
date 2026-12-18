require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const pool = require('./db');

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) { console.error('JWT_SECRET is missing in .env'); process.exit(1); }

const app = express();
app.use(cors());                          // extension origin is chrome-extension://<id>
app.use(express.json({ limit: '100kb' }));

const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const sign = id => jwt.sign({ sub: String(id) }, JWT_SECRET, { expiresIn: '12h' });

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Missing token' });
  try { req.userId = Number(jwt.verify(token, JWT_SECRET).sub); next(); }
  catch { res.status(401).json({ error: 'Session expired. Please sign in again.' }); }
}

app.get('/api/health', (req, res) => res.json({ ok: true }));

// ---------- Auth ----------
app.post('/api/auth/register', wrap(async (req, res) => {
  const { email, authKey } = req.body;
  if (!email || !authKey || authKey.length < 32)
    return res.status(400).json({ error: 'email and authKey are required' });
  const hash = await bcrypt.hash(authKey, 10);
  try {
    const r = await pool.query(
      'INSERT INTO users(email, auth_hash) VALUES($1, $2) RETURNING id',
      [email.toLowerCase(), hash]);
    res.status(201).json({ token: sign(r.rows[0].id) });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Email already registered' });
    throw e;
  }
}));

app.post('/api/auth/login', wrap(async (req, res) => {
  const { email, authKey } = req.body;
  const r = await pool.query('SELECT id, auth_hash FROM users WHERE email = $1', [String(email || '').toLowerCase()]);
  const ok = r.rows[0] && await bcrypt.compare(String(authKey || ''), r.rows[0].auth_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid email or master password' });
  res.json({ token: sign(r.rows[0].id) });
}));

// ---------- Vault CRUD (every query is scoped to the logged-in user) ----------
const COLS = 'id, title, username, encrypted_password, url, is_compromised, breach_count, last_checked, created_at';
const valid = b => b.title && b.username && b.encrypted_password && b.url;

app.get('/api/passwords', auth, wrap(async (req, res) => {
  const r = await pool.query(`SELECT ${COLS} FROM passwords WHERE user_id = $1 ORDER BY created_at DESC`, [req.userId]);
  res.json(r.rows);
}));

app.post('/api/passwords', auth, wrap(async (req, res) => {
  const b = req.body;
  if (!valid(b)) return res.status(400).json({ error: 'title, username, url and encrypted_password are required' });
  const r = await pool.query(
    `INSERT INTO passwords(user_id, title, username, encrypted_password, url, is_compromised, breach_count, last_checked)
     VALUES($1,$2,$3,$4,$5, COALESCE($6::boolean,false), COALESCE($7::int,0),
            CASE WHEN $6::boolean IS NULL THEN NULL ELSE NOW() END)
     RETURNING ${COLS}`,
    [req.userId, b.title, b.username, b.encrypted_password, b.url, b.is_compromised ?? null, b.breach_count ?? null]);
  res.status(201).json(r.rows[0]);
}));

app.put('/api/passwords/:id', auth, wrap(async (req, res) => {
  const b = req.body;
  if (!valid(b)) return res.status(400).json({ error: 'title, username, url and encrypted_password are required' });
  const r = await pool.query(
    `UPDATE passwords SET title=$3, username=$4, encrypted_password=$5, url=$6,
            is_compromised = COALESCE($7::boolean,false), breach_count = COALESCE($8::int,0),
            last_checked = CASE WHEN $7::boolean IS NULL THEN NULL ELSE NOW() END
     WHERE id=$1 AND user_id=$2 RETURNING ${COLS}`,
    [req.params.id, req.userId, b.title, b.username, b.encrypted_password, b.url, b.is_compromised ?? null, b.breach_count ?? null]);
  if (!r.rowCount) return res.status(404).json({ error: 'Not found' });
  res.json(r.rows[0]);
}));

// Breach audit result only (used by "Run breach audit")
app.patch('/api/passwords/:id/breach', auth, wrap(async (req, res) => {
  const { is_compromised, breach_count } = req.body;
  const r = await pool.query(
    `UPDATE passwords SET is_compromised=$3, breach_count=$4, last_checked=NOW()
     WHERE id=$1 AND user_id=$2 RETURNING ${COLS}`,
    [req.params.id, req.userId, !!is_compromised, Number(breach_count) || 0]);
  if (!r.rowCount) return res.status(404).json({ error: 'Not found' });
  res.json(r.rows[0]);
}));

app.delete('/api/passwords/:id', auth, wrap(async (req, res) => {
  const r = await pool.query('DELETE FROM passwords WHERE id=$1 AND user_id=$2', [req.params.id, req.userId]);
  if (!r.rowCount) return res.status(404).json({ error: 'Not found' });
  res.status(204).end();
}));

app.use((err, req, res, next) => {
  console.error(err);
  const status = err.status || (err.code === '22001' ? 400 : 500);
  res.status(status).json({ error: status === 400 ? 'Invalid input (a field may be too long)' : 'Server error' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`VaultGuard API running on http://localhost:${PORT}`));
