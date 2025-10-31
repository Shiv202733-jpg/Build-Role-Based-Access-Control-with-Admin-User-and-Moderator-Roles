// index.js
require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const auth = require('./middleware/auth');
const permit = require('./middleware/permit');

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || 'fallback_secret';

// --- In-memory users (demo). Passwords hashed on server start ---
const rawUsers = [
  { id: '1', username: 'admin', password: 'password123', role: 'admin' },
  { id: '2', username: 'moderator', password: 'modpass123', role: 'moderator' },
  { id: '3', username: 'user', password: 'userpass123', role: 'user' }
];

// Hash passwords once and store
const users = rawUsers.map(u => ({
  id: u.id,
  username: u.username,
  passwordHash: bcrypt.hashSync(u.password, 10),
  role: u.role
}));

// --- Login route: returns JWT with role in payload ---
app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ message: 'username & password required' });

  const user = users.find(u => u.username === username);
  if (!user) return res.status(401).json({ message: 'invalid credentials' });

  const valid = await bcrypt.compare(password, user.passwordHash);
  if (!valid) return res.status(401).json({ message: 'invalid credentials' });

  const payload = { sub: user.id, username: user.username, role: user.role };
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: process.env.JWT_EXPIRES_IN || '1h' });

  res.json({ token, expiresIn: process.env.JWT_EXPIRES_IN || '1h' });
});

// --- Public route ---
app.get('/', (req, res) => res.send('Public endpoint — no token needed'));

// --- User profile (any authenticated user) ---
app.get('/profile', auth, (req, res) => {
  res.json({ message: 'User profile', user: req.user });
});

// --- Moderator route (requires moderator OR admin) ---
app.get('/moderator', auth, permit(['moderator', 'admin']), (req, res) => {
  res.json({ message: 'Moderator content', user: req.user });
});

// --- Admin-only route ---
app.get('/admin', auth, permit('admin'), (req, res) => {
  res.json({ message: 'Admin dashboard', user: req.user });
});

app.listen(PORT, () => {
  console.log(`Server listening on http://localhost:${PORT}`);
  console.log('Demo users: admin/password123 , moderator/modpass123 , user/userpass123');
});
