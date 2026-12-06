const express = require('express');
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const { Server } = require('socket.io');
const { Pool } = require('pg');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

// Allow cross-origin requests from GitHub Pages / PWABuilder Android app
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Optional Cloud PostgreSQL (Neon / Supabase / Render Postgres) via DATABASE_URL
const DATABASE_URL = (process.env.DATABASE_URL || '').trim();
let pgPool = null;
let dbReady = false;

async function initDatabase() {
  if (!DATABASE_URL) {
    console.log('DATABASE_URL not set; using in-memory user store.');
    return;
  }
  try {
    const isLocal = DATABASE_URL.includes('localhost') || DATABASE_URL.includes('127.0.0.1');
    pgPool = new Pool({
      connectionString: DATABASE_URL,
      ssl: isLocal ? false : { rejectUnauthorized: false }
    });
    await pgPool.query(`
      CREATE TABLE IF NOT EXISTS ludo_users (
        phone VARCHAR(15) PRIMARY KEY,
        name VARCHAR(40) NOT NULL,
        pin_hash TEXT NOT NULL,
        dob_hash TEXT NOT NULL,
        failed_attempts INT DEFAULT 0,
        locked_until BIGINT DEFAULT 0,
        created_at BIGINT NOT NULL
      );
    `);
    dbReady = true;
    console.log('Connected to PostgreSQL cloud database (ludo_users ready).');
  } catch (err) {
    console.error('PostgreSQL init error (falling back to in-memory store):', err.message);
    pgPool = null;
    dbReady = false;
  }
}
initDatabase();

// In-memory fallback & live room stores
const usersStore = new Map();
const rooms = new Map();
const chatHistoryStore = new Map();
const matchQueue = []; // [{ socketId, user, gameType, queuedAt }]

function normalizePhone(raw) {
  const digits = String(raw || '').replace(/\D/g, '');
  if (digits.length === 10) return digits;
  if (digits.length > 10) return digits.slice(-10);
  return digits;
}

function isValidIndianPhone(phone) {
  return /^[6-9]\d{9}$/.test(phone) && !/^(\d)\1{9}$/.test(phone);
}

function isValidPin(pin) {
  return /^\d{4,6}$/.test(String(pin || '').trim());
}

function isValidDob(dob) {
  return /^\d{4}-\d{2}-\d{2}$/.test(String(dob || '').trim());
}

function hashSecret(value, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(String(value), salt, 32).toString('hex');
  return `${salt}:${derived}`;
}

function verifySecret(value, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, expectedHex] = stored.split(':');
  const derived = crypto.scryptSync(String(value), salt, 32);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

async function dbGetUser(phone) {
  if (dbReady && pgPool) {
    const { rows } = await pgPool.query(
      'SELECT phone, name, pin_hash AS "pinHash", dob_hash AS "dobHash", failed_attempts AS "failedAttempts", locked_until AS "lockedUntil", created_at AS "createdAt" FROM ludo_users WHERE phone = $1',
      [phone]
    );
    if (!rows[0]) return null;
    return {
      ...rows[0],
      failedAttempts: Number(rows[0].failedAttempts || 0),
      lockedUntil: Number(rows[0].lockedUntil || 0),
      createdAt: Number(rows[0].createdAt || 0)
    };
  }
  return usersStore.get(phone) || null;
}

async function dbCreateUser(user) {
  if (dbReady && pgPool) {
    await pgPool.query(
      'INSERT INTO ludo_users (phone, name, pin_hash, dob_hash, failed_attempts, locked_until, created_at) VALUES ($1, $2, $3, $4, 0, 0, $5)',
      [user.phone, user.name, user.pinHash, user.dobHash, user.createdAt]
    );
    return;
  }
  usersStore.set(user.phone, user);
}

async function dbUpdateAttempts(phone, failedAttempts, lockedUntil) {
  if (dbReady && pgPool) {
    await pgPool.query(
      'UPDATE ludo_users SET failed_attempts = $1, locked_until = $2 WHERE phone = $3',
      [failedAttempts, lockedUntil, phone]
    );
    return;
  }
  const u = usersStore.get(phone);
  if (u) { u.failedAttempts = failedAttempts; u.lockedUntil = lockedUntil; }
}

async function dbUpdatePin(phone, pinHash) {
  if (dbReady && pgPool) {
    await pgPool.query(
      'UPDATE ludo_users SET pin_hash = $1, failed_attempts = 0, locked_until = 0 WHERE phone = $2',
      [pinHash, phone]
    );
    return;
  }
  const u = usersStore.get(phone);
  if (u) { u.pinHash = pinHash; u.failedAttempts = 0; u.lockedUntil = 0; }
}

app.get('/health', async (_req, res) => {
  let usersCount = usersStore.size;
  if (dbReady && pgPool) {
    try {
      const r = await pgPool.query('SELECT COUNT(*)::int AS cnt FROM ludo_users');
      usersCount = r.rows[0]?.cnt ?? 0;
    } catch {}
  }
  res.json({
    ok: true,
    authMode: 'pin-dob',
    database: dbReady ? 'postgres' : 'memory',
    usersCount,
    rooms: rooms.size,
    queueSize: matchQueue.length
  });
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const phone = normalizePhone(req.body?.phone);
    const name = String(req.body?.name || '').trim().slice(0, 24);
    const pin = String(req.body?.pin || '').trim();
    const dob = String(req.body?.dob || '').trim();

    if (!isValidIndianPhone(phone)) {
      return res.status(400).json({ ok: false, error: 'Enter a valid 10-digit Indian mobile number.' });
    }
    if (!isValidPin(pin)) {
      return res.status(400).json({ ok: false, error: 'Passkey must be 4 to 6 numeric digits.' });
    }
    if (!isValidDob(dob)) {
      return res.status(400).json({ ok: false, error: 'Select a valid Date of Birth.' });
    }

    const existing = await dbGetUser(phone);
    if (existing) {
      return res.status(409).json({ ok: false, error: 'Number already registered. Please Login or Reset Passkey.' });
    }

    const finalName = name || `Player ${phone.slice(-4)}`;
    await dbCreateUser({
      name: finalName,
      phone,
      pinHash: hashSecret(pin),
      dobHash: hashSecret(dob),
      failedAttempts: 0,
      lockedUntil: 0,
      createdAt: Date.now()
    });

    return res.json({ ok: true, user: { name: finalName, phone } });
  } catch (err) {
    console.error('Register error:', err);
    return res.status(500).json({ ok: false, error: 'Registration failed on server.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const phone = normalizePhone(req.body?.phone);
    const pin = String(req.body?.pin || '').trim();

    if (!isValidIndianPhone(phone) || !isValidPin(pin)) {
      return res.status(400).json({ ok: false, error: 'Enter a valid 10-digit mobile number and 4–6 digit passkey.' });
    }

    const user = await dbGetUser(phone);
    if (!user) {
      return res.status(404).json({ ok: false, error: 'Account not found. Tap Create Account to register.' });
    }

    if (user.lockedUntil && Date.now() < user.lockedUntil) {
      const mins = Math.ceil((user.lockedUntil - Date.now()) / 60000);
      return res.status(429).json({ ok: false, error: `Too many wrong attempts. Try again in ${mins} min or reset with DOB.` });
    }

    if (!verifySecret(pin, user.pinHash)) {
      let failed = (user.failedAttempts || 0) + 1;
      let lockedUntil = 0;
      if (failed >= 5) {
        lockedUntil = Date.now() + 5 * 60 * 1000;
        failed = 0;
      }
      await dbUpdateAttempts(phone, failed, lockedUntil);
      return res.status(401).json({ ok: false, error: 'Incorrect passkey. Use Forgot Passkey (DOB) if needed.' });
    }

    await dbUpdateAttempts(phone, 0, 0);
    return res.json({ ok: true, user: { name: user.name, phone: user.phone } });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ ok: false, error: 'Login failed on server.' });
  }
});

app.post('/api/auth/reset-pin', async (req, res) => {
  try {
    const phone = normalizePhone(req.body?.phone);
    const dob = String(req.body?.dob || '').trim();
    const newPin = String(req.body?.newPin || '').trim();

    if (!isValidIndianPhone(phone) || !isValidDob(dob) || !isValidPin(newPin)) {
      return res.status(400).json({ ok: false, error: 'Enter mobile number, valid DOB, and a 4–6 digit new passkey.' });
    }

    const user = await dbGetUser(phone);
    if (!user) {
      return res.status(404).json({ ok: false, error: 'Account not found for this mobile number.' });
    }

    if (!verifySecret(dob, user.dobHash)) {
      return res.status(401).json({ ok: false, error: 'Date of Birth does not match our record.' });
    }

    await dbUpdatePin(phone, hashSecret(newPin));
    return res.json({ ok: true, user: { name: user.name, phone: user.phone }, message: 'Passkey updated successfully.' });
  } catch (err) {
    console.error('Reset PIN error:', err);
    return res.status(500).json({ ok: false, error: 'Passkey reset failed on server.' });
  }
});

app.post('/api/invite', (req, res) => {
  const { hostPhone, partnerPhone, roomCode } = req.body || {};
  if (!hostPhone || !partnerPhone || !roomCode) {
    return res.status(400).json({ error: 'hostPhone, partnerPhone, and roomCode are required' });
  }
  if (!rooms.has(roomCode)) {
    rooms.set(roomCode, { players: [], createdAt: Date.now() });
  }
  return res.json({ ok: true, roomCode, inviteUrl: `/#room=${roomCode}&invite=${partnerPhone}` });
});

app.get('/api/chat/:roomCode', (req, res) => {
  res.json({ messages: chatHistoryStore.get(req.params.roomCode) || [] });
});

function removeFromQueue(socketId) {
  for (let i = matchQueue.length - 1; i >= 0; i--) {
    if (matchQueue[i].socketId === socketId) matchQueue.splice(i, 1);
  }
}

io.on('connection', (socket) => {
  socket.on('join-room', ({ roomCode, user }) => {
    if (!roomCode) return;
    const code = String(roomCode).toUpperCase();
    socket.join(code);
    socket.data.roomCode = code;
    if (!rooms.has(code)) rooms.set(code, { players: [], createdAt: Date.now() });
    const room = rooms.get(code);
    if (user && !room.players.some(p => p.phone === user.phone && p.socketId === socket.id)) {
      room.players = room.players.filter(p => p.phone !== user.phone);
      room.players.push({ ...user, socketId: socket.id });
    }
    io.to(code).emit('room-update', room.players);
    socket.to(code).emit('partner-joined', { user, roomCode: code });
  });

  socket.on('find-match', ({ user, gameType }) => {
    const cleanType = gameType === 'classic' ? 'classic' : 'gifts';
    const cleanUser = {
      name: String(user?.name || 'Player').slice(0, 24),
      phone: String(user?.phone || `anon_${socket.id.slice(0, 6)}`)
    };
    removeFromQueue(socket.id);

    let opponentEntry = null;
    for (let i = 0; i < matchQueue.length; i++) {
      const candidate = matchQueue[i];
      const candSocket = io.sockets.sockets.get(candidate.socketId);
      if (!candSocket || candidate.socketId === socket.id) {
        matchQueue.splice(i, 1);
        i--;
        continue;
      }
      if ((candidate.gameType || 'gifts') === cleanType) {
        matchQueue.splice(i, 1);
        opponentEntry = { entry: candidate, socket: candSocket };
        break;
      }
    }

    if (!opponentEntry) {
      matchQueue.push({ socketId: socket.id, user: cleanUser, gameType: cleanType, queuedAt: Date.now() });
      socket.emit('match-searching', { queueSize: matchQueue.length, gameType: cleanType });
      return;
    }

    const roomCode = `RND-${crypto.randomInt(1000, 9999)}`;
    const p1 = opponentEntry.entry.user;
    const p2 = cleanUser;
    const seats = [
      { color: 'red', name: p1.name, phone: p1.phone },
      { color: 'green', name: p2.name, phone: p2.phone }
    ];

    rooms.set(roomCode, { players: [p1, p2], gameType: cleanType, createdAt: Date.now(), isRandom: true });
    opponentEntry.socket.join(roomCode);
    socket.join(roomCode);
    opponentEntry.socket.data.roomCode = roomCode;
    socket.data.roomCode = roomCode;

    opponentEntry.socket.emit('match-found', { roomCode, seatIdx: 0, partner: p2, seats, gameType: cleanType });
    socket.emit('match-found', { roomCode, seatIdx: 1, partner: p1, seats, gameType: cleanType });
  });

  socket.on('cancel-match', () => {
    removeFromQueue(socket.id);
    socket.emit('match-cancelled');
  });

  socket.on('game-action', ({ roomCode, action }) => {
    if (roomCode && action) {
      socket.to(String(roomCode).toUpperCase()).emit('game-action', action);
    }
  });

  socket.on('chat-message', ({ roomCode, message }) => {
    if (!roomCode || !message) return;
    const code = String(roomCode).toUpperCase();
    const history = chatHistoryStore.get(code) || [];
    history.push(message);
    if (history.length > 200) history.shift();
    chatHistoryStore.set(code, history);
    socket.to(code).emit('chat-message', message);
  });

  socket.on('disconnect', () => {
    removeFromQueue(socket.id);
    const code = socket.data?.roomCode;
    if (code) {
      socket.to(code).emit('partner-left', { roomCode: code });
    }
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Ludo Partner server running on port ${PORT}`));
