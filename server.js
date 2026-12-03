const express = require('express');
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const { Server } = require('socket.io');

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

// Authkey.io Configuration (set in Render / hosting environment variables)
const AUTHKEY_API_KEY = (process.env.AUTHKEY_API_KEY || '').trim();
const AUTHKEY_SID = (process.env.AUTHKEY_SID || '').trim(); // SMS Template ID
const AUTHKEY_WID = (process.env.AUTHKEY_WID || '').trim(); // WhatsApp Template ID
const AUTHKEY_DEFAULT_CHANNEL = (process.env.AUTHKEY_CHANNEL || 'sms').toLowerCase();
const AUTHKEY_COUNTRY_CODE = (process.env.AUTHKEY_COUNTRY_CODE || '91').replace(/\D/g, '') || '91';
const AUTHKEY_OTP_VAR = (process.env.AUTHKEY_OTP_VAR || 'otp').trim();
const AUTHKEY_USE_2FA = String(process.env.AUTHKEY_USE_2FA || 'false').toLowerCase() === 'true';

// In-memory stores (swap for Redis/PostgreSQL in multi-instance production)
const rooms = new Map();
const chatHistoryStore = new Map();
const otpStore = new Map();
const matchQueue = []; // [{ socketId, user, queuedAt }]

const OTP_TTL_MS = 5 * 60 * 1000;
const OTP_COOLDOWN_MS = 30 * 1000;
const OTP_MAX_ATTEMPTS = 5;

function normalizePhone(raw) {
  const digits = String(raw || '').replace(/\D/g, '');
  if (digits.length === 10) return digits;
  if (digits.length > 10) return digits.slice(-10);
  return digits;
}

function isValidIndianPhone(phone) {
  return /^[6-9]\d{9}$/.test(phone) && !/^(\d)\1{9}$/.test(phone);
}

app.get('/health', (_req, res) => {
  res.json({
    ok: true,
    rooms: rooms.size,
    queueSize: matchQueue.length,
    authkeyConfigured: Boolean(AUTHKEY_API_KEY),
    channels: {
      sms: Boolean(AUTHKEY_API_KEY && AUTHKEY_SID),
      whatsapp: Boolean(AUTHKEY_API_KEY && AUTHKEY_WID)
    }
  });
});

app.get('/api/otp/status', (_req, res) => {
  res.json({
    configured: Boolean(AUTHKEY_API_KEY),
    defaultChannel: AUTHKEY_DEFAULT_CHANNEL,
    smsReady: Boolean(AUTHKEY_API_KEY && AUTHKEY_SID),
    whatsappReady: Boolean(AUTHKEY_API_KEY && AUTHKEY_WID)
  });
});

app.post('/api/otp/send', async (req, res) => {
  try {
    const phone = normalizePhone(req.body?.phone);
    const name = String(req.body?.name || 'Player').trim().slice(0, 40) || 'Player';
    const requestedChannel = String(req.body?.channel || AUTHKEY_DEFAULT_CHANNEL).toLowerCase();
    const channel = requestedChannel === 'whatsapp' ? 'whatsapp' : 'sms';

    if (!isValidIndianPhone(phone)) {
      return res.status(400).json({ ok: false, error: 'Enter a valid 10-digit Indian mobile number.' });
    }

    const existing = otpStore.get(phone);
    if (existing && Date.now() - existing.lastSentAt < OTP_COOLDOWN_MS) {
      const waitSec = Math.ceil((OTP_COOLDOWN_MS - (Date.now() - existing.lastSentAt)) / 1000);
      return res.status(429).json({ ok: false, error: `Please wait ${waitSec}s before requesting another OTP.`, waitSec });
    }

    const otp = String(crypto.randomInt(1000, 10000));

    // Demo fallback if AUTHKEY_API_KEY is not configured yet
    if (!AUTHKEY_API_KEY) {
      otpStore.set(phone, { otp, channel, logId: null, expiresAt: Date.now() + OTP_TTL_MS, lastSentAt: Date.now(), attempts: 0 });
      return res.json({ ok: true, mode: 'demo', channel, otp, expiresIn: 300 });
    }

    if (channel === 'whatsapp') {
      if (!AUTHKEY_WID) {
        return res.status(400).json({ ok: false, error: 'AUTHKEY_WID is not configured on the server for WhatsApp OTP.' });
      }
      const params = new URLSearchParams({
        authkey: AUTHKEY_API_KEY,
        mobile: phone,
        country_code: AUTHKEY_COUNTRY_CODE,
        wid: AUTHKEY_WID,
        [AUTHKEY_OTP_VAR]: otp,
        name
      });
      const resp = await fetch(`https://console.authkey.io/restapi/request.php?${params.toString()}`);
      const text = await resp.text();
      if (!resp.ok) {
        return res.status(502).json({ ok: false, error: `Authkey WhatsApp error (${resp.status})`, details: text });
      }
      otpStore.set(phone, { otp, channel: 'whatsapp', logId: null, expiresAt: Date.now() + OTP_TTL_MS, lastSentAt: Date.now(), attempts: 0 });
      return res.json({ ok: true, mode: 'live', channel: 'whatsapp', expiresIn: 300 });
    }

    // SMS channel via Authkey.io
    if (!AUTHKEY_SID) {
      return res.status(400).json({ ok: false, error: 'AUTHKEY_SID is not configured on the server for SMS OTP.' });
    }

    const params = new URLSearchParams({
      authkey: AUTHKEY_API_KEY,
      mobile: phone,
      country_code: AUTHKEY_COUNTRY_CODE,
      sid: AUTHKEY_SID
    });

    if (!AUTHKEY_USE_2FA) {
      params.set(AUTHKEY_OTP_VAR, otp);
      params.set('name', name);
    }

    const resp = await fetch(`https://api.authkey.io/request?${params.toString()}`);
    const rawText = await resp.text();
    let parsed = {};
    try { parsed = JSON.parse(rawText); } catch (_) {}

    if (!resp.ok) {
      return res.status(502).json({ ok: false, error: `Authkey SMS error (${resp.status})`, details: rawText });
    }

    if (AUTHKEY_USE_2FA && !parsed.LogID) {
      return res.status(502).json({ ok: false, error: parsed.Message || 'Authkey 2FA did not return a LogID.' });
    }

    otpStore.set(phone, {
      otp: AUTHKEY_USE_2FA ? null : otp,
      channel: 'sms',
      logId: parsed.LogID || null,
      expiresAt: Date.now() + OTP_TTL_MS,
      lastSentAt: Date.now(),
      attempts: 0
    });

    return res.json({ ok: true, mode: 'live', channel: 'sms', expiresIn: 300 });
  } catch (err) {
    console.error('OTP send error:', err);
    return res.status(500).json({ ok: false, error: 'Failed to send OTP. Check server logs.' });
  }
});

app.post('/api/otp/verify', async (req, res) => {
  try {
    const phone = normalizePhone(req.body?.phone);
    const otp = String(req.body?.otp || '').trim();

    if (!isValidIndianPhone(phone) || !/^\d{4,6}$/.test(otp)) {
      return res.status(400).json({ ok: false, verified: false, error: 'Enter a valid mobile number and OTP.' });
    }

    const record = otpStore.get(phone);
    if (!record) {
      return res.status(400).json({ ok: false, verified: false, error: 'No active OTP found. Please request a new OTP.' });
    }

    if (Date.now() > record.expiresAt) {
      otpStore.delete(phone);
      return res.status(400).json({ ok: false, verified: false, error: 'OTP expired. Please request a new OTP.' });
    }

    record.attempts += 1;
    if (record.attempts > OTP_MAX_ATTEMPTS) {
      otpStore.delete(phone);
      return res.status(429).json({ ok: false, verified: false, error: 'Too many wrong attempts. Request a new OTP.' });
    }

    if (AUTHKEY_USE_2FA && record.logId && AUTHKEY_API_KEY) {
      const verifyParams = new URLSearchParams({
        authkey: AUTHKEY_API_KEY,
        channel: record.channel.toUpperCase(),
        otp,
        logid: record.logId
      });
      const resp = await fetch(`https://console.authkey.io/api/2fa_verify.php?${verifyParams.toString()}`);
      const data = await resp.json().catch(() => ({}));
      if (!data.status) {
        return res.status(400).json({ ok: false, verified: false, error: data.message || 'Invalid OTP.' });
      }
      otpStore.delete(phone);
      return res.json({ ok: true, verified: true, phone });
    }

    if (record.otp !== otp) {
      return res.status(400).json({ ok: false, verified: false, error: 'Invalid OTP.' });
    }

    otpStore.delete(phone);
    return res.json({ ok: true, verified: true, phone });
  } catch (err) {
    console.error('OTP verify error:', err);
    return res.status(500).json({ ok: false, verified: false, error: 'OTP verification failed.' });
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

    // Find an active waiting opponent with matching gameType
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
