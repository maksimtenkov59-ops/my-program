
require('dotenv').config();
const express = require('express');
const session = require('express-session');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const CONFIG = path.join(__dirname, 'site-config.json');

if (!process.env.ADMIN_PASSWORD || !process.env.SESSION_SECRET) {
  console.error('Укажи ADMIN_PASSWORD и SESSION_SECRET в переменных окружения.');
  process.exit(1);
}

app.set('trust proxy', 1);
app.use(express.json({ limit: '50kb' }));
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 86400 * 1000
  }
}));

let boundAdminIp = null;
const loginAttempts = new Map();

function clientIp(req) {
  let ip = String(req.ip || req.socket.remoteAddress || '').trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  if (ip === '::1') ip = '127.0.0.1';
  return ip;
}

function allowedIp(req) {
  const ip = clientIp(req);
  const envList = String(process.env.ADMIN_IP || '')
    .split(',')
    .map(x => x.trim())
    .filter(Boolean)
    .map(x => x.startsWith('::ffff:') ? x.slice(7) : (x === '::1' ? '127.0.0.1' : x));

  if (envList.length > 0) {
    return envList.includes(ip);
  }
  if (boundAdminIp) {
    return boundAdminIp === ip;
  }
  return true;
}

function getAttemptInfo(ip) {
  const info = loginAttempts.get(ip) || {
    count: 0,
    lockUntil: 0,
    lockLevel: 0
  };

  if (info.lockUntil && Date.now() >= info.lockUntil) {
    info.lockUntil = 0;
    info.count = 0;
  }

  loginAttempts.set(ip, info);
  return info;
}

function readConfig() {
  try {
    return JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
  } catch {
    return { socials: { telegram: '', vk: '', youtube: '' }, names: {} };
  }
}

function writeConfig(c) {
  fs.writeFileSync(CONFIG, JSON.stringify(c, null, 2), 'utf8');
}

function admin(req, res, next) {
  if (!allowedIp(req)) return res.status(403).json({ error: 'IP_NOT_ALLOWED' });
  if (req.session && req.session.admin === true) return next();
  return res.status(401).json({ error: 'Unauthorized' });
}

app.get('/api/config', (req, res) => {
  const c = readConfig();
  res.json({
    socials: c.socials || {},
    names: c.names || {}
  });
});

app.get('/api/admin/access', (req, res) => {
  const ip = clientIp(req);

  if (!allowedIp(req)) {
    return res.status(403).json({
      ok: false,
      allowed: false,
      ip,
      message: `Доступ запрещён для IP ${ip}.`
    });
  }

  const info = getAttemptInfo(ip);

  if (info.lockUntil > Date.now()) {
    const secondsLeft = Math.ceil((info.lockUntil - Date.now()) / 1000);
    return res.status(429).json({
      ok: false,
      allowed: false,
      ip,
      message: `Слишком много неверных попыток. Повторите через ${secondsLeft} сек.`
    });
  }

  return res.json({
    ok: true,
    allowed: true,
    ip,
    bound: Boolean(boundAdminIp || process.env.ADMIN_IP)
  });
});

app.post('/api/admin/login', (req, res) => {
  const ip = clientIp(req);

  if (!allowedIp(req)) {
    return res.status(403).json({ error: 'IP_NOT_ALLOWED' });
  }

  const info = getAttemptInfo(ip);

  if (info.lockUntil > Date.now()) {
    const secondsLeft = Math.ceil((info.lockUntil - Date.now()) / 1000);
    return res.status(429).json({
      error: `Доступ заблокирован. Повторите через ${secondsLeft} сек.`
    });
  }

  const p = String((req.body && req.body.password) || '');

  if (p !== process.env.ADMIN_PASSWORD) {
    info.count += 1;

    if (info.count >= 5) {
      const lockTimes = [1, 5, 15, 30, 60];
      const lockMinutes = lockTimes[
        Math.min(info.lockLevel, lockTimes.length - 1)
      ];

      info.lockUntil = Date.now() + lockMinutes * 60 * 1000;
      info.lockLevel += 1;
      info.count = 0;

      loginAttempts.set(ip, info);

      return res.status(429).json({
        error: `5 неверных попыток. Вход заблокирован на ${lockMinutes} мин.`
      });
    }

    loginAttempts.set(ip, info);

    const left = 5 - info.count;

    return res.status(401).json({
      error: `Неверный пароль. Осталось попыток: ${left}`
    });
  }

  loginAttempts.delete(ip);

  if (!process.env.ADMIN_IP) {
    boundAdminIp = ip;
  }

  req.session.admin = true;
  return res.json({ ok: true, ip });
});

app.post('/api/admin/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.post('/api/admin/socials', admin, (req, res) => {
  const c = readConfig();
  const input = (req.body && req.body.socials) || {};
  const clean = {};

  for (const k of ['telegram', 'vk', 'youtube']) {
    const v = String(input[k] || '').trim();

    if (v && !/^https?:\/\//i.test(v)) {
      return res.status(400).json({ error: `Invalid URL for ${k}` });
    }

    clean[k] = v;
  }

  c.socials = clean;
  writeConfig(c);
  res.json({ ok: true, socials: c.socials });
});

app.post('/api/admin/names', admin, (req, res) => {
  const c = readConfig();
  const key = String((req.body && req.body.key) || '');
  const name = String((req.body && req.body.name) || '').trim();

  if (!/^(acc|skin):[\w-]{1,24}$/.test(key) || name.length > 80) {
    return res.status(400).json({ error: 'Invalid name payload' });
  }

  c.names = c.names || {};

  if (name) c.names[key] = name;
  else delete c.names[key];

  writeConfig(c);
  res.json({ ok: true, names: c.names });
});

app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => console.log(`RADMIR VISUAL listening on ${PORT}`));
