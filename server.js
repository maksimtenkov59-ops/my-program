require('dotenv').config();
const express = require('express');
const session = require('express-session');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const CONFIG = path.join(__dirname, 'site-config.json');

if (!process.env.ADMIN_PASSWORD || !process.env.SESSION_SECRET) {
  console.error('Укажи ADMIN_PASSWORD и SESSION_SECRET в .env или переменных окружения.');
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

const loginAttempts = new Map();

function getAttemptInfo(ip) {
  const info = loginAttempts.get(ip) || { count: 0, lockUntil: 0, lockMultiplier: 1 };
  if (info.lockUntil && Date.now() >= info.lockUntil) {
    info.lockUntil = 0;
    info.count = 0;
    loginAttempts.set(ip, info);
  }
  return info;
}

// Шаг 1: проверка доступа по IP и статуса блокировки перед показом формы пароля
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
    const minsLeft = Math.ceil((info.lockUntil - Date.now()) / 60000);
    return res.status(429).json({
      ok: false,
      allowed: false,
      ip,
      message: `Слишком много неверных попыток. Повторите через ${minsLeft} мин.`
    });
  }
  return res.json({
    ok: true,
    allowed: true,
    ip,
    bound: Boolean(boundAdminIp || process.env.ADMIN_IP)
  });
});

// Шаг 2: проверка пароля, защита от подбора (3 попытки -> блок на 10+ мин) и привязка IP
app.post('/api/admin/login', (req, res) => {
  const ip = clientIp(req);
  if (!allowedIp(req)) {
    return res.status(403).json({ error: 'IP_NOT_ALLOWED' });
  }

  const info = getAttemptInfo(ip);
  if (info.lockUntil > Date.now()) {
    const minsLeft = Math.ceil((info.lockUntil - Date.now()) / 60000);
    return res.status(429).json({
      error: `Доступ заблокирован на ${minsLeft} мин. из-за неверных попыток.`
    });
  }

  const p = String((req.body && req.body.password) || '');
  if (p !== process.env.ADMIN_PASSWORD) {
    info.count += 1;
    if (info.count >= 3) {
      const lockMinutes = 0.25 * info.lockMultiplier;
      info.lockUntil = Date.now() + lockMinutes * 60 * 1000;
      info.lockMultiplier *= 2;
      loginAttempts.set(ip, info);
      return res.status(429).json({
        error: `3 неверные попытки. Вход заблокирован на ${lockMinutes} мин.`
      });
    }
    loginAttempts.set(ip, info);
    const left = 3 - info.count;
    return res.status(401).json({
      error: `Неверный пароль. Осталось попыток: ${left}`
    });
  }

  // Успешный вход: сбрасываем счётчик ошибок и привязываем IP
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
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.listen(PORT, () => console.log(`RADMIR VISUAL listening on ${PORT}`));
