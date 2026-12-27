'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { createStore } = require('./store');

const WINDOW_MS = 15 * 60 * 1000;
const ACCOUNT_MAX_FAILURES = 5;
const IP_MAX_FAILURES = 20;
const IDLE_MS = 30 * 60 * 1000;
const ABSOLUTE_MS = 8 * 60 * 60 * 1000;
const SCRYPT_OPTIONS = { N: 1 << 14, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const DUMMY_SALT = 'local-auth-lab-dummy-salt';
const DUMMY_HASH = crypto.scryptSync('not-a-real-password', DUMMY_SALT, 64, SCRYPT_OPTIONS);

function parseCookies(header) {
  const cookies = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    const key = part.slice(0, i).trim();
    const raw = part.slice(i + 1).trim();
    try { cookies[key] = decodeURIComponent(raw); } catch { cookies[key] = raw; }
  }
  return cookies;
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64, SCRYPT_OPTIONS);
}

function validEmail(email) {
  return typeof email === 'string' && email.length <= 254 &&
    /^[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+$/i.test(email);
}

function createApp(options = {}) {
  const store = options.store || createStore();
  const now = options.now || (() => Date.now());
  const log = options.log || ((entry) => console.log(JSON.stringify(entry)));
  const app = express();
  const accountFailures = new Map();
  const ipFailures = new Map();
  const blocklistPath = path.join(__dirname, '..', 'data', 'common-passwords.txt');
  const commonPasswords = new Set(
    fs.readFileSync(blocklistPath, 'utf8').split(/\r?\n/)
      .map((line) => line.trim().toLowerCase()).filter((line) => line && !line.startsWith('#'))
  );

  app.locals.store = store;
  app.use(express.json({ limit: '10kb', strict: true }));
  app.use(express.static(path.join(__dirname, '..', 'public')));

  function recordLog(event, email, ip) {
    log({ event, ts: new Date(now()).toISOString(), email, ip: ip || 'unknown' });
  }

  function retrySeconds(until) {
    return Math.max(1, Math.ceil((until - now()) / 1000));
  }

  function activeBlock(map, key) {
    const entry = map.get(key);
    if (!entry) return null;
    if (entry.blockedUntil && entry.blockedUntil > now()) return entry;
    if (entry.blockedUntil && entry.blockedUntil <= now()) map.delete(key);
    else if (now() - entry.windowStart >= WINDOW_MS) map.delete(key);
    return null;
  }

  function failAttempt(email, ip) {
    const current = now();
    let account = accountFailures.get(email);
    if (!account || current - account.windowStart >= WINDOW_MS) account = { count: 0, windowStart: current, blockedUntil: 0 };
    account.count += 1;
    if (account.count >= ACCOUNT_MAX_FAILURES) {
      account.blockedUntil = current + WINDOW_MS;
      account.count = 0;
    }
    accountFailures.set(email, account);

    let address = ipFailures.get(ip);
    if (!address || current - address.windowStart >= WINDOW_MS) address = { count: 0, windowStart: current, blockedUntil: 0 };
    address.count += 1;
    if (address.count >= IP_MAX_FAILURES) {
      address.blockedUntil = current + WINDOW_MS;
      address.count = 0;
    }
    ipFailures.set(ip, address);
  }

  function setNoStore(res) { res.set('Cache-Control', 'no-store'); }
  function requireJson(req, res, next) {
    if (!req.is('application/json')) return res.status(415).json({ error: 'Content-Type must be application/json.' });
    next();
  }

  function getSessionUser(req) {
    const sid = parseCookies(req.headers.cookie).sid;
    if (!sid) return null;
    const session = store.sessions.get(sid);
    if (!session) return null;
    const current = now();
    if (current - session.lastSeenAt >= IDLE_MS || current - session.createdAt >= ABSOLUTE_MS) {
      store.sessions.delete(sid);
      return null;
    }
    const user = store.users.get(session.email);
    if (!user) { store.sessions.delete(sid); return null; }
    session.lastSeenAt = current;
    return user;
  }

  app.post('/api/register', requireJson, (req, res) => {
    const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
    const { email, name = '', password } = body;
    if (!validEmail(email) || typeof password !== 'string' || password.length < 12 || password.length > 128 ||
        typeof name !== 'string' || name.length > 100 || commonPasswords.has(password.toLowerCase())) {
      return res.status(400).json({ error: 'Enter a valid email, name, and a password of 12–128 characters that is not commonly used.' });
    }
    const normalizedEmail = email.trim().toLowerCase();
    if (store.users.has(normalizedEmail)) return res.status(409).json({ error: 'An account with this email already exists.' });
    const salt = crypto.randomBytes(16).toString('hex');
    const user = {
      id: crypto.randomUUID(), email: normalizedEmail, name,
      passwordSalt: salt,
      passwordHash: hashPassword(password, salt).toString('hex'),
      createdAt: new Date(now()).toISOString(),
    };
    store.users.set(normalizedEmail, user);
    res.status(201).json({ id: user.id, email: user.email, name: user.name });
  });

  app.post('/api/login', requireJson, (req, res) => {
    setNoStore(res);
    const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
    const { email, password } = body;
    if (typeof email !== 'string' || typeof password !== 'string' || email.length > 254) {
      return res.status(400).json({ error: 'Invalid request.' });
    }
    const normalizedEmail = email.trim().toLowerCase();
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const accountBlock = activeBlock(accountFailures, normalizedEmail);
    const ipBlock = activeBlock(ipFailures, ip);
    if (accountBlock || ipBlock) {
      const until = Math.max(accountBlock?.blockedUntil || 0, ipBlock?.blockedUntil || 0);
      res.set('Retry-After', String(retrySeconds(until)));
      recordLog('login_blocked', normalizedEmail, ip);
      return res.status(429).json({ error: 'Too many attempts. Please try again later.' });
    }

    const user = store.users.get(normalizedEmail);
    const salt = user ? user.passwordSalt : DUMMY_SALT;
    const expected = user ? Buffer.from(user.passwordHash, 'hex') : DUMMY_HASH;
    const supplied = hashPassword(password, salt);
    const valid = Boolean(user) && expected.length === supplied.length && crypto.timingSafeEqual(expected, supplied);

    if (!valid) {
      failAttempt(normalizedEmail, ip);
      recordLog('login_failure', normalizedEmail, ip);
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    accountFailures.delete(normalizedEmail);
    const sid = crypto.randomBytes(32).toString('hex');
    store.sessions.set(sid, { email: normalizedEmail, createdAt: now(), lastSeenAt: now() });
    res.cookie('sid', sid, { httpOnly: true, secure: true, sameSite: 'strict', path: '/', maxAge: IDLE_MS });
    recordLog('login_success', normalizedEmail, ip);
    return res.json({ id: user.id, email: user.email, name: user.name });
  });

  app.get('/api/me', (req, res) => {
    setNoStore(res);
    const user = getSessionUser(req);
    if (!user) return res.status(401).json({ error: 'Please log in.' });
    return res.json({ id: user.id, email: user.email, name: user.name, createdAt: user.createdAt });
  });

  app.post('/api/logout', (req, res) => {
    const sid = parseCookies(req.headers.cookie).sid;
    if (sid) store.sessions.delete(sid);
    res.clearCookie('sid', { httpOnly: true, secure: true, sameSite: 'strict', path: '/' });
    return res.status(204).end();
  });

  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'Request body is too large.' });
    if (err && (err.type === 'entity.parse.failed' || err instanceof SyntaxError)) return res.status(400).json({ error: 'Invalid JSON.' });
    return res.status(500).json({ error: 'Internal server error.' });
  });

  return app;
}

module.exports = { createApp, parseCookies };
