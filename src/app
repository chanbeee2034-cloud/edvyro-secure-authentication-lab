'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const { createStore } = require('./store');

function parseCookies(header) {
  const cookies = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) {
      try {
        cookies[part.slice(0, i).trim()] =
          decodeURIComponent(part.slice(i + 1).trim());
      } catch {
        // Ignore malformed cookie values.
      }
    }
  }
  return cookies;
}

const PASSWORD_KEYWORDS = new Set([
  'password1234',
  'vidyanta2026',
]);

const WINDOW_MS = 15 * 60 * 1000;
const IDLE_TIMEOUT_MS = 30 * 60 * 1000;
const ABSOLUTE_TIMEOUT_MS = 8 * 60 * 60 * 1000;

function validEmail(email) {
  return typeof email === 'string' &&
    email.length <= 254 &&
    /^[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+$/.test(email);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}

function verifyPassword(password, stored) {
  if (typeof stored !== 'string') return false;

  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;

  try {
    const salt = Buffer.from(parts[1], 'hex');
    const expected = Buffer.from(parts[2], 'hex');

    if (salt.length !== 16 || expected.length !== 64) return false;

    const actual = crypto.scryptSync(password, salt, 64);
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function createApp(options = {}) {
  const store = options.store || createStore();
  const now = options.now || (() => Date.now());
  const log = options.log || ((entry) => console.log(JSON.stringify(entry)));

  const app = express();
  app.locals.store = store;

  const accountFailures = new Map();
  const ipFailures = new Map();

  app.use(express.json({ limit: '10kb' }));
  app.use(express.urlencoded({ extended: true }));
  app.use(express.static(path.join(__dirname, '..', 'public')));

  function normalizeEmail(email) {
    return email.trim().toLowerCase();
  }

  function recordFailure(map, key) {
    const currentTime = now();
    const old = map.get(key) || [];
    const recent = old.filter(time => currentTime - time < WINDOW_MS);
    recent.push(currentTime);
    map.set(key, recent);
  }

  function isBlocked(map, key, limit) {
    const currentTime = now();
    const attempts = (map.get(key) || [])
      .filter(time => currentTime - time < WINDOW_MS);

    map.set(key, attempts);

    if (attempts.length < limit) return false;

    const retryAfter = Math.max(
      1,
      Math.ceil((WINDOW_MS - (currentTime - attempts[0])) / 1000)
    );

    return retryAfter;
  }

  function sendBlocked(res, seconds) {
    res.set('Retry-After', String(seconds));
    return res.status(429).json({
      error: 'Too many login attempts. Please try again later.'
    });
  }

  function sessionUser(req) {
    const sid = parseCookies(req.headers.cookie).sid;
    if (!sid) return null;

    const session = store.sessions.get(sid);
    if (!session) return null;

    const currentTime = now();

    if (
      currentTime - session.lastSeenAt > IDLE_TIMEOUT_MS ||
      currentTime - session.createdAt > ABSOLUTE_TIMEOUT_MS
    ) {
      store.sessions.delete(sid);
      return null;
    }

    const user = store.users.get(session.email);
    if (!user) {
      store.sessions.delete(sid);
      return null;
    }

    session.lastSeenAt = currentTime;
    return user;
  }

  function requireJson(req, res, next) {
    if (!req.is('application/json')) {
      return res.status(415).json({
        error: 'Content-Type must be application/json.'
      });
    }
    next();
  }

  app.post('/api/register', requireJson, (req, res) => {
    const body = req.body;

    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return res.status(400).json({ error: 'Invalid request.' });
    }

    const { email, name, password } = body;

    if (!validEmail(email) || typeof password !== 'string') {
      return res.status(400).json({ error: 'Invalid email or password.' });
    }

    if (
      password.length < 12 ||
      password.length > 128 ||
      PASSWORD_KEYWORDS.has(password.toLowerCase())
    ) {
      return res.status(400).json({ error: 'Password does not meet requirements.' });
    }

    if (name !== undefined && typeof name !== 'string') {
      return res.status(400).json({ error: 'Invalid name.' });
    }

    const normalizedEmail = normalizeEmail(email);

    if (store.users.has(normalizedEmail)) {
      return res.status(409).json({
        error: 'An account with this email already exists.'
      });
    }

    const user = {
      id: crypto.randomUUID(),
      email: normalizedEmail,
      name: name || '',
      passwordHash: hashPassword(password),
      createdAt: new Date(now()).toISOString(),
    };

    store.users.set(normalizedEmail, user);

    log({
      event: 'register',
      ts: now(),
      email: normalizedEmail,
      ip: req.ip
    });

    return res.status(201).json({
      id: user.id,
      email: user.email,
      name: user.name
    });
  });

  app.post('/api/login', requireJson, (req, res) => {
    res.set('Cache-Control', 'no-store');

    const body = req.body;

    if (
      !body ||
      typeof body !== 'object' ||
      Array.isArray(body) ||
      typeof body.email !== 'string' ||
      typeof body.password !== 'string'
    ) {
      return res.status(400).json({ error: 'Invalid login request.' });
    }

    const email = normalizeEmail(body.email);
    const password = body.password;
    const ip = req.ip;

    const accountWait = isBlocked(accountFailures, email, 5);
    const ipWait = isBlocked(ipFailures, ip, 20);

    if (accountWait || ipWait) {
      const wait = Math.max(accountWait || 0, ipWait || 0);

      log({
        event: 'login_blocked',
        ts: now(),
        email,
        ip
      });

      return sendBlocked(res, wait);
    }

    const user = store.users.get(email);

    // Perform a dummy hash operation for unknown accounts.
    const passwordMatches = user
      ? verifyPassword(password, user.passwordHash)
      : verifyPassword(
          password,
          hashPassword('dummy-password-for-timing-check')
        );

    if (!user || !passwordMatches) {
      recordFailure(accountFailures, email);
      recordFailure(ipFailures, ip);

      log({
        event: 'login_failure',
        ts: now(),
        email,
        ip
      });

      return res.status(401).json({
        error: 'Invalid email or password.'
      });
    }

    accountFailures.delete(email);
    ipFailures.delete(ip);

    const sid = crypto.randomBytes(32).toString('hex');
    const currentTime = now();

    store.sessions.set(sid, {
      email: user.email,
      createdAt: currentTime,
      lastSeenAt: currentTime
    });

    res.cookie('sid', sid, {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/'
    });

    log({
      event: 'login_success',
      ts: currentTime,
      email,
      ip
    });

    return res.json({
      id: user.id,
      email: user.email,
      name: user.name
    });
  });

  app.get('/api/me', (req, res) => {
    res.set('Cache-Control', 'no-store');

    const user = sessionUser(req);

    if (!user) {
      return res.status(401).json({ error: 'Please log in.' });
    }

    return res.json({
      id: user.id,
      email: user.email,
      name: user.name,
      createdAt: user.createdAt
    });
  });

  app.post('/api/logout', (req, res) => {
    const sid = parseCookies(req.headers.cookie).sid;

    if (sid) {
      store.sessions.delete(sid);
    }

    res.clearCookie('sid', {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/'
    });

    return res.status(204).end();
  });

  app.use((err, req, res, next) => {
    if (err.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Request body is too large.' });
    }

    if (err instanceof SyntaxError && err.status === 400) {
      return res.status(400).json({ error: 'Invalid JSON.' });
    }

    return res.status(500).json({ error: 'Internal server error.' });
  });

  return app;
}

module.exports = { createApp, parseCookies };