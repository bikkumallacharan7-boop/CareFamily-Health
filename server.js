require('dotenv').config();

const express = require('express');
const cron = require('node-cron');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const webpush = require('web-push');
const { MongoClient } = require('mongodb');
const nodemailer = require('nodemailer');

const app = express();
app.set('trust proxy', 1);
const PORT = Number(process.env.PORT) || 3000;
const DB_PATH = path.join(__dirname, 'schedules.json');
const USERS_PATH = path.join(__dirname, 'users.json');
const MONGODB_URI = (process.env.MONGODB_URI || '').trim();
const MONGODB_DB_NAME = (process.env.MONGODB_DB_NAME || 'carefamily_health').trim();

let mongoClient = null;
let mongoDb = null;
let mongoConnected = false;
let dbCache = null;
let usersCache = null;
let mongoWriteChain = Promise.resolve();
let lastKnownOrigin = '';

function getPublicBaseUrl(req = null) {
  const configured = (
    process.env.PUBLIC_URL ||
    process.env.APP_URL ||
    process.env.RENDER_EXTERNAL_URL ||
    ''
  )
    .trim()
    .replace(/\/+$/, '');
  if (configured && !configured.includes('your-app-domain.com')) {
    return configured;
  }
  if (req && req.get('host')) {
    const proto = String(req.headers['x-forwarded-proto'] || req.protocol || 'http')
      .split(',')[0]
      .trim();
    return `${proto}://${req.get('host')}`;
  }
  if (lastKnownOrigin) {
    return lastKnownOrigin;
  }
  return `http://localhost:${PORT}`;
}

function buildPublicPhotoUrl(med, req = null) {
  if (!med || !med.photoDataUrl || typeof med.photoDataUrl !== 'string') {
    return null;
  }
  const raw = med.photoDataUrl.trim();
  if (/^https?:\/\//i.test(raw)) {
    return raw;
  }
  if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(raw)) {
    return `${getPublicBaseUrl(req)}/api/schedules/${encodeURIComponent(med.id)}/photo`;
  }
  return null;
}

const VAPID_SUBJECT = (process.env.VAPID_SUBJECT || 'mailto:carefamily@example.com').trim();
const VAPID_PUBLIC_KEY = (process.env.VAPID_PUBLIC_KEY || '').trim();
const VAPID_PRIVATE_KEY = (process.env.VAPID_PRIVATE_KEY || '').trim();
const WEB_PUSH_ENABLED = Boolean(
  VAPID_PUBLIC_KEY &&
    VAPID_PRIVATE_KEY &&
    !VAPID_PUBLIC_KEY.startsWith('your_vapid') &&
    !VAPID_PRIVATE_KEY.startsWith('your_vapid')
);

if (WEB_PUSH_ENABLED) {
  webpush.setVapidDetails(VAPID_SUBJECT, VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY);
}
const SESSION_COOKIE_NAME = 'cf_session';
const OAUTH_STATE_COOKIE_NAME = 'cf_oauth_state';
const SESSION_TTL_SECONDS = 60 * 60 * 24;
const SESSION_SECRET =
  (process.env.SESSION_SECRET || '').trim() || crypto.randomBytes(32).toString('hex');

function getGoogleOAuthConfig(req) {
  const clientId = (process.env.GOOGLE_CLIENT_ID || '').trim();
  const clientSecret = (process.env.GOOGLE_CLIENT_SECRET || '').trim();
  const configuredCallback = (process.env.GOOGLE_CALLBACK_URL || '').trim();
  const hostProto = req
    ? `${req.headers['x-forwarded-proto'] || req.protocol}://${req.get('host')}`
    : `http://localhost:${PORT}`;
  const callbackUrl = configuredCallback || `${hostProto}/auth/google/callback`;
  const allowedEmails = (process.env.GOOGLE_ALLOWED_EMAILS || '')
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);

  const enabled = Boolean(
    clientId &&
      clientSecret &&
      !clientId.startsWith('your_google_client_id') &&
      clientSecret !== 'your_google_client_secret'
  );

  return { clientId, clientSecret, callbackUrl, allowedEmails, enabled };
}

function getFirebaseConfig() {
  const apiKey = (process.env.FIREBASE_API_KEY || '').trim();
  const authDomain = (process.env.FIREBASE_AUTH_DOMAIN || '').trim();
  const projectId = (process.env.FIREBASE_PROJECT_ID || '').trim();
  const storageBucket = (process.env.FIREBASE_STORAGE_BUCKET || '').trim();
  const messagingSenderId = (process.env.FIREBASE_MESSAGING_SENDER_ID || '').trim();
  const appId = (process.env.FIREBASE_APP_ID || '').trim();
  const measurementId = (process.env.FIREBASE_MEASUREMENT_ID || '').trim();

  const enabled = Boolean(
    apiKey &&
      authDomain &&
      projectId &&
      !apiKey.startsWith('your_firebase') &&
      !projectId.startsWith('your_firebase')
  );

  return {
    enabled,
    clientConfig: enabled
      ? {
          apiKey,
          authDomain,
          projectId,
          ...(storageBucket ? { storageBucket } : {}),
          ...(messagingSenderId ? { messagingSenderId } : {}),
          ...(appId ? { appId } : {}),
          ...(measurementId ? { measurementId } : {}),
        }
      : null,
  };
}

const FIREBASE_CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';
let firebaseCertCache = { certs: null, expiresAt: 0 };

async function getFirebasePublicCerts(forceRefresh = false) {
  if (!forceRefresh && firebaseCertCache.certs && Date.now() < firebaseCertCache.expiresAt) {
    return firebaseCertCache.certs;
  }
  const res = await fetch(FIREBASE_CERTS_URL);
  if (!res.ok) {
    throw new Error(`Failed to fetch Firebase public certificates (HTTP ${res.status})`);
  }
  const certs = await res.json();
  const cacheControl = String(res.headers.get('cache-control') || '');
  const maxAgeMatch = /max-age=(\d+)/i.exec(cacheControl);
  const ttlMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 60 * 60 * 1000;
  firebaseCertCache = {
    certs,
    expiresAt: Date.now() + Math.max(60 * 1000, ttlMs),
  };
  return certs;
}

async function verifyFirebaseIdToken(idToken, projectId) {
  if (!idToken || typeof idToken !== 'string') {
    throw new Error('Missing Firebase ID token.');
  }
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed Firebase ID token.');
  }
  const [headerB64, payloadB64, signatureB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch (err) {
    throw new Error('Invalid Firebase ID token encoding.');
  }

  if (!header || header.alg !== 'RS256' || !header.kid) {
    throw new Error('Invalid Firebase ID token algorithm or key ID.');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const expectedIssuer = `https://securetoken.google.com/${projectId}`;
  if (payload.aud !== projectId) {
    throw new Error('Firebase ID token audience mismatch.');
  }
  if (payload.iss !== expectedIssuer) {
    throw new Error('Firebase ID token issuer mismatch.');
  }
  if (!Number.isFinite(payload.exp) || payload.exp <= nowSec) {
    throw new Error('Firebase ID token has expired.');
  }
  if (!Number.isFinite(payload.iat) || payload.iat > nowSec + 300) {
    throw new Error('Firebase ID token issued-at time is invalid.');
  }
  if (!Number.isFinite(payload.auth_time) || payload.auth_time > nowSec + 300) {
    throw new Error('Firebase ID token auth_time is invalid.');
  }
  if (typeof payload.sub !== 'string' || payload.sub.length === 0 || payload.sub.length > 128) {
    throw new Error('Firebase ID token subject (uid) is missing.');
  }

  let certs = await getFirebasePublicCerts(false);
  let certPem = certs && certs[header.kid];
  if (!certPem) {
    certs = await getFirebasePublicCerts(true);
    certPem = certs && certs[header.kid];
  }
  if (!certPem) {
    throw new Error('Firebase ID token signing key was not found.');
  }

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  const signatureBuf = Buffer.from(signatureB64, 'base64url');
  if (!verifier.verify(certPem, signatureBuf)) {
    throw new Error('Firebase ID token signature verification failed.');
  }

  return {
    uid: payload.sub,
    email: payload.email ? String(payload.email).trim() : '',
    emailVerified: payload.email_verified !== false,
    name: payload.name ? String(payload.name).trim() : '',
    picture: payload.picture ? String(payload.picture).trim() : '',
  };
}

app.use(express.json({ limit: '5mb' }));

// --- Signed Cookie / Session Auth Helpers ---
function parseCookies(req) {
  const header = req.headers.cookie || '';
  const cookies = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) cookies[key] = decodeURIComponent(val);
  }
  return cookies;
}

function signToken(payloadObj) {
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!parsed.exp || Date.now() > parsed.exp) return null;
    return parsed;
  } catch (err) {
    return null;
  }
}

function getAdminAuthFingerprint() {
  const expectedUser = (process.env.APP_USERNAME || '').trim().toLowerCase();
  const expectedPass = (process.env.APP_PASSWORD || '').trim();
  return crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`${expectedUser}:${expectedPass}`)
    .digest('hex')
    .slice(0, 16);
}

function getAuthenticatedUser(req) {
  const cookies = parseCookies(req);
  const session = verifyToken(cookies[SESSION_COOKIE_NAME]);
  if (!session || !session.u) return null;
  if (session.auth === 'admin' || (!session.auth && isAdminUser(session.u))) {
    const currentPwv = getAdminAuthFingerprint();
    if (!session.pwv || !isSafeStringEqual(String(session.pwv), currentPwv)) {
      return null;
    }
  }
  return session.u;
}

function isSafeStringEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function buildCookieHeader(value, maxAgeSeconds, req, cookieName = SESSION_COOKIE_NAME) {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const parts = [
    `${cookieName}=${encodeURIComponent(value)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

function getUserId(username) {
  const clean = String(username || '').trim().toLowerCase();
  if (!clean) return null;
  const users = readUsers();
  const matched = users.find((u) => String(u.username || '').trim().toLowerCase() === clean);
  if (matched && matched.id) {
    return String(matched.id);
  }
  return `user:${clean}`;
}

function requireAuth(req, res, next) {
  const user = getAuthenticatedUser(req);
  if (!user) {
    return res.status(401).json({ error: 'Unauthorized. Please sign in.' });
  }
  req.user = user;
  req.userId = getUserId(user);
  return next();
}

function safeWriteJsonFile(targetPath, data) {
  const json = JSON.stringify(data, null, 2);
  const tempPath = `${targetPath}.tmp`;
  try {
    fs.writeFileSync(tempPath, json, 'utf8');
    fs.renameSync(tempPath, targetPath);
  } catch (err) {
    if (err && (err.code === 'EPERM' || err.code === 'EBUSY' || err.code === 'EACCES')) {
      fs.writeFileSync(targetPath, json, 'utf8');
      try {
        if (fs.existsSync(tempPath)) fs.unlinkSync(tempPath);
      } catch (e) {}
    } else {
      throw err;
    }
  }
}

function readUsersFromDisk() {
  if (!fs.existsSync(USERS_PATH)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(USERS_PATH, 'utf8'));
    return Array.isArray(parsed) ? parsed : [];
  } catch (err) {
    console.error('[Users] Failed to read users.json:', err.message);
    return [];
  }
}

function readUsers() {
  if (!usersCache) {
    usersCache = readUsersFromDisk();
  }
  return usersCache;
}

function writeUsers(users) {
  usersCache = Array.isArray(users) ? users : [];
  safeWriteJsonFile(USERS_PATH, usersCache);

  if (mongoConnected && mongoDb) {
    const snapshot = usersCache.map((u) => ({ ...u }));
    mongoWriteChain = mongoWriteChain
      .then(async () => {
        const col = mongoDb.collection('users');
        await col.deleteMany({});
        if (snapshot.length > 0) {
          await col.insertMany(snapshot);
        }
      })
      .catch((err) => {
        console.error('[MongoDB] Failed to persist users:', err.message);
      });
  }
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, expectedHex] = stored.split(':');
  const actualBuf = crypto.scryptSync(String(password), salt, 64);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

const APP_TIMEZONE = 'Asia/Kolkata';

const istFormatter = new Intl.DateTimeFormat('en-US', {
  timeZone: APP_TIMEZONE,
  hourCycle: 'h23',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
});

/**
 * Return current date ("YYYY-MM-DD") and time ("HH:MM") in IST (Asia/Kolkata).
 */
function getLocalDateTime(now = new Date()) {
  const parts = {};
  for (const part of istFormatter.formatToParts(now)) {
    if (part.type !== 'literal') {
      parts[part.type] = part.value;
    }
  }
  const hour = parts.hour === '24' ? '00' : parts.hour;
  return {
    date: `${parts.year}-${parts.month}-${parts.day}`,
    time: `${hour}:${parts.minute}`,
    iso: now.toISOString(),
    timeZone: APP_TIMEZONE,
  };
}

function createSeedDatabase() {
  const { date } = getLocalDateTime();
  return {
    lastResetDate: date,
    familyMembers: [],
    schedules: [],
    checkups: [],
    logs: [],
    pushSubscriptions: [],
    supportTickets: [],
    appReviews: [],
    userProfiles: {},
  };
}

function normalizeDbShape(parsed) {
  return {
    lastResetDate: (parsed && parsed.lastResetDate) || getLocalDateTime().date,
    familyMembers: Array.isArray(parsed && parsed.familyMembers) ? parsed.familyMembers : [],
    schedules: Array.isArray(parsed && parsed.schedules) ? parsed.schedules : [],
    checkups: Array.isArray(parsed && parsed.checkups) ? parsed.checkups : [],
    logs: Array.isArray(parsed && parsed.logs) ? parsed.logs : [],
    pushSubscriptions: Array.isArray(parsed && parsed.pushSubscriptions) ? parsed.pushSubscriptions : [],
    supportTickets: Array.isArray(parsed && parsed.supportTickets) ? parsed.supportTickets : [],
    appReviews: Array.isArray(parsed && parsed.appReviews) ? parsed.appReviews : [],
    userProfiles:
      parsed && parsed.userProfiles && typeof parsed.userProfiles === 'object' && !Array.isArray(parsed.userProfiles)
        ? parsed.userProfiles
        : {},
  };
}

function readDbFromDisk() {
  if (!fs.existsSync(DB_PATH)) {
    const seed = createSeedDatabase();
    writeDbToDisk(seed);
    return seed;
  }

  try {
    const raw = fs.readFileSync(DB_PATH, 'utf8');
    return normalizeDbShape(JSON.parse(raw));
  } catch (err) {
    console.error('[DB] Failed to read schedules.json, recreating seed:', err.message);
    const seed = createSeedDatabase();
    writeDbToDisk(seed);
    return seed;
  }
}

function writeDbToDisk(db) {
  safeWriteJsonFile(DB_PATH, db);
}

function readDb() {
  if (!dbCache) {
    dbCache = readDbFromDisk();
  }
  return dbCache;
}

function writeDb(db) {
  dbCache = normalizeDbShape(db);
  writeDbToDisk(dbCache);

  if (mongoConnected && mongoDb) {
    const snapshot = { _id: 'carefamily_main', ...dbCache };
    mongoWriteChain = mongoWriteChain
      .then(() =>
        mongoDb
          .collection('state')
          .replaceOne({ _id: 'carefamily_main' }, snapshot, { upsert: true })
      )
      .catch((err) => {
        console.error('[MongoDB] Failed to persist state:', err.message);
      });
  }
}

async function flushMongo() {
  if (mongoConnected) {
    await mongoWriteChain;
  }
}

async function initStorage() {
  dbCache = readDbFromDisk();
  usersCache = readUsersFromDisk();

  const isPlaceholder =
    !MONGODB_URI || MONGODB_URI.includes('username:password@cluster.mongodb.net');
  if (isPlaceholder) {
    return;
  }

  try {
    mongoClient = new MongoClient(MONGODB_URI, { serverSelectionTimeoutMS: 5000 });
    await mongoClient.connect();
    mongoDb = mongoClient.db(MONGODB_DB_NAME);
    mongoConnected = true;

    const stateDoc = await mongoDb.collection('state').findOne({ _id: 'carefamily_main' });
    if (stateDoc) {
      dbCache = normalizeDbShape(stateDoc);
      writeDbToDisk(dbCache);
    } else {
      await mongoDb
        .collection('state')
        .replaceOne({ _id: 'carefamily_main' }, { _id: 'carefamily_main', ...dbCache }, { upsert: true });
    }

    const mongoUsers = await mongoDb.collection('users').find({}, { projection: { _id: 0 } }).toArray();
    if (mongoUsers.length > 0) {
      usersCache = mongoUsers;
      safeWriteJsonFile(USERS_PATH, usersCache);
    } else if (usersCache.length > 0) {
      await mongoDb.collection('users').insertMany(usersCache.map((u) => ({ ...u })));
    }
  } catch (err) {
    mongoConnected = false;
    console.error('[MongoDB] Connection failed, using local JSON fallback:', err.message);
  }
}

function rollOverDayIfNeeded(db) {
  const { date } = getLocalDateTime();
  if (db.lastResetDate !== date) {
    db.schedules = db.schedules.map((med) => ({
      ...med,
      takenToday: false,
      takenAt: null,
    }));
    db.lastResetDate = date;
    writeDb(db);
  }
  return db;
}

const TELUGU_MEAL_MAP = {
  'Before Breakfast': 'టిఫిన్ ముందు',
  'After Breakfast': 'టిఫిన్ తర్వాత',
  'Before Lunch': 'మధ్యాహ్న భోజనం ముందు',
  'After Lunch': 'మధ్యాహ్న భోజనం తర్వాత',
  'Before Dinner': 'రాత్రి భోజనం ముందు',
  'After Dinner': 'రాత్రి భోజనం తర్వాత',
  Bedtime: 'నిద్రవేళలో',
  Anytime: 'ఏ సమయంలోనైనా',
};

function formatTimeInTelugu(hhmm) {
  const match = /^(\d{1,2}):(\d{2})$/.exec(String(hhmm || '').trim());
  if (!match) return String(hhmm || '');

  const hour = Number(match[1]);
  const minute = match[2];
  let period = 'రాత్రి';
  if (hour >= 4 && hour < 12) period = 'ఉదయం';
  else if (hour >= 12 && hour < 16) period = 'మధ్యాహ్నం';
  else if (hour >= 16 && hour < 20) period = 'సాయంత్రం';

  const hour12 = hour % 12 === 0 ? 12 : hour % 12;
  return `${period} ${hour12}:${minute} గంటలకు`;
}

function formatTeluguMedicineLine(med) {
  const details = [];
  if (med.dosage) details.push(med.dosage);
  if (med.mealInstruction) {
    details.push(TELUGU_MEAL_MAP[med.mealInstruction] || med.mealInstruction);
  }
  return details.length > 0
    ? `${med.medicineName} (${details.join(' - ')})`
    : med.medicineName;
}

function buildReminderMessage(med, memberName) {
  const who = memberName || 'కుటుంబ సభ్యుడు';
  const medLine = formatTeluguMedicineLine(med);
  const teluguTime = formatTimeInTelugu(med.reminderTime);
  return `🏥 CareFamily Health రిమైండర్: ${who} గారు ${medLine} మందు వేసుకోవాల్సిన సమయం (${teluguTime}) అయింది.`;
}

const DEFAULT_CHECKUP_OFFSETS = [1440, 120, 60];

function normalizeCheckupOffsets(raw) {
  if (raw === undefined || raw === null) {
    return [...DEFAULT_CHECKUP_OFFSETS];
  }
  const items = Array.isArray(raw) ? raw : String(raw).split(',');
  const cleaned = new Set();
  for (const item of items) {
    const num = Number(String(item).trim());
    if (Number.isInteger(num) && num >= 0 && num <= 43200) {
      cleaned.add(num);
    }
  }
  return Array.from(cleaned).sort((a, b) => b - a);
}

function computeCheckupTriggerIST(dateStr, timeStr, offsetMinutes) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(dateStr || '')) || !/^\d{2}:\d{2}$/.test(String(timeStr || ''))) {
    return null;
  }
  const apptMs = Date.parse(`${dateStr}T${timeStr}:00+05:30`);
  if (!Number.isFinite(apptMs)) return null;
  const triggerMs = apptMs - Number(offsetMinutes) * 60 * 1000;
  return getLocalDateTime(new Date(triggerMs));
}

function formatOffsetLabel(minutes) {
  if (minutes === 0) return 'At checkup time';
  if (minutes % 60 === 0) {
    const hrs = minutes / 60;
    return `${hrs} hour${hrs === 1 ? '' : 's'} before`;
  }
  return `${minutes} minute${minutes === 1 ? '' : 's'} before`;
}

function buildCheckupReminderMessage(chk, memberName, offsetMinutes) {
  const who = memberName || 'Family Member';
  const apptTime = chk.time || '10:00';
  const when = formatOffsetLabel(offsetMinutes);
  const docPart = chk.doctor ? ` with ${chk.doctor}` : '';
  return `🩺 CareFamily Checkup Reminder (${when}): ${who} has "${chk.title}"${docPart} on ${chk.date} at ${apptTime} IST.`;
}

function appendLog(db, entry) {
  db.logs.unshift(entry);
  if (db.logs.length > 100) {
    db.logs = db.logs.slice(0, 100);
  }
}

function filterPushSubscriptions(
  allSubs = [],
  { targetUserId = null, targetUsername = null, targetDeviceToken = null } = {}
) {
  const normalizedTargetUserId = targetUserId
    ? String(targetUserId).trim()
    : targetUsername
    ? getUserId(targetUsername)
    : null;
  const normalizedDeviceToken = targetDeviceToken ? String(targetDeviceToken).trim() : null;

  if (!normalizedTargetUserId && !normalizedDeviceToken) {
    return { subs: [], normalizedTargetUserId: null, normalizedDeviceToken: null };
  }

  const subs = (Array.isArray(allSubs) ? allSubs : []).filter((entry) => {
    if (!entry || !entry.subscription || !entry.subscription.endpoint) return false;
    if (normalizedDeviceToken) {
      const matchesToken =
        entry.deviceToken === normalizedDeviceToken ||
        entry.subscription.endpoint === normalizedDeviceToken;
      if (!matchesToken) return false;
    }
    if (normalizedTargetUserId) {
      const entryUserId = entry.userId || (entry.username ? getUserId(entry.username) : null);
      if (entryUserId !== normalizedTargetUserId) return false;
    }
    return true;
  });

  return { subs, normalizedTargetUserId, normalizedDeviceToken };
}

async function sendWebPushNotification({
  title,
  body,
  tag = 'carefamily-reminder',
  url = '/',
  scheduleId = null,
  image = null,
  medicineName = 'Push Notification',
  memberName = 'Caregiver',
  targetUserId = null,
  targetUsername = null,
  targetDeviceToken = null,
}) {
  if (!WEB_PUSH_ENABLED) {
    return {
      enabled: false,
      total: 0,
      sent: 0,
      failed: 0,
      removedExpired: 0,
      logEntry: {
        id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        timestamp: new Date().toISOString(),
        scheduleId,
        medicineName,
        memberName,
        to: 'Web Push disabled',
        provider: 'web-push',
        mode: 'disabled',
        message: body,
        status: 'failed',
        error: 'VAPID keys are not configured in .env.',
      },
    };
  }

  const db = readDb();
  const { subs, normalizedTargetUserId, normalizedDeviceToken } = filterPushSubscriptions(
    db.pushSubscriptions || [],
    { targetUserId, targetUsername, targetDeviceToken }
  );

  const recipientLabel =
    normalizedTargetUserId || (normalizedDeviceToken ? 'targeted device' : 'no recipient filter');

  if (subs.length === 0) {
    return {
      enabled: true,
      total: 0,
      sent: 0,
      failed: 0,
      removedExpired: 0,
      targetUserId: normalizedTargetUserId,
      logEntry: {
        id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        timestamp: new Date().toISOString(),
        scheduleId,
        medicineName,
        memberName,
        recipientUserId: normalizedTargetUserId,
        to: `0 subscribed device(s) for ${recipientLabel}`,
        provider: 'web-push',
        mode: 'live',
        message: body,
        status: 'failed',
        error:
          !normalizedTargetUserId && !normalizedDeviceToken
            ? 'Skipped broadcast: schedule has no recipient userId or device token.'
            : `No subscribed devices found for ${recipientLabel}.`,
      },
    };
  }

  const actionToken = scheduleId
    ? signToken({
        act: 'markTaken',
        scheduleId,
        exp: Date.now() + 24 * 60 * 60 * 1000,
      })
    : null;

  const validImage = image && /^https?:\/\//i.test(String(image)) ? String(image) : null;
  const payload = JSON.stringify({
    title,
    body,
    tag,
    url,
    scheduleId,
    actionToken,
    playAlarm: true,
    ...(validImage ? { image: validImage } : {}),
  });
  let sent = 0;
  let failed = 0;
  const expiredEndpoints = new Set();

  await Promise.all(
    subs.map(async (entry) => {
      try {
        await webpush.sendNotification(entry.subscription, payload);
        sent += 1;
      } catch (err) {
        if (err && (err.statusCode === 404 || err.statusCode === 410)) {
          expiredEndpoints.add(entry.subscription.endpoint);
        } else {
          failed += 1;
          console.error('[Web Push] Send failed:', err.message);
        }
      }
    })
  );

  if (expiredEndpoints.size > 0) {
    const latestDb = readDb();
    latestDb.pushSubscriptions = (latestDb.pushSubscriptions || []).filter(
      (item) => !expiredEndpoints.has(item.subscription && item.subscription.endpoint)
    );
    writeDb(latestDb);
  }

  const logEntry = {
    id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toISOString(),
    scheduleId,
    medicineName,
    memberName,
    recipientUserId: normalizedTargetUserId,
    to: `${subs.length} device(s) for ${targetUsername || recipientLabel}`,
    provider: 'web-push',
    mode: 'live',
    message: body,
    status: sent > 0 ? 'sent' : 'failed',
    error: sent === 0 ? `Failed on ${failed} subscription(s)` : undefined,
  };

  console.log(`[WEB PUSH] Sent to ${sent}/${subs.length} device(s) for ${recipientLabel}: "${body}"`);
  return {
    enabled: true,
    total: subs.length,
    sent,
    failed,
    removedExpired: expiredEndpoints.size,
    targetUserId: normalizedTargetUserId,
    logEntry,
  };
}

// --- Background Cron Scheduler (runs every minute in IST / Asia/Kolkata) ---
cron.schedule(
  '* * * * *',
  async () => {
    const { date, time } = getLocalDateTime();
    const minuteKey = `${date} ${time}`;
    const db = rollOverDayIfNeeded(readDb());

    const dueMedicines = db.schedules.filter(
      (med) => !med.takenToday && med.reminderTime === time && med.lastSentDate !== minuteKey
    );

    for (const med of dueMedicines) {
      const member = db.familyMembers.find((m) => m.id === med.memberId);
      const memberName = member ? member.name : 'కుటుంబ సభ్యుడు';
      const message = buildReminderMessage(med, memberName);

      // Mark lastSentDate before awaiting push network calls to prevent duplicate sends in the same minute
      med.lastSentDate = minuteKey;
      writeDb(db);

      const pushResult = await sendWebPushNotification({
        title: '🏥 CareFamily Health రిమైండర్',
        body: message,
        tag: `med-${med.id}`,
        url: '/',
        scheduleId: med.id,
        image: buildPublicPhotoUrl(med),
        medicineName: med.medicineName,
        memberName,
        targetUserId: med.userId || null,
        targetUsername: med.createdBy || null,
        targetDeviceToken: med.deviceToken || null,
      });

      const latestDb = readDb();
      const target = latestDb.schedules.find((s) => s.id === med.id);
      if (target) {
        target.lastSentDate = minuteKey;
      }
      if (pushResult.logEntry) {
        appendLog(latestDb, pushResult.logEntry);
      }
      writeDb(latestDb);
      await flushMongo();
    }

    // Check upcoming checkups against each configured notification offset
    const activeCheckups = db.checkups.filter((chk) => !chk.completed && chk.date);
    for (const chk of activeCheckups) {
      const apptTime = chk.time || '10:00';
      const offsets = normalizeCheckupOffsets(chk.reminderOffsetsMinutes);
      if (!Array.isArray(chk.sentOffsets)) {
        chk.sentOffsets = [];
      }

      for (const offset of offsets) {
        const sentKey = `${chk.date} ${apptTime} @${offset}`;
        if (chk.sentOffsets.includes(sentKey)) continue;

        const trig = computeCheckupTriggerIST(chk.date, apptTime, offset);
        if (!trig || trig.date !== date || trig.time !== time) continue;

        chk.sentOffsets.push(sentKey);
        writeDb(db);

        const member = db.familyMembers.find((m) => m.id === chk.memberId);
        const memberName = member ? member.name : 'Family Member';
        const message = buildCheckupReminderMessage(chk, memberName, offset);

        const pushResult = await sendWebPushNotification({
          title: `🩺 Checkup Reminder (${formatOffsetLabel(offset)})`,
          body: message,
          tag: `chk-${chk.id}-${offset}`,
          url: '/',
          scheduleId: null,
          medicineName: chk.title,
          memberName,
          targetUserId: chk.userId || null,
          targetUsername: chk.createdBy || null,
          targetDeviceToken: chk.deviceToken || null,
        });

        const latestDb = readDb();
        const latestChk = latestDb.checkups.find((c) => c.id === chk.id);
        if (latestChk) {
          latestChk.sentOffsets = Array.isArray(latestChk.sentOffsets) ? latestChk.sentOffsets : [];
          if (!latestChk.sentOffsets.includes(sentKey)) {
            latestChk.sentOffsets.push(sentKey);
          }
        }
        if (pushResult.logEntry) {
          appendLog(latestDb, pushResult.logEntry);
        }
        writeDb(latestDb);
        await flushMongo();
      }
    }
  },
  { timezone: APP_TIMEZONE }
);

// --- Authentication Routes ---

app.get('/login.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'login.html'));
});

app.get(['/forgot-password', '/forgot-password.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'forgot-password.html'));
});

app.get(['/reset-password', '/reset-password.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'reset-password.html'));
});

app.get('/sw.js', (req, res) => {
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Service-Worker-Allowed', '/');
  res.sendFile(path.join(__dirname, 'sw.js'));
});

app.get('/app-shared.js', (req, res) => {
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.sendFile(path.join(__dirname, 'app-shared.js'));
});

app.get('/manifest.json', (req, res) => {
  res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
  res.sendFile(path.join(__dirname, 'manifest.json'));
});

app.get('/icons/:filename', (req, res) => {
  const safeName = path.basename(req.params.filename || '');
  if (safeName !== 'icon-192.png' && safeName !== 'icon-512.png') {
    return res.status(404).end();
  }
  return res.sendFile(path.join(__dirname, 'icons', safeName));
});

app.get('/login', (req, res) => {
  res.redirect('/login.html');
});

app.get(['/signup', '/signup.html'], (req, res) => {
  res.redirect('/login.html?mode=signup');
});

app.get('/api/auth-status', (req, res) => {
  const username = getAuthenticatedUser(req);
  const google = getGoogleOAuthConfig(req);
  const firebase = getFirebaseConfig();
  res.json({
    authenticated: Boolean(username),
    username,
    googleEnabled: google.enabled,
    firebaseEnabled: firebase.enabled,
    firebaseConfig: firebase.clientConfig,
  });
});

app.post('/api/auth/firebase', async (req, res) => {
  const firebase = getFirebaseConfig();
  if (!firebase.enabled || !firebase.clientConfig) {
    return res.status(503).json({
      ok: false,
      error: 'Firebase Authentication is not configured on the server. Add FIREBASE_API_KEY, FIREBASE_AUTH_DOMAIN, and FIREBASE_PROJECT_ID in .env.',
    });
  }

  const { idToken } = req.body || {};
  if (!idToken || typeof idToken !== 'string') {
    return res.status(400).json({ ok: false, error: 'Firebase idToken is required.' });
  }

  try {
    const claims = await verifyFirebaseIdToken(idToken.trim(), firebase.clientConfig.projectId);
    if (!claims.email || !claims.emailVerified) {
      return res.status(401).json({ ok: false, error: 'A verified Google email address is required.' });
    }

    const emailLower = claims.email.toLowerCase();
    const google = getGoogleOAuthConfig(req);
    if (google.allowedEmails.length > 0 && !google.allowedEmails.includes(emailLower)) {
      return res.status(403).json({
        ok: false,
        error: 'This Google account is not authorized in GOOGLE_ALLOWED_EMAILS.',
      });
    }

    const users = readUsers();
    let userIdx = users.findIndex(
      (u) =>
        (u.firebaseUid && u.firebaseUid === claims.uid) ||
        String(u.username || '').trim().toLowerCase() === emailLower ||
        String(u.email || '').trim().toLowerCase() === emailLower
    );

    const displayName = claims.name || claims.email;
    const nowIso = new Date().toISOString();
    let userRecord;

    if (userIdx !== -1) {
      users[userIdx] = {
        ...users[userIdx],
        name: users[userIdx].name || displayName,
        email: emailLower,
        firebaseUid: claims.uid,
        authProvider: users[userIdx].authProvider || 'firebase-google',
        lastLoginAt: nowIso,
      };
      userRecord = users[userIdx];
    } else {
      userRecord = {
        id: `usr-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        name: displayName,
        username: emailLower,
        email: emailLower,
        firebaseUid: claims.uid,
        authProvider: 'firebase-google',
        createdAt: nowIso,
        lastLoginAt: nowIso,
      };
      users.push(userRecord);
    }

    writeUsers(users);
    await flushMongo();

    const sessionToken = signToken({
      u: userRecord.username,
      uid: userRecord.id,
      name: userRecord.name,
      auth: 'firebase',
      exp: Date.now() + SESSION_TTL_SECONDS * 1000,
    });
    res.setHeader('Set-Cookie', buildCookieHeader(sessionToken, SESSION_TTL_SECONDS, req));
    return res.json({
      ok: true,
      username: userRecord.username,
      name: userRecord.name,
      userId: userRecord.id,
    });
  } catch (err) {
    console.error('[Firebase Auth] ID token verification failed:', err.message);
    return res.status(401).json({
      ok: false,
      error: 'Invalid or expired Firebase ID token.',
    });
  }
});

app.get('/auth/google', (req, res) => {
  const google = getGoogleOAuthConfig(req);
  if (!google.enabled) {
    return res.redirect('/login.html?error=google_not_configured');
  }

  const stateToken = crypto.randomBytes(24).toString('hex');
  const signedState = signToken({ s: stateToken, exp: Date.now() + 10 * 60 * 1000 });
  res.setHeader('Set-Cookie', buildCookieHeader(signedState, 600, req, OAUTH_STATE_COOKIE_NAME));

  const params = new URLSearchParams({
    client_id: google.clientId,
    redirect_uri: google.callbackUrl,
    response_type: 'code',
    scope: 'openid email profile',
    state: stateToken,
    prompt: 'select_account',
  });

  return res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
});

app.get('/auth/google/callback', async (req, res) => {
  const google = getGoogleOAuthConfig(req);
  if (!google.enabled) {
    return res.redirect('/login.html?error=google_not_configured');
  }

  const { code, state, error } = req.query || {};
  const cookies = parseCookies(req);
  const storedState = verifyToken(cookies[OAUTH_STATE_COOKIE_NAME]);

  // Clear state cookie right away
  const clearStateCookie = buildCookieHeader('', 0, req, OAUTH_STATE_COOKIE_NAME);

  if (error || !code || !state || !storedState || !isSafeStringEqual(String(state), storedState.s)) {
    res.setHeader('Set-Cookie', clearStateCookie);
    return res.redirect('/login.html?error=google_auth_failed');
  }

  try {
    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code: String(code),
        client_id: google.clientId,
        client_secret: google.clientSecret,
        redirect_uri: google.callbackUrl,
        grant_type: 'authorization_code',
      }).toString(),
    });

    const tokenData = await tokenRes.json();
    if (!tokenRes.ok || !tokenData.access_token) {
      throw new Error(tokenData.error_description || 'Token exchange failed');
    }

    const userRes = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    const profile = await userRes.json();
    if (!userRes.ok || !profile.email || profile.verified_email === false) {
      throw new Error('Verified Google email not returned');
    }

    const emailLower = String(profile.email).trim().toLowerCase();
    if (google.allowedEmails.length > 0 && !google.allowedEmails.includes(emailLower)) {
      res.setHeader('Set-Cookie', clearStateCookie);
      return res.redirect('/login.html?error=unauthorized_email');
    }

    const sessionToken = signToken({
      u: profile.email,
      name: profile.name || profile.email,
      auth: 'google',
      exp: Date.now() + SESSION_TTL_SECONDS * 1000,
    });
    res.setHeader('Set-Cookie', [clearStateCookie, buildCookieHeader(sessionToken, SESSION_TTL_SECONDS, req)]);
    return res.redirect('/');
  } catch (err) {
    console.error('[Google OAuth] Callback failed:', err.message);
    res.setHeader('Set-Cookie', clearStateCookie);
    return res.redirect('/login.html?error=google_auth_failed');
  }
});

app.post('/api/signup', (req, res) => {
  const { name, username, password, confirmPassword } = req.body || {};
  const cleanName = String(name || '').trim();
  const cleanUser = String(username || '').trim();
  const lowerUser = cleanUser.toLowerCase();
  const rawPass = String(password || '');

  if (!cleanUser || cleanUser.length < 3 || !/^[a-zA-Z0-9@._-]+$/.test(cleanUser)) {
    return res.status(400).json({
      ok: false,
      error: 'Username/email must be at least 3 characters (letters, numbers, @, ., _, -).',
    });
  }

  if (rawPass.length < 6) {
    return res.status(400).json({
      ok: false,
      error: 'Password must be at least 6 characters long.',
    });
  }

  if (confirmPassword !== undefined && rawPass !== String(confirmPassword)) {
    return res.status(400).json({
      ok: false,
      error: 'Passwords do not match.',
    });
  }

  const envUser = (process.env.APP_USERNAME || '').trim().toLowerCase();
  const users = readUsers();
  const existsInUsers = users.some((u) => String(u.username || '').toLowerCase() === lowerUser);
  if (existsInUsers || (envUser && lowerUser === envUser)) {
    return res.status(409).json({
      ok: false,
      error: 'An account with that username or email already exists.',
    });
  }

  const newUser = {
    id: `usr-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    name: cleanName || cleanUser,
    username: cleanUser,
    passwordHash: hashPassword(rawPass),
    createdAt: new Date().toISOString(),
  };

  users.push(newUser);
  writeUsers(users);

  const token = signToken({
    u: newUser.username,
    name: newUser.name,
    auth: 'local',
    exp: Date.now() + SESSION_TTL_SECONDS * 1000,
  });
  res.setHeader('Set-Cookie', buildCookieHeader(token, SESSION_TTL_SECONDS, req));
  return res.status(201).json({ ok: true, username: newUser.username, name: newUser.name });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const submittedUser = String(username || '').trim();
  const lowerUser = submittedUser.toLowerCase();
  const submittedPass = String(password || '');

  // 1. Check registered users in users.json
  const users = readUsers();
  const matchedUser = users.find((u) => String(u.username || '').toLowerCase() === lowerUser);
  if (matchedUser) {
    if (!verifyPassword(submittedPass, matchedUser.passwordHash)) {
      return res.status(401).json({ ok: false, error: 'Invalid username or password.' });
    }
    const token = signToken({
      u: matchedUser.username,
      name: matchedUser.name,
      auth: 'local',
      exp: Date.now() + SESSION_TTL_SECONDS * 1000,
    });
    res.setHeader('Set-Cookie', buildCookieHeader(token, SESSION_TTL_SECONDS, req));
    return res.json({ ok: true, username: matchedUser.username, name: matchedUser.name });
  }

  // 2. Fallback to .env APP_USERNAME / APP_PASSWORD
  const expectedUser = (process.env.APP_USERNAME || '').trim().toLowerCase();
  const expectedPass = (process.env.APP_PASSWORD || '').trim();

  if (!expectedUser || !expectedPass) {
    return res.status(401).json({ ok: false, error: 'Invalid username or password.' });
  }

  const userValid = isSafeStringEqual(lowerUser, expectedUser);
  const passValid = isSafeStringEqual(submittedPass, expectedPass);

  if (!userValid || !passValid) {
    return res.status(401).json({ ok: false, error: 'Invalid username or password.' });
  }

  const displayUser = (process.env.APP_USERNAME || '').trim();
  const token = signToken({
    u: displayUser,
    auth: 'admin',
    pwv: getAdminAuthFingerprint(),
    exp: Date.now() + SESSION_TTL_SECONDS * 1000,
  });
  res.setHeader('Set-Cookie', buildCookieHeader(token, SESSION_TTL_SECONDS, req));
  return res.json({ ok: true, username: displayUser });
});

app.post('/api/logout', (req, res) => {
  res.setHeader('Set-Cookie', buildCookieHeader('', 0, req));
  res.json({ ok: true });
});

const RESET_TOKEN_TTL_MS = 15 * 60 * 1000; // 15 minutes

app.post('/api/forgot-password', async (req, res) => {
  const { username, email } = req.body || {};
  const identifier = String(username || email || '').trim().toLowerCase();

  if (!identifier) {
    return res.status(400).json({
      ok: false,
      error: 'Username or email is required.',
    });
  }

  const users = readUsers();
  const userIdx = users.findIndex(
    (u) =>
      String(u.username || '').trim().toLowerCase() === identifier ||
      String(u.email || '').trim().toLowerCase() === identifier
  );

  if (userIdx === -1) {
    const envUser = (process.env.APP_USERNAME || '').trim().toLowerCase();
    if (envUser && identifier === envUser) {
      return res.status(400).json({
        ok: false,
        error: 'The default admin account password is managed via APP_PASSWORD in .env.',
      });
    }
    return res.status(404).json({
      ok: false,
      error: 'No user account found with that username or email.',
    });
  }

  const resetToken = crypto.randomBytes(32).toString('hex');
  const resetTokenExpiresAt = new Date(Date.now() + RESET_TOKEN_TTL_MS).toISOString();

  users[userIdx] = {
    ...users[userIdx],
    resetToken,
    resetTokenExpiresAt,
    updatedAt: new Date().toISOString(),
  };

  writeUsers(users);
  await flushMongo();

  return res.json({
    ok: true,
    username: users[userIdx].username,
    resetToken,
    expiresAt: resetTokenExpiresAt,
    expiresInSeconds: Math.floor(RESET_TOKEN_TTL_MS / 1000),
  });
});

async function findResetTokenUser(cleanToken) {
  const users = readUsers();
  const userIdx = users.findIndex(
    (u) => u.resetToken && isSafeStringEqual(String(u.resetToken), cleanToken)
  );
  if (userIdx === -1) {
    return { users, userIdx: -1, error: 'Invalid or already used reset token.' };
  }

  const expiresMs = Date.parse(users[userIdx].resetTokenExpiresAt || '');
  if (!Number.isFinite(expiresMs) || Date.now() > expiresMs) {
    delete users[userIdx].resetToken;
    delete users[userIdx].resetTokenExpiresAt;
    writeUsers(users);
    await flushMongo();
    return { users, userIdx: -1, error: 'Reset token has expired. Please request a new one.' };
  }

  return { users, userIdx, error: null };
}

app.get('/api/reset-password/verify', async (req, res) => {
  const cleanToken = String((req.query && req.query.token) || '').trim();
  if (!cleanToken) {
    return res.status(400).json({ ok: false, error: 'Reset token is required.' });
  }

  const { users, userIdx, error } = await findResetTokenUser(cleanToken);
  if (error || userIdx === -1) {
    return res.status(400).json({ ok: false, error: error || 'Invalid or already used reset token.' });
  }

  return res.json({
    ok: true,
    username: users[userIdx].username,
    expiresAt: users[userIdx].resetTokenExpiresAt,
  });
});

app.post('/api/reset-password', async (req, res) => {
  const { token, newPassword, confirmPassword } = req.body || {};
  const cleanToken = String(token || '').trim();
  const rawPass = String(newPassword || '');

  if (!cleanToken) {
    return res.status(400).json({ ok: false, error: 'Reset token is required.' });
  }
  if (rawPass.length < 6) {
    return res.status(400).json({ ok: false, error: 'New password must be at least 6 characters long.' });
  }
  if (confirmPassword !== undefined && rawPass !== String(confirmPassword)) {
    return res.status(400).json({ ok: false, error: 'Passwords do not match.' });
  }

  const { users, userIdx, error } = await findResetTokenUser(cleanToken);
  if (error || userIdx === -1) {
    return res.status(400).json({ ok: false, error: error || 'Invalid or already used reset token.' });
  }

  users[userIdx] = {
    ...users[userIdx],
    passwordHash: hashPassword(rawPass),
    updatedAt: new Date().toISOString(),
  };
  delete users[userIdx].resetToken;
  delete users[userIdx].resetTokenExpiresAt;

  writeUsers(users);
  await flushMongo();

  return res.json({ ok: true, message: 'Password updated successfully.' });
});

app.use((req, res, next) => {
  const host = req.get('host');
  if (host) {
    const proto = String(req.headers['x-forwarded-proto'] || req.protocol || 'http')
      .split(',')[0]
      .trim();
    lastKnownOrigin = `${proto}://${host}`;
  }
  next();
});

// Public medicine photo endpoint (for Web Push notification image display)
app.get('/api/schedules/:id/photo', (req, res) => {
  const db = readDb();
  const med = db.schedules.find((s) => s.id === req.params.id);
  if (!med || !med.photoDataUrl || typeof med.photoDataUrl !== 'string') {
    return res.status(404).json({ error: 'Medicine photo not found.' });
  }

  const raw = med.photoDataUrl.trim();
  if (/^https?:\/\//i.test(raw)) {
    return res.redirect(raw);
  }

  const match = /^data:(image\/(?:png|jpeg|jpg|webp|gif));base64,(.+)$/i.exec(raw);
  if (!match) {
    return res.status(404).json({ error: 'Invalid medicine photo format.' });
  }

  const mimeType = match[1].toLowerCase() === 'image/jpg' ? 'image/jpeg' : match[1].toLowerCase();
  const buffer = Buffer.from(match[2], 'base64');
  res.setHeader('Content-Type', mimeType);
  res.setHeader('Cache-Control', 'public, max-age=3600');
  return res.send(buffer);
});

function normalizePhoneDigits(phone) {
  return String(phone || '').replace(/\D/g, '');
}

function phonesMatch(phoneA, phoneB) {
  const a = normalizePhoneDigits(phoneA);
  const b = normalizePhoneDigits(phoneB);
  if (a.length < 7 || b.length < 7) return false;
  if (a === b) return true;
  if (a.length >= 10 && b.length >= 10) {
    return a.slice(-10) === b.slice(-10);
  }
  return false;
}

function filterCaregiverPushSubscriptions(db, caregiverPhone, med = null) {
  const allSubs = Array.isArray(db && db.pushSubscriptions) ? db.pushSubscriptions : [];
  const profiles = db && db.userProfiles && typeof db.userProfiles === 'object' ? db.userProfiles : {};
  const validSubs = allSubs.filter(
    (entry) => entry && entry.subscription && entry.subscription.endpoint
  );

  // 1. Dedicated caregiver browser subscriptions matching caregiverPhone OR accounts whose personal phone matches caregiverPhone
  const caregiverUserKeys = new Set();
  for (const [profileKey, prof] of Object.entries(profiles)) {
    if (prof && prof.phone && phonesMatch(prof.phone, caregiverPhone)) {
      caregiverUserKeys.add(String(profileKey).trim().toLowerCase());
    }
  }

  const dedicatedSubs = validSubs.filter((entry) => {
    if (entry.caregiverPhone && phonesMatch(entry.caregiverPhone, caregiverPhone)) {
      return true;
    }
    const entryUserKey = entry.username ? String(entry.username).trim().toLowerCase() : '';
    if (entryUserKey && caregiverUserKeys.has(entryUserKey)) {
      return true;
    }
    if (entry.userId) {
      for (const key of caregiverUserKeys) {
        if (getUserId(key) === String(entry.userId)) return true;
      }
    }
    return false;
  });

  if (dedicatedSubs.length > 0) {
    return { subs: dedicatedSubs, matchedMode: 'caregiver-paired' };
  }

  // 2. Fallback to active Web Push subscriptions belonging to the schedule owner so single-browser setups still alert
  if (med) {
    const { subs: ownerSubs } = filterPushSubscriptions(validSubs, {
      targetUserId: med.userId || null,
      targetUsername: med.createdBy || null,
    });
    if (ownerSubs.length > 0) {
      return { subs: ownerSubs, matchedMode: 'owner-browser-fallback' };
    }
  }

  return { subs: [], matchedMode: 'none' };
}

async function sendCaregiverTakenNotification({
  db,
  med,
  member = null,
  fallbackUsername = null,
  takenAt = new Date().toISOString(),
}) {
  const ownerCandidates = [];
  if (med && med.createdBy) ownerCandidates.push(med.createdBy);
  if (fallbackUsername) ownerCandidates.push(fallbackUsername);

  const profiles = db && db.userProfiles && typeof db.userProfiles === 'object' ? db.userProfiles : {};
  let ownerProfile = null;
  for (const candidate of ownerCandidates) {
    const key = String(candidate || '').trim().toLowerCase();
    if (key && profiles[key]) {
      ownerProfile = profiles[key];
      break;
    }
  }
  if (!ownerProfile && med && med.userId) {
    const matchedEntry = Object.entries(profiles).find(
      ([profileKey]) => getUserId(profileKey) === String(med.userId)
    );
    if (matchedEntry) {
      ownerProfile = matchedEntry[1];
    }
  }

  // Require the dedicated caregiver phone configured in the profile (never fall back to personal phone/email/username)
  const caregiverPhone = String((ownerProfile && ownerProfile.caregiverPhone) || '').trim();
  const patientName = (member && member.name) || 'Family Member';
  const { date, time } = getLocalDateTime(new Date(takenAt));
  const doseText = med.dosage ? ` (${med.dosage})` : '';
  const message = `✅ CareFamily Caregiver Alert: ${patientName} took ${med.medicineName}${doseText} at ${time} IST.`;
  const recipientUserId = (med && med.userId) || (med && med.createdBy ? getUserId(med.createdBy) : null);

  if (!caregiverPhone) {
    const logEntry = {
      id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: takenAt,
      scheduleId: med.id,
      medicineName: med.medicineName,
      memberName: patientName,
      recipientUserId,
      to: 'Caregiver not configured',
      provider: 'web-push',
      mode: 'unconfigured',
      message,
      status: 'failed',
      error: 'Configure a dedicated Caregiver Phone Number in Profile to enable caregiver Web Push alerts.',
    };
    return {
      sent: false,
      configured: false,
      mode: 'unconfigured',
      provider: 'web-push',
      to: null,
      maskedTo: null,
      total: 0,
      sentCount: 0,
      logEntry,
    };
  }

  if (!WEB_PUSH_ENABLED) {
    const logEntry = {
      id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: takenAt,
      scheduleId: med.id,
      medicineName: med.medicineName,
      memberName: patientName,
      recipientUserId,
      to: `Caregiver ${caregiverPhone} (VAPID disabled)`,
      provider: 'web-push',
      mode: 'disabled',
      message,
      status: 'failed',
      error: 'VAPID keys are not configured in .env.',
    };
    return {
      sent: false,
      configured: true,
      mode: 'disabled',
      provider: 'web-push',
      to: caregiverPhone,
      maskedTo: maskPhoneNumber(caregiverPhone),
      total: 0,
      sentCount: 0,
      logEntry,
    };
  }

  const { subs, matchedMode } = filterCaregiverPushSubscriptions(db, caregiverPhone, med);
  if (subs.length === 0) {
    const logEntry = {
      id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: takenAt,
      scheduleId: med.id,
      medicineName: med.medicineName,
      memberName: patientName,
      recipientUserId,
      to: `0 caregiver browser(s) for ${caregiverPhone}`,
      provider: 'web-push',
      mode: 'live',
      message,
      status: 'failed',
      error: `No browser subscribed for caregiver ${caregiverPhone}. Click "Enable Caregiver Alerts" in Profile or share the caregiver alert link.`,
    };
    return {
      sent: false,
      configured: true,
      mode: 'live',
      matchedMode,
      provider: 'web-push',
      to: caregiverPhone,
      maskedTo: maskPhoneNumber(caregiverPhone),
      total: 0,
      sentCount: 0,
      error: logEntry.error,
      logEntry,
    };
  }

  const validImage = buildPublicPhotoUrl(med);
  const payload = JSON.stringify({
    title: '✅ Caregiver Alert: Dose Taken',
    body: message,
    tag: `taken-${med.id}-${date}`,
    url: '/',
    scheduleId: med.id,
    notificationType: 'caregiver-taken',
    playAlarm: false,
    ...(validImage ? { image: validImage } : {}),
  });

  let sentCount = 0;
  let failedCount = 0;
  const expiredEndpoints = new Set();

  await Promise.all(
    subs.map(async (entry) => {
      try {
        await webpush.sendNotification(entry.subscription, payload);
        sentCount += 1;
      } catch (err) {
        if (err && (err.statusCode === 404 || err.statusCode === 410)) {
          expiredEndpoints.add(entry.subscription.endpoint);
        } else {
          failedCount += 1;
          console.error('[WEB PUSH - CAREGIVER] Send failed:', err.message);
        }
      }
    })
  );

  if (expiredEndpoints.size > 0) {
    db.pushSubscriptions = (db.pushSubscriptions || []).filter(
      (item) => !expiredEndpoints.has(item.subscription && item.subscription.endpoint)
    );
  }

  console.log(
    `[WEB PUSH - CAREGIVER] Sent to ${sentCount}/${subs.length} browser(s) (${matchedMode}) for caregiver ${caregiverPhone}: "${message}"`
  );

  const errorMsg =
    sentCount === 0
      ? expiredEndpoints.size > 0 && failedCount === 0
        ? 'Subscribed browser endpoint expired (404/410) and was removed. Re-enable browser notifications.'
        : `Failed on ${failedCount} subscribed browser(s).`
      : undefined;

  const logEntry = {
    id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: takenAt,
    scheduleId: med.id,
    medicineName: med.medicineName,
    memberName: patientName,
    recipientUserId,
    to: `Caregiver ${caregiverPhone} (${subs.length} browser${subs.length === 1 ? '' : 's'})`,
    provider: 'web-push',
    mode: 'live',
    matchedMode,
    message,
    status: sentCount > 0 ? 'sent' : 'failed',
    ...(errorMsg ? { error: errorMsg } : {}),
  };

  return {
    sent: sentCount > 0,
    configured: true,
    mode: 'live',
    matchedMode,
    provider: 'web-push',
    to: caregiverPhone,
    maskedTo: maskPhoneNumber(caregiverPhone),
    total: subs.length,
    sentCount,
    failedCount,
    removedExpired: expiredEndpoints.size,
    ...(errorMsg ? { error: errorMsg } : {}),
    logEntry,
  };
}

// Notification action endpoint: authenticates via signed session cookie OR signed push actionToken
app.post('/api/push/mark-taken', async (req, res) => {
  const { scheduleId, actionToken } = req.body || {};
  if (!scheduleId) {
    return res.status(400).json({ ok: false, error: 'scheduleId is required.' });
  }

  const sessionUser = getAuthenticatedUser(req);
  const tokenPayload = verifyToken(actionToken);
  const tokenValid = Boolean(
    tokenPayload && tokenPayload.act === 'markTaken' && tokenPayload.scheduleId === scheduleId
  );

  if (!sessionUser && !tokenValid) {
    return res.status(401).json({ ok: false, error: 'Unauthorized notification action.' });
  }

  const db = rollOverDayIfNeeded(readDb());
  const index = db.schedules.findIndex((s) => s.id === scheduleId);
  if (index === -1) {
    return res.status(404).json({ ok: false, error: 'Schedule not found.' });
  }

  const med = db.schedules[index];
  med.takenToday = true;
  med.takenAt = new Date().toISOString();
  db.schedules[index] = med;

  const member = db.familyMembers.find((m) => m.id === med.memberId);
  const notifyRes = await sendCaregiverTakenNotification({
    db,
    med,
    member,
    fallbackUsername: sessionUser,
    takenAt: med.takenAt,
  });
  if (notifyRes.logEntry) {
    appendLog(db, notifyRes.logEntry);
  }

  writeDb(db);
  await flushMongo();
  const { logEntry, ...caregiverNotification } = notifyRes;
  return res.json({ ok: true, schedule: med, caregiverNotification });
});

function isAdminUser(username) {
  const adminUser = (process.env.APP_USERNAME || '').trim().toLowerCase();
  return Boolean(adminUser && username && String(username).trim().toLowerCase() === adminUser);
}

function isSupportEmailConfigured() {
  const to = (process.env.SUPPORT_EMAIL || '').trim();
  const host = (process.env.SMTP_HOST || '').trim();
  const user = (process.env.SMTP_USER || '').trim();
  const pass = (process.env.SMTP_PASS || '').trim();
  return Boolean(
    to &&
      host &&
      user &&
      pass &&
      to !== 'support@example.com' &&
      user !== 'your_smtp_username'
  );
}

async function sendSupportEmail(ticket) {
  if (!isSupportEmailConfigured()) {
    return {
      sent: false,
      note: 'Stored in database for admin review (configure SUPPORT_EMAIL & SMTP_* in .env to forward via email).',
    };
  }

  try {
    const port = Number(process.env.SMTP_PORT) || 587;
    const transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST.trim(),
      port,
      secure: port === 465,
      auth: {
        user: process.env.SMTP_USER.trim(),
        pass: process.env.SMTP_PASS.trim(),
      },
    });

    await transporter.sendMail({
      from: process.env.SMTP_USER.trim(),
      to: process.env.SUPPORT_EMAIL.trim(),
      replyTo: ticket.contactEmail || undefined,
      subject: `[CareFamily ${ticket.category}] ${ticket.subject}`,
      text: [
        `Category: ${ticket.category}`,
        `Submitted By: ${ticket.submittedBy}`,
        `Contact Email: ${ticket.contactEmail || 'Not provided'}`,
        `Submitted At: ${ticket.createdAt}`,
        '',
        ticket.message,
      ].join('\n'),
    });

    return {
      sent: true,
      note: `Forwarded to ${process.env.SUPPORT_EMAIL.trim()} and stored for admin review.`,
    };
  } catch (err) {
    console.error('[Support Email] Failed:', err.message);
    return {
      sent: false,
      note: `Stored for admin review (email forward failed: ${err.message}).`,
    };
  }
}

function computeRatingSummary(reviews = []) {
  const breakdown = { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 };
  let sum = 0;
  let total = 0;
  for (const r of reviews) {
    const val = Number(r && r.rating);
    if (Number.isInteger(val) && val >= 1 && val <= 5) {
      breakdown[val] += 1;
      sum += val;
      total += 1;
    }
  }
  return {
    total,
    average: total > 0 ? Number((sum / total).toFixed(1)) : 0,
    breakdown,
  };
}

function maskPhoneNumber(phone) {
  const cleaned = String(phone || '').replace(/[\s\-()]/g, '').trim();
  if (!cleaned) return '';
  if (cleaned.length <= 4) return '****';
  const last4 = cleaned.slice(-4);
  if (cleaned.startsWith('+') && cleaned.length > 10) {
    const countryLen = cleaned.length - 10;
    const prefix = cleaned.slice(0, countryLen);
    return `${prefix}${'*'.repeat(Math.max(4, cleaned.length - countryLen - 4))}${last4}`;
  }
  return `${'*'.repeat(Math.max(4, cleaned.length - 4))}${last4}`;
}

function maskEmailAddress(email) {
  const raw = String(email || '').trim();
  const atIdx = raw.indexOf('@');
  if (atIdx <= 0) return '';
  const local = raw.slice(0, atIdx);
  const domain = raw.slice(atIdx);
  if (local.length <= 2) {
    return `${local[0]}***${domain}`;
  }
  return `${local[0]}${'*'.repeat(Math.max(3, local.length - 2))}${local[local.length - 1]}${domain}`;
}

function sanitizeUserProfile(profile, username, reveal = false) {
  const p = profile || {};
  const email = String(p.email || '').trim();
  const phone = String(p.phone || '').trim();
  const caregiverPhone = String(p.caregiverPhone || '').trim();
  const base = {
    username: String(username || p.username || ''),
    displayName: String(p.displayName || '').trim(),
    maskedEmail: email ? maskEmailAddress(email) : '',
    maskedPhone: phone ? maskPhoneNumber(phone) : '',
    maskedCaregiverPhone: caregiverPhone ? maskPhoneNumber(caregiverPhone) : '',
    hasEmail: Boolean(email),
    hasPhone: Boolean(phone),
    hasCaregiverPhone: Boolean(caregiverPhone),
    emergencyNote: String(p.emergencyNote || '').trim(),
    updatedAt: p.updatedAt || null,
  };
  if (reveal) {
    base.email = email;
    base.phone = phone;
    base.caregiverPhone = caregiverPhone;
  }
  return base;
}

app.get(['/caregiver-alerts', '/caregiver-alerts.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'caregiver-alerts.html'));
});

app.get('/api/caregiver-pairing', (req, res) => {
  const token = String((req.query && req.query.token) || '').trim();
  const payload = verifyToken(token);
  if (!payload || payload.act !== 'caregiverPushSubscribe' || !payload.caregiverPhone) {
    return res.status(400).json({ ok: false, error: 'Invalid or expired caregiver alert link.' });
  }
  return res.json({
    ok: true,
    webPushEnabled: WEB_PUSH_ENABLED,
    publicKey: WEB_PUSH_ENABLED ? VAPID_PUBLIC_KEY : null,
    maskedCaregiverPhone: maskPhoneNumber(payload.caregiverPhone),
    ownerLabel: payload.ownerLabel || 'CareFamily Member',
  });
});

app.post('/api/caregiver-pairing/subscribe', async (req, res) => {
  if (!WEB_PUSH_ENABLED) {
    return res.status(503).json({ ok: false, error: 'VAPID keys are not configured on the server.' });
  }

  const { token, subscription, deviceToken } = req.body || {};
  const payload = verifyToken(String(token || '').trim());
  if (!payload || payload.act !== 'caregiverPushSubscribe' || !payload.caregiverPhone) {
    return res.status(401).json({ ok: false, error: 'Invalid or expired caregiver alert token.' });
  }

  if (
    !subscription ||
    !subscription.endpoint ||
    !subscription.keys ||
    !subscription.keys.p256dh ||
    !subscription.keys.auth
  ) {
    return res.status(400).json({ ok: false, error: 'Invalid PushSubscription object.' });
  }

  const db = readDb();
  db.pushSubscriptions = Array.isArray(db.pushSubscriptions) ? db.pushSubscriptions : [];
  const idx = db.pushSubscriptions.findIndex(
    (item) => item.subscription && item.subscription.endpoint === subscription.endpoint
  );

  const record = {
    subscription,
    userId: payload.userId || getUserId(payload.username),
    username: payload.username || 'caregiver',
    role: 'caregiver',
    caregiverPhone: String(payload.caregiverPhone).trim(),
    deviceToken: String(deviceToken || subscription.endpoint).trim(),
    userAgent: req.headers['user-agent'] || '',
    subscribedAt: new Date().toISOString(),
  };

  if (idx !== -1) {
    db.pushSubscriptions[idx] = record;
  } else {
    db.pushSubscriptions.push(record);
  }

  writeDb(db);
  await flushMongo();
  return res.status(201).json({
    ok: true,
    maskedCaregiverPhone: maskPhoneNumber(record.caregiverPhone),
  });
});

// Protect all API data, push, support, review, and profile endpoints
app.use(['/api/schedules', '/api/members', '/api/checkups', '/api/logs', '/api/push', '/api/support', '/api/reviews', '/api/profile'], requireAuth);

// --- Web Push Notification Endpoints ---

app.get('/api/push/vapid-public-key', (req, res) => {
  const db = readDb();
  const { subs } = filterPushSubscriptions(db.pushSubscriptions || [], {
    targetUserId: req.userId,
    targetUsername: req.user,
  });
  res.json({
    enabled: WEB_PUSH_ENABLED,
    publicKey: WEB_PUSH_ENABLED ? VAPID_PUBLIC_KEY : null,
    subscriptionCount: subs.length,
  });
});

app.post('/api/push/subscribe', async (req, res) => {
  if (!WEB_PUSH_ENABLED) {
    return res.status(503).json({ error: 'VAPID keys are not configured on the server.' });
  }

  const subscription = req.body && req.body.subscription ? req.body.subscription : req.body;
  if (!subscription || !subscription.endpoint || !subscription.keys || !subscription.keys.p256dh || !subscription.keys.auth) {
    return res.status(400).json({ error: 'Invalid PushSubscription object.' });
  }

  const deviceToken = String((req.body && req.body.deviceToken) || subscription.endpoint).trim();
  const role = req.body && req.body.role === 'caregiver' ? 'caregiver' : 'user';
  const reqCaregiverPhone = req.body && req.body.caregiverPhone ? String(req.body.caregiverPhone).trim() : '';
  const db = readDb();
  db.pushSubscriptions = Array.isArray(db.pushSubscriptions) ? db.pushSubscriptions : [];
  const idx = db.pushSubscriptions.findIndex(
    (item) => item.subscription && item.subscription.endpoint === subscription.endpoint
  );

  const existingItem = idx !== -1 ? db.pushSubscriptions[idx] : null;
  const userKey = String(req.user || '').trim().toLowerCase();
  const userProfile = (db.userProfiles || {})[userKey] || {};
  const resolvedCaregiverPhone =
    role === 'caregiver'
      ? reqCaregiverPhone || String(userProfile.caregiverPhone || '').trim()
      : existingItem && existingItem.caregiverPhone
      ? String(existingItem.caregiverPhone).trim()
      : '';

  const record = {
    subscription,
    userId: req.userId || getUserId(req.user),
    username: req.user || 'caregiver',
    role: resolvedCaregiverPhone ? 'caregiver' : role,
    ...(resolvedCaregiverPhone ? { caregiverPhone: resolvedCaregiverPhone } : {}),
    deviceToken,
    userAgent: req.headers['user-agent'] || '',
    subscribedAt: new Date().toISOString(),
  };

  if (idx !== -1) {
    db.pushSubscriptions[idx] = record;
  } else {
    db.pushSubscriptions.push(record);
  }

  writeDb(db);
  await flushMongo();
  const { subs } = filterPushSubscriptions(db.pushSubscriptions, {
    targetUserId: record.userId,
  });
  const caregiverMatches = userProfile.caregiverPhone
    ? filterCaregiverPushSubscriptions(db, userProfile.caregiverPhone, null)
    : { subs: [], matchedMode: 'none' };
  return res.status(201).json({
    ok: true,
    userId: record.userId,
    deviceToken: record.deviceToken,
    subscriptionCount: subs.length,
    caregiverSubscriptionCount:
      caregiverMatches.matchedMode === 'caregiver-paired' ? caregiverMatches.subs.length : 0,
  });
});

app.post('/api/push/unsubscribe', async (req, res) => {
  const endpoint = req.body && (req.body.endpoint || req.body.deviceToken);
  if (!endpoint) {
    return res.status(400).json({ error: 'endpoint or deviceToken is required.' });
  }
  const db = readDb();
  db.pushSubscriptions = (db.pushSubscriptions || []).filter((item) => {
    const matchesDevice =
      item.deviceToken === endpoint || (item.subscription && item.subscription.endpoint === endpoint);
    if (!matchesDevice) return true;
    const itemOwner = item.userId || (item.username ? getUserId(item.username) : null);
    return itemOwner && itemOwner !== req.userId;
  });
  writeDb(db);
  await flushMongo();
  const { subs } = filterPushSubscriptions(db.pushSubscriptions, {
    targetUserId: req.userId,
  });
  return res.json({ ok: true, subscriptionCount: subs.length });
});

app.post('/api/push/test', async (req, res) => {
  if (!WEB_PUSH_ENABLED) {
    return res.status(503).json({ ok: false, error: 'VAPID keys are not configured in .env.' });
  }

  const db = readDb();
  const targetDeviceToken =
    req.body && req.body.deviceToken ? String(req.body.deviceToken).trim() : null;
  const { subs: userSubs } = filterPushSubscriptions(db.pushSubscriptions || [], {
    targetUserId: req.userId,
    targetUsername: req.user,
    targetDeviceToken,
  });

  if (userSubs.length === 0) {
    return res.status(400).json({
      ok: false,
      error: 'No browser/mobile device is subscribed for your account yet. Click "Enable Notifications" first.',
    });
  }

  const requestedScheduleId = req.body && req.body.scheduleId ? String(req.body.scheduleId) : null;
  const userSchedules = (db.schedules || []).filter((s) => belongsToUser(s, req.userId, req.user));
  const userMembers = (db.familyMembers || []).filter((m) => belongsToUser(m, req.userId, req.user));
  const selectedMed =
    (requestedScheduleId && userSchedules.find((s) => s.id === requestedScheduleId)) || userSchedules[0] || null;
  const selectedMember = selectedMed
    ? userMembers.find((m) => m.id === selectedMed.memberId)
    : userMembers[0];
  const fallbackBody = selectedMed
    ? buildReminderMessage(selectedMed, selectedMember ? selectedMember.name : 'కుటుంబ సభ్యుడు')
    : '🏥 CareFamily Health: Web Push notifications are active on this device!';

  const message = (req.body && req.body.message && String(req.body.message).trim()) || fallbackBody;
  const result = await sendWebPushNotification({
    title: '🏥 CareFamily Health Test Alert',
    body: message,
    tag: selectedMed ? `med-${selectedMed.id}` : 'carefamily-test-push',
    url: '/',
    scheduleId: selectedMed ? selectedMed.id : null,
    image: buildPublicPhotoUrl(selectedMed, req),
    medicineName: selectedMed ? selectedMed.medicineName : 'Web Push Test',
    memberName: (selectedMember && selectedMember.name) || req.user || 'Caregiver',
    targetUserId: req.userId,
    targetUsername: req.user,
    targetDeviceToken,
  });

  if (result.logEntry) {
    const latestDb = readDb();
    appendLog(latestDb, result.logEntry);
    writeDb(latestDb);
  }

  return res.status(result.sent > 0 ? 200 : 500).json({
    ok: result.sent > 0,
    ...result,
  });
});

function belongsToUser(record, userId, username) {
  if (!record || typeof record !== 'object') return false;
  const targetId = userId || (username ? getUserId(username) : null);
  if (!targetId) return false;
  if (record.userId) {
    return String(record.userId) === String(targetId);
  }
  if (record.recipientUserId) {
    return String(record.recipientUserId) === String(targetId);
  }
  if (record.createdBy) {
    return getUserId(record.createdBy) === String(targetId);
  }
  return false;
}

// --- REST API Endpoints ---

app.get('/api/schedules', (req, res) => {
  const db = rollOverDayIfNeeded(readDb());
  const { pushSubscriptions, supportTickets, appReviews, userProfiles, ...publicDb } = db;
  const { subs: userSubs } = filterPushSubscriptions(pushSubscriptions || [], {
    targetUserId: req.userId,
    targetUsername: req.user,
  });
  const admin = isAdminUser(req.user);
  const visibleTickets = admin
    ? supportTickets || []
    : (supportTickets || []).filter((t) => t.submittedBy === req.user);
  const reviews = appReviews || [];
  const userKey = String(req.user || '').trim().toLowerCase();
  const myProfile = sanitizeUserProfile((userProfiles || {})[userKey], req.user, false);

  const userFamilyMembers = (publicDb.familyMembers || []).filter((m) =>
    belongsToUser(m, req.userId, req.user)
  );
  const userSchedules = (publicDb.schedules || []).filter((s) =>
    belongsToUser(s, req.userId, req.user)
  );
  const userCheckups = (publicDb.checkups || []).filter((c) =>
    belongsToUser(c, req.userId, req.user)
  );
  const userLogs = (publicDb.logs || []).filter((l) =>
    belongsToUser(l, req.userId, req.user)
  );

  res.json({
    ...publicDb,
    familyMembers: userFamilyMembers,
    schedules: userSchedules,
    checkups: userCheckups,
    logs: userLogs,
    supportTickets: visibleTickets,
    appReviews: reviews,
    reviewSummary: computeRatingSummary(reviews),
    myProfile,
    config: {
      webPushEnabled: WEB_PUSH_ENABLED,
      pushSubscriptionCount: userSubs.length,
      storageMode: mongoConnected ? 'mongodb' : 'json',
      isAdmin: admin,
      currentUser: req.user || '',
      currentUserId: req.userId || '',
      supportEmailConfigured: isSupportEmailConfigured(),
    },
  });
});

app.post('/api/schedules', async (req, res) => {
  const {
    memberId,
    medicineName,
    dosage,
    reminderTime,
    mealInstruction,
    caregiverPhone,
    notes,
    photoDataUrl,
    photoVerified,
    deviceToken,
  } = req.body || {};

  if (!medicineName || !reminderTime) {
    return res.status(400).json({ error: 'medicineName and reminderTime (HH:MM) are required.' });
  }

  if (!/^\d{2}:\d{2}$/.test(reminderTime)) {
    return res.status(400).json({ error: 'reminderTime must be in HH:MM 24-hour format.' });
  }

  const db = rollOverDayIfNeeded(readDb());
  const userMembers = db.familyMembers.filter((m) => belongsToUser(m, req.userId, req.user));
  const member = userMembers.find((m) => m.id === memberId) || userMembers[0];

  const newSchedule = {
    id: `med-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    memberId: member ? member.id : memberId || 'mem-1',
    userId: req.userId || getUserId(req.user),
    createdBy: req.user || 'caregiver',
    deviceToken: deviceToken ? String(deviceToken).trim() : null,
    medicineName: String(medicineName).trim(),
    dosage: String(dosage || '1 dose').trim(),
    reminderTime,
    mealInstruction: String(mealInstruction || 'After Meal').trim(),
    caregiverPhone: String(caregiverPhone || (member ? member.caregiverPhone : '')).trim(),
    takenToday: false,
    takenAt: null,
    lastSentDate: null,
    photoDataUrl: photoDataUrl || null,
    photoVerified: Boolean(photoVerified),
    notes: String(notes || '').trim(),
  };

  db.schedules.push(newSchedule);
  writeDb(db);
  await flushMongo();
  res.status(201).json(newSchedule);
});

app.put('/api/schedules/:id', async (req, res) => {
  const { id } = req.params;
  const db = rollOverDayIfNeeded(readDb());
  const index = db.schedules.findIndex((s) => s.id === id);

  if (index === -1) {
    return res.status(404).json({ error: 'Schedule not found.' });
  }

  const existing = db.schedules[index];
  if (!belongsToUser(existing, req.userId, req.user)) {
    return res.status(403).json({ error: 'Forbidden. You can only modify your own schedules.' });
  }
  const updates = req.body || {};

  if (updates.reminderTime !== undefined && !/^\d{2}:\d{2}$/.test(updates.reminderTime)) {
    return res.status(400).json({ error: 'reminderTime must be in HH:MM 24-hour format.' });
  }

  const nextTaken = updates.takenToday !== undefined ? Boolean(updates.takenToday) : existing.takenToday;
  const updated = {
    ...existing,
    userId: existing.userId || req.userId || getUserId(req.user),
    createdBy: existing.createdBy || req.user || 'caregiver',
    deviceToken:
      updates.deviceToken !== undefined
        ? updates.deviceToken
          ? String(updates.deviceToken).trim()
          : null
        : existing.deviceToken || null,
    memberId: updates.memberId !== undefined ? updates.memberId : existing.memberId,
    medicineName: updates.medicineName !== undefined ? String(updates.medicineName).trim() : existing.medicineName,
    dosage: updates.dosage !== undefined ? String(updates.dosage).trim() : existing.dosage,
    reminderTime: updates.reminderTime !== undefined ? updates.reminderTime : existing.reminderTime,
    mealInstruction: updates.mealInstruction !== undefined ? String(updates.mealInstruction).trim() : existing.mealInstruction,
    caregiverPhone: updates.caregiverPhone !== undefined ? String(updates.caregiverPhone).trim() : existing.caregiverPhone,
    notes: updates.notes !== undefined ? String(updates.notes).trim() : existing.notes,
    photoDataUrl: updates.photoDataUrl !== undefined ? updates.photoDataUrl : existing.photoDataUrl,
    photoVerified: updates.photoVerified !== undefined ? Boolean(updates.photoVerified) : existing.photoVerified,
    takenToday: nextTaken,
    takenAt: nextTaken ? updates.takenAt || existing.takenAt || new Date().toISOString() : null,
    // Allow re-triggering if user changes reminderTime
    lastSentDate:
      updates.reminderTime && updates.reminderTime !== existing.reminderTime ? null : existing.lastSentDate,
  };

  db.schedules[index] = updated;
  let caregiverNotification = null;
  if (!existing.takenToday && nextTaken) {
    const member = db.familyMembers.find((m) => m.id === updated.memberId);
    const notifyRes = await sendCaregiverTakenNotification({
      db,
      med: updated,
      member,
      fallbackUsername: req.user,
      takenAt: updated.takenAt,
    });
    if (notifyRes.logEntry) {
      appendLog(db, notifyRes.logEntry);
    }
    const { logEntry, ...publicNotify } = notifyRes;
    caregiverNotification = publicNotify;
  }

  writeDb(db);
  await flushMongo();
  res.json(caregiverNotification ? { ...updated, caregiverNotification } : updated);
});

app.delete('/api/schedules/:id', async (req, res) => {
  const { id } = req.params;
  const db = readDb();
  const target = db.schedules.find((s) => s.id === id);

  if (!target) {
    return res.status(404).json({ error: 'Schedule not found.' });
  }
  if (!belongsToUser(target, req.userId, req.user)) {
    return res.status(403).json({ error: 'Forbidden. You can only delete your own schedules.' });
  }

  db.schedules = db.schedules.filter((s) => s.id !== id);
  writeDb(db);
  await flushMongo();
  res.json({ ok: true, deletedId: id });
});

// Family member management
app.get('/api/members', (req, res) => {
  const db = readDb();
  const userMembers = (db.familyMembers || []).filter((m) =>
    belongsToUser(m, req.userId, req.user)
  );
  res.json({ familyMembers: userMembers });
});

app.post('/api/members', async (req, res) => {
  const { name, relation, caregiverPhone, age } = req.body || {};
  if (!name || !String(name).trim()) {
    return res.status(400).json({ error: 'Member name is required.' });
  }

  const db = readDb();
  const newMember = {
    id: `mem-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
    userId: req.userId || getUserId(req.user),
    createdBy: req.user || 'caregiver',
    name: String(name).trim(),
    relation: String(relation || '').trim(),
    caregiverPhone: String(caregiverPhone || '').trim(),
    age: age ? Number(age) : null,
  };
  db.familyMembers.push(newMember);
  writeDb(db);
  await flushMongo();
  res.status(201).json(newMember);
});

app.put('/api/members/:id', async (req, res) => {
  const { id } = req.params;
  const { name, relation, age } = req.body || {};
  if (name !== undefined && !String(name).trim()) {
    return res.status(400).json({ error: 'Member name cannot be empty.' });
  }

  const db = readDb();
  const idx = db.familyMembers.findIndex((m) => m.id === id);
  if (idx === -1) {
    return res.status(404).json({ error: 'Family member not found.' });
  }

  const existing = db.familyMembers[idx];
  if (!belongsToUser(existing, req.userId, req.user)) {
    return res.status(403).json({ error: 'Forbidden. You can only modify your own family members.' });
  }

  const updated = {
    ...existing,
    userId: existing.userId || req.userId || getUserId(req.user),
    createdBy: existing.createdBy || req.user || 'caregiver',
    name: name !== undefined ? String(name).trim() : existing.name,
    relation: relation !== undefined ? String(relation).trim() : existing.relation,
    age: age !== undefined ? (age ? Number(age) : null) : existing.age,
  };
  db.familyMembers[idx] = updated;
  writeDb(db);
  await flushMongo();
  res.json(updated);
});

app.delete('/api/members/:id', async (req, res) => {
  const { id } = req.params;
  const db = readDb();
  const target = db.familyMembers.find((m) => m.id === id);
  if (!target) {
    return res.status(404).json({ error: 'Family member not found.' });
  }
  if (!belongsToUser(target, req.userId, req.user)) {
    return res.status(403).json({ error: 'Forbidden. You can only delete your own family members.' });
  }
  db.familyMembers = db.familyMembers.filter((m) => m.id !== id);
  db.schedules = db.schedules.filter((s) => !(s.memberId === id && belongsToUser(s, req.userId, req.user)));
  db.checkups = db.checkups.filter((c) => !(c.memberId === id && belongsToUser(c, req.userId, req.user)));
  writeDb(db);
  await flushMongo();
  res.json({ ok: true, deletedId: id });
});

// Upcoming Checkups management
app.post('/api/checkups', async (req, res) => {
  const { memberId, title, doctor, date, time, notes, reminderOffsetsMinutes, deviceToken } = req.body || {};
  if (!title || !date) {
    return res.status(400).json({ error: 'title and date are required.' });
  }

  const db = readDb();
  const userMembers = db.familyMembers.filter((m) => belongsToUser(m, req.userId, req.user));
  const resolvedMember = userMembers.find((m) => m.id === memberId) || userMembers[0];
  const newCheckup = {
    id: `chk-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
    memberId: resolvedMember ? resolvedMember.id : '',
    userId: req.userId || getUserId(req.user),
    createdBy: req.user || 'caregiver',
    deviceToken: deviceToken ? String(deviceToken).trim() : null,
    title: String(title).trim(),
    doctor: String(doctor || '').trim(),
    date,
    time: time || '10:00',
    notes: String(notes || '').trim(),
    reminderOffsetsMinutes: normalizeCheckupOffsets(reminderOffsetsMinutes),
    sentOffsets: [],
    completed: false,
  };
  db.checkups.push(newCheckup);
  writeDb(db);
  await flushMongo();
  res.status(201).json(newCheckup);
});

app.put('/api/checkups/:id', async (req, res) => {
  const { id } = req.params;
  const db = readDb();
  const idx = db.checkups.findIndex((c) => c.id === id);
  if (idx === -1) {
    return res.status(404).json({ error: 'Checkup not found.' });
  }

  const existing = db.checkups[idx];
  if (!belongsToUser(existing, req.userId, req.user)) {
    return res.status(403).json({ error: 'Forbidden. You can only modify your own checkups.' });
  }
  const updates = req.body || {};
  const nextDate = updates.date !== undefined ? updates.date : existing.date;
  const nextTime = updates.time !== undefined ? updates.time || '10:00' : existing.time || '10:00';
  const nextOffsets =
    updates.reminderOffsetsMinutes !== undefined
      ? normalizeCheckupOffsets(updates.reminderOffsetsMinutes)
      : normalizeCheckupOffsets(existing.reminderOffsetsMinutes);

  const scheduleChanged = nextDate !== existing.date || nextTime !== (existing.time || '10:00');
  const updated = {
    ...existing,
    userId: existing.userId || req.userId || getUserId(req.user),
    createdBy: existing.createdBy || req.user || 'caregiver',
    deviceToken:
      updates.deviceToken !== undefined
        ? updates.deviceToken
          ? String(updates.deviceToken).trim()
          : null
        : existing.deviceToken || null,
    memberId: updates.memberId !== undefined ? updates.memberId : existing.memberId,
    title: updates.title !== undefined ? String(updates.title).trim() : existing.title,
    doctor: updates.doctor !== undefined ? String(updates.doctor).trim() : existing.doctor,
    date: nextDate,
    time: nextTime,
    notes: updates.notes !== undefined ? String(updates.notes).trim() : existing.notes,
    completed: updates.completed !== undefined ? Boolean(updates.completed) : existing.completed,
    reminderOffsetsMinutes: nextOffsets,
    sentOffsets: scheduleChanged
      ? []
      : Array.isArray(existing.sentOffsets)
      ? existing.sentOffsets
      : [],
  };

  db.checkups[idx] = updated;
  writeDb(db);
  await flushMongo();
  res.json(updated);
});

app.delete('/api/checkups/:id', async (req, res) => {
  const { id } = req.params;
  const db = readDb();
  const target = db.checkups.find((c) => c.id === id);
  if (!target) {
    return res.status(404).json({ error: 'Checkup not found.' });
  }
  if (!belongsToUser(target, req.userId, req.user)) {
    return res.status(403).json({ error: 'Forbidden. You can only delete your own checkups.' });
  }
  db.checkups = db.checkups.filter((c) => c.id !== id);
  writeDb(db);
  await flushMongo();
  res.json({ ok: true, deletedId: id });
});

// Push Notification Delivery Logs
app.get('/api/logs', (req, res) => {
  const db = readDb();
  const { subs: userSubs } = filterPushSubscriptions(db.pushSubscriptions || [], {
    targetUserId: req.userId,
    targetUsername: req.user,
  });
  const userLogs = (db.logs || []).filter((l) => belongsToUser(l, req.userId, req.user));
  res.json({
    logs: userLogs,
    config: {
      webPushEnabled: WEB_PUSH_ENABLED,
      pushSubscriptionCount: userSubs.length,
      storageMode: mongoConnected ? 'mongodb' : 'json',
      isAdmin: isAdminUser(req.user),
      supportEmailConfigured: isSupportEmailConfigured(),
    },
  });
});

app.delete('/api/logs', async (req, res) => {
  const db = readDb();
  db.logs = (db.logs || []).filter((l) => !belongsToUser(l, req.userId, req.user));
  writeDb(db);
  await flushMongo();
  res.json({ ok: true });
});

// Customer Feedback, Complaints & Support Alerts
app.get('/api/support', (req, res) => {
  const db = readDb();
  const admin = isAdminUser(req.user);
  const tickets = admin
    ? db.supportTickets || []
    : (db.supportTickets || []).filter((t) => t.submittedBy === req.user);
  res.json({
    tickets,
    isAdmin: admin,
    supportEmailConfigured: isSupportEmailConfigured(),
  });
});

app.post('/api/support', async (req, res) => {
  const { category, subject, message, contactEmail } = req.body || {};
  const cleanSubject = String(subject || '').trim();
  const cleanMessage = String(message || '').trim();
  const cleanCategory = String(category || 'General Feedback').trim();
  const cleanEmail = String(contactEmail || '').trim();

  if (!cleanSubject || !cleanMessage) {
    return res.status(400).json({ ok: false, error: 'Subject and message details are required.' });
  }

  const nowIso = new Date().toISOString();
  const ticket = {
    id: `sup-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    category: cleanCategory,
    subject: cleanSubject,
    message: cleanMessage,
    contactEmail: cleanEmail,
    submittedBy: req.user || 'user',
    status: 'open',
    createdAt: nowIso,
    updatedAt: nowIso,
    emailDelivered: false,
    emailNote: '',
  };

  const emailResult = await sendSupportEmail(ticket);
  ticket.emailDelivered = emailResult.sent;
  ticket.emailNote = emailResult.note;

  const db = readDb();
  db.supportTickets = Array.isArray(db.supportTickets) ? db.supportTickets : [];
  db.supportTickets.unshift(ticket);
  if (db.supportTickets.length > 200) {
    db.supportTickets = db.supportTickets.slice(0, 200);
  }
  writeDb(db);
  await flushMongo();

  console.log(`[SUPPORT | ${ticket.category}] From ${ticket.submittedBy}: "${ticket.subject}"`);

  if (cleanCategory === 'Urgent Alert' && WEB_PUSH_ENABLED) {
    const adminUsername = (process.env.APP_USERNAME || '').trim();
    const pushRes = await sendWebPushNotification({
      title: `🚨 Urgent Support Alert: ${cleanSubject}`,
      body: `${ticket.submittedBy}: ${cleanMessage.slice(0, 140)}`,
      tag: `support-${ticket.id}`,
      url: '/',
      scheduleId: null,
      medicineName: `Support: ${cleanCategory}`,
      memberName: ticket.submittedBy,
      targetUsername: adminUsername || null,
    });
    if (pushRes.logEntry) {
      const latestDb = readDb();
      appendLog(latestDb, pushRes.logEntry);
      writeDb(latestDb);
      await flushMongo();
    }
  }

  return res.status(201).json({ ok: true, ticket });
});

app.put('/api/support/:id', async (req, res) => {
  if (!isAdminUser(req.user)) {
    return res.status(403).json({ error: 'Only admin can update support ticket status.' });
  }

  const { id } = req.params;
  const { status, adminNote } = req.body || {};
  const allowedStatuses = ['open', 'in-review', 'resolved'];
  if (status !== undefined && !allowedStatuses.includes(status)) {
    return res.status(400).json({ error: 'Invalid status. Use open, in-review, or resolved.' });
  }

  const db = readDb();
  const idx = (db.supportTickets || []).findIndex((t) => t.id === id);
  if (idx === -1) {
    return res.status(404).json({ error: 'Support ticket not found.' });
  }

  db.supportTickets[idx] = {
    ...db.supportTickets[idx],
    status: status !== undefined ? status : db.supportTickets[idx].status,
    adminNote: adminNote !== undefined ? String(adminNote).trim() : db.supportTickets[idx].adminNote,
    updatedAt: new Date().toISOString(),
  };
  writeDb(db);
  await flushMongo();
  return res.json(db.supportTickets[idx]);
});

app.delete('/api/support/:id', async (req, res) => {
  if (!isAdminUser(req.user)) {
    return res.status(403).json({ error: 'Only admin can delete support tickets.' });
  }

  const { id } = req.params;
  const db = readDb();
  const prevLen = (db.supportTickets || []).length;
  db.supportTickets = (db.supportTickets || []).filter((t) => t.id !== id);
  if (db.supportTickets.length === prevLen) {
    return res.status(404).json({ error: 'Support ticket not found.' });
  }
  writeDb(db);
  await flushMongo();
  return res.json({ ok: true, deletedId: id });
});

// App Rating & Review System
app.get('/api/reviews', (req, res) => {
  const db = readDb();
  const reviews = db.appReviews || [];
  res.json({
    reviews,
    summary: computeRatingSummary(reviews),
    isAdmin: isAdminUser(req.user),
    currentUser: req.user || '',
  });
});

app.post('/api/reviews', async (req, res) => {
  const { rating, comment, reviewerName } = req.body || {};
  const numericRating = Number(rating);

  if (!Number.isInteger(numericRating) || numericRating < 1 || numericRating > 5) {
    return res.status(400).json({ ok: false, error: 'Rating must be a whole number between 1 and 5.' });
  }

  const cleanComment = String(comment || '').trim().slice(0, 1000);
  const cleanName = String(reviewerName || req.user || 'Caregiver').trim().slice(0, 80);

  const review = {
    id: `rev-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    rating: numericRating,
    comment: cleanComment,
    reviewerName: cleanName || 'Caregiver',
    submittedBy: req.user || 'user',
    createdAt: new Date().toISOString(),
  };

  const db = readDb();
  db.appReviews = Array.isArray(db.appReviews) ? db.appReviews : [];
  db.appReviews.unshift(review);
  if (db.appReviews.length > 200) {
    db.appReviews = db.appReviews.slice(0, 200);
  }
  writeDb(db);
  await flushMongo();

  return res.status(201).json({
    ok: true,
    review,
    summary: computeRatingSummary(db.appReviews),
  });
});

app.delete('/api/reviews/:id', async (req, res) => {
  const { id } = req.params;
  const db = readDb();
  const reviews = db.appReviews || [];
  const target = reviews.find((r) => r.id === id);

  if (!target) {
    return res.status(404).json({ ok: false, error: 'Review not found.' });
  }

  if (!isAdminUser(req.user) && target.submittedBy !== req.user) {
    return res.status(403).json({ ok: false, error: 'Only admin or the review author can delete this review.' });
  }

  db.appReviews = reviews.filter((r) => r.id !== id);
  writeDb(db);
  await flushMongo();
  return res.json({
    ok: true,
    deletedId: id,
    summary: computeRatingSummary(db.appReviews),
  });
});

// Private User Profile & Contact Details (per-user isolated, masked by default)
app.get('/api/profile', (req, res) => {
  const db = readDb();
  const userKey = String(req.user || '').trim().toLowerCase();
  const reveal = req.query && req.query.reveal === 'true';
  const profile = (db.userProfiles || {})[userKey];
  const cgPhone = profile && profile.caregiverPhone ? String(profile.caregiverPhone).trim() : '';
  const cgMatch = cgPhone ? filterCaregiverPushSubscriptions(db, cgPhone, null) : { subs: [], matchedMode: 'none' };
  res.json({
    ok: true,
    profile: sanitizeUserProfile(profile, req.user, reveal),
    caregiverSubscriptionCount: cgMatch.matchedMode === 'caregiver-paired' ? cgMatch.subs.length : 0,
    webPushEnabled: WEB_PUSH_ENABLED,
  });
});

app.get('/api/profile/caregiver-push-link', (req, res) => {
  const db = readDb();
  const userKey = String(req.user || '').trim().toLowerCase();
  const profile = (db.userProfiles || {})[userKey] || {};
  const caregiverPhone = String(profile.caregiverPhone || '').trim();
  if (!caregiverPhone) {
    return res.status(400).json({
      ok: false,
      error: 'Save a dedicated Caregiver Phone Number first before generating a pairing link.',
    });
  }
  const token = signToken({
    act: 'caregiverPushSubscribe',
    userId: req.userId || getUserId(req.user),
    username: req.user,
    caregiverPhone,
    ownerLabel: profile.displayName || req.user || 'CareFamily Member',
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
  });
  const url = `${getPublicBaseUrl(req)}/caregiver-alerts.html?token=${encodeURIComponent(token)}`;
  return res.json({
    ok: true,
    url,
    maskedCaregiverPhone: maskPhoneNumber(caregiverPhone),
  });
});

app.put('/api/profile', async (req, res) => {
  const { displayName, email, phone, caregiverPhone, emergencyNote } = req.body || {};
  const cleanEmail = email !== undefined ? String(email).trim() : undefined;
  const cleanPhone = phone !== undefined ? String(phone).trim() : undefined;
  const cleanCaregiverPhone = caregiverPhone !== undefined ? String(caregiverPhone).trim() : undefined;

  if (cleanEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    return res.status(400).json({ ok: false, error: 'Please enter a valid email address.' });
  }

  if (cleanPhone) {
    const digits = cleanPhone.replace(/\D/g, '');
    if (digits.length < 7 || digits.length > 15) {
      return res.status(400).json({ ok: false, error: 'Please enter a valid phone number (7–15 digits).' });
    }
  }

  if (cleanCaregiverPhone) {
    const caregiverDigits = cleanCaregiverPhone.replace(/\D/g, '');
    if (caregiverDigits.length < 7 || caregiverDigits.length > 15) {
      return res
        .status(400)
        .json({ ok: false, error: 'Please enter a valid caregiver phone number (7–15 digits).' });
    }
  }

  const db = readDb();
  db.userProfiles = db.userProfiles && typeof db.userProfiles === 'object' ? db.userProfiles : {};
  const userKey = String(req.user || '').trim().toLowerCase();
  const existing = db.userProfiles[userKey] || {};

  const updated = {
    username: req.user,
    displayName: displayName !== undefined ? String(displayName).trim().slice(0, 80) : existing.displayName || '',
    email: cleanEmail !== undefined ? cleanEmail.slice(0, 120) : existing.email || '',
    phone: cleanPhone !== undefined ? cleanPhone.slice(0, 24) : existing.phone || '',
    caregiverPhone:
      cleanCaregiverPhone !== undefined ? cleanCaregiverPhone.slice(0, 24) : existing.caregiverPhone || '',
    emergencyNote:
      emergencyNote !== undefined ? String(emergencyNote).trim().slice(0, 240) : existing.emergencyNote || '',
    updatedAt: new Date().toISOString(),
  };

  db.userProfiles[userKey] = updated;
  writeDb(db);
  await flushMongo();

  return res.json({
    ok: true,
    profile: sanitizeUserProfile(updated, req.user, false),
  });
});

app.delete('/api/profile', async (req, res) => {
  const db = readDb();
  const userKey = String(req.user || '').trim().toLowerCase();
  if (db.userProfiles && db.userProfiles[userKey]) {
    delete db.userProfiles[userKey];
    writeDb(db);
    await flushMongo();
  }
  return res.json({
    ok: true,
    profile: sanitizeUserProfile(null, req.user, false),
  });
});

app.get(['/', '/index.html'], (req, res) => {
  if (!getAuthenticatedUser(req)) {
    return res.redirect('/login.html');
  }
  return res.sendFile(path.join(__dirname, 'index.html'));
});

const PROTECTED_VIEW_PAGES = [
  'medicines',
  'checkups',
  'notifications',
  'support',
  'reviews',
  'profile',
];

for (const pageName of PROTECTED_VIEW_PAGES) {
  app.get([`/${pageName}`, `/${pageName}.html`], (req, res) => {
    if (!getAuthenticatedUser(req)) {
      return res.redirect('/login.html');
    }
    return res.sendFile(path.join(__dirname, `${pageName}.html`));
  });
}

app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'API endpoint not found.' });
  }
  if (!getAuthenticatedUser(req)) {
    return res.redirect('/login.html');
  }
  return res.sendFile(path.join(__dirname, 'index.html'));
});

// Initialize storage (MongoDB if configured, otherwise schedules.json) and start server
initStorage().then(() => {
  app.listen(PORT, () => {
    console.log(`CareFamily Health server running on port ${PORT} (http://localhost:${PORT})`);
    console.log(`Database: ${mongoConnected ? `MongoDB (${MONGODB_DB_NAME})` : 'Local JSON (schedules.json — set MONGODB_URI in .env for MongoDB)'}`);
    console.log(`Web Push (VAPID): ${WEB_PUSH_ENABLED ? 'ENABLED' : 'DISABLED (missing VAPID keys)'}`);
    console.log(`Background cron scheduler active (* * * * *) checking ${APP_TIMEZONE} (IST) HH:MM every minute.`);
  });
});
