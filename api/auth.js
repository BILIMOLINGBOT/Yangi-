import crypto from 'crypto';
import { initializeApp, getApps, cert } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getFirestore, FieldValue } from 'firebase-admin/firestore';

function sendJson(res, status, payload) {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  if (typeof res.status === 'function' && typeof res.json === 'function') {
    return res.status(status).json(payload);
  }
  res.statusCode = status;
  return res.end(JSON.stringify(payload));
}

function stripQuotes(value) {
  return String(value || '').trim().replace(/^["']|["']$/g, '');
}

function normalizePrivateKey(value) {
  return stripQuotes(value).replace(/\\n/g, '\n');
}

function getServiceAccount() {
  const rawJson = (process.env.FIREBASE_SERVICE_ACCOUNT || process.env.FIREBASE_SERVICE_ACCOUNT_JSON || '').trim();
  if (rawJson) {
    let text = rawJson;
    if (!text.startsWith('{') && !text.startsWith('"') && !text.startsWith("'")) {
      try {
        text = Buffer.from(text, 'base64').toString('utf8').trim();
      } catch {
        throw new Error('FIREBASE_SERVICE_ACCOUNT base64 o‘qilmadi');
      }
    }
    let parsed;
    try {
      parsed = JSON.parse(text);
      if (typeof parsed === 'string') parsed = JSON.parse(parsed);
    } catch {
      throw new Error('FIREBASE_SERVICE_ACCOUNT JSON formati noto‘g‘ri');
    }
    const projectId = parsed.project_id || parsed.projectId || process.env.FIREBASE_PROJECT_ID || 'bilimilova-64833';
    const clientEmail = parsed.client_email || parsed.clientEmail;
    const privateKey = normalizePrivateKey(parsed.private_key || parsed.privateKey);
    if (!clientEmail || !privateKey) {
      throw new Error('Service Account ichida client_email yoki private_key yo‘q');
    }
    return { projectId, clientEmail, privateKey };
  }

  const projectId = stripQuotes(process.env.FIREBASE_PROJECT_ID) || 'bilimilova-64833';
  const clientEmail = stripQuotes(process.env.FIREBASE_CLIENT_EMAIL);
  const privateKey = normalizePrivateKey(process.env.FIREBASE_PRIVATE_KEY);
  if (!clientEmail) throw new Error('Vercel Env da FIREBASE_CLIENT_EMAIL topilmadi');
  if (!privateKey) throw new Error('Vercel Env da FIREBASE_PRIVATE_KEY topilmadi');
  if (!privateKey.includes('BEGIN PRIVATE KEY')) {
    throw new Error('FIREBASE_PRIVATE_KEY qiymati noto‘liq yoki buzilgan');
  }
  return { projectId, clientEmail, privateKey };
}

function getFirebaseApp() {
  const apps = getApps();
  if (apps.length > 0) return apps[0];
  return initializeApp({ credential: cert(getServiceAccount()) });
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) return req.body;
  if (typeof req.body === 'string' && req.body.trim()) return JSON.parse(req.body);
  if (Buffer.isBuffer(req.body) && req.body.length) return JSON.parse(req.body.toString('utf8'));
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? JSON.parse(raw) : {};
}

function verifyTelegramInitData(initData, botToken) {
  const params = new URLSearchParams(initData);
  const hash = params.get('hash') || '';
  if (!/^[0-9a-f]{64}$/i.test(hash)) {
    return { ok: false, status: 401, error: 'Telegram hash noto‘g‘ri' };
  }
  params.delete('hash');

  const authDate = Number(params.get('auth_date') || 0);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!authDate || authDate > nowSec + 300 || nowSec - authDate > 86400) {
    return { ok: false, status: 401, error: 'Telegram sessiyasi eskirgan, ilovani qayta oching' };
  }

  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');

  const secretKey = crypto.createHmac('sha256', 'WebAppData').update(botToken).digest();
  const expectedHex = crypto.createHmac('sha256', secretKey).update(dataCheckString).digest('hex');

  const hashBuf = Buffer.from(hash, 'hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (hashBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(hashBuf, expectedBuf)) {
    return { ok: false, status: 401, error: 'Telegram imzosi mos kelmadi (TELEGRAM_BOT_TOKEN ni tekshiring)' };
  }

  let tgUser = null;
  try {
    tgUser = JSON.parse(params.get('user') || 'null');
  } catch {
    return { ok: false, status: 400, error: 'Telegram user ma’lumoti o‘qilmadi' };
  }
  if (!tgUser || (typeof tgUser.id !== 'number' && typeof tgUser.id !== 'string') || !String(tgUser.id).trim()) {
    return { ok: false, status: 400, error: 'Telegram user.id topilmadi' };
  }
  return { ok: true, tgUser };
}

export default async function handler(req, res) {
  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    return res.end();
  }

  if (req.method === 'GET') {
    let firebaseReady = false;
    let firebaseError = null;
    try {
      getFirebaseApp();
      firebaseReady = true;
    } catch (err) {
      firebaseError = err?.message || 'Firebase init xatosi';
    }
    return sendJson(res, 200, {
      ok: true,
      hasBotToken: Boolean(stripQuotes(process.env.TELEGRAM_BOT_TOKEN || process.env.BOT_TOKEN)),
      hasServiceAccount: Boolean(process.env.FIREBASE_SERVICE_ACCOUNT || process.env.FIREBASE_SERVICE_ACCOUNT_JSON),
      hasProjectId: Boolean(process.env.FIREBASE_PROJECT_ID),
      hasClientEmail: Boolean(process.env.FIREBASE_CLIENT_EMAIL),
      hasPrivateKey: Boolean(process.env.FIREBASE_PRIVATE_KEY),
      firebaseReady,
      firebaseError
    });
  }

  if (req.method !== 'POST') {
    return sendJson(res, 405, { ok: false, error: 'Method not allowed' });
  }

  try {
    const botToken = stripQuotes(process.env.TELEGRAM_BOT_TOKEN || process.env.BOT_TOKEN);
    if (!botToken) {
      return sendJson(res, 500, { ok: false, error: 'Vercel Env da TELEGRAM_BOT_TOKEN topilmadi' });
    }

    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'JSON body noto‘g‘ri' });
    }

    const initData = typeof body?.initData === 'string' ? body.initData : '';
    if (!initData) {
      return sendJson(res, 400, { ok: false, error: 'initData yuborilmadi' });
    }

    const verified = verifyTelegramInitData(initData, botToken);
    if (!verified.ok) {
      return sendJson(res, verified.status, { ok: false, error: verified.error });
    }

    const { tgUser } = verified;
    const uid = String(tgUser.id);
    const firebaseApp = getFirebaseApp();
    const db = getFirestore(firebaseApp);
    const userRef = db.collection('users').doc(uid);
    const snap = await userRef.get();

    const firstName = String(tgUser.first_name || '').trim();
    const lastName = String(tgUser.last_name || '').trim();
    const tgUsername = String(tgUser.username || '').trim();
    const photoUrl = String(tgUser.photo_url || '').trim();
    const fullName = `${firstName} ${lastName}`.trim();

    let userData;
    if (!snap.exists) {
      userData = {
        tgId: uid,
        firstName,
        lastName,
        username: tgUsername,
        usernameLower: tgUsername.toLowerCase(),
        fullNameLower: (fullName || tgUsername).toLowerCase(),
        photoUrl,
        bio: '',
        isVerified: false,
        postsCount: 0,
        followersCount: 0,
        followingCount: 0,
        createdAt: FieldValue.serverTimestamp(),
        updatedAt: FieldValue.serverTimestamp()
      };
      await userRef.set(userData);
    } else {
      const existing = snap.data() || {};
      const updates = { updatedAt: FieldValue.serverTimestamp() };
      if (!existing.firstName && firstName) updates.firstName = firstName;
      if (!existing.lastName && lastName) updates.lastName = lastName;
      if (!existing.username && tgUsername) {
        updates.username = tgUsername;
        updates.usernameLower = tgUsername.toLowerCase();
      }
      if (!existing.photoUrl && photoUrl) updates.photoUrl = photoUrl;
      const effName = `${updates.firstName ?? existing.firstName ?? ''} ${updates.lastName ?? existing.lastName ?? ''}`.trim();
      const effUser = updates.username ?? existing.username ?? '';
      if (!existing.fullNameLower) {
        updates.fullNameLower = (effName || effUser).toLowerCase();
      }
      if (Object.keys(updates).length > 1) {
        await userRef.update(updates);
      }
      userData = {
        ...existing,
        ...updates,
        tgId: uid,
        isVerified: Boolean(existing.isVerified ?? existing.verified)
      };
    }

    const customToken = await getAuth(firebaseApp).createCustomToken(uid, { tgId: uid });

    return sendJson(res, 200, {
      ok: true,
      customToken,
      user: {
        id: uid,
        tgId: uid,
        firstName: userData.firstName || firstName,
        lastName: userData.lastName || lastName,
        username: userData.username || tgUsername,
        photoUrl: userData.photoUrl || photoUrl,
        bio: userData.bio || '',
        isVerified: Boolean(userData.isVerified),
        postsCount: Number(userData.postsCount) || 0,
        followersCount: Number(userData.followersCount) || 0,
        followingCount: Number(userData.followingCount) || 0
      }
    });
  } catch (err) {
    console.error('[api/auth error]', err);
    return sendJson(res, 500, {
      ok: false,
      error: err?.message || 'Ichki server xatosi'
    });
  }
}
