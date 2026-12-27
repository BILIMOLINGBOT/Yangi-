"use strict";

const crypto = require("crypto");
const jwt = require("jsonwebtoken");

const BOT_TOKEN = process.env.BOT_TOKEN;
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || "7d";
const AUTH_MAX_AGE_SEC = Number(process.env.AUTH_MAX_AGE_SEC || 86400);

function assertEnv() {
  if (!BOT_TOKEN) throw new Error("BOT_TOKEN muhit o‘zgaruvchisi belgilanmagan");
  if (!JWT_SECRET || JWT_SECRET.length < 32) {
    throw new Error("JWT_SECRET kamida 32 belgidan iborat bo‘lishi kerak");
  }
}

/**
 * Telegram Mini App initData imzosini serverda tekshirish.
 * initDataUnsafe ga hech qachon ishonilmaydi.
 */
function verifyTelegramInitData(initData) {
  if (typeof initData !== "string" || !initData.trim()) {
    const err = new Error("initData yuborilmadi");
    err.status = 400;
    throw err;
  }

  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  if (!hash || !/^[0-9a-f]{64}$/i.test(hash)) {
    const err = new Error("Telegram imzosi noto‘g‘ri formatda");
    err.status = 401;
    throw err;
  }
  params.delete("hash");

  const dataCheckString = Array.from(params.entries())
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");

  const secretKey = crypto.createHmac("sha256", "WebAppData").update(BOT_TOKEN).digest();
  const computedHex = crypto.createHmac("sha256", secretKey).update(dataCheckString).digest("hex");

  const computedBuf = Buffer.from(computedHex, "hex");
  const receivedBuf = Buffer.from(hash, "hex");
  if (computedBuf.length !== receivedBuf.length || !crypto.timingSafeEqual(computedBuf, receivedBuf)) {
    const err = new Error("Telegram imzosi tasdiqlanmadi");
    err.status = 401;
    throw err;
  }

  const authDate = Number(params.get("auth_date") || 0);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(authDate) || authDate <= 0 || authDate > nowSec + 60 || nowSec - authDate > AUTH_MAX_AGE_SEC) {
    const err = new Error("Telegram sessiyasi eskirgan, ilovani qayta oching");
    err.status = 401;
    throw err;
  }

  let tgUser;
  try {
    tgUser = JSON.parse(params.get("user") || "null");
  } catch (parseErr) {
    const err = new Error("Telegram foydalanuvchi ma’lumotlarini o‘qib bo‘lmadi");
    err.status = 400;
    err.cause = parseErr;
    throw err;
  }

  if (!tgUser || !Number.isInteger(tgUser.id) || tgUser.id <= 0) {
    const err = new Error("Telegram foydalanuvchi ID yaroqsiz");
    err.status = 401;
    throw err;
  }

  return tgUser;
}

function issueToken(userId) {
  return jwt.sign({ sub: String(userId) }, JWT_SECRET, {
    algorithm: "HS256",
    expiresIn: JWT_EXPIRES_IN,
  });
}

function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Avtorizatsiya tokeni talab qilinadi" });
  }

  const token = header.slice(7).trim();
  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ["HS256"] });
    if (!payload || typeof payload.sub !== "string" || !isValidId(payload.sub)) {
      return res.status(401).json({ error: "Token yaroqsiz" });
    }
    req.user = { id: payload.sub };
    return next();
  } catch (err) {
    const expired = err && err.name === "TokenExpiredError";
    return res.status(401).json({
      error: expired ? "Sessiya tugagan, ilovani qayta oching" : "Token tasdiqlanmadi",
    });
  }
}

function isValidId(id) {
  return typeof id === "string" && /^[a-zA-Z0-9_-]{1,128}$/.test(id);
}

function sanitizeText(value, maxLen = 500) {
  if (typeof value !== "string") return "";
  return value.replace(/\r\n/g, "\n").replace(/\u0000/g, "").trim().slice(0, maxLen + 1);
}

function safePhotoUrl(url) {
  if (typeof url !== "string") return "";
  const trimmed = url.trim();
  return /^https?:\/\//i.test(trimmed) ? trimmed : "";
}

function tokenizeText(text, maxTokens = 40) {
  if (typeof text !== "string") return [];
  const matches = text.toLowerCase().normalize("NFKC").match(/[\p{L}\p{N}_]+/gu) || [];
  const out = new Set();
  for (const w of matches) {
    if (w.length < 2) continue;
    out.add(w);
    if (out.size >= maxTokens) break;
  }
  return Array.from(out);
}

function buildUserSearchTokens({ displayName, username }) {
  const out = new Set(tokenizeText(`${displayName || ""} ${username || ""}`, 20));
  const cleanUser = String(username || "").toLowerCase().replace(/^@/, "");
  if (cleanUser) {
    const limit = Math.min(cleanUser.length, 12);
    for (let i = 2; i <= limit; i += 1) out.add(cleanUser.slice(0, i));
    out.add(cleanUser);
  }
  const cleanName = String(displayName || "").toLowerCase().trim();
  if (cleanName.length >= 2) {
    const limit = Math.min(cleanName.length, 12);
    for (let i = 2; i <= limit; i += 1) out.add(cleanName.slice(0, i));
  }
  return Array.from(out).slice(0, 40);
}

function parseLimit(raw, def = 15, max = 50) {
  const n = Number.parseInt(String(raw ?? def), 10);
  if (!Number.isFinite(n) || n <= 0) return def;
  return Math.min(n, max);
}

module.exports = {
  assertEnv,
  verifyTelegramInitData,
  issueToken,
  requireAuth,
  isValidId,
  sanitizeText,
  safePhotoUrl,
  tokenizeText,
  buildUserSearchTokens,
  parseLimit,
};
