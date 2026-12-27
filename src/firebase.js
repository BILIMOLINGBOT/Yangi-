"use strict";

const admin = require("firebase-admin");
const fs = require("fs");
const path = require("path");

function normalizeServiceAccount(raw) {
  const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
  if (parsed && typeof parsed.private_key === "string") {
    parsed.private_key = parsed.private_key.replace(/\\n/g, "\n");
  }
  return parsed;
}

function loadCredential() {
  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    return admin.credential.cert(
      normalizeServiceAccount(process.env.FIREBASE_SERVICE_ACCOUNT_JSON)
    );
  }

  if (process.env.FIREBASE_SERVICE_ACCOUNT_BASE64) {
    const raw = Buffer.from(
      process.env.FIREBASE_SERVICE_ACCOUNT_BASE64,
      "base64"
    ).toString("utf8");
    return admin.credential.cert(normalizeServiceAccount(raw));
  }

  if (process.env.FIREBASE_SERVICE_ACCOUNT_PATH) {
    const fullPath = path.resolve(process.env.FIREBASE_SERVICE_ACCOUNT_PATH);
    const raw = fs.readFileSync(fullPath, "utf8");
    return admin.credential.cert(normalizeServiceAccount(raw));
  }

  throw new Error(
    "Firebase sozlamasi topilmadi: FIREBASE_SERVICE_ACCOUNT_JSON kiritilmagan"
  );
}

if (!admin.apps.length) {
  admin.initializeApp({
    credential: loadCredential(),
  });
}

const db = admin.firestore();
db.settings({ ignoreUndefinedProperties: true });

module.exports = {
  admin,
  db,
  FieldValue: admin.firestore.FieldValue,
  Timestamp: admin.firestore.Timestamp,
};
