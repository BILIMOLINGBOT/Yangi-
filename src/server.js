"use strict";

require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const { db, FieldValue } = require("./firebase");
const {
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
} = require("./security");
const realtime = require("./realtime");

assertEnv();

const app = express();
app.set("trust proxy", 1);

// Security & CORS
app.use(helmet({ contentSecurityPolicy: false }));

const allowedOrigins = (process.env.ALLOWED_ORIGINS || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, cb) {
      if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin)) {
        return cb(null, true);
      }
      const err = new Error("CORS ruxsat berilmagan");
      err.status = 403;
      return cb(err);
    },
    credentials: true,
    methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization", "X-Telegram-Init-Data"],
  })
);

app.use(express.json({ limit: "64kb" }));

// Rate limiters
const authLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Juda ko‘p urinish. Birozdan keyin qayta urining." },
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 180,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "So‘rovlar soni oshib ketdi." },
});

const writeLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 45,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Harakatlar juda tez bajarilmoqda, biroz kuting." },
});

app.use("/api", apiLimiter);

// Async route wrapper (xatolar markaziy error handler'ga boradi)
const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

// Yordamchi mapperlar
function toIso(value) {
  if (!value) return null;
  if (typeof value.toDate === "function") return value.toDate().toISOString();
  if (value instanceof Date) return value.toISOString();
  return String(value);
}

function makeSnippet(text, max = 120) {
  const clean = String(text || "").replace(/\s+/g, " ").trim();
  return clean.length > max ? `${clean.slice(0, max - 3)}...` : clean;
}

function formatPublicUser(id, data) {
  if (!data) {
    return {
      id,
      firstName: "",
      lastName: "",
      displayName: "O‘chirilgan foydalanuvchi",
      username: "",
      photoUrl: "",
      verified: false,
    };
  }
  return {
    id,
    firstName: data.firstName || "",
    lastName: data.lastName || "",
    displayName:
      data.displayName ||
      [data.firstName, data.lastName].filter(Boolean).join(" ") ||
      "Foydalanuvchi",
    username: data.username || "",
    photoUrl: data.photoUrl || "",
    verified: Boolean(data.verified),
  };
}

function formatFullUser(id, data) {
  return {
    ...formatPublicUser(id, data),
    telegramId: data.telegramId || Number(id),
    firstName: data.firstName || "",
    lastName: data.lastName || "",
    bio: data.bio || "",
    postsCount: Number(data.postsCount || 0),
    followersCount: Number(data.followersCount || 0),
    followingCount: Number(data.followingCount || 0),
    createdAt: toIso(data.createdAt),
  };
}

async function batchGetDocs(refs) {
  const map = new Map();
  if (!refs || refs.length === 0) return map;
  const snaps = await db.getAll(...refs);
  for (const snap of snaps) {
    map.set(snap.id, snap);
  }
  return map;
}

async function getUnreadCount(userId) {
  const snap = await db
    .collection("notifications")
    .where("recipientId", "==", String(userId))
    .where("read", "==", false)
    .count()
    .get();
  return snap.data().count || 0;
}

async function hydratePosts(postSnaps, currentUserId) {
  if (postSnaps.length === 0) return [];

  const authorIds = Array.from(
    new Set(postSnaps.map((s) => s.data().authorId).filter(Boolean))
  );
  const authorRefs = authorIds.map((uid) => db.collection("users").doc(uid));
  const likeRefs = postSnaps.map((s) => db.collection("likes").doc(`${s.id}_${currentUserId}`));
  const saveRefs = postSnaps.map((s) => db.collection("saves").doc(`${s.id}_${currentUserId}`));

  const [authorsMap, likesMap, savesMap] = await Promise.all([
    batchGetDocs(authorRefs),
    batchGetDocs(likeRefs),
    batchGetDocs(saveRefs),
  ]);

  return postSnaps.map((snap) => {
    const d = snap.data();
    const authorSnap = authorsMap.get(d.authorId);
    const likeSnap = likesMap.get(`${snap.id}_${currentUserId}`);
    const saveSnap = savesMap.get(`${snap.id}_${currentUserId}`);
    const isLiked = Boolean(likeSnap && likeSnap.exists);
    const isSaved = Boolean(saveSnap && saveSnap.exists);

    return {
      id: snap.id,
      authorId: d.authorId,
      author: formatPublicUser(d.authorId, authorSnap && authorSnap.exists ? authorSnap.data() : null),
      text: d.text || "",
      createdAt: toIso(d.createdAt),
      updatedAt: toIso(d.updatedAt),
      editedAt: toIso(d.editedAt),
      likesCount: Number(d.likesCount || 0),
      commentsCount: Number(d.commentsCount || 0),
      viewsCount: Number(d.viewsCount || 0),
      liked: isLiked,
      likedByMe: isLiked,
      saved: isSaved,
      savedByMe: isSaved,
    };
  });
}

async function pushNotificationSSE(recipientId, notifId, notifData, actorSnap) {
  const unreadCount = await getUnreadCount(recipientId);
  realtime.sendToUser(recipientId, "notification", {
    unreadCount,
    notification: {
      id: notifId,
      type: notifData.type,
      postId: notifData.postId || null,
      commentId: notifData.commentId || null,
      snippet: notifData.snippet || "",
      read: Boolean(notifData.read),
      createdAt: toIso(notifData.createdAt) || new Date().toISOString(),
      actor: formatPublicUser(notifData.actorId, actorSnap && actorSnap.exists ? actorSnap.data() : null),
    },
  });
}

// Sog'liq tekshiruvi
app.get("/api/health", (req, res) => {
  res.json({ ok: true, time: new Date().toISOString() });
});

/* ============================================================
 * 1. TELEGRAM AVTORIZATSIYA
 * ============================================================ */
app.post(
  "/api/auth/telegram",
  authLimiter,
  asyncHandler(async (req, res) => {
    const tgUser = verifyTelegramInitData(req.body && req.body.initData);
    const userId = String(tgUser.id);
    const firstName = sanitizeText(tgUser.first_name || "", 100);
    const lastName = sanitizeText(tgUser.last_name || "", 100);
    const displayName = [firstName, lastName].filter(Boolean).join(" ") || tgUser.username || "Foydalanuvchi";
    const username = sanitizeText(tgUser.username || "", 64).replace(/^@/, "");
    const photoUrl = safePhotoUrl(tgUser.photo_url);
    const searchTokens = buildUserSearchTokens({ displayName, username });

    const userRef = db.collection("users").doc(userId);
    const userData = await db.runTransaction(async (tx) => {
      const snap = await tx.get(userRef);
      const now = FieldValue.serverTimestamp();

      if (!snap.exists) {
        const fresh = {
          telegramId: tgUser.id,
          firstName,
          lastName,
          displayName,
          username,
          usernameLower: username.toLowerCase(),
          photoUrl,
          bio: "",
          verified: false,
          postsCount: 0,
          followersCount: 0,
          followingCount: 0,
          searchTokens,
          createdAt: now,
          updatedAt: now,
        };
        tx.set(userRef, fresh);
        return { ...fresh, createdAt: new Date() };
      }

      // Mavjud foydalanuvchi: bio, verified va hisoblagichlar saqlanib qoladi
      const updates = {
        firstName,
        lastName,
        displayName,
        username,
        usernameLower: username.toLowerCase(),
        photoUrl,
        searchTokens,
        updatedAt: now,
      };
      tx.update(userRef, updates);
      return { ...snap.data(), ...updates };
    });

    const unreadNotifications = await getUnreadCount(userId);
    const token = issueToken(userId);

    res.json({
      token,
      user: formatFullUser(userId, userData),
      unreadNotifications,
      unreadCount: unreadNotifications,
    });
  })
);

/* ============================================================
 * 2. POSTLAR (Feed, Create, Detail, Edit, Delete, Views)
 * ============================================================ */

// Lentani yuklash (Cursor Pagination)
app.get(
  "/api/posts",
  requireAuth,
  asyncHandler(async (req, res) => {
    const limit = parseLimit(req.query.limit, 15, 50);
    const cursor = typeof req.query.cursor === "string" ? req.query.cursor.trim() : "";

    let query = db
      .collection("posts")
      .where("deleted", "==", false)
      .orderBy("createdAt", "desc");

    if (cursor) {
      if (!isValidId(cursor)) {
        return res.status(400).json({ error: "Cursor yaroqsiz" });
      }
      const cursorSnap = await db.collection("posts").doc(cursor).get();
      if (cursorSnap.exists && cursorSnap.data().deleted === false) {
        query = query.startAfter(cursorSnap);
      }
    }

    const snap = await query.limit(limit + 1).get();
    const hasMore = snap.docs.length > limit;
    const pageDocs = hasMore ? snap.docs.slice(0, limit) : snap.docs;
    const items = await hydratePosts(pageDocs, req.user.id);

    res.json({
      items,
      nextCursor: hasMore && pageDocs.length > 0 ? pageDocs[pageDocs.length - 1].id : null,
    });
  })
);

// Yangi post yaratish
app.post(
  "/api/posts",
  requireAuth,
  writeLimiter,
  asyncHandler(async (req, res) => {
    const text = sanitizeText(req.body && req.body.text, 500);
    if (!text) {
      return res.status(400).json({ error: "Post matni bo‘sh bo‘lishi mumkin emas" });
    }
    if (text.length > 500) {
      return res.status(400).json({ error: "Post matni 500 belgidan oshmasligi kerak" });
    }

    const authorId = req.user.id;
    const postRef = db.collection("posts").doc();
    const userRef = db.collection("users").doc(authorId);
    const nowIso = new Date().toISOString();

    await db.runTransaction(async (tx) => {
      const now = FieldValue.serverTimestamp();
      tx.set(postRef, {
        authorId,
        text,
        searchTokens: tokenizeText(text, 40),
        likesCount: 0,
        commentsCount: 0,
        viewsCount: 0,
        deleted: false,
        createdAt: now,
        updatedAt: now,
      });
      tx.update(userRef, {
        postsCount: FieldValue.increment(1),
        updatedAt: now,
      });
    });

    const authorSnap = await userRef.get();
    const postPayload = {
      id: postRef.id,
      authorId,
      author: formatPublicUser(authorId, authorSnap.exists ? authorSnap.data() : null),
      text,
      createdAt: nowIso,
      updatedAt: nowIso,
      editedAt: null,
      likesCount: 0,
      commentsCount: 0,
      viewsCount: 0,
      liked: false,
      likedByMe: false,
      saved: false,
      savedByMe: false,
    };

    // Boshqa foydalanuvchilarga "yangi post" banneri uchun SSE xabar
    realtime.broadcast("post", { post: postPayload }, authorId);

    res.status(201).json({ post: postPayload });
  })
);

// Ko'rishlar sonini atomik hisoblash (batch) — /:id dan oldin turishi kerak
app.post(
  "/api/posts/views",
  requireAuth,
  asyncHandler(async (req, res) => {
    const rawIds = req.body && Array.isArray(req.body.postIds) ? req.body.postIds : [];
    const uniqueIds = Array.from(new Set(rawIds.filter(isValidId))).slice(0, 30);
    if (uniqueIds.length === 0) {
      return res.json({ results: [] });
    }

    const userId = req.user.id;
    const results = await Promise.all(
      uniqueIds.map((postId) =>
        db.runTransaction(async (tx) => {
          const postRef = db.collection("posts").doc(postId);
          const viewRef = db.collection("views").doc(`${postId}_${userId}`);

          const [postSnap, viewSnap] = await Promise.all([tx.get(postRef), tx.get(viewRef)]);
          if (!postSnap.exists || postSnap.data().deleted === true) return null;

          const post = postSnap.data();
          const currentViews = Number(post.viewsCount || 0);

          if (post.authorId === userId || viewSnap.exists) {
            return { postId, viewsCount: currentViews, counted: false };
          }

          tx.set(viewRef, {
            postId,
            userId,
            createdAt: FieldValue.serverTimestamp(),
          });
          tx.update(postRef, {
            viewsCount: FieldValue.increment(1),
          });
          return { postId, viewsCount: currentViews + 1, counted: true };
        })
      )
    );

    res.json({ results: results.filter(Boolean) });
  })
);

// Bitta post ko'rishini hisoblash (index.html mosligi)
app.post(
  "/api/posts/:id/view",
  requireAuth,
  asyncHandler(async (req, res) => {
    const postId = req.params.id;
    if (!isValidId(postId)) return res.status(400).json({ error: "Post ID yaroqsiz" });

    const userId = req.user.id;
    const result = await db.runTransaction(async (tx) => {
      const postRef = db.collection("posts").doc(postId);
      const viewRef = db.collection("views").doc(`${postId}_${userId}`);

      const [postSnap, viewSnap] = await Promise.all([tx.get(postRef), tx.get(viewRef)]);
      if (!postSnap.exists || postSnap.data().deleted === true) {
        const err = new Error("Post topilmadi");
        err.status = 404;
        throw err;
      }

      const post = postSnap.data();
      const currentViews = Number(post.viewsCount || 0);

      if (post.authorId === userId || viewSnap.exists) {
        return { postId, viewsCount: currentViews, counted: false };
      }

      tx.set(viewRef, {
        postId,
        userId,
        createdAt: FieldValue.serverTimestamp(),
      });
      tx.update(postRef, {
        viewsCount: FieldValue.increment(1),
      });
      return { postId, viewsCount: currentViews + 1, counted: true };
    });

    res.json(result);
  })
);

// Bitta post detalini olish
app.get(
  "/api/posts/:id",
  requireAuth,
  asyncHandler(async (req, res) => {
    const postId = req.params.id;
    if (!isValidId(postId)) return res.status(400).json({ error: "Post ID yaroqsiz" });

    const snap = await db.collection("posts").doc(postId).get();
    if (!snap.exists || snap.data().deleted === true) {
      return res.status(404).json({ error: "Post topilmadi" });
    }

    const [post] = await hydratePosts([snap], req.user.id);
    res.json({ post });
  })
);

// Postni tahrirlash (faqat muallif)
app.patch(
  "/api/posts/:id",
  requireAuth,
  writeLimiter,
  asyncHandler(async (req, res) => {
    const postId = req.params.id;
    if (!isValidId(postId)) return res.status(400).json({ error: "Post ID yaroqsiz" });

    const text = sanitizeText(req.body && req.body.text, 500);
    if (!text) return res.status(400).json({ error: "Post matni bo‘sh bo‘lishi mumkin emas" });
    if (text.length > 500) return res.status(400).json({ error: "Post matni 500 belgidan oshmasligi kerak" });

    const postRef = db.collection("posts").doc(postId);
    const updatedSnap = await db.runTransaction(async (tx) => {
      const snap = await tx.get(postRef);
      if (!snap.exists || snap.data().deleted === true) {
        const err = new Error("Post topilmadi");
        err.status = 404;
        throw err;
      }
      if (snap.data().authorId !== req.user.id) {
        const err = new Error("Faqat o‘z postingizni tahrirlashingiz mumkin");
        err.status = 403;
        throw err;
      }

      const now = FieldValue.serverTimestamp();
      tx.update(postRef, {
        text,
        searchTokens: tokenizeText(text, 40),
        updatedAt: now,
        editedAt: now,
      });
      return snap;
    });

    const freshSnap = await db.collection("posts").doc(updatedSnap.id).get();
    const [post] = await hydratePosts([freshSnap], req.user.id);
    res.json({ post });
  })
);

// Postni o'chirish (soft-delete, faqat muallif)
app.delete(
  "/api/posts/:id",
  requireAuth,
  writeLimiter,
  asyncHandler(async (req, res) => {
    const postId = req.params.id;
    if (!isValidId(postId)) return res.status(400).json({ error: "Post ID yaroqsiz" });

    const postRef = db.collection("posts").doc(postId);
    const userRef = db.collection("users").doc(req.user.id);

    await db.runTransaction(async (tx) => {
      const [postSnap, userSnap] = await Promise.all([tx.get(postRef), tx.get(userRef)]);
      if (!postSnap.exists || postSnap.data().deleted === true) {
        const err = new Error("Post topilmadi");
        err.status = 404;
        throw err;
      }
      if (postSnap.data().authorId !== req.user.id) {
        const err = new Error("Faqat o‘z postingizni o‘chirishingiz mumkin");
        err.status = 403;
        throw err;
      }

      const now = FieldValue.serverTimestamp();
      tx.update(postRef, {
        deleted: true,
        deletedAt: now,
        updatedAt: now,
      });

      const currentPostsCount = userSnap.exists ? Number(userSnap.data().postsCount || 0) : 0;
      if (currentPostsCount > 0) {
        tx.update(userRef, {
          postsCount: FieldValue.increment(-1),
          updatedAt: now,
        });
      }
    });

    res.json({ deleted: true, id: postId });
  })
);


/* ============================================================
 * 3. LIKE & SAVE
 * ============================================================ */
app.post(
  "/api/posts/:id/like",
  requireAuth,
  writeLimiter,
  asyncHandler(async (req, res) => {
    const postId = req.params.id;
    if (!isValidId(postId)) return res.status(400).json({ error: "Post ID yaroqsiz" });

    const userId = req.user.id;
    const postRef = db.collection("posts").doc(postId);
    const likeRef = db.collection("likes").doc(`${postId}_${userId}`);
    const notifId = `like_${postId}_${userId}`;
    const notifRef = db.collection("notifications").doc(notifId);

    const txResult = await db.runTransaction(async (tx) => {
      const [postSnap, likeSnap, notifSnap] = await Promise.all([
        tx.get(postRef),
        tx.get(likeRef),
        tx.get(notifRef),
      ]);

      if (!postSnap.exists || postSnap.data().deleted === true) {
        const err = new Error("Post topilmadi");
        err.status = 404;
        throw err;
      }

      const post = postSnap.data();
      let likesCount = Number(post.likesCount || 0);
      let notifCreated = null;

      if (!likeSnap.exists) {
        const now = FieldValue.serverTimestamp();
        tx.set(likeRef, { postId, userId, createdAt: now });
        tx.update(postRef, { likesCount: FieldValue.increment(1) });
        likesCount += 1;

        if (post.authorId !== userId && !notifSnap.exists) {
          notifCreated = {
            recipientId: post.authorId,
            actorId: userId,
            type: "like",
            postId,
            commentId: null,
            snippet: makeSnippet(post.text),
            read: false,
            createdAt: now,
          };
          tx.set(notifRef, notifCreated);
        }
      }

      return { likesCount, notifCreated };
    });

    if (txResult.notifCreated) {
      const actorSnap = await db.collection("users").doc(userId).get();
      await pushNotificationSSE(
        txResult.notifCreated.recipientId,
        notifId,
        { ...txResult.notifCreated, createdAt: new Date() },
        actorSnap
      );
    }

    res.json({ liked: true, likesCount: txResult.likesCount });
  })
);

app.delete(
  "/api/posts/:id/like",
  requireAuth,
  writeLimiter,
  asyncHandler(async (req, res) => {
    const postId = req.params.id;
    if (!isValidId(postId)) return res.status(400).json({ error: "Post ID yaroqsiz" });

    const userId = req.user.id;
    const postRef = db.collection("posts").doc(postId);
    const likeRef = db.collection("likes").doc(`${postId}_${userId}`);
    const notifId = `like_${postId}_${userId}`;
    const notifRef = db.collection("notifications").doc(notifId);

    const txResult = await db.runTransaction(async (tx) => {
      const [postSnap, likeSnap, notifSnap] = await Promise.all([
        tx.get(postRef),
        tx.get(likeRef),
        tx.get(notifRef),
      ]);

      if (!postSnap.exists || postSnap.data().deleted === true) {
        const err = new Error("Post topilmadi");
        err.status = 404;
        throw err;
      }

      const post = postSnap.data();
      let likesCount = Number(post.likesCount || 0);
      let notifDeletedFor = null;

      if (likeSnap.exists) {
        tx.delete(likeRef);
        if (likesCount > 0) {
          tx.update(postRef, { likesCount: FieldValue.increment(-1) });
          likesCount -= 1;
        }
      }

      if (notifSnap.exists) {
        notifDeletedFor = notifSnap.data().recipientId;
        tx.delete(notifRef);
      }

      return { likesCount, notifDeletedFor };
    });

    if (txResult.notifDeletedFor) {
      const unreadCount = await getUnreadCount(txResult.notifDeletedFor);
      realtime.sendToUser(txResult.notifDeletedFor, "deleted", {
        id: notifId,
        unreadCount,
      });
    }

    res.json({ liked: false, likesCount: txResult.likesCount });
  })
);

app.post(
  "/api/posts/:id/save",
  requireAuth,
  writeLimiter,
  asyncHandler(async (req, res) => {
    const postId = req.params.id;
    if (!isValidId(postId)) return res.status(400).json({ error: "Post ID yaroqsiz" });

    const postSnap = await db.collection("posts").doc(postId).get();
    if (!postSnap.exists || postSnap.data().deleted === true) {
      return res.status(404).json({ error: "Post topilmadi" });
    }

    await db.collection("saves").doc(`${postId}_${req.user.id}`).set(
      {
        postId,
        userId: req.user.id,
        createdAt: FieldValue.serverTimestamp(),
      },
      { merge: true }
    );

    res.json({ saved: true });
  })
);

app.delete(
  "/api/posts/:id/save",
  requireAuth,
  writeLimiter,
  asyncHandler(async (req, res) => {
    const postId = req.params.id;
    if (!isValidId(postId)) return res.status(400).json({ error: "Post ID yaroqsiz" });

    await db.collection("saves").doc(`${postId}_${req.user.id}`).delete();
    res.json({ saved: false });
  })
);

/* ============================================================
 * 4. COMMENTS & REPLIES
 * ============================================================ */
app.get(
  "/api/posts/:id/comments",
  requireAuth,
  asyncHandler(async (req, res) => {
    const postId = req.params.id;
    if (!isValidId(postId)) return res.status(400).json({ error: "Post ID yaroqsiz" });

    const limit = parseLimit(req.query.limit, 20, 50);
    const cursor = typeof req.query.cursor === "string" ? req.query.cursor.trim() : "";

    let query = db
      .collection("comments")
      .where("postId", "==", postId)
      .orderBy("createdAt", "asc");

    if (cursor) {
      if (!isValidId(cursor)) return res.status(400).json({ error: "Cursor yaroqsiz" });
      const cursorSnap = await db.collection("comments").doc(cursor).get();
      if (cursorSnap.exists && cursorSnap.data().postId === postId) {
        query = query.startAfter(cursorSnap);
      }
    }

    const snap = await query.limit(limit + 1).get();
    const hasMore = snap.docs.length > limit;
    const docs = hasMore ? snap.docs.slice(0, limit) : snap.docs;

    const authorIds = Array.from(new Set(docs.map((d) => d.data().authorId).filter(Boolean)));
    const authorsMap = await batchGetDocs(authorIds.map((id) => db.collection("users").doc(id)));

    const items = docs.map((d) => {
      const c = d.data();
      const authorSnap = authorsMap.get(c.authorId);
      return {
        id: d.id,
        postId: c.postId,
        parentId: c.parentId || null,
        text: c.text || "",
        createdAt: toIso(c.createdAt),
        author: formatPublicUser(c.authorId, authorSnap && authorSnap.exists ? authorSnap.data() : null),
      };
    });

    res.json({
      items,
      nextCursor: hasMore && docs.length > 0 ? docs[docs.length - 1].id : null,
    });
  })
);

app.post(
  "/api/posts/:id/comments",
  requireAuth,
  writeLimiter,
  asyncHandler(async (req, res) => {
    const postId = req.params.id;
    if (!isValidId(postId)) return res.status(400).json({ error: "Post ID yaroqsiz" });

    const text = sanitizeText(req.body && req.body.text, 500);
    if (!text) return res.status(400).json({ error: "Izoh matni bo‘sh bo‘lishi mumkin emas" });
    if (text.length > 500) return res.status(400).json({ error: "Izoh 500 belgidan oshmasligi kerak" });

    const rawParentId = req.body && req.body.parentId ? String(req.body.parentId).trim() : null;
    if (rawParentId && !isValidId(rawParentId)) {
      return res.status(400).json({ error: "Parent izoh ID yaroqsiz" });
    }

    const userId = req.user.id;
    const postRef = db.collection("posts").doc(postId);
    const commentRef = db.collection("comments").doc();
    const parentRef = rawParentId ? db.collection("comments").doc(rawParentId) : null;
    const nowIso = new Date().toISOString();

    const txResult = await db.runTransaction(async (tx) => {
      const reads = [tx.get(postRef)];
      if (parentRef) reads.push(tx.get(parentRef));
      const [postSnap, parentSnap] = await Promise.all(reads);

      if (!postSnap.exists || postSnap.data().deleted === true) {
        const err = new Error("Post topilmadi");
        err.status = 404;
        throw err;
      }

      if (parentRef) {
        if (!parentSnap.exists || parentSnap.data().postId !== postId) {
          const err = new Error("Javob berilayotgan izoh topilmadi");
          err.status = 404;
          throw err;
        }
      }

      const now = FieldValue.serverTimestamp();
      tx.set(commentRef, {
        postId,
        authorId: userId,
        text,
        parentId: rawParentId || null,
        createdAt: now,
      });

      tx.update(postRef, { commentsCount: FieldValue.increment(1) });
      const commentsCount = Number(postSnap.data().commentsCount || 0) + 1;

      let notifPayload = null;
      let notifId = null;

      if (parentRef) {
        const targetOwner = parentSnap.data().authorId;
        if (targetOwner && targetOwner !== userId) {
          notifId = `reply_${commentRef.id}`;
          notifPayload = {
            recipientId: targetOwner,
            actorId: userId,
            type: "reply",
            postId,
            commentId: commentRef.id,
            snippet: makeSnippet(text),
            read: false,
            createdAt: now,
          };
          tx.set(db.collection("notifications").doc(notifId), notifPayload);
        }
      } else {
        const postOwner = postSnap.data().authorId;
        if (postOwner && postOwner !== userId) {
          notifId = `comment_${commentRef.id}`;
          notifPayload = {
            recipientId: postOwner,
            actorId: userId,
            type: "comment",
            postId,
            commentId: commentRef.id,
            snippet: makeSnippet(text),
            read: false,
            createdAt: now,
          };
          tx.set(db.collection("notifications").doc(notifId), notifPayload);
        }
      }

      return { commentsCount, notifId, notifPayload };
    });

    const actorSnap = await db.collection("users").doc(userId).get();

    if (txResult.notifPayload && txResult.notifId) {
      await pushNotificationSSE(
        txResult.notifPayload.recipientId,
        txResult.notifId,
        { ...txResult.notifPayload, createdAt: new Date() },
        actorSnap
      );
    }

    res.status(201).json({
      commentsCount: txResult.commentsCount,
      comment: {
        id: commentRef.id,
        postId,
        parentId: rawParentId || null,
        text,
        createdAt: nowIso,
        author: formatPublicUser(userId, actorSnap.exists ? actorSnap.data() : null),
      },
    });
  })
);


/* ============================================================
 * 5. SEARCH (Foydalanuvchilar va postlar)
 * ============================================================ */
app.get(
  "/api/search",
  requireAuth,
  asyncHandler(async (req, res) => {
    const q = sanitizeText(req.query.q || "", 80).replace(/^@/, "");
    const typeParam = typeof req.query.type === "string" ? req.query.type.trim() : "";
    const wantUsers = !typeParam || typeParam === "users";
    const wantPosts = !typeParam || typeParam === "posts";
    const limit = parseLimit(req.query.limit, 20, 30);

    if (!q) {
      if (typeParam === "users") return res.json({ users: [] });
      if (typeParam === "posts") return res.json({ posts: [] });
      return res.json({ posts: [], users: [] });
    }

    const tokens = tokenizeText(q, 5);
    const primaryToken = tokens[0] || q.toLowerCase();
    if (primaryToken.length < 2) {
      if (typeParam === "users") return res.json({ users: [] });
      if (typeParam === "posts") return res.json({ posts: [] });
      return res.json({ posts: [], users: [] });
    }

    const lowerQ = q.toLowerCase();

    const usersPromise = wantUsers
      ? db
          .collection("users")
          .where("searchTokens", "array-contains", primaryToken)
          .limit(limit)
          .get()
          .then(async (snap) => {
            const followRefs = snap.docs.map((d) => db.collection("follows").doc(`${req.user.id}_${d.id}`));
            const followsMap = await batchGetDocs(followRefs);
            return snap.docs
              .map((d) => {
                const u = d.data();
                const followSnap = followsMap.get(`${req.user.id}_${d.id}`);
                return {
                  ...formatPublicUser(d.id, u),
                  isFollowing: Boolean(followSnap && followSnap.exists),
                };
              })
              .filter(
                (u) =>
                  u.username.toLowerCase().includes(lowerQ) ||
                  u.displayName.toLowerCase().includes(lowerQ)
              );
          })
      : Promise.resolve(undefined);

    const postsPromise = wantPosts
      ? db
          .collection("posts")
          .where("deleted", "==", false)
          .where("searchTokens", "array-contains", primaryToken)
          .orderBy("createdAt", "desc")
          .limit(limit)
          .get()
          .then((snap) => {
            const matchedDocs = snap.docs.filter((d) => (d.data().text || "").toLowerCase().includes(lowerQ));
            return hydratePosts(matchedDocs, req.user.id);
          })
      : Promise.resolve(undefined);

    const [users, posts] = await Promise.all([usersPromise, postsPromise]);
    if (typeParam === "users") return res.json({ users });
    if (typeParam === "posts") return res.json({ posts });
    return res.json({ posts, users });
  })
);

/* ============================================================
 * 6. PROFIL, SAQLANGANLAR & FOLLOW / UNFOLLOW
 * ============================================================ */

// Mening saqlangan postlarim (statik yo'l /:id dan oldin!)
app.get(
  "/api/users/me/saved",
  requireAuth,
  asyncHandler(async (req, res) => {
    const limit = parseLimit(req.query.limit, 20, 50);
    const cursor = typeof req.query.cursor === "string" ? req.query.cursor.trim() : "";

    let query = db
      .collection("saves")
      .where("userId", "==", req.user.id)
      .orderBy("createdAt", "desc");

    if (cursor) {
      if (!isValidId(cursor)) return res.status(400).json({ error: "Cursor yaroqsiz" });
      const cursorSnap = await db.collection("saves").doc(cursor).get();
      if (cursorSnap.exists && cursorSnap.data().userId === req.user.id) {
        query = query.startAfter(cursorSnap);
      }
    }

    const saveSnap = await query.limit(limit + 1).get();
    const hasMore = saveSnap.docs.length > limit;
    const pageDocs = hasMore ? saveSnap.docs.slice(0, limit) : saveSnap.docs;

    const postRefs = pageDocs.map((d) => db.collection("posts").doc(d.data().postId));
    const postsMap = await batchGetDocs(postRefs);
    const activePostSnaps = pageDocs
      .map((d) => postsMap.get(d.data().postId))
      .filter((s) => s && s.exists && s.data().deleted === false);

    const items = await hydratePosts(activePostSnaps, req.user.id);
    return res.json({
      items,
      nextCursor: hasMore && pageDocs.length > 0 ? pageDocs[pageDocs.length - 1].id : null,
    });
  })
);

// Foydalanuvchi profili
app.get(
  "/api/users/:id",
  requireAuth,
  asyncHandler(async (req, res) => {
    const userId = req.params.id;
    if (!isValidId(userId)) return res.status(400).json({ error: "Foydalanuvchi ID yaroqsiz" });

    const userRef = db.collection("users").doc(userId);
    const followRef = db.collection("follows").doc(`${req.user.id}_${userId}`);
    const [userSnap, followSnap] = await Promise.all([
      userRef.get(),
      userId === req.user.id ? Promise.resolve(null) : followRef.get(),
    ]);

    if (!userSnap.exists) {
      return res.status(404).json({ error: "Foydalanuvchi topilmadi" });
    }

    return res.json({
      user: formatFullUser(userSnap.id, userSnap.data()),
      isFollowing: Boolean(followSnap && followSnap.exists),
    });
  })
);

// Foydalanuvchining postlari
app.get(
  "/api/users/:id/posts",
  requireAuth,
  asyncHandler(async (req, res) => {
    const targetId = req.params.id;
    if (!isValidId(targetId)) return res.status(400).json({ error: "Foydalanuvchi ID yaroqsiz" });

    const limit = parseLimit(req.query.limit, 20, 50);
    const cursor = typeof req.query.cursor === "string" ? req.query.cursor.trim() : "";

    let query = db
      .collection("posts")
      .where("authorId", "==", targetId)
      .where("deleted", "==", false)
      .orderBy("createdAt", "desc");

    if (cursor) {
      if (!isValidId(cursor)) return res.status(400).json({ error: "Cursor yaroqsiz" });
      const cursorSnap = await db.collection("posts").doc(cursor).get();
      if (cursorSnap.exists && cursorSnap.data().authorId === targetId && cursorSnap.data().deleted === false) {
        query = query.startAfter(cursorSnap);
      }
    }

    const snap = await query.limit(limit + 1).get();
    const hasMore = snap.docs.length > limit;
    const pageDocs = hasMore ? snap.docs.slice(0, limit) : snap.docs;
    const items = await hydratePosts(pageDocs, req.user.id);

    return res.json({
      items,
      nextCursor: hasMore && pageDocs.length > 0 ? pageDocs[pageDocs.length - 1].id : null,
    });
  })
);

app.post(
  "/api/users/:id/follow",
  requireAuth,
  writeLimiter,
  asyncHandler(async (req, res) => {
    const targetId = req.params.id;
    const actorId = req.user.id;
    if (!isValidId(targetId)) return res.status(400).json({ error: "Foydalanuvchi ID yaroqsiz" });
    if (targetId === actorId) return res.status(400).json({ error: "O‘zingizni kuzata olmaysiz" });

    const targetRef = db.collection("users").doc(targetId);
    const actorRef = db.collection("users").doc(actorId);
    const followRef = db.collection("follows").doc(`${actorId}_${targetId}`);
    const notifId = `follow_${actorId}_${targetId}`;
    const notifRef = db.collection("notifications").doc(notifId);

    const txResult = await db.runTransaction(async (tx) => {
      const [targetSnap, actorSnap, followSnap, notifSnap] = await Promise.all([
        tx.get(targetRef),
        tx.get(actorRef),
        tx.get(followRef),
        tx.get(notifRef),
      ]);

      if (!targetSnap.exists) {
        const err = new Error("Foydalanuvchi topilmadi");
        err.status = 404;
        throw err;
      }

      let followersCount = Number(targetSnap.data().followersCount || 0);
      let notifCreated = null;

      if (!followSnap.exists) {
        const now = FieldValue.serverTimestamp();
        tx.set(followRef, { followerId: actorId, followingId: targetId, createdAt: now });
        tx.update(targetRef, { followersCount: FieldValue.increment(1) });
        if (actorSnap.exists) {
          tx.update(actorRef, { followingCount: FieldValue.increment(1) });
        }
        followersCount += 1;

        if (!notifSnap.exists) {
          notifCreated = {
            recipientId: targetId,
            actorId,
            type: "follow",
            postId: null,
            commentId: null,
            snippet: "",
            read: false,
            createdAt: now,
          };
          tx.set(notifRef, notifCreated);
        }
      }

      return { followersCount, notifCreated };
    });

    if (txResult.notifCreated) {
      const actorSnap = await actorRef.get();
      await pushNotificationSSE(
        targetId,
        notifId,
        { ...txResult.notifCreated, createdAt: new Date() },
        actorSnap
      );
    }

    res.json({ following: true, followersCount: txResult.followersCount });
  })
);

app.delete(
  "/api/users/:id/follow",
  requireAuth,
  writeLimiter,
  asyncHandler(async (req, res) => {
    const targetId = req.params.id;
    const actorId = req.user.id;
    if (!isValidId(targetId)) return res.status(400).json({ error: "Foydalanuvchi ID yaroqsiz" });

    const targetRef = db.collection("users").doc(targetId);
    const actorRef = db.collection("users").doc(actorId);
    const followRef = db.collection("follows").doc(`${actorId}_${targetId}`);
    const notifId = `follow_${actorId}_${targetId}`;
    const notifRef = db.collection("notifications").doc(notifId);

    const txResult = await db.runTransaction(async (tx) => {
      const [targetSnap, actorSnap, followSnap, notifSnap] = await Promise.all([
        tx.get(targetRef),
        tx.get(actorRef),
        tx.get(followRef),
        tx.get(notifRef),
      ]);

      if (!targetSnap.exists) {
        const err = new Error("Foydalanuvchi topilmadi");
        err.status = 404;
        throw err;
      }

      let followersCount = Number(targetSnap.data().followersCount || 0);
      let notifDeleted = false;

      if (followSnap.exists) {
        tx.delete(followRef);
        if (followersCount > 0) {
          tx.update(targetRef, { followersCount: FieldValue.increment(-1) });
          followersCount -= 1;
        }
        if (actorSnap.exists && Number(actorSnap.data().followingCount || 0) > 0) {
          tx.update(actorRef, { followingCount: FieldValue.increment(-1) });
        }
      }

      if (notifSnap.exists) {
        tx.delete(notifRef);
        notifDeleted = true;
      }

      return { followersCount, notifDeleted };
    });

    if (txResult.notifDeleted) {
      const unreadCount = await getUnreadCount(targetId);
      realtime.sendToUser(targetId, "deleted", { id: notifId, unreadCount });
    }

    res.json({ following: false, followersCount: txResult.followersCount });
  })
);

/* ============================================================
 * 7. NOTIFICATIONS (Statik yo'llar /:id dan oldin!)
 * ============================================================ */
app.get(
  "/api/notifications/stream",
  requireAuth,
  asyncHandler(async (req, res) => {
    realtime.subscribe(req.user.id, req, res);
    const unreadCount = await getUnreadCount(req.user.id);
    realtime.writeEvent(res, "unread", { unreadCount });
  })
);

app.get(
  "/api/notifications/unread-count",
  requireAuth,
  asyncHandler(async (req, res) => {
    const unreadCount = await getUnreadCount(req.user.id);
    res.json({ unreadCount });
  })
);

app.post(
  "/api/notifications/read-all",
  requireAuth,
  writeLimiter,
  asyncHandler(async (req, res) => {
    const userId = req.user.id;
    const snap = await db
      .collection("notifications")
      .where("recipientId", "==", userId)
      .where("read", "==", false)
      .get();

    let updated = 0;
    const CHUNK = 450;
    for (let i = 0; i < snap.docs.length; i += CHUNK) {
      const batch = db.batch();
      const slice = snap.docs.slice(i, i + CHUNK);
      slice.forEach((doc) => {
        batch.update(doc.ref, { read: true });
      });
      await batch.commit();
      updated += slice.length;
    }

    realtime.sendToUser(userId, "unread", { unreadCount: 0 });
    res.json({ updated, unreadCount: 0 });
  })
);

app.get(
  "/api/notifications",
  requireAuth,
  asyncHandler(async (req, res) => {
    const userId = req.user.id;
    const limit = parseLimit(req.query.limit, 20, 50);
    const unreadOnly = req.query.unreadOnly === "true";
    const cursor = typeof req.query.cursor === "string" ? req.query.cursor.trim() : "";

    let query = db.collection("notifications").where("recipientId", "==", userId);
    if (unreadOnly) query = query.where("read", "==", false);
    query = query.orderBy("createdAt", "desc");

    if (cursor) {
      if (!isValidId(cursor)) return res.status(400).json({ error: "Cursor yaroqsiz" });
      const cursorSnap = await db.collection("notifications").doc(cursor).get();
      if (cursorSnap.exists && cursorSnap.data().recipientId === userId) {
        query = query.startAfter(cursorSnap);
      }
    }

    const [snap, unreadCount] = await Promise.all([
      query.limit(limit + 1).get(),
      getUnreadCount(userId),
    ]);

    const hasMore = snap.docs.length > limit;
    const docs = hasMore ? snap.docs.slice(0, limit) : snap.docs;

    const actorIds = Array.from(new Set(docs.map((d) => d.data().actorId).filter(Boolean)));
    const actorsMap = await batchGetDocs(actorIds.map((id) => db.collection("users").doc(id)));

    const items = docs.map((d) => {
      const n = d.data();
      const actorSnap = actorsMap.get(n.actorId);
      return {
        id: d.id,
        type: n.type,
        postId: n.postId || null,
        commentId: n.commentId || null,
        snippet: n.snippet || "",
        read: Boolean(n.read),
        createdAt: toIso(n.createdAt),
        actor: formatPublicUser(n.actorId, actorSnap && actorSnap.exists ? actorSnap.data() : null),
      };
    });

    res.json({
      items,
      nextCursor: hasMore && docs.length > 0 ? docs[docs.length - 1].id : null,
      unreadCount,
    });
  })
);

app.patch(
  "/api/notifications/:id/read",
  requireAuth,
  asyncHandler(async (req, res) => {
    const id = req.params.id;
    if (!isValidId(id)) return res.status(400).json({ error: "Bildirishnoma ID yaroqsiz" });

    const ref = db.collection("notifications").doc(id);
    await db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists || snap.data().recipientId !== req.user.id) {
        const err = new Error("Bildirishnoma topilmadi");
        err.status = 404;
        throw err;
      }
      if (!snap.data().read) {
        tx.update(ref, { read: true });
      }
    });

    const unreadCount = await getUnreadCount(req.user.id);
    realtime.sendToUser(req.user.id, "unread", { unreadCount });
    res.json({ id, read: true, unreadCount });
  })
);

app.delete(
  "/api/notifications/:id",
  requireAuth,
  writeLimiter,
  asyncHandler(async (req, res) => {
    const id = req.params.id;
    if (!isValidId(id)) return res.status(400).json({ error: "Bildirishnoma ID yaroqsiz" });

    const ref = db.collection("notifications").doc(id);
    await db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists || snap.data().recipientId !== req.user.id) {
        const err = new Error("Bildirishnoma topilmadi");
        err.status = 404;
        throw err;
      }
      tx.delete(ref);
    });

    const unreadCount = await getUnreadCount(req.user.id);
    realtime.sendToUser(req.user.id, "deleted", { id, unreadCount });
    res.json({ deleted: true, id, unreadCount });
  })
);

// 404 va markaziy xatolik boshqaruvi
app.use("/api", (req, res) => {
  res.status(404).json({ error: "API yo‘li topilmadi" });
});

app.use((err, req, res, _next) => {
  const status = err && Number.isInteger(err.status) ? err.status : 500;
  if (status >= 500) {
    console.error(`[${req.method} ${req.originalUrl}]`, err);
  }
  const message = status >= 500 ? "Ichki server xatosi" : err.message || "So‘rov bajarilmadi";
  res.status(status).json({ error: message });
});

const PORT = Number(process.env.PORT || 3000);

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`U API server ishga tushdi: http://localhost:${PORT}`);
  });
}

module.exports = app;