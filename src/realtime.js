"use strict";

// userId -> Set<ServerResponse>
const clientsByUser = new Map();

function writeEvent(res, event, payload) {
  if (res.writableEnded || res.destroyed) return;
  res.write(`event: ${event}\n`);
  res.write(`data: ${JSON.stringify(payload)}\n\n`);
}

function subscribe(userId, req, res) {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no"); // Nginx buffering o'chirish
  if (typeof res.flushHeaders === "function") res.flushHeaders();

  if (!clientsByUser.has(userId)) {
    clientsByUser.set(userId, new Set());
  }
  const userSet = clientsByUser.get(userId);
  userSet.add(res);

  // Proxy timeout oldini olish uchun heartbeat
  const pingTimer = setInterval(() => {
    if (!res.writableEnded && !res.destroyed) {
      res.write(": ping\n\n");
    }
  }, 25000);

  const cleanup = () => {
    clearInterval(pingTimer);
    userSet.delete(res);
    if (userSet.size === 0) clientsByUser.delete(userId);
  };

  req.on("close", cleanup);
  req.on("error", cleanup);
}

function sendToUser(userId, event, payload) {
  const userSet = clientsByUser.get(String(userId));
  if (!userSet) return;
  for (const res of userSet) {
    try {
      writeEvent(res, event, payload);
    } catch (err) {
      console.warn("SSE yuborish xatosi:", err.message);
    }
  }
}

function broadcast(event, payload, excludeUserId = null) {
  const exclude = excludeUserId ? String(excludeUserId) : null;
  for (const [uid, userSet] of clientsByUser.entries()) {
    if (exclude && uid === exclude) continue;
    for (const res of userSet) {
      try {
        writeEvent(res, event, payload);
      } catch (err) {
        console.warn("SSE broadcast xatosi:", err.message);
      }
    }
  }
}

module.exports = {
  subscribe,
  sendToUser,
  broadcast,
  writeEvent,
};
