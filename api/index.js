"use strict";

let app = null;
let bootError = null;

try {
  app = require("../src/server");
} catch (err) {
  bootError = err;
  console.error("Server boot error:", err);
}

module.exports = (req, res) => {
  if (bootError || typeof app !== "function") {
    res.statusCode = 500;
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    return res.end(
      JSON.stringify({
        ok: false,
        error: bootError
          ? `Server ishga tushish xatosi: ${bootError.message}`
          : "src/server.js app eksport qilmagan (module.exports = app)",
      })
    );
  }
  return app(req, res);
};
