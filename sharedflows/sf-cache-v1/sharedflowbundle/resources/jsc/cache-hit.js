/*
 * sf-cache-v1 (lookup): a stored entry {status, contentType, body} becomes a hit; anything unreadable is a miss.
 * ES5 only. Tested: services/portal-api/tests/patterns.test.ts.
 */
(function () {
  "use strict";
  var raw = context.getVariable("cache.entry");
  var e = null;
  try { e = raw ? JSON.parse(String(raw)) : null; } catch (x) { e = null; }
  if (!e || typeof e.body !== "string" || !e.status) {
    context.setVariable("cache.result.hit", "false");
    return;
  }
  context.setVariable("cache.status", String(e.status));
  context.setVariable("cache.contentType", String(e.contentType || "application/json"));
  context.setVariable("cache.body", e.body);
  context.setVariable("cache.result.hit", "true");
})();
