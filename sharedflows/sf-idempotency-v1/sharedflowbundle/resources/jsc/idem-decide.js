/*
 * sf-idempotency-v1 (check): a stored record with the same payload hash is replayed; another payload is refused.
 * ES5 only. Tested: services/portal-api/tests/patterns.test.ts.
 */
(function () {
  "use strict";
  var raw = context.getVariable("idem.entry");
  var e = null;
  try { e = raw ? JSON.parse(String(raw)) : null; } catch (x) { e = null; }
  if (!e || !e.hash) return;
  if (e.hash !== String(context.getVariable("idem.hash"))) {
    context.setVariable("idem.result.raise", "true");
    context.setVariable("idem.result.code", "IDEMPOTENCY_KEY_REUSED");
    context.setVariable("idem.result.status", "422");
    context.setVariable("idem.result.reason", "UNPROCESSABLE_ENTITY");
    context.setVariable("idem.result.message", "This Idempotency-Key was already used with a different request.");
    return;
  }
  context.setVariable("idem.status", String(e.status));
  context.setVariable("idem.contentType", String(e.contentType || "application/json"));
  context.setVariable("idem.location", String(e.location || ""));
  context.setVariable("idem.body", String(e.body || ""));
  context.setVariable("idem.result.replay", "true");
})();
