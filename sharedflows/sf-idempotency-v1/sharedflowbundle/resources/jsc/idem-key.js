/*
 * sf-idempotency-v1 (check): validates the Idempotency-Key header and builds the record key and the payload hash.
 * ES5 only; crypto is Apigee's JavaScript crypto object. Tested: services/portal-api/tests/patterns.test.ts.
 */
(function () {
  "use strict";
  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }
  function fail(code, message) {
    context.setVariable("idem.result.raise", "true");
    context.setVariable("idem.result.code", code);
    context.setVariable("idem.result.status", "400");
    context.setVariable("idem.result.reason", "BAD_REQUEST");
    context.setVariable("idem.result.message", message);
  }
  context.setVariable("idem.result.raise", "false");
  context.setVariable("idem.result.replay", "false");
  context.setVariable("idem.key", null);
  var key = str("request.header.Idempotency-Key");
  if (!key) {
    if (str("idem.input.required") === "true") fail("IDEMPOTENCY_KEY_MISSING", "This operation needs an Idempotency-Key header.");
    return;
  }
  if (!/^[A-Za-z0-9._:-]{1,64}$/.test(key)) return fail("IDEMPOTENCY_KEY_INVALID", "Idempotency-Key: 1 to 64 letters, digits or . _ : -");
  var consumer = str("secbase.clientId") || str("client_id") || str("secbase.subject") || str("developer.app.name");
  if (!consumer) return; /* unauthenticated calls are never remembered */
  var ttl = Math.floor(Number(str("idem.input.ttl")));
  if (!isFinite(ttl) || ttl < 60) ttl = 86400;
  if (ttl > 604800) ttl = 604800;
  var sha = crypto.getSHA256();
  sha.update(str("request.content"));
  context.setVariable("idem.hash", sha.digest());
  context.setVariable("idem.key", [str("apiproxy.name"), str("idem.input.operation"), consumer, key].join("|"));
  context.setVariable("idem.ttl", String(ttl));
})();
