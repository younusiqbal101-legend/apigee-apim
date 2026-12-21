/*
 * sf-target-auth-v1: reads the token endpoint's answer. Keeps the token in a private variable and caches it until
 * 60 seconds before it expires (at least 60 s, at most 1 hour). The response body is never logged or returned.
 * ES5 only. Tested: services/portal-api/tests/patterns.test.ts.
 */
(function () {
  "use strict";
  function fail(message) {
    context.setVariable("targetauth.result.raise", "true");
    context.setVariable("targetauth.result.code", "TARGET_AUTH_TOKEN");
    context.setVariable("targetauth.result.status", "502");
    context.setVariable("targetauth.result.reason", "BAD_GATEWAY");
    context.setVariable("targetauth.result.message", message);
  }
  var status = Number(context.getVariable("targetauth.tokenResponse.status.code") || 0);
  if (status !== 200) return fail("The backend token endpoint did not issue a token (HTTP " + (status || "no answer") + ").");
  var body;
  try { body = JSON.parse(String(context.getVariable("targetauth.tokenResponse.content") || "")); } catch (e) { body = null; }
  var token = body && typeof body.access_token === "string" ? body.access_token : "";
  if (!token) return fail("The backend token endpoint answered without an access_token.");
  var expires = Number(body.expires_in);
  var ttl = isFinite(expires) && expires > 0 ? Math.floor(expires) - 60 : 300;
  ttl = Math.max(60, Math.min(3600, ttl));
  context.setVariable("private.targetauth.token", token);
  context.setVariable("targetauth.tokenTtl", String(ttl));
  context.setVariable("targetauth.tokenCached", "false");
})();
