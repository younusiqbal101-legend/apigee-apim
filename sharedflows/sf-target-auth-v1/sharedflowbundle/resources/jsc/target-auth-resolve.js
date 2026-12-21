/*
 * sf-target-auth-v1: reads this API's backend authentication from the target-auth KVM entry and checks that the
 * credentials of the mode are present. Never copies a credential into a non-private variable.
 * ES5 only. Tested: services/portal-api/tests/patterns.test.ts.
 */
(function () {
  "use strict";
  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }
  function fail(message) {
    context.setVariable("targetauth.result.raise", "true");
    context.setVariable("targetauth.result.code", "TARGET_AUTH_CONFIG");
    context.setVariable("targetauth.result.status", "500");
    context.setVariable("targetauth.result.reason", "INTERNAL_SERVER_ERROR");
    context.setVariable("targetauth.result.message", message);
  }
  var NEEDS = { "oauth2-cc": ["clientId", "clientSecret"], "basic": ["username", "password"], "apikey": ["apiKey"] };

  context.setVariable("targetauth.result.raise", "false");
  context.setVariable("targetauth.tokenCached", "true");
  var key = str("targetauth.input.key");
  if (!key) return fail("Backend authentication: the API key of the target-auth KVM is missing (targetauth.input.key).");
  var cfg;
  try { cfg = JSON.parse(str("targetauth.kvm.config") || "null"); } catch (e) { cfg = null; }
  if (!cfg || typeof cfg !== "object") return fail("Backend authentication is not configured for this API in this environment (KVM target-auth).");
  var mode = String(cfg.mode || "");
  if (!NEEDS[mode]) return fail("Backend authentication: unknown mode.");
  for (var i = 0; i < NEEDS[mode].length; i++)
    if (!str("private.targetauth." + NEEDS[mode][i])) return fail("Backend authentication: a credential is missing in the target-auth KVM.");
  if (mode === "oauth2-cc") {
    var url = String(cfg.tokenUrl || "");
    if (!/^https:\/\/[^\s]+$/.test(url)) return fail("Backend authentication: the token URL must be https.");
    context.setVariable("targetauth.tokenUrl", url);
    context.setVariable("targetauth.scope", String(cfg.scope || ""));
  }
  if (mode === "apikey") {
    var header = String(cfg.header || "x-api-key");
    if (!/^[A-Za-z0-9-]{1,64}$/.test(header) || /^authorization$/i.test(header)) return fail("Backend authentication: invalid API key header name.");
    context.setVariable("targetauth.header", header);
  }
  context.setVariable("targetauth.mode", mode);
})();
