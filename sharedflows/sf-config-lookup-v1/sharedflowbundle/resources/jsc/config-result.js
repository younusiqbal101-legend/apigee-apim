/*
 * sf-config-lookup-v1: hands out the value read by KVM-CfgGet. A secret (config.input.secret = true, or the key listed
 * in the KVM entry config.maskedKeys) goes to private.config.value only; config.value is never set for it.
 * A missing key raises CONFIG_KEY_NOT_FOUND unless config.input.required = false. ES5 only.
 * Tested: services/portal-api/tests/kvmConfig.test.ts.
 */
(function () {
  "use strict";
  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v);
  }
  function fail(code, message) {
    context.setVariable("config.result.raise", "true");
    context.setVariable("config.result.code", code);
    context.setVariable("config.result.status", "500");
    context.setVariable("config.result.reason", "INTERNAL_SERVER_ERROR");
    context.setVariable("config.result.message", message);
  }

  var kvm = str("config.kvm");
  var key = str("config.key");
  var assignTo = str("config.input.assignTo").trim();
  var masked = str("config.maskedKeys").split(",");
  var secret = str("config.input.secret").trim().toLowerCase() === "true";
  for (var i = 0; i < masked.length; i++) if (masked[i].trim() === key) secret = true;
  var raw = context.getVariable("private.config.raw");
  var found = raw !== null && raw !== undefined;
  var value = found ? String(raw) : null;

  if (!found) {
    if (str("config.input.required").trim().toLowerCase() !== "false")
      return fail("CONFIG_KEY_NOT_FOUND", "sf-config-lookup-v1: key " + key + " is not in the KVM " + kvm + " of this environment");
    var fallback = context.getVariable("config.input.default");
    if (fallback === null || fallback === undefined) return;
    value = String(fallback);
  } else {
    context.setVariable("config.found", "true");
  }

  if (secret) {
    if (assignTo && assignTo.indexOf("private.") !== 0)
      return fail("CONFIG_LOOKUP_INVALID", "sf-config-lookup-v1: key " + key + " is a secret and can only be assigned to a private.* variable");
    context.setVariable("private.config.value", value);
  } else {
    context.setVariable("config.value", value);
  }
  if (assignTo) context.setVariable(assignTo, value);
})();
