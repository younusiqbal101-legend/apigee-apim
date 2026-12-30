/*
 * sf-config-lookup-v1: checks the FlowCallout input (KVM name, key name, assignTo) before the KVM is read.
 * Platform KVMs are refused: they hold framework settings and credentials (target-auth) that a proxy must not read.
 * Messages name the KVM and key only, never a value. ES5 only. Tested: services/portal-api/tests/kvmConfig.test.ts.
 */
(function () {
  "use strict";
  var RESERVED = ["error-catalog", "traffic-limits", "observability-config", "security-profiles", "data-governance", "target-auth", "sqli-protection", "target-responses"];
  var NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;
  var VARIABLE = /^[A-Za-z_][A-Za-z0-9_.-]{0,199}$/;
  var MASKED_KEYS = "config.maskedKeys";
  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }
  function fail(message) {
    context.setVariable("config.result.raise", "true");
    context.setVariable("config.result.code", "CONFIG_LOOKUP_INVALID");
    context.setVariable("config.result.status", "500");
    context.setVariable("config.result.reason", "INTERNAL_SERVER_ERROR");
    context.setVariable("config.result.message", message);
  }

  context.setVariable("config.result.raise", "false");
  context.setVariable("config.found", "false");
  // a proxy may call the flow several times in one request: the KVM Get leaves its variable unchanged when the key is
  // missing, so nothing of an earlier call may be left over
  var OUTPUTS = ["private.config.raw", "config.maskedKeys", "config.value", "private.config.value"];
  for (var i = 0; i < OUTPUTS.length; i++) context.removeVariable(OUTPUTS[i]);
  var kvm = str("config.input.kvm");
  var key = str("config.input.key");
  var assignTo = str("config.input.assignTo");
  var secret = str("config.input.secret").toLowerCase() === "true";

  if (!NAME.test(kvm)) return fail("sf-config-lookup-v1: config.input.kvm is missing or not a valid KVM name");
  if (RESERVED.indexOf(kvm.toLowerCase()) >= 0) return fail("sf-config-lookup-v1: the KVM " + kvm + " belongs to a platform framework and cannot be read here");
  if (!NAME.test(key) || key === MASKED_KEYS) return fail("sf-config-lookup-v1: config.input.key is missing or not a valid key name");
  if (assignTo && !VARIABLE.test(assignTo)) return fail("sf-config-lookup-v1: config.input.assignTo is not a valid flow variable name");
  if (secret && assignTo && assignTo.indexOf("private.") !== 0) return fail("sf-config-lookup-v1: a secret can only be assigned to a private.* variable");

  context.setVariable("config.kvm", kvm);
  context.setVariable("config.key", key);
})();
