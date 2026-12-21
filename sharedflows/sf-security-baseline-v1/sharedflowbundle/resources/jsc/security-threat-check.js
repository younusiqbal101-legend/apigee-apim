/*
 * sf-security-baseline-v1 · step 2: the threat-protection policies run continueOnError, so their failures become one
 * catalogue error (400 AUTH.THREAT_DETECTED) instead of a platform fault. The matched content is never returned.
 * ES5 only.
 */
(function () {
  "use strict";
  var checks = [
    ["jsonattack.JTP-SecJson.failed", "JSON structure"],
    ["xmlattack.XTP-SecXml.failed", "XML structure"],
    ["regularexpressionprotection.REP-SecInjection.failed", "injection pattern in the path or query"]
  ];
  try {
    for (var i = 0; i < checks.length; i++) {
      var v = context.getVariable(checks[i][0]);
      if (v === true || String(v) === "true") {
        context.setVariable("secbase.result.raise", "true");
        context.setVariable("secbase.result.code", "THREAT_DETECTED");
        context.setVariable("secbase.result.status", "400");
        context.setVariable("secbase.result.reason", "BAD_REQUEST");
        context.setVariable("secbase.result.message", "The request was rejected by the threat protection (" + checks[i][1] + ").");
        return;
      }
    }
  } catch (e) {
    context.setVariable("secbase.warning", "security-threat-check.js: " + e);
  }
})();
