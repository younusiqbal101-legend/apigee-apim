/*
 * sf-error-handler-v1 · step 1: normalise the input and build the KVM keys.
 * Keys are SYSTEM.CODE in upper case (the portal stores them the same way), e.g. PAYMENTS.E1001.
 * ES5 only (Apigee JavaScript runtime).
 */
(function () {
  "use strict";

  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }

  function keyPart(v) {
    // same rule as the portal: letters, digits, _ and - ; upper case
    return v.toUpperCase().replace(/[^A-Z0-9_-]/g, "");
  }

  /** First language tag of Accept-Language, e.g. "hi-IN,hi;q=0.9,en;q=0.8" -> "hi-in" */
  function preferredLanguage() {
    var explicit = str("errfw.input.language");
    if (explicit) return explicit.toLowerCase();
    var header = str("request.header.Accept-Language");
    if (!header) return "";
    var first = header.split(",")[0].split(";")[0].trim();
    return first === "*" ? "" : first.toLowerCase();
  }

  var system = keyPart(str("errfw.input.system"));
  var code = keyPart(str("errfw.input.code"));

  context.setVariable("errfw.input.system.normalised", system);
  context.setVariable("errfw.input.code.normalised", code);
  context.setVariable("errfw.lookup.key", system && code ? system + "." + code : "__none__");
  context.setVariable("errfw.lookup.systemDefaultKey", system ? system + ".DEFAULT" : "GLOBAL.DEFAULT");
  context.setVariable("errfw.lookup.globalDefaultKey", "GLOBAL.DEFAULT");
  context.setVariable("errfw.lookup.language", preferredLanguage());
})();
