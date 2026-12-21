/*
 * sf-authz-claim-match-v1: required scopes and object-level authorization of one operation (OWASP API1 / API5).
 * Fails closed: without an authenticated call (secbase.applied) nothing is allowed. Never returns claim values.
 * ES5 only. Tested: services/portal-api/tests/security.test.ts.
 */
(function () {
  "use strict";
  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }
  function deny(code, message) {
    context.setVariable("authz.result.raise", "true");
    context.setVariable("authz.result.code", code);
    context.setVariable("authz.result.message", message);
  }
  function words(s) {
    return String(s || "").split(/\s+/).filter(function (x) { return x !== ""; });
  }
  function escapeRe(s) {
    return s.replace(/[.*+?^$()|[\]\\]/g, "\\$&");
  }
  /* value of {param} in the request path, using the OpenAPI path template */
  function pathValue(template, param, path) {
    var names = [];
    var re = "^" + template.split(/(\{[^}]+\})/).map(function (part) {
      var m = /^\{([^}]+)\}$/.exec(part);
      if (m) { names.push(m[1]); return "([^/]+)"; }
      return escapeRe(part);
    }).join("") + "/?$";
    var r = new RegExp(re).exec(path);
    if (!r) return null;
    var i = names.indexOf(param);
    if (i < 0) return null;
    try { return decodeURIComponent(r[i + 1]); } catch (e) { return r[i + 1]; }
  }

  function main() {
    context.setVariable("authz.result.raise", "false");
    if (str("secbase.applied") !== "true") return deny("INSUFFICIENT_SCOPE", "The call is not authenticated by the security baseline.");

    var required = words(str("authz.input.scopes"));
    var granted = words(str("secbase.scopes"));
    for (var i = 0; i < required.length; i++)
      if (granted.indexOf(required[i]) < 0) return deny("INSUFFICIENT_SCOPE", "The access token does not have the scope " + required[i] + ".");

    var claim = str("authz.input.claim");
    if (!claim) return;
    var expected = pathValue(str("authz.input.pathTemplate"), str("authz.input.param"), str("proxy.pathsuffix"));
    var claims = null;
    try { claims = JSON.parse(str("secbase.claims") || "null"); } catch (e) { claims = null; }
    var actual = claims && claims[claim] !== undefined ? claims[claim] : str("accesstoken." + claim) || null;
    var values = actual === null || actual === undefined ? [] : Object.prototype.toString.call(actual) === "[object Array]" ? actual.map(String) : [String(actual)];
    if (expected === null || values.indexOf(expected) < 0) deny("OBJECT_FORBIDDEN", "You are not allowed to access this object.");
  }

  try {
    main();
  } catch (e) {
    // never throw, never allow on an error
    context.setVariable("authz.warning", "authz-check.js: " + e);
    deny("OBJECT_FORBIDDEN", "You are not allowed to access this object.");
  }
})();
