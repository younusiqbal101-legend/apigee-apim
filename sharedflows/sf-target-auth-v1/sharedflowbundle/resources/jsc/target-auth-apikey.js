/*
 * sf-target-auth-v1: sets the backend API key header (header name from the KVM configuration). The value comes from a
 * private variable and goes only into the request header to the backend.
 * ES5 only. Tested: services/portal-api/tests/patterns.test.ts.
 */
(function () {
  "use strict";
  var header = String(context.getVariable("targetauth.header") || "x-api-key");
  context.setVariable("request.header." + header, String(context.getVariable("private.targetauth.apiKey") || ""));
})();
