/*
 * sf-idempotency-v1 (respond): remembers the first 2xx answer (body up to 256 KB) for the key.
 * ES5 only. Tested: services/portal-api/tests/patterns.test.ts.
 */
(function () {
  "use strict";
  var MAX = 262144;
  context.setVariable("idem.store", "false");
  var status = Number(context.getVariable("response.status.code"));
  if (!(status >= 200 && status < 300)) return;
  var body = context.getVariable("response.content");
  body = body === null || body === undefined ? "" : String(body);
  if (body.length > MAX) return;
  context.setVariable("idem.newEntry", JSON.stringify({
    hash: String(context.getVariable("idem.hash") || ""),
    status: status,
    contentType: String(context.getVariable("response.header.Content-Type") || "application/json"),
    location: String(context.getVariable("response.header.Location") || ""),
    body: body
  }));
  context.setVariable("idem.store", "true");
})();
