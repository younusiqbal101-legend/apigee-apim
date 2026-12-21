/*
 * sf-cache-v1 (respond): stores a 200 answer of at most 256 KB and marks the response X-Cache: MISS.
 * ES5 only. Tested: services/portal-api/tests/patterns.test.ts.
 */
(function () {
  "use strict";
  var MAX = 262144;
  context.setVariable("cache.store", "false");
  context.setVariable("response.header.X-Cache", "MISS");
  if (Number(context.getVariable("response.status.code")) !== 200) return;
  var body = context.getVariable("response.content");
  body = body === null || body === undefined ? "" : String(body);
  if (body.length > MAX) return;
  var type = String(context.getVariable("response.header.Content-Type") || "application/json");
  context.setVariable("cache.newEntry", JSON.stringify({ status: 200, contentType: type, body: body }));
  context.setVariable("cache.store", "true");
})();
