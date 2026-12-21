/*
 * sf-cache-v1 (lookup): builds the cache key of a GET call. Private per consumer: without a consumer identity nothing
 * is cached. ES5 only. Tested: services/portal-api/tests/patterns.test.ts.
 */
(function () {
  "use strict";
  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }
  context.setVariable("cache.result.hit", "false");
  context.setVariable("cache.key", null);
  if (str("request.verb").toUpperCase() !== "GET") return;
  if (/no-cache|no-store/i.test(str("request.header.Cache-Control"))) return;
  var consumer = str("secbase.clientId") || str("client_id") || str("secbase.subject") || str("developer.app.name");
  if (!consumer) return;
  var ttl = Math.floor(Number(str("cache.input.ttl")));
  if (!isFinite(ttl) || ttl < 1) ttl = 60;
  if (ttl > 86400) ttl = 86400;
  /* query parameters in a stable order, so ?a=1&b=2 and ?b=2&a=1 share an entry */
  var q = str("request.querystring");
  var query = q ? q.split("&").sort().join("&") : "";
  var key = [str("apiproxy.name"), str("cache.input.operation"), consumer, str("proxy.pathsuffix"), query, str("request.header.Accept")].join("|");
  context.setVariable("cache.key", key);
  context.setVariable("cache.ttl", String(ttl));
})();
