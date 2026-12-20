/*
 * sf-traffic-policy-v1 · step 4: rate-limit headers from the most restrictive enforced quota, and the first exhausted
 * quota (product, then proxy, then resource) → 429 TRAFFIC.QUOTA_<LEVEL> with Retry-After = seconds until it resets.
 * ES5 only.
 */
(function () {
  "use strict";
  var LEVELS = [["product", "Q-TrafficProduct"], ["proxy", "Q-TrafficProxy"], ["resource", "Q-TrafficResource"]];
  var nowMs = Number(context.getVariable("system.timestamp")) || new Date().getTime();
  function num(name) {
    var v = Number(context.getVariable(name));
    return isNaN(v) ? null : v;
  }
  function resetSeconds(policy) {
    var expiry = num("ratelimit." + policy + ".expiry.time");
    return expiry === null ? 60 : Math.max(1, Math.ceil((expiry - nowMs) / 1000));
  }
  var tightest = null;
  var failed = null;
  for (var i = 0; i < LEVELS.length; i++) {
    var level = LEVELS[i][0];
    var policy = LEVELS[i][1];
    if (context.getVariable("traffic." + level + ".quota.enforce") !== "true") continue;
    var allowed = num("ratelimit." + policy + ".allowed.count");
    var available = num("ratelimit." + policy + ".available.count");
    if (available === null) available = 0;
    if (!failed && String(context.getVariable("ratelimit." + policy + ".failed")) === "true") failed = { level: level, policy: policy };
    if (!tightest || available < tightest.available) tightest = { level: level, policy: policy, allowed: allowed, available: available };
  }
  if (tightest) {
    context.setVariable("traffic.headers.limit", String(tightest.allowed === null ? context.getVariable("traffic." + tightest.level + ".quota.limit") : tightest.allowed));
    context.setVariable("traffic.headers.remaining", String(Math.max(0, tightest.available)));
    context.setVariable("traffic.headers.reset", String(resetSeconds(tightest.policy)));
  }
  if (failed) {
    context.setVariable("traffic.result.raise", "true");
    context.setVariable("traffic.result.code", "QUOTA_" + failed.level.toUpperCase());
    context.setVariable("traffic.result.status", "429");
    context.setVariable("traffic.result.reason", "QUOTA_EXCEEDED");
    context.setVariable("traffic.result.message", "The " + failed.level + " quota is used up. Try again after the time in the Retry-After header.");
    context.setVariable("traffic.result.level", failed.level);
    context.setVariable("traffic.result.source", String(context.getVariable("traffic." + failed.level + ".quota.source") || "NONE"));
    context.setVariable("traffic.headers.remaining", "0");
    context.setVariable("traffic.headers.retryAfter", String(resetSeconds(failed.policy)));
  }
})();
