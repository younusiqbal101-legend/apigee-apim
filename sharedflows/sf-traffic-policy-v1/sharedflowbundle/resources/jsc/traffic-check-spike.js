/*
 * sf-traffic-policy-v1 · step 3: did a spike arrest fail? → 429 TRAFFIC.SPIKE (Retry-After: 1).
 * Spike arrest smooths traffic and is approximate across message processors; exact counts are quotas.
 * ES5 only.
 */
(function () {
  "use strict";
  var CHECKS = [["backend", "SA-TrafficBackend"], ["product", "SA-TrafficProduct"], ["proxy", "SA-TrafficProxy"], ["resource", "SA-TrafficResource"]];
  for (var i = 0; i < CHECKS.length; i++) {
    var level = CHECKS[i][0];
    if (context.getVariable("traffic." + level + ".enforce") !== "true" && context.getVariable("traffic." + level + ".spike.enforce") !== "true") continue;
    if (String(context.getVariable("ratelimit." + CHECKS[i][1] + ".failed")) === "true") {
      context.setVariable("traffic.result.raise", "true");
      context.setVariable("traffic.result.code", "SPIKE");
      context.setVariable("traffic.result.status", "429");
      context.setVariable("traffic.result.reason", "RATE_LIMIT_EXCEEDED");
      context.setVariable("traffic.result.message", "Too many requests in a short time. Slow down and try again.");
      context.setVariable("traffic.result.level", level);
      context.setVariable("traffic.result.source", String(context.getVariable("traffic." + level + ".spike.source") || "NONE"));
      context.setVariable("traffic.headers.retryAfter", "1");
      return;
    }
  }
})();
