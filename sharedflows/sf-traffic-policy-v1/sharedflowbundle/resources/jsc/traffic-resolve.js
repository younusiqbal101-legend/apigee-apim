/*
 * sf-traffic-policy-v1 · step 2: the effective limits of this call, per level (product, proxy, resource):
 *   consumer override from C.<client_id> (only inside validFrom / validTo)  →  default  →  no limit
 *   product default  = API product quota (apiproduct.developer.quota.*) + product attribute traffic.spike
 *   proxy default    = X.<proxy>.proxy.default        resource default = X.<proxy>.resource.<operationId>.default
 * Quota and spike arrest are resolved separately (an override may set only one of them). A quota of 0 suspends.
 * Malformed KVM values are ignored (logged in traffic.warning), so a bad entry never blocks traffic.
 * Mirrored by resolveEffective() in the portal (services/portal-api/src/modules/traffic/traffic.limits.ts).
 * ES5 only.
 */
(function () {
  "use strict";
  var LEVELS = ["product", "proxy", "resource"];
  var UNITS = { minute: true, hour: true, day: true, month: true };
  var warnings = [];

  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }
  function parse(name) {
    var raw = context.getVariable(name);
    if (raw === null || raw === undefined || raw === "") return {};
    try {
      var o = JSON.parse(String(raw));
      return o && typeof o === "object" ? o : {};
    } catch (e) {
      warnings.push(name + " is not valid JSON");
      return {};
    }
  }
  function now() {
    var t = Number(str("system.timestamp"));
    return t > 0 ? t : new Date().getTime();
  }
  function inWindow(o, t) {
    if (o.validFrom && Date.parse(o.validFrom) > t) return false;
    if (o.validTo && Date.parse(o.validTo) < t) return false;
    return true;
  }
  function quota(q) {
    if (!q || typeof q !== "object") return null;
    var limit = Number(q.limit);
    var interval = q.interval === undefined ? 1 : Number(q.interval);
    var unit = String(q.unit || "").toLowerCase();
    if (!(limit >= 0) || Math.floor(limit) !== limit || !(interval >= 1) || !UNITS[unit]) return null;
    return { limit: limit, interval: interval, unit: unit };
  }
  function spike(s) {
    return typeof s === "string" && /^[1-9][0-9]{0,6}(ps|pm)$/.test(s) ? s : null;
  }

  var t = now();
  var clientId = str("client_id");
  var product = str("apiproduct.name");
  var proxy = str("apiproxy.name");
  var op = str("traffic.input.operation");
  var c = parse("traffic.kvm.consumer");
  var x = parse("traffic.kvm.proxy");

  // ---- backend protection: independent of the consumer, keyed on the proxy
  var backendRate = spike(x.backend && x.backend.spike) || spike(str("traffic.input.backendSpike"));
  context.setVariable("traffic.backend.enforce", backendRate ? "true" : "false");
  context.setVariable("traffic.backend.spike.rate", backendRate || "");
  context.setVariable("traffic.backend.counterKey", proxy);
  context.setVariable("traffic.backend.spike.source", x.backend && spike(x.backend.spike) ? "DEFAULT" : backendRate ? "FALLBACK" : "NONE");

  var productDefault = {
    quota: quota({ limit: str("apiproduct.developer.quota.limit"), interval: str("apiproduct.developer.quota.interval") || 1, unit: str("apiproduct.developer.quota.timeunit") }),
    spike: spike(str("apiproduct.traffic.spike"))
  };
  var proxyDefault = (x.proxy && x.proxy["default"]) || {};
  var resourceDefault = (op && x.resource && x.resource[op] && x.resource[op]["default"]) || {};
  var overrides = {
    product: product && c.product ? c.product[product] : null,
    proxy: proxy && c.proxy ? c.proxy[proxy] : null,
    resource: op && c.resource ? c.resource[proxy + ":" + op] : null
  };
  var defaults = {
    product: productDefault,
    proxy: { quota: quota(proxyDefault.quota), spike: spike(proxyDefault.spike) },
    resource: { quota: quota(resourceDefault.quota), spike: spike(resourceDefault.spike) }
  };
  var keys = { product: clientId + ":" + product, proxy: clientId + ":" + proxy, resource: clientId + ":" + proxy + ":" + op };

  var suspended = null;
  for (var i = 0; i < LEVELS.length; i++) {
    var l = LEVELS[i];
    var o = overrides[l] && typeof overrides[l] === "object" && inWindow(overrides[l], t) ? overrides[l] : null;
    var oq = o ? quota(o.quota) : null;
    var os = o ? spike(o.spike) : null;
    var q = clientId ? oq || defaults[l].quota : null;
    var s = clientId ? os || defaults[l].spike : null;
    if (l === "resource" && !op) { q = null; s = null; }
    var defSource = l === "product" ? "PRODUCT" : "DEFAULT";
    context.setVariable("traffic." + l + ".counterKey", keys[l]);
    context.setVariable("traffic." + l + ".quota.enforce", q && q.limit > 0 ? "true" : "false");
    context.setVariable("traffic." + l + ".quota.limit", q ? String(q.limit) : "");
    context.setVariable("traffic." + l + ".quota.interval", q ? String(q.interval) : "");
    context.setVariable("traffic." + l + ".quota.unit", q ? q.unit : "");
    context.setVariable("traffic." + l + ".quota.source", q ? (oq ? "CONSUMER" : defSource) : "NONE");
    context.setVariable("traffic." + l + ".spike.enforce", s ? "true" : "false");
    context.setVariable("traffic." + l + ".spike.rate", s || "");
    context.setVariable("traffic." + l + ".spike.source", s ? (os ? "CONSUMER" : defSource) : "NONE");
    if (!suspended && q && q.limit === 0) suspended = l;
  }

  if (suspended) {
    context.setVariable("traffic.result.raise", "true");
    context.setVariable("traffic.result.code", "SUSPENDED");
    context.setVariable("traffic.result.status", "403");
    context.setVariable("traffic.result.reason", "CONSUMER_SUSPENDED");
    context.setVariable("traffic.result.message", "Access of your application to this API is suspended. Contact the API team.");
    context.setVariable("traffic.result.level", suspended);
    context.setVariable("traffic.result.source", "CONSUMER");
  }
  if (warnings.length) context.setVariable("traffic.warning", warnings.join("; "));
})();
