/*
 * F5 Observability – builds the structured log entry (log schema apim-log v1) from obs.result.* (obs-collect.js).
 *
 * Only the fields below are ever written (allow list = the log schema in the portal, Observability → Log standard).
 * Never logged: payloads, query strings, raw paths (they can hold personal data such as ids), headers other than the
 * correlation / trace ids, API keys / client ids (an API key IS the client id), tokens, raw client IPs.
 * The client IP is only logged as a salted SHA-256 hash: salt = KVM observability-config / ipHashSalt (encrypted,
 * written from Secret Manager by the observability pipeline). Without a salt the IP is not logged at all
 * (an unsalted hash of an IPv4 address can be reversed).
 *
 * dataClass (F3): the API's data class from KVM data-governance – Cloud Logging routes the entry to the retention of the class.
 * sqlInjection: <action>:<pattern id>:<location> when sf-sqli-protection-v1 found something (blocked or only monitored).
 *
 * OUTPUT: obs.log.message (JSON string for ML-CloudLogging)
 */
(function () {
  "use strict";
  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }
  function intOrNull(s) {
    var n = parseInt(s, 10);
    return isNaN(n) ? null : n;
  }
  function orNull(s) {
    return s === "" ? null : s;
  }

  /** Client IP: first X-Forwarded-For entry (the Google load balancer appends its own) or the connection IP. */
  function clientIp() {
    var xff = str("request.header.X-Forwarded-For");
    var ip = xff !== "" ? xff.split(",")[0].trim() : str("proxy.client.ip");
    return /^[0-9a-fA-F.:]{2,45}$/.test(ip) ? ip : "";
  }

  function ipHash() {
    var salt = str("private.obs.ipSalt");
    var ip = clientIp();
    if (salt === "" || ip === "") return null;
    var h = crypto.getSHA256();
    h.update(salt + "|" + ip);
    return String(h.digest()).toLowerCase().substring(0, 32);
  }

  /** F3: data class of the API from KVM data-governance (A.<proxy>), only the class name; null when not registered. */
  function dataClass() {
    var raw = str("data.kvm.api");
    if (raw === "") return null;
    try {
      var c = String(JSON.parse(raw).class || "").toUpperCase();
      return /^(PUBLIC|INTERNAL|CONFIDENTIAL|RESTRICTED)$/.test(c) ? c : null;
    } catch (e) {
      return null;
    }
  }

  /** sf-sqli-protection-v1: action, pattern id and location of a detection (never the content); null when nothing was found. */
  function sqlInjection() {
    var v = str("sqli.log");
    return /^(BLOCK|MONITOR):[a-z0-9-]{1,63}:(query|path|header|payload|request)$/.test(v) ? v : null;
  }

  var r = function (k) { return str("obs.result." + k); };
  var entry = {
    schemaVersion: 1,
    logType: "apim.transaction",
    timestamp: r("timestamp"),
    correlationId: r("correlationId"),
    traceId: orNull(r("traceId")),
    messageId: orNull(str("messageid")),
    apiName: r("apiName"),
    proxyRevision: r("proxyRevision"),
    env: r("env"),
    operation: orNull(r("operation")),
    pathTemplate: orNull(r("pathTemplate")),
    verb: r("verb"),
    status: intOrNull(r("status")),
    app: orNull(r("app")),
    product: orNull(r("product")),
    tier: orNull(r("tier")),
    tenant: orNull(r("tenant")),
    errorCode: orNull(r("errorCode")),
    errorSystem: orNull(r("errorSystem")),
    errorSource: orNull(r("errorSource")),
    trafficLevel: orNull(r("trafficLevel")),
    limitSource: orNull(r("limitSource")),
    latencyTotalMs: intOrNull(r("latencyTotalMs")),
    latencyTargetMs: intOrNull(r("latencyTargetMs")),
    latencyBucket: r("latencyBucket"),
    backendCalled: r("backendCalled") === "true",
    clientIpHash: ipHash(),
    dataClass: dataClass(),
    sqlInjection: sqlInjection()
  };
  context.setVariable("obs.log.message", JSON.stringify(entry));
})();
