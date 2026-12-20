/*
 * F5 Observability – collector. The SAME file is in sf-logging-v1 and sf-analytics-dimensions-v1 (a portal test keeps
 * the two copies identical). Runs once per call (obs.result.collected), in the Post-proxy flow hook or the fault path.
 *
 * Reads only gateway variables and the results of the other frameworks, never payloads, tokens or keys:
 *   trace context (F5)  obs.correlationId, obs.trace.traceId
 *   operation           obs.input.operation / obs.input.pathTemplate (generated AM-Op-<operationId> in each operation
 *                       flow) or traffic.input.operation (F4)
 *   error framework     errfw.result.code / system / source
 *   traffic (F4)        traffic.result.level / source
 *
 * OUTPUT obs.result.*: apiName, proxyRevision, env, operation, pathTemplate, verb, status, isError, app, product, tier,
 *   tenant, errorCode, errorSystem, errorSource, trafficLevel, limitSource, latencyTotalMs, latencyTargetMs,
 *   latencyBucket, backendCalled, correlationId, traceId, timestamp
 *
 * errorSource: CATALOG | SYSTEM_DEFAULT | GLOBAL_DEFAULT | BUILT_IN (from the error framework) or NOT_CATALOGUED (an
 * error that never went through sf-error-handler-v1: generic gateway fault or a backend 4xx/5xx passed through).
 */
(function () {
  "use strict";
  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }
  function first() {
    for (var i = 0; i < arguments.length; i++) {
      var v = str(arguments[i]);
      if (v !== "") return v;
    }
    return "";
  }
  function num(name) {
    var n = parseInt(str(name), 10);
    return isNaN(n) ? null : n;
  }

  /** Backend latency buckets (dimension dc_apim_backend_latency_bucket). Keep in step with the portal's LATENCY_BUCKETS. */
  function bucket(ms) {
    if (ms === null) return "none";
    if (ms < 100) return "lt100ms";
    if (ms < 500) return "100-499ms";
    if (ms < 1000) return "500-999ms";
    if (ms < 3000) return "1-3s";
    return "gt3s";
  }

  if (str("obs.result.collected") !== "true") {
    var now = num("system.timestamp");
    if (now === null) now = new Date().getTime();
    var start = num("client.received.start.timestamp");
    var tStart = num("target.sent.start.timestamp");
    var tEnd = num("target.received.end.timestamp");
    var backendCalled = tStart !== null;
    var latencyTarget = tStart !== null && tEnd !== null && tEnd >= tStart ? tEnd - tStart : null;

    var status = num("message.status.code");
    if (status === null) status = num("response.status.code");
    if (status === null) status = num("error.status.code");
    var faultName = str("fault.name");
    var isError = faultName !== "" || (status !== null && status >= 400);

    var errorCode = "", errorSystem = "", errorSource = "";
    if (str("errfw.result.code") !== "") {
      errorCode = str("errfw.result.code");
      errorSystem = str("errfw.result.system");
      errorSource = first("errfw.result.source") || "CATALOG";
    } else if (faultName !== "") {
      errorCode = faultName;
      errorSystem = "GATEWAY";
      errorSource = "NOT_CATALOGUED";
    } else if (status !== null && status >= 400) {
      errorCode = "HTTP_" + status;
      errorSystem = backendCalled ? "BACKEND" : "GATEWAY";
      errorSource = "NOT_CATALOGUED";
    }

    var traceId = str("obs.trace.traceId");
    if (traceId === "") {
      var tp = /^00-([0-9a-f]{32})-/.exec(str("request.header.traceparent").toLowerCase());
      traceId = tp ? tp[1] : "";
    }

    var r = {
      apiName: str("apiproxy.name"),
      proxyRevision: str("apiproxy.revision"),
      env: str("environment.name"),
      operation: first("obs.input.operation", "traffic.input.operation"),
      pathTemplate: str("obs.input.pathTemplate"),
      verb: str("request.verb"),
      status: status === null ? "" : String(status),
      isError: String(isError),
      app: str("developer.app.name"),
      product: str("apiproduct.name"),
      tier: str("apiproduct.tier"),
      tenant: first("obs.input.tenant", "app.tenant", "verifyapikey.VA-VerifyAPIKey.app.tenant"),
      errorCode: errorCode,
      errorSystem: errorSystem,
      errorSource: errorSource,
      trafficLevel: str("traffic.result.level"),
      limitSource: str("traffic.result.source"),
      latencyTotalMs: start !== null && now >= start ? String(now - start) : "",
      latencyTargetMs: latencyTarget === null ? "" : String(latencyTarget),
      latencyBucket: bucket(latencyTarget),
      backendCalled: String(backendCalled),
      correlationId: first("obs.correlationId", "request.header.X-Correlation-ID", "messageid"),
      traceId: traceId,
      timestamp: new Date(now).toISOString()
    };
    for (var k in r) if (r.hasOwnProperty(k)) context.setVariable("obs.result." + k, r[k]);
    context.setVariable("obs.result.collected", "true");
  }
})();
