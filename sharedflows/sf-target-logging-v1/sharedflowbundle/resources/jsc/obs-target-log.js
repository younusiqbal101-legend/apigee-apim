/*
 * F5 Observability – builds the target log entry (apim-target v1): one entry per backend call, with the same
 * correlationId / traceId as the transaction entry (apim-log v1) of the call. obs-payload.js is included first.
 *
 * Runs
 *   - in the Post-target flow hook (sf-hook-posttarget-v1): request = the request as sent to the backend,
 *     response = the backend response (after the TargetEndpoint PostFlow)
 *   - in the FaultRules of generated TargetEndpoints (backend 5xx, timeout, connection failure): the same messages
 *   - in sf-target-response-v1 before it raises the backend's error (errorCode is set)
 *   - as a fallback from sf-hook-postproxy-v1 in the proxy fault path (proxies generated before this change):
 *     obs.target.input.scope = "proxyFault" – the backend messages are no longer available there, so the entry holds
 *     the endpoint, status, latency and fault only (no headers, no payloads)
 * obs.target.logged prevents a second entry for the same call.
 *
 * Only the fields below are written (allow list = TARGET_LOG_SCHEMA in the portal, Observability → Log standard).
 * OUTPUT: obs.target.message (JSON string for ML-TargetLog)
 */
(function () {
  "use strict";
  var P = obsPayload;
  context.removeVariable("obs.target.message");

  var proxyFault = P.str("obs.target.input.scope") === "proxyFault";
  var cfg = P.config();
  var data = P.apiData();
  var decision = proxyFault ? { log: false, note: "proxy fault path: the backend messages are no longer available" } : P.decide(cfg, data);
  var set = P.maskSet(data);

  var tStart = P.num("target.sent.start.timestamp");
  var tEnd = P.num("target.received.end.timestamp");
  // backend status only when the backend answered and the response is still the backend's (not in the proxy fault path)
  var status = proxyFault || tEnd === null ? null : P.num("response.status.code");
  var responded = status !== null;

  var scheme = P.first("target.scheme");
  var host = P.first("target.host");
  var port = P.first("target.port");
  var basePath = P.first("target.basepath");
  var path = decision.log ? P.first("request.path", "target.basepath") : basePath;
  var origin = host === "" ? "" : (scheme || "https") + "://" + host + (port !== "" && port !== "443" && port !== "80" ? ":" + port : "");

  var reqBody = decision.log ? P.body("request", set, cfg.maxBytes) : P.none(null);
  var resBody = decision.log && responded ? P.body("response", set, cfg.maxBytes) : P.none(null);

  var entry = P.common("apim.target");
  entry.targetEndpoint = P.orNull(P.first("target.name", "obs.target.name"));
  entry.targetServer = P.orNull(P.first("loadbalancing.targetserver"));
  entry.targetUrl = origin === "" ? null : P.cleanUrl(origin + path);
  entry.verb = proxyFault ? null : P.orNull(P.first("request.verb"));
  entry.status = status;
  entry.latencyMs = tStart !== null && tEnd !== null && tEnd >= tStart ? tEnd - tStart : null;
  entry.faultName = P.orNull(P.first("fault.name"));
  entry.requestHeaders = proxyFault ? null : P.headers("request", set, decision.log);
  entry.responseHeaders = proxyFault || !responded ? null : P.headers("response", set, decision.log);
  entry.requestBody = reqBody.body;
  entry.requestBodyBytes = reqBody.bytes;
  entry.requestBodyTruncated = reqBody.truncated;
  entry.responseBody = resBody.body;
  entry.responseBodyBytes = resBody.bytes;
  entry.responseBodyTruncated = resBody.truncated;
  entry.payloadLogged = decision.log;
  entry.payloadNote = decision.note;
  entry.dataClass = data.cls;
  // sf-target-response-v1 decided that the answer is an error: the backend's error code (never its description)
  entry.errorCode = P.orNull(P.first("tresp.log"));
  context.setVariable("obs.target.message", JSON.stringify(entry));
})();
