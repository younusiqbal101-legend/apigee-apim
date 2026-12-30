/*
 * F5 Observability – trace context (sf-trace-context-v1, called by sf-hook-preproxy-v1 on the Pre-proxy flow hook).
 *
 * W3C trace context:
 *   - a valid inbound "traceparent" (version 00, non-zero ids) is continued: same trace id, a new span id for the call
 *     to the backend, same flags; "tracestate" is passed on unchanged
 *   - a missing or invalid "traceparent" starts a new trace (flags 00 = the gateway makes no sampling decision for the
 *     backend); an invalid one also drops "tracestate" (W3C: tracestate is ignored without a valid traceparent)
 * Correlation id:
 *   - an inbound X-Correlation-ID of 1–64 characters [A-Za-z0-9._:-] (starting with a letter or digit) is reused
 *   - otherwise a new one is generated (the trace id), so log searches never see injected or oversized values
 * Client headers (standard headers of every API, design guideline 4.3):
 *   - X-Client-Identifier and X-Client-CorrelationId are kept when they follow the same rule as the correlation id; the
 *     response returns them unchanged (sf-hook-postproxy-v1). Other values are removed: never passed on, never returned.
 * Trace context and ids are sent to the backend (request headers). The response header X-Correlation-ID is set by sf-hook-postproxy-v1.
 *
 * OUTPUT variables: obs.correlationId, obs.correlation.inbound, obs.correlation.replaced,
 *                   obs.trace.traceId, obs.trace.parentId, obs.trace.spanId, obs.trace.flags, obs.trace.inbound,
 *                   obs.trace.invalidInbound, obs.client.identifier, obs.client.correlationId (only when valid)
 */
(function () {
  "use strict";
  var TRACEPARENT = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;
  var CORRELATION = /^[A-Za-z0-9][A-Za-z0-9._:\-]{0,63}$/;
  var ZERO_TRACE = "00000000000000000000000000000000";
  var ZERO_SPAN = "0000000000000000";

  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }

  /** 64 hex characters, unique per call: SHA-256 of the message id, the time and a random number. */
  function freshHex() {
    var h = crypto.getSHA256();
    h.update(str("messageid") + "|" + str("system.timestamp") + "|" + Math.random());
    return String(h.digest()).toLowerCase();
  }

  var hex = freshHex();
  var inbound = str("request.header.traceparent").toLowerCase();
  var m = TRACEPARENT.exec(inbound);
  var valid = !!m && m[1] !== ZERO_TRACE && m[2] !== ZERO_SPAN;

  var traceId = valid ? m[1] : hex.substring(0, 32);
  var parentId = valid ? m[2] : "";
  var flags = valid ? m[3] : "00";
  var spanId = hex.substring(32, 48);
  if (spanId === ZERO_SPAN) spanId = "0000000000000001";

  context.setVariable("obs.trace.traceId", traceId);
  context.setVariable("obs.trace.parentId", parentId);
  context.setVariable("obs.trace.spanId", spanId);
  context.setVariable("obs.trace.flags", flags);
  context.setVariable("obs.trace.inbound", String(valid));
  context.setVariable("obs.trace.invalidInbound", String(inbound !== "" && !valid));
  context.setVariable("request.header.traceparent", "00-" + traceId + "-" + spanId + "-" + flags);
  if (!valid && str("request.header.tracestate") !== "") context.removeVariable("request.header.tracestate");

  var inCorrelation = str("request.header.X-Correlation-ID");
  var reuse = CORRELATION.test(inCorrelation);
  var correlationId = reuse ? inCorrelation : traceId;
  context.setVariable("obs.correlationId", correlationId);
  context.setVariable("obs.correlation.inbound", String(reuse));
  context.setVariable("obs.correlation.replaced", String(inCorrelation !== "" && !reuse));
  context.setVariable("request.header.X-Correlation-ID", correlationId);

  function clientHeader(header, variable) {
    var value = str("request.header." + header);
    if (value === "") return;
    if (CORRELATION.test(value)) context.setVariable(variable, value);
    else context.removeVariable("request.header." + header);
  }
  clientHeader("X-Client-Identifier", "obs.client.identifier");
  clientHeader("X-Client-CorrelationId", "obs.client.correlationId");
})();
