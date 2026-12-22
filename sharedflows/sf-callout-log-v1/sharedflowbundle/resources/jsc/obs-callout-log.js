/*
 * F5 Observability – builds the service callout log entry (apim-callout v1): one entry per ServiceCallout, with the
 * same correlationId / traceId as the transaction entry (apim-log v1) of the call. obs-payload.js is included first.
 *
 * INPUT (FlowCallout <Parameters>, added by the developer right after the ServiceCallout – quality gate calloutLogging):
 *   callout.input.name      name of the ServiceCallout policy, e.g. SC-GetCustomer                      (required)
 *   callout.input.request   its <Request variable="…">  (default: none – request not logged)
 *   callout.input.response  its <Response>…</Response>   (default calloutResponse, the Apigee default)
 *   callout.input.endpoint  URL to log when the policy URL is not in servicecallout.<name>.target.url    (optional)
 * Variables starting with private. are refused: they are never read for logging.
 *
 * Only the fields below are written (allow list = CALLOUT_LOG_SCHEMA in the portal, Observability → Log standard).
 * OUTPUT: obs.callout.message (JSON string for ML-CalloutLog)
 */
(function () {
  "use strict";
  var P = obsPayload;
  var POLICY = /^[A-Za-z0-9_.\-]{1,255}$/;
  var VARIABLE = /^[A-Za-z_][A-Za-z0-9_.\-]{0,127}$/;
  context.removeVariable("obs.callout.message");

  function messageVar(v, fallback) {
    var s = P.first(v) || fallback;
    if (s === "" || !VARIABLE.test(s) || /^private\./i.test(s)) return "";
    return s;
  }

  var name = P.first("callout.input.name");
  if (!POLICY.test(name)) name = "";
  var req = messageVar("callout.input.request", "");
  var res = messageVar("callout.input.response", "calloutResponse");

  var cfg = P.config();
  var data = P.apiData();
  var decision = P.decide(cfg, data);
  var set = P.maskSet(data);

  var status = res === "" ? null : P.num(res + ".status.code");
  var failed = status === null || P.first("servicecallout." + name + ".failed") === "true";
  var endpoint = P.first("callout.input.endpoint") || (name === "" ? "" : P.first("servicecallout." + name + ".target.url")) || (req === "" ? "" : P.first(req + ".url"));

  var reqBody = decision.log && req !== "" ? P.body(req, set, cfg.maxBytes) : P.none(null);
  var resBody = decision.log && res !== "" && status !== null ? P.body(res, set, cfg.maxBytes) : P.none(null);

  var entry = P.common("apim.callout");
  entry.calloutName = P.orNull(name);
  entry.endpoint = endpoint === "" ? null : P.cleanUrl(endpoint);
  entry.verb = req === "" ? null : P.orNull(P.first(req + ".verb"));
  entry.status = status;
  entry.failed = failed;
  entry.requestHeaders = req === "" ? null : P.headers(req, set, decision.log);
  entry.responseHeaders = res === "" || status === null ? null : P.headers(res, set, decision.log);
  entry.requestBody = reqBody.body;
  entry.requestBodyBytes = reqBody.bytes;
  entry.requestBodyTruncated = reqBody.truncated;
  entry.responseBody = resBody.body;
  entry.responseBodyBytes = resBody.bytes;
  entry.responseBodyTruncated = resBody.truncated;
  entry.payloadLogged = decision.log;
  entry.payloadNote = decision.note;
  entry.dataClass = data.cls;
  context.setVariable("obs.callout.message", JSON.stringify(entry));
})();
