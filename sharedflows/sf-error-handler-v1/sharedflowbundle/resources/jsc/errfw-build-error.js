/*
 * sf-error-handler-v1 · step 2: build the error object from the KVM entry.
 *
 * KVM value (written by the portal deployment pipeline):
 *   {"errorSystem":"PAYMENTS","errorCode":"E1001","httpStatusCode":404,"defaultLanguage":"en",
 *    "messages":{"en":{"reason":"PAYMENT_NOT_FOUND","message":"The payment does not exist."},"hi":{...}},
 *    "returnActualCode":false,"returnActualMessage":false,"version":3}
 *
 * Resolution: SYSTEM.CODE -> SYSTEM.DEFAULT -> GLOBAL.DEFAULT -> built-in 500.
 * When the code is NOT in the catalogue and errfw.input.override = true, the input values (code, httpStatus,
 * message, reason) replace the default error's values. A catalogue entry is never overridden.
 * Per resolved entry (also SYSTEM.DEFAULT / GLOBAL.DEFAULT, never the built-in error):
 *   returnActualCode    = true -> "code" is the error code passed in errfw.input.code (as passed, e.g. a backend code)
 *   returnActualMessage = true -> "message" is the description passed in errfw.input.message (if one was passed)
 * Missing flags (entries deployed before they existed) mean false.
 *
 * Body = the standard error object (standards library, schema Error), exactly: code, message, reason,
 * APIMsgRefId (message id of the call, same value as the response header X-APIMsgRefId), timestamp (ISO 8601, UTC).
 * The error system and the correlation id stay in errfw.result.* (logs, header X-Correlation-ID).
 * ES5 only (Apigee JavaScript runtime).
 */
(function () {
  "use strict";

  var BUILT_IN = {
    errorSystem: "GLOBAL",
    errorCode: "INTERNAL_ERROR",
    httpStatusCode: 500,
    defaultLanguage: "en",
    messages: { en: { reason: "INTERNAL_ERROR", message: "An unexpected error occurred. Please try again later." } }
  };

  var REASON_PHRASES = {
    400: "Bad Request", 401: "Unauthorized", 402: "Payment Required", 403: "Forbidden", 404: "Not Found",
    405: "Method Not Allowed", 406: "Not Acceptable", 408: "Request Timeout", 409: "Conflict", 410: "Gone",
    412: "Precondition Failed", 413: "Payload Too Large", 415: "Unsupported Media Type", 422: "Unprocessable Entity",
    429: "Too Many Requests", 500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway",
    503: "Service Unavailable", 504: "Gateway Timeout"
  };

  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }

  function parseEntry(raw) {
    if (!raw) return null;
    try {
      var e = JSON.parse(raw);
      if (e && typeof e === "object" && e.messages && typeof e.messages === "object") return e;
    } catch (ignore) {}
    context.setVariable("errfw.result.warning", "Ignored malformed error-catalog entry");
    return null;
  }

  function isTrue(v) {
    return v === true || String(v).toLowerCase() === "true";
  }

  /** Passed-through descriptions come from backends: keep the response bounded. */
  var MAX_ACTUAL_MESSAGE = 1000;

  function validStatus(s) {
    var n = parseInt(s, 10);
    return n >= 400 && n <= 599 ? n : null;
  }

  /** messages[lang] -> messages[base lang] -> messages[defaultLanguage] -> messages.en -> first entry */
  function pickMessage(entry, lang) {
    var m = entry.messages;
    var candidates = [lang, lang ? lang.split("-")[0] : "", entry.defaultLanguage, "en"];
    for (var i = 0; i < candidates.length; i++) {
      var c = candidates[i];
      if (c && m[c]) return { language: c, text: m[c] };
    }
    for (var k in m) {
      if (m.hasOwnProperty(k)) return { language: k, text: m[k] };
    }
    return { language: "en", text: { reason: "", message: "" } };
  }

  var source = "CATALOG";
  var entry = parseEntry(str("errfw.kvm.error"));
  if (!entry) { source = "SYSTEM_DEFAULT"; entry = parseEntry(str("errfw.kvm.systemDefault")); }
  if (!entry) { source = "GLOBAL_DEFAULT"; entry = parseEntry(str("errfw.kvm.globalDefault")); }
  if (!entry) { source = "BUILT_IN"; entry = BUILT_IN; }

  var lang = str("errfw.lookup.language");
  var picked = pickMessage(entry, lang);

  var result = {
    code: String(entry.errorCode || "INTERNAL_ERROR"),
    system: String(entry.errorSystem || "GLOBAL"),
    status: validStatus(entry.httpStatusCode) || 500,
    message: String(picked.text.message || ""),
    reason: String(picked.text.reason || "")
  };

  var overridden = false;
  if (source !== "CATALOG" && str("errfw.input.override").toLowerCase() === "true") {
    var inCode = str("errfw.input.code.normalised");
    var inSystem = str("errfw.input.system.normalised");
    var inStatus = validStatus(str("errfw.input.httpStatus"));
    var inMessage = str("errfw.input.message");
    var inReason = str("errfw.input.reason");
    if (inCode) { result.code = inCode; overridden = true; }
    if (inSystem) { result.system = inSystem; }
    if (inStatus) { result.status = inStatus; overridden = true; }
    if (inMessage) { result.message = inMessage; overridden = true; }
    if (inReason) { result.reason = inReason; overridden = true; }
  }

  // configured per error in the catalogue: pass the caller's (e.g. backend's) code / description through to the consumer
  var actualCode = false;
  var actualMessage = false;
  if (source !== "BUILT_IN") {
    var passedCode = str("errfw.input.code");
    var passedMessage = str("errfw.input.message");
    if (isTrue(entry.returnActualCode) && passedCode) { result.code = passedCode; actualCode = true; }
    if (isTrue(entry.returnActualMessage) && passedMessage) {
      result.message = passedMessage.length > MAX_ACTUAL_MESSAGE ? passedMessage.substring(0, MAX_ACTUAL_MESSAGE) : passedMessage;
      actualMessage = true;
    }
  }

  var correlationId = str("request.header.X-Correlation-ID") || str("messageid");
  var body = {
    code: result.code,
    message: result.message,
    reason: result.reason,
    APIMsgRefId: str("messageid"),
    timestamp: new Date().toISOString()
  };

  context.setVariable("errfw.response.status", String(result.status));
  context.setVariable("errfw.response.reasonPhrase", REASON_PHRASES[result.status] || (result.status >= 500 ? "Server Error" : "Client Error"));
  context.setVariable("errfw.response.body", JSON.stringify(body));
  context.setVariable("errfw.result.source", source);
  context.setVariable("errfw.result.overridden", String(overridden));
  context.setVariable("errfw.result.actualCode", String(actualCode));
  context.setVariable("errfw.result.actualMessage", String(actualMessage));
  context.setVariable("errfw.result.code", result.code);
  context.setVariable("errfw.result.system", result.system);
  context.setVariable("errfw.result.language", picked.language);
  context.setVariable("errfw.result.correlationId", correlationId);
  context.setVariable("errfw.result.version", entry.version === undefined ? "" : String(entry.version));
})();
