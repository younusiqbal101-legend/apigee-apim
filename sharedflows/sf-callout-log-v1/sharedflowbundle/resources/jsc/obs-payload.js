/*
 * F5 Observability – header and payload capture for the target and service callout log entries.
 * The SAME file is in sf-target-logging-v1 and sf-callout-log-v1 (a portal test keeps the two copies identical). It is
 * included (<IncludeURL>) before the entry builder (obs-target-log.js / obs-callout-log.js) and only defines obsPayload.
 *
 * Headers (names always logged, at most 50, values cut at 512 characters):
 *   - the values of Authorization, Proxy-Authorization, Cookie, Set-Cookie, X-API-Key, apikey, of every name that
 *     looks like a credential (token, secret, password, api key, session, signature …) and of the API's masked header
 *     names (F3) are always "***"
 *   - the values of client IP headers (X-Forwarded-For, Forwarded, X-Real-IP, True-Client-IP …) are always "***": the
 *     transaction entry keeps only a salted hash of the client IP, a raw IP is never logged
 *   - when payloads are not logged (off in the environment, RESTRICTED …) only the values of standard technical headers
 *     (content type / length, accept, caching, correlation and trace ids, rate limits …) are logged; any other value is
 *     "[not logged]" – a custom header can hold personal data the API did not classify
 * Payloads (only when payload logging is on for the environment – KVM observability-config / payloadLogging, set by
 * SECURITY or DATA in the portal):
 *   - never for an API of data class RESTRICTED (F3, KVM data-governance A.<proxy>)
 *   - not for a CONFIDENTIAL API whose A.<proxy> entry has no maskFields yet (registered before F5 payload logging)
 *   - JSON: every key named like a credential, in the credentials baseline or in the API's maskFields is replaced
 *     with "***" (at any depth); form bodies: the same by parameter name; XML: the same by element / attribute name;
 *     any other content type is not logged
 *   - masked first, then cut at maxBytes characters (…Truncated: true), so a cut never exposes a masked value
 * URLs are logged without query string, fragment or user info.
 */
var obsPayload = (function () {
  "use strict";
  var MASK = "***";
  var MAX_HEADERS = 50;
  var MAX_HEADER_VALUE = 512;
  var MAX_DEPTH = 32;
  var DEFAULT_MAX_BYTES = 8192;
  /** Credentials baseline (F3 BASELINE_MASK names – tested): masked in every API, registered or not. */
  var BASELINE = ["access_token", "apikey", "authorization", "client_secret", "code_verifier", "cookie", "id_token",
    "password", "proxy-authorization", "refresh_token", "set-cookie", "x-api-key"];
  /** Names that look like a credential are masked whatever the API's mask set says. */
  var CREDENTIAL = /(passw|secret|token|api[-_]?key|authori[sz]ation|cookie|credential|session|signature|private[-_]?key|assertion)/i;
  var HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.\^_`|~\-]{1,128}$/;
  var HIDDEN = "[not logged]";
  /** Client IP headers (observability.standard.ts CLIENT_IP_HEADERS – tested): values always masked, a raw IP is never logged. */
  var CLIENT_IP = /^(x-forwarded-for|forwarded|x-real-ip|true-client-ip|x-client-ip|x-cluster-client-ip|cf-connecting-ip|fastly-client-ip|x-original-forwarded-for|x-envoy-external-address)$/i;
  /** Header values logged even when payloads are not: technical headers without personal data. */
  var TECHNICAL = /^(accept(-encoding|-language|-ranges)?|age|cache-control|connection|content-(encoding|language|length|type)|date|etag|expires|host|if-match|if-none-match|keep-alive|last-modified|pragma|retry-after|server|traceparent|tracestate|transfer-encoding|user-agent|vary|via|x-correlation-id|x-request-id|x-forwarded-proto|x-b3-[a-z]+|(x-)?ratelimit-[a-z-]+)$/i;

  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v);
  }
  function num(name) {
    var n = parseInt(str(name), 10);
    return isNaN(n) ? null : n;
  }
  function orNull(s) {
    return s === "" ? null : s;
  }
  function first() {
    for (var i = 0; i < arguments.length; i++) {
      var v = str(arguments[i]).trim();
      if (v !== "") return v;
    }
    return "";
  }

  /** Payload logging of this environment: {"enabled":true,"maxBytes":8192}. Missing or invalid = off. */
  function config() {
    var out = { enabled: false, maxBytes: DEFAULT_MAX_BYTES };
    var raw = str("private.obs.payloadCfg");
    if (raw === "") return out;
    try {
      var c = JSON.parse(raw);
      out.enabled = c.enabled === true;
      var m = parseInt(c.maxBytes, 10);
      if (!isNaN(m)) out.maxBytes = Math.max(256, Math.min(32768, m));
    } catch (e) {
      out.enabled = false;
    }
    return out;
  }

  /** F3: data class and masked field names of the API (KVM data-governance A.<proxy>); class null = not registered. */
  function apiData() {
    var out = { cls: null, fields: {}, hasFields: false };
    var raw = str("data.kvm.api");
    if (raw === "") return out;
    try {
      var d = JSON.parse(raw);
      var c = String(d["class"] || "").toUpperCase();
      out.cls = /^(PUBLIC|INTERNAL|CONFIDENTIAL|RESTRICTED)$/.test(c) ? c : null;
      if (d.maskFields && typeof d.maskFields.length === "number") {
        out.hasFields = true;
        for (var i = 0; i < d.maskFields.length; i++) out.fields[String(d.maskFields[i]).toLowerCase()] = true;
      }
    } catch (e) {
      out.cls = null;
    }
    return out;
  }

  /** Whether payloads are logged for this call, and why not. */
  function decide(cfg, data) {
    if (!cfg.enabled) return { log: false, note: "payload logging is off in this environment" };
    if (data.cls === "RESTRICTED") return { log: false, note: "RESTRICTED data class: payloads are never logged" };
    if (data.cls === "CONFIDENTIAL" && !data.hasFields) return { log: false, note: "CONFIDENTIAL API without a deployed mask set: run a data governance deployment" };
    return { log: true, note: null };
  }

  function maskSet(data) {
    var set = {};
    for (var i = 0; i < BASELINE.length; i++) set[BASELINE[i]] = true;
    for (var k in data.fields) if (data.fields.hasOwnProperty(k)) set[k] = true;
    return set;
  }
  function masked(name, set) {
    var n = String(name).toLowerCase();
    return set[n] === true || CREDENTIAL.test(n);
  }

  /** Header names of a message: Apigee returns a Java collection ("[Host, Accept]"); the tests pass an array. */
  function headerNames(prefix) {
    var v = context.getVariable(prefix + ".headers.names");
    if (v === null || v === undefined) return [];
    var list;
    if (Object.prototype.toString.call(v) === "[object Array]") list = v;
    else {
      var s = String(v).replace(/^\s*\[/, "").replace(/\]\s*$/, "").trim();
      list = s === "" ? [] : s.split(/\s*,\s*/);
    }
    var out = [], seen = {};
    for (var i = 0; i < list.length && out.length < MAX_HEADERS; i++) {
      var n = String(list[i]).trim();
      if (HEADER_NAME.test(n) && !seen[n.toLowerCase()]) {
        seen[n.toLowerCase()] = true;
        out.push(n);
      }
    }
    return out;
  }

  /** {name: value} of a message's headers: credentials, masked names and client IPs "***"; full = false: technical values only. */
  function headers(prefix, set, full) {
    var out = {};
    var names = headerNames(prefix);
    for (var i = 0; i < names.length; i++) {
      var n = names[i];
      if (masked(n, set) || CLIENT_IP.test(n)) {
        out[n] = MASK;
        continue;
      }
      if (!full && !TECHNICAL.test(n)) {
        out[n] = HIDDEN;
        continue;
      }
      var v = first(prefix + ".header." + n + ".values.string", prefix + ".header." + n);
      out[n] = v.length > MAX_HEADER_VALUE ? v.substring(0, MAX_HEADER_VALUE) + "..." : v;
    }
    return out;
  }

  function maskJson(node, set, depth) {
    if (depth > MAX_DEPTH) return MASK;
    if (node === null || typeof node !== "object") return node;
    var i;
    if (Object.prototype.toString.call(node) === "[object Array]") {
      var arr = [];
      for (i = 0; i < node.length; i++) arr.push(maskJson(node[i], set, depth + 1));
      return arr;
    }
    var obj = {};
    for (var k in node) {
      if (!node.hasOwnProperty(k)) continue;
      obj[k] = masked(k, set) ? MASK : maskJson(node[k], set, depth + 1);
    }
    return obj;
  }

  function decodeName(s) {
    try {
      return decodeURIComponent(String(s).replace(/\+/g, " "));
    } catch (e) {
      return String(s);
    }
  }
  function maskForm(content, set) {
    var parts = content.split("&");
    for (var i = 0; i < parts.length; i++) {
      var eq = parts[i].indexOf("=");
      var name = eq < 0 ? parts[i] : parts[i].substring(0, eq);
      if (eq >= 0 && masked(decodeName(name), set)) parts[i] = name + "=" + MASK;
    }
    return parts.join("&");
  }
  function maskXml(content, set) {
    // attributes first, then leaf elements (<ns:name …>text</ns:name>)
    var out = content.replace(/([A-Za-z_][\w.\-]*:)?([A-Za-z_][\w.\-]*)(\s*=\s*)("[^"]*"|'[^']*')/g, function (all, ns, name, eq, val) {
      return masked(name, set) ? (ns || "") + name + eq + val.charAt(0) + MASK + val.charAt(0) : all;
    });
    return out.replace(/<(([A-Za-z_][\w.\-]*:)?([A-Za-z_][\w.\-]*))(\s[^>]*)?>([^<]*)<\/\1\s*>/g, function (all, qname, ns, name, attrs) {
      return masked(name, set) ? "<" + qname + (attrs || "") + ">" + MASK + "</" + qname + ">" : all;
    });
  }

  function none(note) {
    return { body: note ? "[not logged: " + note + "]" : null, bytes: null, truncated: false };
  }

  /** Masked, capped body of a message (prefix = request | response | <ServiceCallout message variable>). */
  function body(prefix, set, maxBytes) {
    var content = str(prefix + ".content");
    if (content === "") return { body: null, bytes: 0, truncated: false };
    var type = first(prefix + ".header.Content-Type", prefix + ".header.content-type").toLowerCase();
    var out;
    if (/json/.test(type)) {
      try {
        out = JSON.stringify(maskJson(JSON.parse(content), set, 0));
      } catch (e) {
        return none("invalid JSON");
      }
    } else if (/x-www-form-urlencoded/.test(type)) {
      out = maskForm(content, set);
    } else if (/xml/.test(type)) {
      out = maskXml(content, set);
    } else {
      return none("content type " + (type.split(";")[0].trim() || "unknown"));
    }
    var truncated = out.length > maxBytes;
    return { body: truncated ? out.substring(0, maxBytes) : out, bytes: content.length, truncated: truncated };
  }

  /** URL without query string, fragment and user info, at most 512 characters. */
  function cleanUrl(u) {
    var s = String(u || "").trim().split(/[?#]/)[0].replace(/^([a-z][a-z0-9+.\-]*:\/\/)[^\/@]*@/i, "$1");
    return s.length > 512 ? s.substring(0, 512) : s;
  }

  /** Fields every target / callout entry starts with (same correlation as the transaction entry, apim-log v1). */
  function common(logType) {
    var now = num("system.timestamp");
    if (now === null) now = new Date().getTime();
    var traceId = str("obs.trace.traceId").trim();
    if (traceId === "") {
      var tp = /^00-([0-9a-f]{32})-/.exec(str("request.header.traceparent").toLowerCase());
      traceId = tp ? tp[1] : "";
    }
    return {
      schemaVersion: 1,
      logType: logType,
      timestamp: new Date(now).toISOString(),
      correlationId: first("obs.correlationId", "request.header.X-Correlation-ID", "messageid"),
      traceId: orNull(traceId),
      messageId: orNull(first("messageid")),
      apiName: first("apiproxy.name"),
      proxyRevision: first("apiproxy.revision"),
      env: first("environment.name"),
      operation: orNull(first("obs.input.operation", "traffic.input.operation"))
    };
  }

  return {
    MASK: MASK, BASELINE: BASELINE, str: str, num: num, orNull: orNull, first: first, config: config, apiData: apiData,
    decide: decide, maskSet: maskSet, masked: masked, headers: headers, body: body, none: none, cleanUrl: cleanUrl, common: common
  };
})();
