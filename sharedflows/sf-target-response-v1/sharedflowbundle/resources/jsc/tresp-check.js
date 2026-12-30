/*
 * sf-target-response-v1: decides whether the backend's answer is a success or an error, and reads the error's code,
 * description and system from it. Rules: KVM target-responses (see sharedflows/default.xml for the format).
 * The payload is only read, never changed, copied to a variable or logged. XML is scanned in one pass without building a
 * document: no entity is expanded except the five standard ones and character references, a DOCTYPE is refused.
 * ES5, double quotes only (apigeelint PO025). Tested: services/portal-api/tests/targetResponse.test.ts.
 */
(function () {
  "use strict";
  /** Used without a KVM entry – the portal's defaults (targetresponse.standard.ts, tested). */
  var BUILT_IN = { format: "JSON", success: [200, 201, 202, 204], system: "BACKEND", errorStatus: 502 };
  /** Characters of the payload that are read; error objects and status fields stand at the beginning. */
  var MAX_CHARS = 2000000;
  var MAX_NODES = 20000;
  var MAX_TAG = 100000;
  var MAX_CODE = 60;
  var MAX_MESSAGE = 500;
  /** Descriptions that show the inside of the backend are never returned. */
  var INTERNAL = /\bat\s+[\w$.<>]+\([^)]{0,200}\)|[a-z]Exception\b|\bException in\b|\bTraceback\b|stack ?trace|\bORA-\d{4,5}|SQLSTATE|\bfrom\s+[\w.]+\s+where\b|[A-Z]:\\|\/(?:usr|var|opt|home|etc)\//i;
  var REASONS = { 400: "BAD_REQUEST", 403: "FORBIDDEN", 404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED", 409: "CONFLICT", 410: "GONE", 412: "PRECONDITION_FAILED", 422: "UNPROCESSABLE_ENTITY", 429: "TOO_MANY_REQUESTS" };
  /** SOAP 1.1 and 1.2: used after the fields named in the rules. */
  var FAULT = "/Envelope/Body/Fault";
  var FAULT_CODES = [FAULT + "/faultcode", FAULT + "/Code/Value"];
  var FAULT_TEXTS = [FAULT + "/faultstring", FAULT + "/Reason/Text"];

  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v);
  }
  function out(name, value) {
    context.setVariable("tresp." + name, String(value));
  }
  function isArray(v) {
    return Object.prototype.toString.call(v) === "[object Array]";
  }

  // ---------------------------------------------------------------- rules
  function loadRules() {
    var raw = str("tresp.kvm.rules");
    if (raw === "") {
      out("warning", "NO_RULES");
      return BUILT_IN;
    }
    try {
      var doc = JSON.parse(raw);
      var endpoint = str("tresp.input.endpoint");
      var r = doc.endpoints && Object.prototype.hasOwnProperty.call(doc.endpoints, endpoint) ? doc.endpoints[endpoint] : doc["default"];
      if (r && isArray(r.success) && r.success.length) return r;
    } catch (ignore) {}
    out("warning", "INVALID_RULES");
    return BUILT_IN;
  }

  // ---------------------------------------------------------------- JSON
  function scalar(v) {
    if (isArray(v)) v = v[0];
    return v === null || v === undefined || typeof v === "object" ? "" : String(v);
  }
  function jsonValue(root, field) {
    if (field.charAt(0) === "$") {
      var parts = field.substring(1).match(/[^.\[\]]+/g) || [];
      var cur = root;
      for (var i = 0; i < parts.length; i++) {
        if (cur === null || typeof cur !== "object") return "";
        cur = cur[isArray(cur) && parts[i] === "*" ? 0 : parts[i]];
        if (cur === undefined) return "";
      }
      return scalar(cur);
    }
    // a name: the match nearest to the root
    var queue = [root];
    for (var n = 0; n < queue.length && n < MAX_NODES; n++) {
      var node = queue[n];
      if (!isArray(node) && Object.prototype.hasOwnProperty.call(node, field) && scalar(node[field]) !== "") return scalar(node[field]);
      for (var k in node) if (Object.prototype.hasOwnProperty.call(node, k) && node[k] !== null && typeof node[k] === "object") queue.push(node[k]);
    }
    return "";
  }

  // ---------------------------------------------------------------- XML
  function decode(s) {
    if (s.indexOf("&") < 0) return s;
    return s.replace(/&(#x[0-9a-fA-F]{1,6}|#\d{1,7}|lt|gt|amp|quot|apos);/g, function (all, e) {
      if (e.charAt(0) !== "#") return { lt: "<", gt: ">", amp: "&", quot: "\"", apos: "'" }[e];
      var c = e.charAt(1) === "x" ? parseInt(e.substring(2), 16) : parseInt(e.substring(1), 10);
      return c > 31 && c < 65536 ? String.fromCharCode(c) : " ";
    });
  }
  function localName(qname) {
    return qname.substring(qname.indexOf(":") + 1);
  }
  /** "errorCode", "@code", "/a/b/c", "/a/b/@code" -> what to look for */
  function wantedXml(field) {
    var at = /(?:^|\/)@([^\/]+)$/.exec(field);
    var path = at ? field.substring(0, at.index) : field;
    var abs = path.charAt(0) === "/";
    var names = path.split("/");
    var leaf = path === "" ? null : localName(names[names.length - 1]);
    if (abs) for (var i = 1; i < names.length; i++) names[i] = localName(names[i]);
    return { attr: at ? localName(at[1]) : null, leaf: leaf, path: abs ? names.join("/") : null };
  }
  /** The ">" that closes the tag (one inside an attribute value does not); -1 = none. */
  function tagEnd(text, from) {
    var mark = /["'>]/g, m;
    mark.lastIndex = from;
    while ((m = mark.exec(text)) !== null) {
      if (m[0] === ">") return m.index;
      var close = text.indexOf(m[0], m.index + 1);
      if (close < 0) return -1;
      mark.lastIndex = close + 1;
    }
    return -1;
  }
  /** Attributes of a tag by local name, without namespace declarations. */
  function attributes(tag) {
    var out = {}, re = /\s([^\s=\/]+)\s*=\s*("[^"]*"|'[^']*')/g, m;
    while ((m = re.exec(tag)) !== null) if (!/^xmlns(:|$)/.test(m[1])) out[localName(m[1])] = decode(m[2].substring(1, m[2].length - 1));
    return out;
  }
  /** One pass: {root, values: {field: {text, filled}}}; null = not XML. */
  function scanXml(text, fields) {
    var wanted = [], values = {}, stack = [], open = [], root = null, pos = 0, i, end, lt, w;
    for (i = 0; i < fields.length; i++) {
      w = wantedXml(fields[i]);
      w.field = fields[i];
      wanted.push(w);
    }
    if (!/^\uFEFF?\s*</.test(text.substring(0, 1000))) return null;
    function add(s) {
      for (var j = 0; j < open.length; j++) {
        if (open[j].depth === stack.length) open[j].v.text += s;
        if (/\S/.test(s)) open[j].v.filled = true;
      }
    }
    while ((lt = text.indexOf("<", pos)) >= 0) {
      if (open.length && lt > pos) add(decode(text.substring(pos, lt)));
      var next = text.charAt(lt + 1);
      if (next === "!" || next === "?") {
        if (text.substr(lt, 4) === "<!--") end = text.indexOf("-->", lt + 4) + 2;
        else if (text.substr(lt, 9) === "<![CDATA[") {
          end = text.indexOf("]]>", lt + 9) + 2;
          if (open.length && end > 1) add(text.substring(lt + 9, end - 2));
        } else if (next === "?") end = text.indexOf("?>", lt + 2) + 1;
        else return null; // DOCTYPE
        if (end <= lt) break;
        pos = end + 1;
        continue;
      }
      end = next === "/" ? text.indexOf(">", lt) : tagEnd(text, lt + 1);
      if (end < 0) {
        if (text.indexOf(">", lt) < 0) break; // cut off
        return null; // a quote that is never closed
      }
      if (next === "/") {
        while (open.length && open[open.length - 1].depth >= stack.length) open.pop();
        stack.pop();
        pos = end + 1;
        continue;
      }
      if (end - lt > MAX_TAG) return null;
      var tag = text.substring(lt + 1, end);
      pos = end + 1;
      var qname = /^[^\s\/]+/.exec(tag);
      if (!qname) return null;
      var name = localName(qname[0]);
      var closed = tag.charAt(tag.length - 1) === "/";
      for (i = 0; i < open.length; i++) open[i].v.filled = true; // a child element
      stack.push(name);
      if (root === null) root = name;
      var attrs = null;
      for (i = 0; i < wanted.length; i++) {
        w = wanted[i];
        if (w.done || (w.leaf !== null && w.leaf !== name) || (w.path !== null && w.path !== "/" + stack.join("/"))) continue;
        if (attrs === null) attrs = attributes(tag);
        if (w.attr !== null) {
          if (Object.prototype.hasOwnProperty.call(attrs, w.attr)) {
            values[w.field] = { text: attrs[w.attr], filled: attrs[w.attr] !== "" };
            w.done = true;
          }
          continue;
        }
        var filled = false;
        for (var a in attrs) if (Object.prototype.hasOwnProperty.call(attrs, a) && !/^(nil|type|schemaLocation)$/.test(a)) filled = true;
        values[w.field] = { text: "", filled: filled };
        w.done = true;
        if (!closed) open.push({ depth: stack.length, v: values[w.field] });
      }
      if (closed) stack.pop();
    }
    return root === null ? null : { root: root, values: values };
  }

  // ---------------------------------------------------------------- error values
  function cleanCode(v) {
    return v.replace(/[^\x20-\x7E]/g, "").trim().substring(0, MAX_CODE);
  }
  function cleanMessage(v) {
    var s = v.trim().substring(0, 4 * MAX_MESSAGE).replace(/[\x00-\x1F\x7F]+/g, " ").replace(/\s{2,}/g, " ").trim();
    if (s === "" || INTERNAL.test(s)) return "";
    return s.length > MAX_MESSAGE ? s.substring(0, MAX_MESSAGE) + "..." : s;
  }
  /** The first of the fields that has a value. */
  function pick(get, fields) {
    for (var i = 0; i < fields.length; i++) {
      var v = fields[i] ? get(fields[i]).trim() : "";
      if (v !== "") return v;
    }
    return "";
  }

  // ---------------------------------------------------------------- the check
  var STALE = ["warning", "log", "result.system", "result.code", "result.status", "result.reason", "result.message"];
  for (var s = 0; s < STALE.length; s++) context.removeVariable("tresp." + STALE[s]);
  var rules = loadRules();
  var format = String(rules.format || "JSON").toUpperCase();
  var xml = format === "XML" || format === "SOAP";
  var status = parseInt(str("response.status.code"), 10);
  var httpOk = false;
  for (var h = 0; h < rules.success.length; h++) if (Number(rules.success[h]) === status) httpOk = true;

  var decidedBy = httpOk ? "" : "HTTP_STATUS";
  var get = function () { return ""; };
  var statusValue = "";
  var err = rules.error || {};

  // the payload is needed to decide (XML, SOAP) or to read the error; a successful JSON or other answer is never read
  var content = xml || (!httpOk && format === "JSON") ? str("response.content") : "";
  if (content.length > MAX_CHARS) {
    if (!xml) content = "";
    else content = content.substring(0, MAX_CHARS);
    out("warning", "PAYLOAD_CUT");
  }
  if (xml && /\S/.test(content)) {
    var st = rules.status || {};
    var fields = [rules.errorObject, st.field, err.code, err.message, err.system];
    if (format === "SOAP") fields = fields.concat(FAULT, FAULT_CODES, FAULT_TEXTS);
    var doc = scanXml(content, fields.filter(function (f) { return !!f; }));
    var known = doc !== null && doc.root.toLowerCase() !== "html" && (format !== "SOAP" || doc.root === "Envelope");
    if (known) {
      var value = function (f) { return f && Object.prototype.hasOwnProperty.call(doc.values, f) ? doc.values[f] : null; };
      get = function (f) { var v = value(f); return v ? v.text : ""; };
      statusValue = get(st.field || "").trim();
      if (httpOk) {
        if (format === "SOAP" && value(FAULT)) decidedBy = "SOAP_FAULT";
        else if (value(rules.errorObject) && value(rules.errorObject).filled) decidedBy = "ERROR_OBJECT";
        else if (st.field) {
          var good = false;
          var list = st.success || [];
          for (var g = 0; g < list.length; g++) if (String(list[g]).trim().toLowerCase() === statusValue.toLowerCase()) good = true;
          if (!good || statusValue === "") decidedBy = "STATUS_FIELD";
        }
      }
    } else if (httpOk) decidedBy = "UNREADABLE";
  } else if (content !== "" && !xml) {
    try {
      var json = JSON.parse(content);
      if (json !== null && typeof json === "object") get = function (f) { return jsonValue(json, f); };
    } catch (ignore) {}
  }

  out("format", format);
  out("httpStatus", isNaN(status) ? "" : status);
  out("endpoint", str("tresp.input.endpoint"));
  out("outcome", decidedBy === "" ? "SUCCESS" : "ERROR");
  out("decidedBy", decidedBy === "" ? "HTTP_STATUS" : decidedBy);
  out("result.raise", decidedBy !== "");
  if (decidedBy === "") return;

  var soap = format === "SOAP";
  var code = cleanCode(pick(get, [err.code]));
  if (code === "" && soap) code = localName(cleanCode(pick(get, FAULT_CODES))); // soap:Server -> Server
  if (code === "") {
    if (!httpOk) code = "HTTP_" + (isNaN(status) ? "UNKNOWN" : status);
    else if (decidedBy === "UNREADABLE" || (decidedBy === "STATUS_FIELD" && statusValue === "")) code = "UNEXPECTED_RESPONSE";
    else code = decidedBy === "STATUS_FIELD" ? cleanCode(statusValue) : "BACKEND_ERROR";
  }
  var system = pick(get, [err.system]).toUpperCase().replace(/[^A-Z0-9_\-]/g, "").substring(0, 30) || String(rules.system || BUILT_IN.system);
  var kept = status >= 400 && status < 500 && status !== 401 && status !== 407;
  var answer = kept ? status : Number(rules.errorStatus) || BUILT_IN.errorStatus;
  out("result.system", system);
  out("result.code", code);
  out("result.status", answer);
  out("result.reason", REASONS[answer] || "BACKEND_ERROR");
  out("result.message", cleanMessage(pick(get, [err.message].concat(soap ? FAULT_TEXTS : []))));
  out("log", /^[A-Za-z0-9_.:\-]{1,60}$/.test(code) ? code : "NOT_LOGGABLE");
})();
