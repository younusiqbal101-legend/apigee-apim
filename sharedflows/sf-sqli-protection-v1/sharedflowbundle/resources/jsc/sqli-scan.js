/*
 * sf-sqli-protection-v1: resolves the settings of the calling proxy and checks the request against the patterns.
 *
 *   settings   P.<proxy> (SPECIFIC | GENERAL | OFF) -> GENERAL -> built-in default (query, path, payload; BLOCK)
 *   patterns   PATTERNS of the KVM (approved in the portal); BUILT_IN when the entry is missing or unreadable
 *   values     decoded before matching: URL encoding (also double and %uXXXX), JSON and XML escapes, full-width
 *              characters, SQL comments used as separators, repeated white space
 *   payload    JSON: every string and field name (or the named fields), duplicates included; XML: text and attributes;
 *              form: every parameter; anything else, or a body that is not what it claims to be: the whole text
 *
 * Never writes the matched content anywhere: outputs are the pattern id, the location and the field NAME.
 * A check that cannot finish within BUDGET_MS, or fails, stops the call when the action is BLOCK (fail closed).
 * ES5 only (Rhino). Migration 024 of the portal seeds the same patterns as BUILT_IN; the portal reads them from here
 * and runs this file for "Try a request" (services/portal-api/src/modules/sqli/sqli.standard.ts).
 * Tested: services/portal-api/tests/sqli.test.ts.
 */
(function () {
  "use strict";
  var BUDGET_MS = 1500;
  var MAX_SCAN_KB = 1024;
  var MAX_NODES = 100000;
  var MAX_DEPTH = 200;
  var LOCATIONS = ["query", "path", "header", "payload"];
  var LABEL = { query: "query string", path: "path", header: "headers", payload: "payload" };
  // BUILT_IN:BEGIN (JSON)
  var BUILT_IN = [
    ["union-select", "\\bunion\\b[ (]{1,10}(?:all\\b|distinct\\b)?[ (]{0,10}select\\b"],
    ["quote-boolean", "['\"] ?\\)? ?(?:\\b(?:or|and|xor)\\b|\\|\\||&&) ?\\(? ?(?:not )?['\"]?[\\w.@-]{0,64}['\"]? ?(?:=|<>|!=|<|>|like ?['\"(]|in ?\\( ?(?:['\"\\d]|select\\b)|between ?['\"\\d]|is (?:not )?null\\b)|['\"] ?\\)? ?\\b(?:or|and|xor) (?:true|false|\\d{1,10}) ?(?:--|#|/\\*|;|$)"],
    ["boolean-tautology", "\\b(?:or|and|xor)\\b ?\\(? ?(?:['\"][\\w ]{0,64}['\"]|['\"]?\\d{1,10}['\"]?) ?(?:=|<>|!=|<|>|like\\b) ?['\"\\d]"],
    ["stacked-query", "; ?(?:drop (?:table|database|schema|view|index|user|procedure|function)\\b|delete from\\b|insert into\\b|update [\\w.\"\\[\\]`]{1,128} set\\b|alter (?:table|database|user|login|role)\\b|create (?:table|database|user|login|role|function|procedure)\\b|truncate (?:table )?\\w|exec(?:ute)?\\b[ (]|shutdown\\b|grant \\w{1,64} (?:on|to)\\b|select\\b[ (*]|declare @)"],
    ["data-statement", "\\b(?:select (?:\\*|top \\d|count ?\\(|distinct \\w)[^;]{0,200}? from\\b|insert into [\\w.\"\\[\\]`]{1,128} ?(?:\\([^)]{0,500}\\) ?)?(?:values ?\\(|select\\b)|delete from [\\w.\"\\[\\]`]{1,128} where\\b|update [\\w.\"\\[\\]`]{1,128} set [\\w.\"\\[\\]`]{1,128} ?=|(?:drop|truncate) (?:table|database|schema)\\b)|\\( ?select\\b"],
    ["comment-terminator", "' ?\\)? ?(?:--|/\\*|# ?$)|\" ?\\)? ?-- ?$|; ?--|\\b\\d{1,10} ?-- ?-? ?$"],
    ["time-delay", "\\b(?:pg_sleep|benchmark|dbms_pipe\\.receive_message|dbms_lock\\.sleep) ?\\(|\\bsleep ?\\( ?\\d{1,6}(?:\\.\\d{1,6})? ?\\)|\\bwaitfor (?:delay|time)\\b"],
    ["system-catalogue", "\\binformation_schema\\b|\\bsys(?:objects|columns|databases|users)\\b|\\bsys\\.(?:tables|objects|columns|databases|user\\$)|\\bpg_(?:catalog|shadow|user|tables)\\b|\\bsqlite_(?:master|schema)\\b|\\bmysql\\.user\\b|\\b(?:all|user|dba)_(?:tables|tab_columns)\\b|\\bdba_users\\b"],
    ["dangerous-function", "\\bxp_\\w{3,40}|\\bsp_(?:executesql|oacreate|configure|addlogin)\\b|\\bload_file ?\\(|\\binto (?:out|dump)file\\b|\\b(?:extractvalue|updatexml|group_concat|utl_http\\.request|utl_inaddr\\.get_host_address) ?\\("],
    ["char-encoding", "\\b(?:n?char|chr) ?\\( ?(?:0x[0-9a-f]{2,8}|\\d{1,6}) ?\\) ?(?:\\+|\\|\\||,)|\\bconcat(?:_ws)? ?\\( ?(?:0x|n?char ?\\(|chr ?\\(|\\( ?select\\b)"],
    ["order-group-probe", "['\"] ?\\)? ?(?:order|group) by \\d|\\bhaving \\d{1,10} ?(?:=|<|>)"]
  ];
  // BUILT_IN:END
  var started = new Date().getTime();

  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v);
  }
  function set(name, value) {
    context.setVariable("sqli." + name, value);
  }
  function parse(text) {
    if (text === "") return null;
    try {
      var o = JSON.parse(text);
      return o && typeof o === "object" ? o : null;
    } catch (e) {
      return null;
    }
  }
  function isArray(x) {
    return Object.prototype.toString.call(x) === "[object Array]";
  }

  // ---------------------------------------------------------------- settings
  var DEFAULTS = { query: { scan: true }, path: { scan: true }, headers: { scan: false }, payload: { scan: true } };
  function names(x) {
    var out = [];
    if (x && isArray(x.names)) for (var i = 0; i < x.names.length; i++) if (String(x.names[i]).trim() !== "") out.push(String(x.names[i]).trim());
    return out;
  }
  function part(x) {
    return { scan: !!x && x.scan === true, names: names(x) };
  }
  function resolveSettings() {
    var own = parse(str("sqli.kvm.proxy"));
    var general = parse(str("sqli.kvm.general")) || DEFAULTS;
    var mode = own ? String(own.mode || "GENERAL").toUpperCase() : "GENERAL";
    if (mode === "OFF") return { mode: "OFF" };
    var src = mode === "SPECIFIC" ? own : general;
    var s = { query: part(src.query), path: part(src.path), header: part(src.headers), payload: part(src.payload) };
    // settings that check nothing (or are damaged) fall back: SPECIFIC -> GENERAL -> built-in
    if (!s.query.scan && !s.path.scan && !s.header.scan && !s.payload.scan) {
      src = src === own ? general : DEFAULTS;
      s = { query: part(src.query), path: part(src.path), header: part(src.headers), payload: part(src.payload) };
      if (!s.query.scan && !s.path.scan && !s.header.scan && !s.payload.scan) s = { query: part({ scan: true }), path: part({ scan: true }), header: part(null), payload: part({ scan: true }) };
      mode = "GENERAL";
    }
    s.mode = mode;
    s.action = String(src.action || "BLOCK").toUpperCase() === "MONITOR" ? "MONITOR" : "BLOCK";
    s.exclude = mode === "SPECIFIC" && isArray(own.excludePatterns) ? own.excludePatterns : [];
    var kb = own ? parseInt(own.maxScanKb, 10) : NaN;
    s.maxChars = (kb > 0 && kb < MAX_SCAN_KB ? kb : MAX_SCAN_KB) * 1024;
    return s;
  }

  // ---------------------------------------------------------------- patterns
  function compile(list, exclude) {
    var out = { query: [], path: [], header: [], payload: [] };
    var usable = 0;
    for (var i = 0; i < list.length; i++) {
      var p = list[i];
      if (!p || typeof p.id !== "string" || typeof p.re !== "string" || p.re === "") continue;
      var re;
      try {
        re = new RegExp(p.re, "i");
      } catch (e) {
        set("warning", "pattern " + p.id + " is not a valid expression and was skipped");
        continue;
      }
      usable++;
      if (exclude.indexOf(p.id) >= 0) continue;
      for (var l = 0; l < LOCATIONS.length; l++)
        if (!isArray(p["in"]) || p["in"].length === 0 || p["in"].indexOf(LOCATIONS[l]) >= 0) out[LOCATIONS[l]].push({ id: p.id, re: re });
    }
    return usable > 0 ? out : null;
  }

  // ---------------------------------------------------------------- normalisation
  function latin1(hex) {
    var out = "";
    for (var i = 0; i < hex.length; i += 3) out += String.fromCharCode(parseInt(hex.substring(i + 1, i + 3), 16));
    return out;
  }
  function percentDecode(s) {
    if (s.indexOf("%") < 0) return s;
    return s
      .replace(/%u([0-9a-fA-F]{4})/g, function (m, h) { return String.fromCharCode(parseInt(h, 16)); })
      .replace(/(?:%[0-9a-fA-F]{2}){1,64}/g, function (m) {
        try {
          return decodeURIComponent(m);
        } catch (e) {
          return latin1(m);
        }
      });
  }
  /** SQL comments become a space (id=1/ * * /or/ * * /1=1), MySQL version comments keep their content. Linear. */
  function stripComments(s) {
    if (s.indexOf("/*") < 0) return s;
    var out = "", pos = 0;
    while (pos < s.length) {
      var a = s.indexOf("/*", pos);
      if (a < 0) break;
      var b = s.indexOf("*/", a + 2);
      if (b < 0) break;
      out += s.substring(pos, a) + " ";
      if (s.charAt(a + 2) === "!") out += s.substring(a + 3, b).replace(/^\d{1,6}/, "") + " ";
      pos = b + 2;
    }
    return out + s.substring(pos);
  }
  function tidy(s) {
    return s
      .replace(/[\uff01-\uff5e]/g, function (c) { return String.fromCharCode(c.charCodeAt(0) - 0xfee0); })
      .replace(/[\u02b9\u02bc\u2032]/g, "'")
      .replace(/[\u0000-\u0020\u00a0\u1680\u2000-\u200b\u2028\u2029\u202f\u205f\u3000\ufeff]{1,}/g, " ");
  }
  function variants(value) {
    var out = [], seen = {};
    function add(s) {
      var t = [tidy(s), tidy(stripComments(s))];
      for (var i = 0; i < 2; i++)
        if (t[i] !== "" && t[i] !== " " && seen["$" + t[i]] !== true) {
          seen["$" + t[i]] = true;
          out.push(t[i]);
        }
    }
    add(value);
    var once = percentDecode(value);
    if (once !== value) {
      add(once);
      var twice = percentDecode(once);
      if (twice !== once) add(twice);
    }
    return out;
  }

  // ---------------------------------------------------------------- matching
  var hit = null;
  var scanned = 0;
  var patterns;
  function check(location, field, value) {
    if (hit || value === "") return;
    var list = patterns[location];
    if (!list.length) return;
    if (++scanned > MAX_NODES) throw new Error("too many values");
    var texts = variants(value);
    for (var t = 0; t < texts.length; t++)
      for (var i = 0; i < list.length; i++) {
        if (list[i].re.test(texts[t])) {
          hit = { rule: list[i].id, location: location, field: String(field).replace(/[^A-Za-z0-9_.\[\]-]/g, "").substring(0, 80) };
          return;
        }
        if (new Date().getTime() - started > BUDGET_MS) throw new Error("time limit");
      }
  }
  function nameSet(list) {
    var out = {};
    for (var i = 0; i < list.length; i++) out["$" + list[i].toLowerCase()] = true;
    return out;
  }

  /** name=value pairs of a query string or a form body. Repeated names are also checked joined (id=1 union&id=select ...). */
  function pairs(location, text, wanted) {
    var only = wanted.length ? nameSet(wanted) : null;
    var items = text.split("&");
    var joined = {}, order = [];
    for (var i = 0; i < items.length && !hit; i++) {
      if (items[i] === "") continue;
      var eq = items[i].indexOf("=");
      var name = percentDecode((eq < 0 ? items[i] : items[i].substring(0, eq)).replace(/\+/g, " "));
      var value = eq < 0 ? "" : percentDecode(items[i].substring(eq + 1).replace(/\+/g, " "));
      var base = name.replace(/\[[^\]]{0,64}\]$/, "").trim();
      if (only && !only["$" + name.trim().toLowerCase()] && !only["$" + base.toLowerCase()]) continue;
      if (!only) check(location, "name", name);
      check(location, base, value);
      var k = "$" + base.toLowerCase();
      if (!joined.hasOwnProperty(k)) {
        joined[k] = [];
        order.push(k);
      }
      joined[k].push(value);
    }
    for (var j = 0; j < order.length && !hit; j++) if (joined[order[j]].length > 1) check(location, order[j].substring(1), joined[order[j]].join(" "));
  }

  function headerNames() {
    var v = context.getVariable("request.headers.names");
    if (v === null || v === undefined) return [];
    if (isArray(v)) return v;
    var s = String(v).replace(/^\s*\[/, "").replace(/\]\s*$/, "").trim();
    return s === "" ? [] : s.split(/\s*,\s*/);
  }
  function headers(wanted) {
    var list = wanted.length ? wanted : headerNames();
    for (var i = 0; i < list.length && !hit; i++) {
      var n = String(list[i]).trim();
      // request.header.<name> ends at the first comma: read all values first
      check("header", n, str("request.header." + n + ".values.string") || str("request.header." + n + ".values").replace(/^\[/, "").replace(/\]$/, "") || str("request.header." + n));
    }
  }

  function path() {
    var p = str("proxy.pathsuffix");
    if (p === "") return;
    check("path", "path", p);
    var seg = p.split("/");
    for (var i = 0; i < seg.length && !hit; i++) check("path", "segment", seg[i]);
  }

  // ---------------------------------------------------------------- payload
  /** Which fields are checked: a plain name = that field at any depth (with everything below it), $.a.b = from the root. */
  function fieldMatcher(wanted) {
    if (!wanted.length) return null;
    var any = {}, roots = [];
    for (var i = 0; i < wanted.length; i++) {
      if (wanted[i].indexOf("$.") === 0) roots.push(wanted[i].substring(2).toLowerCase().replace(/\[[^\]]*\]/g, "").split("."));
      else any["$" + wanted[i].toLowerCase()] = true;
    }
    return function (stack, xml) {
      var i, j;
      for (i = 0; i < stack.length; i++) if (any["$" + stack[i]]) return true;
      for (i = 0; i < roots.length; i++) {
        var r = roots[i];
        // XML has a root element that a JSON path does not name; a path also matches below it
        for (var off = 0; off <= (xml ? 1 : 0); off++) {
          if (stack.length < r.length + off) continue;
          for (j = 0; j < r.length && stack[j + off] === r[j]; j++);
          if (j === r.length) return true;
        }
      }
      return false;
    };
  }

  /**
   * Reads every string of a JSON text without building it, so duplicate fields (which JSON.parse drops) are checked too.
   * Returns false when the text is not JSON – the caller then checks the whole text.
   */
  function json(text, matches) {
    var stack = [], ctxs = [], i = 0, n = text.length, found = [], nodes = 0;
    function top() {
      return ctxs.length ? ctxs[ctxs.length - 1] : null;
    }
    function open(object) {
      if (ctxs.length >= MAX_DEPTH) throw new Error("nested too deeply");
      ctxs.push({ object: object, expectKey: object, key: null });
    }
    while (i < n) {
      var c = text.charAt(i);
      if (c === "\"") {
        var j = i + 1, escaped = false;
        for (;;) {
          var q = text.indexOf("\"", j);
          if (q < 0) return false;
          var b = q - 1, slashes = 0;
          while (b > i && text.charAt(b) === "\\") {
            slashes++;
            b--;
          }
          if (slashes) escaped = true;
          if (slashes % 2 === 0) {
            j = q;
            break;
          }
          j = q + 1;
        }
        var raw = text.substring(i + 1, j), value = raw;
        if (escaped || raw.indexOf("\\") >= 0) {
          try {
            value = JSON.parse("\"" + raw + "\"");
          } catch (e) {
            return false;
          }
        }
        i = j + 1;
        if (++nodes > MAX_NODES) throw new Error("too many values");
        var t = top();
        if (t && t.object && t.expectKey) {
          t.expectKey = false;
          t.key = value.toLowerCase();
          if (!matches) found.push(["name", value]);
        } else {
          if (matches) {
            stack = [];
            for (var s = 0; s < ctxs.length; s++) if (ctxs[s].object && ctxs[s].key !== null) stack.push(ctxs[s].key);
          }
          if (!matches || matches(stack, false)) found.push([t && t.object && t.key !== null ? t.key : "value", value]);
        }
        continue;
      }
      if (c === "{") open(true);
      else if (c === "[") open(false);
      else if (c === "}" || c === "]") {
        var closed = ctxs.pop();
        if (!closed || closed.object !== (c === "}")) return false;
      } else if (c === ",") {
        if (!top()) return false;
        if (top().object) top().expectKey = true;
      } else if (" \t\r\n:0123456789+-.eEtrufalsn".indexOf(c) < 0) return false;
      i++;
    }
    if (ctxs.length) return false;
    for (var f = 0; f < found.length && !hit; f++) check("payload", found[f][0], found[f][1]);
    return true;
  }

  function entities(s) {
    if (s.indexOf("&") < 0) return s;
    return s
      .replace(/&#x([0-9a-fA-F]{1,6});/g, function (m, h) { return String.fromCharCode(parseInt(h, 16)); })
      .replace(/&#(\d{1,7});/g, function (m, d) { return String.fromCharCode(parseInt(d, 10)); })
      .replace(/&apos;/g, "'").replace(/&quot;/g, "\"").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  }
  var ATTRIBUTE = /([\w:.-]{1,128}) ?= ?("[^"]*"|'[^']*')/g;
  /** Text (joined per element, CDATA included) and attribute values of an XML text. false = not well formed. */
  function xml(text, matches) {
    var stack = [], texts = [], pos = 0, found = [], nodes = 0;
    function local(name) {
      return name.replace(/^.*:/, "").toLowerCase();
    }
    function add(field, value, path) {
      if (++nodes > MAX_NODES) throw new Error("too many values");
      if (value.trim() !== "" && (!matches || matches(path, true))) found.push([field, value]);
    }
    while (pos < text.length) {
      var lt = text.indexOf("<", pos);
      var chunk = lt < 0 ? text.substring(pos) : text.substring(pos, lt);
      if (texts.length) texts[texts.length - 1] += entities(chunk);
      else if (chunk.trim() !== "") return false;
      if (lt < 0) break;
      var end;
      if (text.substr(lt, 9) === "<![CDATA[") {
        end = text.indexOf("]]>", lt);
        if (end < 0 || !texts.length) return false;
        texts[texts.length - 1] += text.substring(lt + 9, end);
        pos = end + 3;
        continue;
      }
      if (text.substr(lt, 4) === "<!--") {
        end = text.indexOf("-->", lt);
        if (end < 0) return false;
        pos = end + 3;
        continue;
      }
      if (text.substr(lt, 2) === "<?") {
        end = text.indexOf("?>", lt);
        if (end < 0) return false;
        pos = end + 2;
        continue;
      }
      // a DTD can define entities the backend expands: check the whole text instead
      if (text.charAt(lt + 1) === "!") return false;
      var gt = lt + 1, quote = "";
      for (; gt < text.length; gt++) {
        var ch = text.charAt(gt);
        if (quote) {
          if (ch === quote) quote = "";
        } else if (ch === "\"" || ch === "'") quote = ch;
        else if (ch === ">") break;
      }
      if (gt >= text.length) return false;
      var tag = text.substring(lt + 1, gt);
      pos = gt + 1;
      if (tag.charAt(0) === "/") {
        var name = local(tag.substring(1).trim());
        if (!stack.length || stack[stack.length - 1] !== name) return false;
        add(name, texts.pop(), stack.slice());
        stack.pop();
        continue;
      }
      var selfClosing = tag.charAt(tag.length - 1) === "/";
      var m = /^[\w:.-]{1,256}/.exec(tag);
      if (!m) return false;
      if (stack.length >= MAX_DEPTH) throw new Error("nested too deeply");
      stack.push(local(m[0]));
      texts.push("");
      var attrs = tag.substring(m[0].length).replace(/\s{1,}/g, " "), a;
      ATTRIBUTE.lastIndex = 0;
      while ((a = ATTRIBUTE.exec(attrs)) !== null)
        if (!/^xmlns(?::|$)/.test(a[1])) add(local(a[1]), entities(a[2].substring(1, a[2].length - 1)), stack.concat([local(a[1])]));
      if (selfClosing) {
        stack.pop();
        texts.pop();
      }
    }
    if (stack.length) return false;
    for (var f = 0; f < found.length && !hit; f++) check("payload", found[f][0], found[f][1]);
    return true;
  }

  function payload(wanted, body) {
    var type = str("request.header.Content-Type").toLowerCase();
    var first = body.replace(/^[\s\ufeff]{1,}/, "").charAt(0);
    var matches = fieldMatcher(wanted);
    if (first === "{" || first === "[" || first === "\"") {
      if (json(body.replace(/^\ufeff/, ""), matches)) return;
    } else if (first === "<") {
      if (xml(body.replace(/^[\s\ufeff]{1,}/, ""), matches)) return;
    } else if (type.indexOf("x-www-form-urlencoded") >= 0) {
      pairs("payload", body, wanted);
      return;
    }
    // text, multipart, or a body that is not what it looks like: the whole text, also when only fields were named
    check("payload", "body", body);
    if (!hit && body.indexOf("+") >= 0) check("payload", "body", body.replace(/\+/g, " "));
  }

  // ---------------------------------------------------------------- run
  function raise(code, status, reason, message) {
    set("result.code", code);
    set("result.status", status);
    set("result.reason", reason);
    set("result.message", message);
    set("result.raise", "true");
  }
  function report(settings, rule, location, field) {
    set("rule", rule);
    set("location", location);
    set("field", field);
    set("log", settings.action + ":" + rule + ":" + location);
  }

  set("result.raise", "false");
  set("checked", "false");
  set("detected", "false");
  var settings = { action: "BLOCK" };
  try {
    settings = resolveSettings();
    set("mode", settings.mode);
    if (settings.mode === "OFF") return;
    set("action", settings.action);
    var configured = parse(str("sqli.kvm.patterns"));
    patterns = configured && isArray(configured.patterns) ? compile(configured.patterns, settings.exclude) : null;
    set("patternSource", patterns ? "KVM" : "BUILT_IN");
    if (!patterns) {
      var builtIn = [];
      for (var b = 0; b < BUILT_IN.length; b++) builtIn.push({ id: BUILT_IN[b][0], re: BUILT_IN[b][1] });
      patterns = compile(builtIn, settings.exclude);
    }

    if (settings.query.scan) pairs("query", str("request.querystring"), settings.query.names);
    if (!hit && settings.path.scan) path();
    if (!hit && settings.header.scan) headers(settings.header.names);
    if (!hit && settings.payload.scan) {
      var body = str("request.content") || str("request.formstring");
      if (body.length > settings.maxChars) {
        report(settings, "payload-too-large", "payload", "body");
        if (settings.action === "BLOCK")
          raise("PAYLOAD_TOO_LARGE", "413", "PAYLOAD_TOO_LARGE", "The request payload is larger than this API allows.");
        return;
      }
      if (body !== "") payload(settings.payload.names, body);
    }
    set("checked", "true");
    if (hit) {
      set("detected", "true");
      report(settings, hit.rule, hit.location, hit.field);
      if (settings.action === "BLOCK")
        raise("INJECTION_DETECTED", "400", "BAD_REQUEST", "The request was rejected: its " + LABEL[hit.location] + " contains content that is not allowed.");
    }
  } catch (e) {
    set("warning", "sqli-scan.js: " + (e && e.message ? e.message : e));
    report(settings, "scan-failed", "request", "");
    if (settings.action !== "MONITOR") raise("SCAN_FAILED", "500", "INTERNAL_SERVER_ERROR", "The request could not be checked. Try again or contact the API team.");
  }
})();
