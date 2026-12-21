/*
 * sf-security-baseline-v1 · step 1: what the baseline applies to this call.
 *   P.<apiproxy.name> (KVM security-profiles)  a profile entry → threat protection + the profile's authentication
 *                                               an exception entry (validTo in the future) → no authentication by the baseline
 *   no / invalid / expired entry               SETTINGS.requireProfile → 403 AUTH.PROFILE_MISSING, otherwise the proxy
 *                                               authenticates itself (legacy) and only SETTINGS.unregisteredThreat applies
 * Checks done here: payload size, mTLS signal of the load balancer, credentials present, JWT algorithm allowed.
 * OUTPUT secbase.mode PROFILE|EXCEPTION|UNREGISTERED, secbase.profile, secbase.apply.* (json, xml, regex, apikey, oauth,
 * jwt = RS256|ES256, google, auth, certBinding), secbase.jwt.*, secbase.google.audience, secbase.result.* (raise).
 * Owner: Security (F2). ES5 only. Tested: services/portal-api/tests/security.test.ts.
 */
(function () {
  "use strict";
  var ALGS = { RS256: true, ES256: true };
  var DEFAULT_MAX = 1048576;

  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }
  function parse(name) {
    var raw = str(name);
    if (!raw) return null;
    try {
      var o = JSON.parse(raw);
      return o && typeof o === "object" ? o : null;
    } catch (e) {
      context.setVariable("secbase.warning", name + " is not valid JSON");
      return null;
    }
  }
  function now() {
    var t = Number(str("system.timestamp"));
    return t > 0 ? t : new Date().getTime();
  }
  function set(name, value) {
    context.setVariable(name, value === null || value === undefined ? null : String(value));
  }
  function raise(code, status, reason, message) {
    set("secbase.result.raise", "true");
    set("secbase.result.code", code);
    set("secbase.result.status", status);
    set("secbase.result.reason", reason);
    set("secbase.result.message", message);
  }
  /* base64url → string (header of a JWT only; ASCII JSON) */
  function b64url(s) {
    var chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    var out = "", buf = 0, bits = 0, i, v;
    for (i = 0; i < s.length; i++) {
      v = chars.indexOf(s.charAt(i));
      if (v < 0) return null;
      buf = (buf << 6) | v;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out += String.fromCharCode((buf >> bits) & 255);
      }
    }
    return out;
  }
  function tokenAlg(auth) {
    var m = /^Bearer\s+([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.exec(auth);
    if (!m) return null;
    try {
      var h = JSON.parse(b64url(m[1]) || "null");
      return h && typeof h.alg === "string" ? h.alg : null;
    } catch (e) {
      return null;
    }
  }
  function threat(t) {
    set("secbase.apply.json", t && t.json ? "true" : "false");
    set("secbase.apply.xml", t && t.xml ? "true" : "false");
    set("secbase.apply.regex", t && t.regex ? "true" : "false");
    var max = t && Number(t.maxPayloadBytes) > 0 ? Number(t.maxPayloadBytes) : DEFAULT_MAX;
    set("secbase.maxPayloadBytes", max);
    var len = Number(str("request.header.Content-Length"));
    if (len > max) {
      raise("PAYLOAD_TOO_LARGE", 413, "PAYLOAD_TOO_LARGE", "The request payload is larger than " + Math.floor(max / 1024) + " KB.");
      return false;
    }
    return true;
  }

  function main() {
    var flags = ["apikey", "oauth", "jwt", "google", "auth", "certBinding", "json", "xml", "regex"];
    for (var f = 0; f < flags.length; f++) set("secbase.apply." + flags[f], "false");
    set("secbase.result.raise", "false");
    set("secbase.applied", "false");

    var settings = parse("secbase.kvm.settings") || {};
    var entry = parse("secbase.kvm.entry");
    var verb = str("request.verb").toUpperCase();
    var preflight = verb === "OPTIONS" && str("request.header.Access-Control-Request-Method") !== "";

    var valid = entry && (entry.exception === true || (typeof entry.profile === "string" && typeof entry.mechanism === "string"));
    if (valid && entry.exception === true) {
      var to = Date.parse(entry.validTo || "");
      if (!(to > now())) valid = false;
    }

    if (!valid) {
      set("secbase.mode", "UNREGISTERED");
      set("secbase.profile", "");
      if (settings.requireProfile === true && !preflight) {
        raise("PROFILE_MISSING", 403, "FORBIDDEN", "This API has no security profile in this environment. Contact the API team.");
        return;
      }
      if (settings.unregisteredThreat === true) threat({ json: true, xml: true, regex: true, maxPayloadBytes: settings.maxPayloadBytes });
      return;
    }

    if (entry.exception === true) {
      set("secbase.mode", "EXCEPTION");
      set("secbase.profile", "");
      set("secbase.exception.rule", entry.rule || "");
      if (settings.unregisteredThreat === true) threat({ json: true, xml: true, regex: true, maxPayloadBytes: settings.maxPayloadBytes });
      return;
    }

    set("secbase.mode", "PROFILE");
    set("secbase.profile", entry.profile);
    set("secbase.mechanism", entry.mechanism);
    if (!threat(entry.threat || {})) return;

    // CORS preflight of a browser API: no credentials are sent; the proxy's CORS policy answers it
    if (preflight && entry.cors === true) {
      set("secbase.preflight", "true");
      for (var g = 0; g < flags.length; g++) if (flags[g] !== "json" && flags[g] !== "xml" && flags[g] !== "regex") set("secbase.apply." + flags[g], "false");
      return;
    }

    if (entry.mtls === true && str("request.header.X-Client-Cert-Present").toLowerCase() !== "true") {
      raise("CERT_REQUIRED", 401, "UNAUTHORIZED", "A client certificate (mTLS) is required for this API.");
      return;
    }

    var auth = str("request.header.authorization");
    var bearer = /^Bearer\s+\S+$/i.test(auth);
    switch (entry.mechanism) {
      case "API_KEY":
        if (!str("request.header.x-api-key")) return raise("MISSING_CREDENTIALS", 401, "UNAUTHORIZED", "Send the API key in the x-api-key header.");
        set("secbase.apply.apikey", "true");
        break;
      case "OAUTH2_CC":
        if (!bearer) return raise("MISSING_CREDENTIALS", 401, "UNAUTHORIZED", "Send the access token in the Authorization header (Bearer).");
        set("secbase.apply.oauth", "true");
        set("secbase.apply.certBinding", entry.certBinding === true ? "true" : "false");
        break;
      case "JWT":
        if (!bearer) return raise("MISSING_CREDENTIALS", 401, "UNAUTHORIZED", "Send the token in the Authorization header (Bearer).");
        var jwt = entry.jwt || {};
        var allowed = jwt.algorithms && jwt.algorithms.length ? jwt.algorithms : ["RS256"];
        var alg = tokenAlg(auth);
        if (!alg || !ALGS[alg] || allowed.indexOf(alg) < 0) return raise("INVALID_TOKEN", 401, "UNAUTHORIZED", "The token is not a JWT signed with an allowed algorithm (" + allowed.join(", ") + ").");
        set("secbase.apply.jwt", alg);
        set("secbase.jwt.issuer", jwt.issuer || "");
        set("secbase.jwt.jwksUri", jwt.jwksUri || "");
        set("secbase.jwt.audience", jwt.audience || "");
        break;
      case "GOOGLE_ID_TOKEN":
        if (!bearer) return raise("MISSING_CREDENTIALS", 401, "UNAUTHORIZED", "Send the Google ID token in the Authorization header (Bearer).");
        if (tokenAlg(auth) !== "RS256") return raise("INVALID_TOKEN", 401, "UNAUTHORIZED", "The token is not a Google ID token.");
        set("secbase.apply.google", "true");
        set("secbase.google.audience", (entry.google && entry.google.audience) || "");
        break;
      default:
        return raise("PROFILE_MISSING", 403, "FORBIDDEN", "Unknown authentication mechanism in the security profile of this API.");
    }
    set("secbase.apply.auth", "true");
  }

  try {
    main();
  } catch (e) {
    // never throw: a registered proxy fails closed (its guard would refuse the call anyway), a legacy proxy is left alone
    set("secbase.warning", "security-resolve.js: " + e);
    if (str("secbase.kvm.entry")) raise("BASELINE_NOT_APPLIED", 503, "SERVICE_UNAVAILABLE", "The security baseline could not be applied. Contact the API team.");
  }
})();
