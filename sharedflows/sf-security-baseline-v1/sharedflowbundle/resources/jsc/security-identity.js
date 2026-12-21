/*
 * sf-security-baseline-v1 · step 3: the result of the authentication policy of the profile (all run continueOnError
 * so that every failure becomes a catalogue error of system AUTH), then the API-wide scopes and, for system-gcp, the
 * allowed service accounts. On success:
 *   secbase.applied = true, secbase.clientId, secbase.subject, secbase.scopes (space separated), secbase.claims (JSON,
 *   JWT profiles) – the proxy guard requires secbase.applied and the proxy's profile; sf-authz-claim-match-v1 reads
 *   secbase.scopes / secbase.claims.
 * Never logs or returns the credential. ES5 only. Tested: services/portal-api/tests/security.test.ts.
 */
(function () {
  "use strict";
  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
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
  function parse(raw) {
    if (!raw) return null;
    try {
      var o = JSON.parse(raw);
      return o && typeof o === "object" ? o : null;
    } catch (e) {
      return null;
    }
  }
  /* classifies a failed API key / token check from its fault name */
  function failure(fault, mechanism) {
    var f = String(fault || "").toLowerCase();
    if (f.indexOf("expired") >= 0) return ["TOKEN_EXPIRED", 401, "UNAUTHORIZED", "The access token has expired. Get a new token and try again."];
    if (f.indexOf("productmatch") >= 0 || f.indexOf("forgivenresource") >= 0 || f.indexOf("notapproved") >= 0 || f.indexOf("not_approved") >= 0)
      return ["FORBIDDEN", 403, "FORBIDDEN", "Your application is not allowed to call this API or resource."];
    if (mechanism === "API_KEY") return ["INVALID_API_KEY", 401, "UNAUTHORIZED", "The API key is not valid."];
    return ["INVALID_TOKEN", 401, "UNAUTHORIZED", "The access token is not valid."];
  }
  function scopeList(v) {
    if (v === null || v === undefined) return [];
    if (Object.prototype.toString.call(v) === "[object Array]") return v.map(String);
    return String(v).split(/[\s,]+/).filter(function (s) { return s !== ""; });
  }

  function main() {
    var entry = parse(str("secbase.kvm.entry")) || {};
    var mechanism = str("secbase.mechanism");
    var clientId = "", subject = "", scopes = [], claims = null, f;

    if (mechanism === "API_KEY") {
      clientId = str("verifyapikey.VA-SecApiKey.client_id");
      var failedK = str("oauthV2.VA-SecApiKey.failed") === "true" || str("verifyapikey.VA-SecApiKey.failed") === "true";
      if (failedK || !clientId) {
        f = failure(str("oauthV2.VA-SecApiKey.fault.name") || str("fault.name"), mechanism);
        return raise(f[0], f[1], f[2], f[3]);
      }
      subject = clientId;
    } else if (mechanism === "OAUTH2_CC") {
      var failedO = str("oauthV2.OA-SecVerifyToken.failed") === "true";
      clientId = str("client_id");
      if (failedO || !clientId) {
        f = failure(str("oauthV2.OA-SecVerifyToken.fault.name") || str("fault.name"), mechanism);
        return raise(f[0], f[1], f[2], f[3]);
      }
      subject = clientId;
      scopes = scopeList(str("scope"));
    } else if (mechanism === "JWT" || mechanism === "GOOGLE_ID_TOKEN") {
      var p = mechanism === "GOOGLE_ID_TOKEN" ? "VJ-SecGoogle" : "VJ-SecJwt" + str("secbase.apply.jwt");
      if (str("jwt." + p + ".valid") !== "true") {
        var err = str("jwt." + p + ".error").toLowerCase();
        if (err.indexOf("expired") >= 0) return raise("TOKEN_EXPIRED", 401, "UNAUTHORIZED", "The token has expired. Get a new token and try again.");
        return raise("INVALID_TOKEN", 401, "UNAUTHORIZED", "The token is not valid (signature, issuer, audience or validity period).");
      }
      claims = parse(str("jwt." + p + ".payload-json")) || {};
      subject = String(claims.sub || "");
      clientId = String(claims.azp || claims.client_id || claims.cid || claims.email || "");
      scopes = scopeList(claims.scope !== undefined ? claims.scope : claims.scp);
      if (mechanism === "GOOGLE_ID_TOKEN") {
        var allowedSa = (entry.google && entry.google.serviceAccounts) || [];
        var email = String(claims.email || "").toLowerCase();
        if (claims.email_verified !== true && claims.email_verified !== "true") return raise("FORBIDDEN", 403, "FORBIDDEN", "The token has no verified service account e-mail.");
        if (allowedSa.map(function (s) { return String(s).toLowerCase(); }).indexOf(email) < 0) return raise("FORBIDDEN", 403, "FORBIDDEN", "This service account is not allowed to call this API.");
        subject = email;
        clientId = email;
      }
    } else {
      return raise("PROFILE_MISSING", 403, "FORBIDDEN", "Unknown authentication mechanism in the security profile of this API.");
    }

    // API-wide scopes of the proxy (scopes per operation are checked by sf-authz-claim-match-v1)
    var required = scopeList(entry.scopes);
    for (var i = 0; i < required.length; i++)
      if (scopes.indexOf(required[i]) < 0) return raise("INSUFFICIENT_SCOPE", 403, "FORBIDDEN", "The token does not have the scope " + required[i] + ".");

    set("secbase.clientId", clientId);
    set("secbase.subject", subject);
    set("secbase.scopes", scopes.join(" "));
    set("secbase.claims", claims ? JSON.stringify(claims) : null);
    set("secbase.applied", "true");
  }

  try {
    main();
  } catch (e) {
    // never throw, never authenticate on an error
    set("secbase.applied", "false");
    set("secbase.warning", "security-identity.js: " + e);
    raise("INVALID_TOKEN", 401, "UNAUTHORIZED", "The credentials could not be verified.");
  }
})();
