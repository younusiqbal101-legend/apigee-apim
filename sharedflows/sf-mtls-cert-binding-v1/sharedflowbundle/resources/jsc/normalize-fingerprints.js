// Normalises fingerprints to upper-case hex without separators so that
// "ab:cd:..." (portal/Node format) and "ABCD..." / base64 (LB header) compare reliably.
// The app attribute certFingerprint may hold several fingerprints separated by commas: during a certificate renewal
// the old and the new certificate are both bound to the app. The request is accepted only when the presented
// certificate matches one of them (fail closed: no attribute or no header means no match).
(function () {
  "use strict";

  function norm(v) {
    if (!v) return null;
    v = String(v).trim();
    if (!v) return null;
    if (/^[A-Za-z0-9+/=]+$/.test(v) && v.length === 44) {
      // base64 encoded SHA-256 (GCLB {client_cert_sha256_fingerprint} may be base64)
      var bin = Packages.java.util.Base64.getDecoder().decode(v);
      var hex = "";
      for (var i = 0; i < bin.length; i++) hex += ("0" + (bin[i] & 0xff).toString(16)).slice(-2);
      return hex.toUpperCase();
    }
    return v.replace(/:/g, "").toUpperCase();
  }

  var raw = context.getVariable("mtls.expected.raw");
  var expected = [];
  var parts = raw ? String(raw).split(",") : [];
  for (var j = 0; j < parts.length; j++) {
    var n = norm(parts[j]);
    if (n) expected.push(n);
  }
  var presented = norm(context.getVariable("request.header.X-Client-Cert-Hash"));

  context.setVariable("mtls.expected.fingerprint", expected.length ? expected.join(",") : null);
  context.setVariable("mtls.presented.fingerprint", presented);
  context.setVariable("mtls.fingerprint.match", presented !== null && expected.indexOf(presented) >= 0 ? "true" : "false");
})();
