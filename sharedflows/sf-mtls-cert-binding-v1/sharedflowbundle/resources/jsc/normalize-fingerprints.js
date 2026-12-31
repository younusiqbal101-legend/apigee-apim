// Normalises certificate fingerprints to upper-case hex without separators so that the app attribute
// certFingerprint (portal/Node format "ab:cd:...", hex) and the load balancer header X-Client-Cert-Hash
// ({client_cert_sha256_fingerprint}, which may arrive base64 or hex) compare reliably.
//
// certFingerprint may hold several fingerprints separated by commas: during a certificate renewal the old and the
// new certificate are both bound to the app. The request is accepted only when the presented certificate matches
// one of them. Fail closed: no attribute, no header, or an unrecognised value means no match.
//
// Pure ES5 JavaScript only. Apigee X's JavaScript policy sandbox does NOT expose the Java bridge, so the earlier
// Packages.java.util.Base64 call would throw at runtime and leave fingerprint.match false even for the right
// certificate; the base64 decoder below replaces it. Double quotes only (apigeelint PO025).
(function () {
  "use strict";

  var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  // Decode standard or URL-safe base64 (padding optional) to an array of byte values, or null if not base64.
  function b64decode(s) {
    s = String(s).replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
    if (!/^[A-Za-z0-9+/]*$/.test(s) || s.length === 0) return null;
    var out = [], buf = 0, bits = 0, i, v;
    for (i = 0; i < s.length; i++) {
      v = B64.indexOf(s.charAt(i));
      if (v < 0) return null;
      buf = (buf << 6) | v;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out.push((buf >> bits) & 0xff);
      }
    }
    return out;
  }

  function toHex(bytes) {
    var hex = "", i;
    for (i = 0; i < bytes.length; i++) hex += ("0" + (bytes[i] & 0xff).toString(16)).slice(-2);
    return hex.toUpperCase();
  }

  // Normalise one value to upper-case hex (64 chars for a SHA-256). Returns null for anything unrecognised.
  function norm(v) {
    if (!v) return null;
    v = String(v).trim();
    if (!v) return null;
    // hex, with or without ":" separators (portal/Node format, or an LB that sends hex)
    var hex = v.replace(/:/g, "");
    if (/^[0-9a-fA-F]+$/.test(hex) && hex.length === 64) return hex.toUpperCase();
    // base64 / base64url SHA-256 (32 bytes), with or without "=" padding (GCLB header)
    var bytes = b64decode(v);
    if (bytes && bytes.length === 32) return toHex(bytes);
    return null;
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
