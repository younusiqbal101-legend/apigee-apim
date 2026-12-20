/*
 * sf-traffic-policy-v1 · step 1: KVM keys of the consumer (C.<client_id>) and of the proxy (X.<proxy>).
 * Without a client_id (no API key / OAuth check before the callout) only backend protection applies.
 * ES5 only (Apigee JavaScript runtime).
 */
(function () {
  "use strict";
  function str(name) {
    var v = context.getVariable(name);
    return v === null || v === undefined ? "" : String(v).trim();
  }
  var clientId = str("client_id");
  var proxy = str("apiproxy.name");
  context.setVariable("traffic.kvm.consumerKey", clientId ? "C." + clientId : null);
  context.setVariable("traffic.kvm.proxyKey", proxy ? "X." + proxy : "X.__none__");
  context.setVariable("traffic.result.raise", "false");
})();
