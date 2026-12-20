# APIM repository (Apigee X artifacts)

Bootstrap this repository with the contents of this folder. The API Developer Portal commits generated artifacts here on
`portal/<proxy-name>` branches and opens a PR to `develop`.

```
ci/                      Jenkinsfile.proxy | .sharedflow | .targetserver | .kvm | .truststore
                         Jenkinsfile.errors   (error catalogue sets, run by the portal)
                         Jenkinsfile.traffic  (traffic limit sets, F4, run by the portal)
                         Jenkinsfile.observability  (F5: data collectors, IP salt, trace, log metric, dashboards, alerts, flow hooks)
                         Jenkinsfile.release-prod | .release-branch   (manual release jobs)
ci/scripts/              apigee-deploy.sh – shared deploy logic of the manual release jobs
proxies/<name>/apiproxy  generated proxy bundles (+ README.md per proxy)
sharedflows/<name>/sharedflowbundle
targetservers/<env>/<name>.json   production: targetservers/prod/
kvms/<env>/<name>.json   secret entries hold only Secret Manager references; production: kvms/prod/
errors/sets/<set>.json   error catalogue sets written by the portal (Error Deployments), deployed into the error-catalog KVM
errors/catalog/<SYSTEM>/<CODE>.json   one readable file per error (documentation / code review)
traffic/sets/<set>.json  traffic limit sets written by the portal (Traffic & consumption → Traffic Deployments), deployed into the
                         traffic-limits KVM: C.<client_id> (consumer overrides), X.<proxy> (defaults, ceilings, backend rate)
observability/           F5 monitoring as code (portal Guide 13): environments/<env|prod>.json (settings: flow hooks, trace,
                         IP-salt Secret Manager reference, thresholds, channels), datacollectors.json, logging/metrics.json,
                         monitoring/alerts/platform.json, monitoring/proxies/<proxy>/{dashboard,alerts}.json
products/<name>.json
apps/<env>/<app>.json    app metadata – never credentials
truststore/<env>/*.pem   partner client certificates for northbound mTLS
tests/smoke/<proxy>.sh   optional smoke tests executed after deployment
```

Platform shared flows that the portal references (deploy once per environment):

| Shared flow | Purpose | In this bootstrap |
|---|---|---|
| `sf-mtls-cert-binding-v1` | Verifies the client certificate fingerprint forwarded by the LB matches the `certFingerprint` app attribute | ✅ included |
| `sf-trace-context-v1` | F5: W3C `traceparent` + `X-Correlation-ID` (pre-proxy flow hook, see portal Guide 13) | ✅ included |
| `sf-analytics-dimensions-v1` | F5: DataCapture of tenant, tier, consumer, operation, error code / system / source, latency bucket, F4 level (needs the data collectors in `observability/datacollectors.json` first) | ✅ included |
| `sf-logging-v1` | F5: one structured JSON entry per call to Cloud Logging (log standard `apim-log v1`, allow list, salted IP hash) | ✅ included |
| `sf-hook-preproxy-v1` / `sf-hook-postproxy-v1` | F5: the shared flows attached to the Pre- / Post-proxy flow hooks (wrap the flows above; the post-proxy one is also called from the `DefaultFaultRule`) | ✅ included |
| `sf-error-handler-v1` | Error framework: SYSTEM.CODE lookup in the error-catalog KVM, defaults, override, language (see portal Guide 10) | ✅ included |
| `sf-traffic-policy-v1` | Traffic framework (F4): backend protection + per-consumer spike arrest and quota at product, proxy and resource level from the traffic-limits KVM; 429 / 403 through `sf-error-handler-v1` (see portal Guide 11) | ✅ included |
| `sf-pii-masking-v1` | Masks personal data before logging | build per platform standard |
| `sf-response-cache-v1` | Response cache keyed by client_id + path | build per platform standard |

The platform OAuth token proxy (`/oauth/v1/token`, OAuthV2 GenerateAccessToken with client_credentials) must also exist per environment.

Required Jenkins credentials: `apigee-deployer-sa` (secret file, roles/apigee.apiAdminV2 + roles/apigee.environmentAdmin +
roles/secretmanager.secretAccessor), `apigee-network-sa` (Certificate Manager admin), `github-apim` (repo read).

## Manual release pipelines

For every artifact the portal also creates two jobs that only run when someone starts them:

| Job | Branch | Target |
|---|---|---|
| `apigee-<kind>-<name>-prod` | the repository **default branch** only (checked at run time) | production (`APIGEE_PROD_ENV` global property), after an approval step |
| `apigee-<kind>-<name>-branch` | any branch, picked when the build starts | any non-production environment (never production) |

Each run checks out the **latest commit** of the branch into a clean workspace and deploys the files as they are now,
so edited and newly added files are always included. Files the portal creates for other environments contain
`CHANGE-ME` placeholders and are refused until real values are filled in. KVM jobs update existing entries, add new
ones and, with `PRUNE_ENTRIES` ticked, delete entries that are no longer in the file.
