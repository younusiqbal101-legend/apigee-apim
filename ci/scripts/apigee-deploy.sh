#!/usr/bin/env bash
# Shared deploy logic for the MANUAL release pipelines (ci/Jenkinsfile.release-prod and ci/Jenkinsfile.release-branch).
# Everything is read from the files in the current checkout, so whatever is on the branch at build time is what
# gets deployed (changed files, new policies/resources, new KVM entries ...).
#
# Required env:  KIND (proxy|sharedflow|targetserver|kvm|errors|traffic|observability)  ARTIFACT_NAME  DEPLOY_ORG  DEPLOY_ENV  CONFIG_FOLDER
#                GOOGLE_APPLICATION_CREDENTIALS (service-account key file, bound by Jenkins)
# Optional env:  DEPLOY_SA (proxy/shared flow runtime service account)  PRUNE_ENTRIES (true = delete KVM entries
#                that are no longer in the file)  APIGEE_API (default https://apigee.googleapis.com/v1)
#                OBS_SCOPE (observability only: all | collectors | proxy:<name>, default all)
#
# File conventions (relative to the repo root):
#   proxy        proxies/<name>/apiproxy
#   sharedflow   sharedflows/<name>/sharedflowbundle
#   targetserver targetservers/<CONFIG_FOLDER>/<name>.json
#   kvm          kvms/<CONFIG_FOLDER>/<name>.json
#   errors       errors/sets/<name>.json   (error catalogue set from the portal; same file for every environment)
#   traffic      traffic/sets/<name>.json  (traffic limit set from the portal, F4; same file for every environment)
#   observability observability/  (F5, artifact "platform"): environments/<CONFIG_FOLDER>.json (settings), datacollectors.json,
#                logging/metrics.json, monitoring/alerts/platform.json, monitoring/proxies/<proxy>/{dashboard,alerts}.json
# CONFIG_FOLDER is the environment name for non-prod deployments and "prod" for production.
set -euo pipefail
set +x   # never echo commands: KVM values may be secrets

: "${KIND:?KIND is required}" "${ARTIFACT_NAME:?ARTIFACT_NAME is required}" "${DEPLOY_ORG:?DEPLOY_ORG is required}"
: "${DEPLOY_ENV:?DEPLOY_ENV is required}" "${CONFIG_FOLDER:?CONFIG_FOLDER is required}"
APIGEE_API="${APIGEE_API:-https://apigee.googleapis.com/v1}"
ORG_URL="$APIGEE_API/organizations/$DEPLOY_ORG"
ENV_URL="$ORG_URL/environments/$DEPLOY_ENV"

fail() { echo "ERROR: $*" >&2; exit 1; }

require_file() {
  [ -e "$1" ] || fail "$1 not found on this branch. Add it (values for environment '$DEPLOY_ENV') and run the pipeline again."
  if grep -rq 'CHANGE-ME' "$1"; then
    fail "$1 still contains CHANGE-ME placeholders. Fill in the values for environment '$DEPLOY_ENV', merge, and run again."
  fi
}

gcloud auth activate-service-account --key-file="$GOOGLE_APPLICATION_CREDENTIALS" --quiet >/dev/null
TOKEN=$(gcloud auth print-access-token)
AUTH=(-H "Authorization: Bearer $TOKEN")

# Waits until a proxy / shared flow revision is READY in the environment.
wait_ready() {  # $1 = apis|sharedflows  $2 = revision
  for _ in $(seq 1 60); do
    STATE=$(curl -sfS "${AUTH[@]}" "$ENV_URL/$1/$ARTIFACT_NAME/revisions/$2/deployments" | jq -r '.state // "PROGRESSING"')
    echo "deployment state: $STATE"
    [ "$STATE" = "READY" ] && return 0
    [ "$STATE" = "ERROR" ] && fail "revision $2 of $ARTIFACT_NAME failed to deploy to $DEPLOY_ENV"
    sleep 10
  done
  fail "timed out waiting for revision $2 of $ARTIFACT_NAME"
}

sa_param() { [ -n "${DEPLOY_SA:-}" ] && echo "&serviceAccount=$DEPLOY_SA" || true; }

deploy_bundle() {  # $1 = apis|sharedflows  $2 = bundle folder (apiproxy|sharedflowbundle)  $3 = parent dir
  local coll=$1 folder=$2 dir=$3
  require_file "$dir/$folder"
  npx --yes apigeelint@2 -s "$dir/$folder" -f table.js --profile apigeex --excluded BN003   # exits non-zero on any lint error
  rm -f "$WORKSPACE/bundle.zip"
  (cd "$dir" && zip -qr "$WORKSPACE/bundle.zip" "$folder")
  REV=$(curl -sfS -X POST "${AUTH[@]}" -F "file=@$WORKSPACE/bundle.zip" "$ORG_URL/$coll?name=$ARTIFACT_NAME&action=import" | jq -r .revision)
  [ -n "$REV" ] && [ "$REV" != "null" ] || fail "import of $ARTIFACT_NAME returned no revision"
  echo "Imported $ARTIFACT_NAME revision $REV"
  curl -sfS -o /dev/null -X POST "${AUTH[@]}" "$ENV_URL/$coll/$ARTIFACT_NAME/revisions/$REV/deployments?override=true$(sa_param)"
  wait_ready "$coll" "$REV"
  echo "$ARTIFACT_NAME revision $REV is live in $DEPLOY_ORG/$DEPLOY_ENV"
}

deploy_targetserver() {
  local file="targetservers/$CONFIG_FOLDER/$ARTIFACT_NAME.json"
  require_file "$file"
  jq -e '.name and .host and .port' "$file" >/dev/null || fail "$file must contain name, host and port"
  local base="$ENV_URL/targetservers"
  CODE=$(curl -s -o /dev/null -w '%{http_code}' "${AUTH[@]}" "$base/$ARTIFACT_NAME")
  if [ "$CODE" = "200" ]; then
    curl -sfS -o /dev/null -X PUT "${AUTH[@]}" -H 'Content-Type: application/json' --data @"$file" "$base/$ARTIFACT_NAME"
    echo "target server $ARTIFACT_NAME updated in $DEPLOY_ENV"
  else
    curl -sfS -o /dev/null -X POST "${AUTH[@]}" -H 'Content-Type: application/json' --data @"$file" "$base"
    echo "target server $ARTIFACT_NAME created in $DEPLOY_ENV"
  fi
}

deploy_kvm() {
  local file="kvms/$CONFIG_FOLDER/$ARTIFACT_NAME.json"
  require_file "$file"
  jq -e '.entries | type == "array"' "$file" >/dev/null || fail "$file must contain an entries array"
  local base="$ENV_URL/keyvaluemaps"
  local encrypted
  encrypted=$(jq -r '.encrypted // true' "$file")
  CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${AUTH[@]}" -H 'Content-Type: application/json' \
    --data "$(jq -n --arg n "$ARTIFACT_NAME" --argjson e "$encrypted" '{name:$n, encrypted:$e}')" "$base")
  echo "create KVM $ARTIFACT_NAME -> $CODE (409 = already exists)"

  # create or update every entry in the file (old and new ones)
  local added=0 updated=0
  while read -r e; do
    KEY=$(jq -r .name <<<"$e")
    REF=$(jq -r '.valueFrom.secretManager // empty' <<<"$e")
    if [ -n "$REF" ]; then
      [[ "$REF" =~ ^projects/([^/]+)/secrets/([^/]+)/versions/([^/]+)$ ]] || fail "entry $KEY: invalid Secret Manager reference"
      VALUE=$(gcloud secrets versions access "${BASH_REMATCH[3]}" --secret="${BASH_REMATCH[2]}" --project="${BASH_REMATCH[1]}")
    else
      VALUE=$(jq -r .value <<<"$e")
    fi
    BODY=$(jq -n --arg n "$KEY" --arg v "$VALUE" '{name:$n, value:$v}')
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X PUT "${AUTH[@]}" -H 'Content-Type: application/json' --data "$BODY" "$base/$ARTIFACT_NAME/entries/$KEY")
    if [ "$CODE" = "404" ]; then
      curl -sfS -o /dev/null -X POST "${AUTH[@]}" -H 'Content-Type: application/json' --data "$BODY" "$base/$ARTIFACT_NAME/entries"
      echo "entry $KEY added"; added=$((added + 1))
    elif [[ "$CODE" =~ ^2 ]]; then
      echo "entry $KEY updated"; updated=$((updated + 1))
    else
      fail "entry $KEY: Apigee returned HTTP $CODE"
    fi
  done < <(jq -c '.entries[]' "$file")

  # optional: delete entries that exist in Apigee but are no longer in the file
  local removed=0
  if [ "${PRUNE_ENTRIES:-false}" = "true" ]; then
    local wanted page="" keys
    wanted=$(jq -r '.entries[].name' "$file")
    while :; do
      RESP=$(curl -sfS "${AUTH[@]}" "$base/$ARTIFACT_NAME/entries?pageSize=100${page:+&pageToken=$page}")
      keys=$(jq -r '.keyValueEntries[]?.name' <<<"$RESP")
      for k in $keys; do
        if ! grep -qxF "$k" <<<"$wanted"; then
          curl -sfS -o /dev/null -X DELETE "${AUTH[@]}" "$base/$ARTIFACT_NAME/entries/$k"
          echo "entry $k deleted (not in $file)"; removed=$((removed + 1))
        fi
      done
      page=$(jq -r '.nextPageToken // empty' <<<"$RESP")
      [ -z "$page" ] && break
    done
  fi
  echo "KVM $ARTIFACT_NAME in $DEPLOY_ENV: $added added, $updated updated, $removed deleted"
}

# Error catalogue set: upserts every entry into the environment KVM (key SYSTEM.CODE, value = JSON string read by
# sharedflows/sf-error-handler-v1) and deletes the keys listed in "remove" (deprecated errors). Other keys in the KVM
# are left alone, so several sets can share the same KVM.
deploy_errors() {
  local file="errors/sets/$ARTIFACT_NAME.json"
  require_file "$file"
  jq -e '(.kvm | type == "string") and (.entries | type == "array") and (.remove | type == "array")' "$file" >/dev/null \
    || fail "$file must contain kvm, entries and remove"
  local kvm base
  kvm=$(jq -r .kvm "$file")
  base="$ENV_URL/keyvaluemaps"
  CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${AUTH[@]}" -H 'Content-Type: application/json' \
    --data "$(jq -n --arg n "$kvm" '{name:$n, encrypted:true}')" "$base")
  echo "create KVM $kvm -> $CODE (409 = already exists)"
  local added=0 updated=0 removed=0
  while read -r e; do
    KEY=$(jq -r .key <<<"$e")
    [[ "$KEY" =~ ^[A-Z][A-Z0-9_-]*\.[A-Z0-9][A-Z0-9_-]*$ ]] || fail "invalid error key '$KEY'"
    BODY=$(jq -c '{name: .key, value: (.value | tojson)}' <<<"$e")
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X PUT "${AUTH[@]}" -H 'Content-Type: application/json' --data "$BODY" "$base/$kvm/entries/$KEY")
    if [ "$CODE" = "404" ]; then
      curl -sfS -o /dev/null -X POST "${AUTH[@]}" -H 'Content-Type: application/json' --data "$BODY" "$base/$kvm/entries"
      echo "error $KEY v$(jq -r .version <<<"$e") added"; added=$((added + 1))
    elif [[ "$CODE" =~ ^2 ]]; then
      echo "error $KEY v$(jq -r .version <<<"$e") updated"; updated=$((updated + 1))
    else
      fail "error $KEY: Apigee returned HTTP $CODE"
    fi
  done < <(jq -c '.entries[]' "$file")
  for KEY in $(jq -r '.remove[]' "$file"); do
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "${AUTH[@]}" "$base/$kvm/entries/$KEY")
    case "$CODE" in
      2*) echo "error $KEY removed (deprecated)"; removed=$((removed + 1)) ;;
      404) echo "error $KEY not present (already removed)" ;;
      *) fail "removing $KEY: Apigee returned HTTP $CODE" ;;
    esac
  done
  echo "error set $ARTIFACT_NAME -> KVM $kvm in $DEPLOY_ENV: $added added, $updated updated, $removed removed"
}

# Traffic limit set (F4): KVM entries read by sharedflows/sf-traffic-policy-v1.
#   entries     C.<client_id> (all limits of one consumer app) and X.<proxy> (defaults, ceilings, backend rate) – upserted
#   appLookups  the same consumer value for every approved key of the app found in DEPLOY_ORG (production in its own
#               org has other client IDs than the portal knows); a missing app is reported, not fatal
#   remove      C.<client_id> of revoked keys and of apps without limits – deleted
# Other keys are left alone, so sets for different consumers / proxies share the KVM.
deploy_traffic() {
  local file="traffic/sets/$ARTIFACT_NAME.json"
  require_file "$file"
  jq -e '(.kvm | type == "string") and (.entries | type == "array") and (.remove | type == "array")' "$file" >/dev/null \
    || fail "$file must contain kvm, entries and remove"
  local kvm base
  kvm=$(jq -r .kvm "$file")
  base="$ENV_URL/keyvaluemaps"
  CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${AUTH[@]}" -H 'Content-Type: application/json' \
    --data "$(jq -n --arg n "$kvm" '{name:$n, encrypted:true}')" "$base")
  echo "create KVM $kvm -> $CODE (409 = already exists)"
  local written="" added=0 updated=0 removed=0
  put_entry() {  # $1 = key  $2 = value object (JSON)
    [[ "$1" =~ ^[CX]\.[A-Za-z0-9._-]+$ ]] || fail "invalid traffic key '$1'"
    BODY=$(jq -cn --arg k "$1" --argjson v "$2" '{name: $k, value: ($v | tojson)}')
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X PUT "${AUTH[@]}" -H 'Content-Type: application/json' --data "$BODY" "$base/$kvm/entries/$1")
    if [ "$CODE" = "404" ]; then
      curl -sfS -o /dev/null -X POST "${AUTH[@]}" -H 'Content-Type: application/json' --data "$BODY" "$base/$kvm/entries"
      echo "$1 (version $(jq -r .version <<<"$2")) added"; added=$((added + 1))
    elif [[ "$CODE" =~ ^2 ]]; then
      echo "$1 (version $(jq -r .version <<<"$2")) updated"; updated=$((updated + 1))
    else
      fail "$1: Apigee returned HTTP $CODE"
    fi
    written="$written $1 "
  }
  while read -r e; do
    put_entry "$(jq -r .key <<<"$e")" "$(jq -c .value <<<"$e")"
  done < <(jq -c '.entries[]' "$file")
  local remove_list
  remove_list=" $(jq -r '.remove[]' "$file" | tr '\n' ' ') "
  while read -r l; do
    [ -n "$l" ] || continue
    APP=$(jq -r .app <<<"$l"); KIND_=$(jq -r .owner.kind <<<"$l"); OWNER=$(jq -r .owner.id <<<"$l")
    if [ "$KIND_" = "APP_GROUP" ]; then URL="$ORG_URL/appgroups/$OWNER/apps/$APP"; else URL="$ORG_URL/developers/$(jq -rn --arg e "$OWNER" '$e|@uri')/apps/$APP"; fi
    RESP=$(curl -s -w '\n%{http_code}' "${AUTH[@]}" "$URL")
    CODE=$(tail -n1 <<<"$RESP")
    if [ "$CODE" != "200" ]; then echo "app $APP not found in $DEPLOY_ORG (HTTP $CODE) – only the listed keys are written"; continue; fi
    for KEY in $(sed '$d' <<<"$RESP" | jq -r '.credentials[]? | select(.status == "approved") | .consumerKey'); do
      case "$written$remove_list" in *" C.$KEY "*) continue ;; esac
      put_entry "C.$KEY" "$(jq -c .value <<<"$l")"
    done
  done < <(jq -c '.appLookups[]?' "$file")
  for KEY in $(jq -r '.remove[]' "$file"); do
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "${AUTH[@]}" "$base/$kvm/entries/$KEY")
    case "$CODE" in
      2*) echo "$KEY removed"; removed=$((removed + 1)) ;;
      404) echo "$KEY not present (already removed)" ;;
      *) fail "removing $KEY: Apigee returned HTTP $CODE" ;;
    esac
  done
  echo "traffic set $ARTIFACT_NAME -> KVM $kvm in $DEPLOY_ENV: $added added, $updated updated, $removed removed (live within 5 minutes)"
}

# F5 Observability & Logging (artifact "platform"). Every step checks before it creates, so a run can be repeated.
#   collectors    org data collectors for the DataCapture dimensions of sf-analytics-dimensions-v1
#   ip salt       KVM observability-config / ipHashSalt from Secret Manager (the value never touches git or the log)
#   trace         environment traceConfig (Cloud Trace sampling) – only when the settings ask for it
#   log metrics   log-based metrics from the structured log (Cloud Logging)
#   alerts        platform alerts (AUTH failures, TRAFFIC 429s) and per-proxy alerts (Cloud Monitoring)
#   dashboards    one golden-signal dashboard per proxy (Cloud Monitoring)
#   flow hooks    ATTACH (shared flows must be deployed) | DETACH (rollback, only our shared flows) | LEAVE
# Shared files hold placeholders (${ORG} ${ENV} ${PROJECT}, thresholds, channels) filled from the environment file.
# OBS_SCOPE: all (default) | collectors (data collectors only, used by bootstrap) | proxy:<name> (that proxy's dashboard + alerts)
deploy_observability() {
  [ "$ARTIFACT_NAME" = "platform" ] || fail "observability artifact must be 'platform' (got '$ARTIFACT_NAME')"
  local scope="${OBS_SCOPE:-all}" envfile="observability/environments/$CONFIG_FOLDER.json"
  case "$scope" in all|collectors|proxy:[a-z]*) ;; *) fail "OBS_SCOPE must be all, collectors or proxy:<name>" ;; esac
  if [ -e "$envfile" ]; then require_file "$envfile"; jq -e '.flowHooks.mode' "$envfile" >/dev/null || fail "$envfile has no flowHooks.mode"
  else echo "no $envfile on this branch: defaults (flow hooks untouched, trace unchanged, no IP salt, no notification channels)"; envfile=""; fi
  setting() { if [ -n "$envfile" ]; then jq -c "$1" "$envfile"; else echo "${2-null}"; fi; }  # ${2-null}: an explicit empty default stays empty
  local project mon="https://monitoring.googleapis.com" logapi="https://logging.googleapis.com/v2"
  project=$(setting '.monitoringProject // empty' '' | tr -d '"'); project="${project:-$DEPLOY_ORG}"
  local err_ratio p95 auth_ps t429_ps channels
  err_ratio=$(setting '(.thresholds.errorRatePct // 5) / 100' 0.05)
  p95=$(setting '.thresholds.latencyP95Ms // 3000' 3000)
  auth_ps=$(setting '(.thresholds.authFailuresPerMin // 60) / 60' 1)
  t429_ps=$(setting '(.thresholds.traffic429PerMin // 120) / 60' 2)
  channels=$(setting '.notificationChannels // []' '[]')
  echo "observability scope=$scope project=$project env=$DEPLOY_ENV"

  render() {  # $1 = template file -> stdout (placeholders filled)
    jq --arg org "$DEPLOY_ORG" --arg env "$DEPLOY_ENV" --arg project "$project" --argjson er "$err_ratio" --argjson p95 "$p95" \
       --argjson auth "$auth_ps" --argjson t429 "$t429_ps" --argjson ch "$channels" '
      walk(if type == "string" then
        if . == "${ERROR_RATE_RATIO}" then $er elif . == "${LATENCY_P95_MS}" then $p95
        elif . == "${AUTH_FAILURES_PER_SEC}" then $auth elif . == "${TRAFFIC_429_PER_SEC}" then $t429
        elif . == "${NOTIFICATION_CHANNELS}" then $ch
        else gsub("\\$\\{ORG\\}"; $org) | gsub("\\$\\{ENV\\}"; $env) | gsub("\\$\\{PROJECT\\}"; $project) end
      else . end)' "$1"
  }

  obs_collectors() {
    local file="observability/datacollectors.json"
    require_file "$file"
    while read -r d; do
      local name; name=$(jq -r .name <<<"$d")
      [[ "$name" =~ ^dc_[a-z0-9_]+$ ]] || fail "invalid data collector name '$name'"
      CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${AUTH[@]}" -H 'Content-Type: application/json' --data "$d" "$ORG_URL/datacollectors?dataCollectorId=$name")
      case "$CODE" in 2*) echo "data collector $name created" ;; 409) echo "data collector $name exists" ;; *) fail "data collector $name: Apigee returned HTTP $CODE" ;; esac
    done < <(jq -c '.dataCollectors[]' "$file")
  }

  obs_ip_salt() {
    local ref; ref=$(setting '.ipHashSalt.secretManager // empty' '' | tr -d '"')
    if [ -z "$ref" ]; then echo "no IP hash salt configured: sf-logging-v1 does not log client IPs"; return; fi
    [[ "$ref" =~ ^projects/([^/]+)/secrets/([^/]+)/versions/([^/]+)$ ]] || fail "invalid Secret Manager reference for ipHashSalt"
    local salt base="$ENV_URL/keyvaluemaps"
    salt=$(gcloud secrets versions access "${BASH_REMATCH[3]}" --secret="${BASH_REMATCH[2]}" --project="${BASH_REMATCH[1]}")
    [ "${#salt}" -ge 16 ] || fail "the IP hash salt secret must be at least 16 characters"
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${AUTH[@]}" -H 'Content-Type: application/json' --data '{"name":"observability-config","encrypted":true}' "$base")
    echo "create KVM observability-config -> $CODE (409 = already exists)"
    # the body goes through stdin (--data @-), never the command line, so the salt is not visible in the process list
    BODY=$(jq -n --arg v "$salt" '{name:"ipHashSalt", value:$v}')
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X PUT "${AUTH[@]}" -H 'Content-Type: application/json' --data @- "$base/observability-config/entries/ipHashSalt" <<<"$BODY")
    if [ "$CODE" = "404" ]; then curl -sfS -o /dev/null -X POST "${AUTH[@]}" -H 'Content-Type: application/json' --data @- "$base/observability-config/entries" <<<"$BODY"
    elif ! [[ "$CODE" =~ ^2 ]]; then fail "ipHashSalt: Apigee returned HTTP $CODE"; fi
    unset salt BODY
    echo "IP hash salt written to KVM observability-config (value not shown)"
  }

  obs_trace() {
    local t; t=$(setting '.trace' null)
    if [ "$t" = "null" ]; then echo "trace config: unchanged"; return; fi
    local rate; rate=$(jq -r '.samplingRate' <<<"$t")
    BODY=$(jq -cn --arg p "$project" --argjson r "$rate" '{exporter:"CLOUD_TRACE", endpoint:$p, samplingConfig:{sampler:(if $r > 0 then "PROBABILITY" else "OFF" end), samplingRate:$r}}')
    curl -sfS -o /dev/null -X PATCH "${AUTH[@]}" -H 'Content-Type: application/json' --data "$BODY" "$ENV_URL/traceConfig?updateMask=exporter,endpoint,samplingConfig"
    echo "trace config: Cloud Trace, sampling $rate"
  }

  # Google API write (Cloud Logging / Monitoring) that shows Google's own error message on failure instead of only
  # "curl: (22) ... error: 400". The bodies sent here hold no secrets. $1 = method, $2 = URL, $3 = JSON body
  gapi() {
    local out code; out=$(mktemp)
    code=$(curl -sS -o "$out" -w '%{http_code}' -X "$1" "${AUTH[@]}" -H 'Content-Type: application/json' --data "$3" "$2") || { rm -f "$out"; fail "$1 $2: request failed"; }
    if [ "$code" -ge 300 ]; then
      local msg; msg=$(jq -r '.error.message // .' "$out" 2>/dev/null || head -c 2000 "$out"); rm -f "$out"
      fail "$1 $2 -> HTTP $code: $msg"
    fi
    rm -f "$out"
  }

  obs_log_metrics() {
    local file="observability/logging/metrics.json"
    require_file "$file"
    while read -r m; do
      local name; name=$(jq -r .name <<<"$m")
      CODE=$(curl -s -o /dev/null -w '%{http_code}' "${AUTH[@]}" "$logapi/projects/$project/metrics/$name")
      if [ "$CODE" = "404" ]; then gapi POST "$logapi/projects/$project/metrics" "$m"; echo "log metric $name created"
      elif [ "$CODE" = "200" ]; then gapi PUT "$logapi/projects/$project/metrics/$name" "$m"; echo "log metric $name updated"
      else fail "log metric $name: Cloud Logging returned HTTP $CODE (the Jenkins SA needs roles/logging.configWriter)"; fi
    done < <(render "$file" | jq -c '.metrics[]')
  }

  local policies_cache="" dashboards_cache=""
  obs_alerts() {  # $1 = alert file
    [ -e "$1" ] || { echo "no $1"; return; }
    [ -n "$policies_cache" ] || policies_cache=$(curl -sfS "${AUTH[@]}" "$mon/v3/projects/$project/alertPolicies?pageSize=1000" | jq -c '[.alertPolicies[]? | {name, displayName}]')
    while read -r p; do
      local dn name; dn=$(jq -r .displayName <<<"$p")
      name=$(jq -r --arg dn "$dn" 'map(select(.displayName == $dn))[0].name // empty' <<<"$policies_cache")
      if [ -z "$name" ]; then gapi POST "$mon/v3/projects/$project/alertPolicies" "$p"; echo "alert '$dn' created"
      else gapi PATCH "$mon/v3/$name" "$(jq -c --arg n "$name" '. + {name:$n}' <<<"$p")"; echo "alert '$dn' updated"; fi
    done < <(render "$1" | jq -c '.alertPolicies[]')
  }

  obs_dashboard() {  # $1 = dashboard file
    [ -e "$1" ] || { echo "no $1"; return; }
    [ -n "$dashboards_cache" ] || dashboards_cache=$(curl -sfS "${AUTH[@]}" "$mon/v1/projects/$project/dashboards?pageSize=1000" | jq -c '[.dashboards[]? | {name, displayName, etag}]')
    local body dn existing; body=$(render "$1" | jq -c .); dn=$(jq -r .displayName <<<"$body")
    existing=$(jq -c --arg dn "$dn" 'map(select(.displayName == $dn))[0] // empty' <<<"$dashboards_cache")
    if [ -z "$existing" ]; then gapi POST "$mon/v1/projects/$project/dashboards" "$body"; echo "dashboard '$dn' created"
    else
      local name; name=$(jq -r .name <<<"$existing")
      gapi PATCH "$mon/v1/$name" "$(jq -c --argjson e "$existing" '. + {name:$e.name, etag:$e.etag}' <<<"$body")"
      echo "dashboard '$dn' updated"
    fi
  }

  obs_proxy() {  # $1 = proxy
    [[ "$1" =~ ^[a-z][a-z0-9-]{2,62}$ ]] || fail "invalid proxy name '$1'"
    obs_dashboard "observability/monitoring/proxies/$1/dashboard.json"
    obs_alerts "observability/monitoring/proxies/$1/alerts.json"
  }

  obs_flow_hooks() {
    local mode; mode=$(setting '.flowHooks.mode' '"LEAVE"' | tr -d '"')
    while read -r h; do
      [ -n "$h" ] || continue
      local hook sf cont live; hook=$(jq -r .key <<<"$h"); sf=$(jq -r .value.sharedFlow <<<"$h"); cont=$(jq -r '.value.continueOnError // true' <<<"$h")
      live=$(curl -s "${AUTH[@]}" "$ENV_URL/flowhooks/$hook" | jq -r '.sharedFlow // ""')
      case "$mode" in
        ATTACH)
          DEPLOYED=$(curl -s "${AUTH[@]}" "$ENV_URL/sharedflows/$sf/deployments" | jq -r '(.deployments // []) | length')
          [ "$DEPLOYED" -gt 0 ] || fail "$sf is not deployed in $DEPLOY_ENV: deploy the F5 shared flows first (portal: Admin > Integration Health > Platform artifacts), then run again"
          curl -sfS -o /dev/null -X PUT "${AUTH[@]}" -H 'Content-Type: application/json' \
            --data "$(jq -cn --arg sf "$sf" --argjson c "$cont" '{sharedFlow:$sf, continueOnError:$c, description:"F5 observability (API Developer Portal)"}')" "$ENV_URL/flowhooks/$hook"
          echo "$hook: $sf attached (was '${live:-empty}')" ;;
        DETACH)
          if [ "$live" = "$sf" ]; then curl -sfS -o /dev/null -X DELETE "${AUTH[@]}" "$ENV_URL/flowhooks/$hook"; echo "$hook: $sf detached"
          else echo "$hook: holds '${live:-empty}', not $sf – left unchanged"; fi ;;
        *) echo "$hook: left unchanged (mode LEAVE), currently '${live:-empty}'" ;;
      esac
    done < <(setting '.flowHooks.hooks // {} | to_entries[]' '' )
  }

  case "$scope" in
    collectors) obs_collectors ;;
    proxy:*)    obs_proxy "${scope#proxy:}" ;;
    all)
      obs_collectors
      obs_ip_salt
      obs_trace
      obs_log_metrics
      obs_alerts observability/monitoring/alerts/platform.json
      for d in observability/monitoring/proxies/*/; do [ -d "$d" ] && obs_proxy "$(basename "$d")"; done
      obs_flow_hooks ;;
  esac
  echo "observability ($scope) applied to $DEPLOY_ORG/$DEPLOY_ENV"
}

echo "== $KIND '$ARTIFACT_NAME' -> $DEPLOY_ORG/$DEPLOY_ENV (config folder: $CONFIG_FOLDER) =="
case "$KIND" in
  proxy)        deploy_bundle apis apiproxy "proxies/$ARTIFACT_NAME" ;;
  sharedflow)   deploy_bundle sharedflows sharedflowbundle "sharedflows/$ARTIFACT_NAME" ;;
  targetserver) deploy_targetserver ;;
  kvm)          deploy_kvm ;;
  errors)       deploy_errors ;;
  traffic)      deploy_traffic ;;
  observability) deploy_observability ;;
  *)            fail "unknown KIND '$KIND'" ;;
esac
