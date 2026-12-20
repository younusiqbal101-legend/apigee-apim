#!/usr/bin/env bash
# Shared deploy logic for the MANUAL release pipelines (ci/Jenkinsfile.release-prod and ci/Jenkinsfile.release-branch).
# Everything is read from the files in the current checkout, so whatever is on the branch at build time is what
# gets deployed (changed files, new policies/resources, new KVM entries ...).
#
# Required env:  KIND (proxy|sharedflow|targetserver|kvm|errors|traffic)  ARTIFACT_NAME  DEPLOY_ORG  DEPLOY_ENV  CONFIG_FOLDER
#                GOOGLE_APPLICATION_CREDENTIALS (service-account key file, bound by Jenkins)
# Optional env:  DEPLOY_SA (proxy/shared flow runtime service account)  PRUNE_ENTRIES (true = delete KVM entries
#                that are no longer in the file)  APIGEE_API (default https://apigee.googleapis.com/v1)
#
# File conventions (relative to the repo root):
#   proxy        proxies/<name>/apiproxy
#   sharedflow   sharedflows/<name>/sharedflowbundle
#   targetserver targetservers/<CONFIG_FOLDER>/<name>.json
#   kvm          kvms/<CONFIG_FOLDER>/<name>.json
#   errors       errors/sets/<name>.json   (error catalogue set from the portal; same file for every environment)
#   traffic      traffic/sets/<name>.json  (traffic limit set from the portal, F4; same file for every environment)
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

echo "== $KIND '$ARTIFACT_NAME' -> $DEPLOY_ORG/$DEPLOY_ENV (config folder: $CONFIG_FOLDER) =="
case "$KIND" in
  proxy)        deploy_bundle apis apiproxy "proxies/$ARTIFACT_NAME" ;;
  sharedflow)   deploy_bundle sharedflows sharedflowbundle "sharedflows/$ARTIFACT_NAME" ;;
  targetserver) deploy_targetserver ;;
  kvm)          deploy_kvm ;;
  errors)       deploy_errors ;;
  traffic)      deploy_traffic ;;
  *)            fail "unknown KIND '$KIND'" ;;
esac
