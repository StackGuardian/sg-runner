#!/usr/bin/env bash
# Succeeds only when a version is confirmed absent from GHCR, so that a release
# never overwrites one. An existing version, or any answer that doesn't settle
# it (no access, timeout, server error), fails with the registry's answer.
#
#   GHCR_USER=... GHCR_TOKEN=... .github/scripts/require-absent.sh <owner>/<package> <version>
#
# Asks the registry API directly: docker and helm word the same answer
# differently, and the status and error code are what tell "absent" from "failed".
#
# FIRST_PUBLISH_VERSION: GHCR answers 403 DENIED both for a package that doesn't
# exist yet and for one this token may not read. Only a person can tell them
# apart, so a DENIED counts as absent only when this names the version being
# published. It stops applying with the next version by itself.
set -uo pipefail

REGISTRY=https://ghcr.io
ACCEPT='application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json'

# Sets HTTP_STATUS and HTTP_BODY; fails when there is no answer. The curl
# config comes on stdin, which keeps credentials out of the process list.
request() { # <url> <curl config>
  local out rc=0
  out=$(curl -sS --max-time 30 --retry 2 --config - -w '\n%{http_code}' "$1" 2>&1 <<<"$2") || rc=$?
  HTTP_STATUS=${out##*$'\n'}
  HTTP_BODY=${out%$'\n'*}
  if ((rc != 0)); then
    HTTP_STATUS="no answer (curl exit $rc)"
    return 1
  fi
}

# Prints what an answer says about the version: exists, absent, denied (no such
# package, or no access to it) or unknown.
classify() { # <http status> <body>
  local code
  code=$(jq -r '.errors[0].code // empty' <<<"$2" 2>/dev/null) || code=""
  case "$1 $code" in
    200\ *) echo exists ;;
    "404 MANIFEST_UNKNOWN" | "404 NAME_UNKNOWN") echo absent ;;
    "403 DENIED") echo denied ;;
    *) echo unknown ;;
  esac
}

# Sets RESULT to one of classify's answers.
lookup() { # <owner>/<package> <version>
  local token
  RESULT=unknown
  request "$REGISTRY/token?service=ghcr.io&scope=repository:$1:pull" \
    "user = \"$GHCR_USER:$GHCR_TOKEN\"" || return 0
  if [[ $HTTP_STATUS != 200 ]]; then
    RESULT=$(classify "$HTTP_STATUS" "$HTTP_BODY")
    return 0
  fi
  token=$(jq -r '.token // empty' <<<"$HTTP_BODY" 2>/dev/null) || token=""
  # Never shown below: it is a credential.
  HTTP_BODY="(token response)"
  [[ -n $token ]] || return 0
  request "$REGISTRY/v2/$1/manifests/$2" \
    "header = \"Authorization: Bearer $token\"
header = \"Accept: $ACCEPT\"" || return 0
  RESULT=$(classify "$HTTP_STATUS" "$HTTP_BODY")
}

require_absent() { # <owner>/<package> <version>
  local ref="ghcr.io/$1:$2"
  lookup "$1" "$2"
  case $RESULT in
    absent)
      echo "$ref isn't published yet"
      return 0
      ;;
    exists)
      echo "::error title=version exists::$ref is already published"
      return 1
      ;;
  esac
  echo "GHCR's answer for $ref: $HTTP_STATUS"
  echo "$HTTP_BODY" | head -c 2000
  echo
  if [[ $RESULT == denied ]]; then
    if [[ -n ${FIRST_PUBLISH_VERSION:-} && $FIRST_PUBLISH_VERSION == "$2" ]]; then
      echo "Access denied, taken as a package that doesn't exist yet: this is its first publish (FIRST_PUBLISH_VERSION=$2)"
      return 0
    fi
    echo "::error title=access denied::GHCR denies access to $1: it doesn't exist yet, or this repository can't read it. If this is its first publish, set the repository variable K8S_FIRST_PUBLISH_VERSION to $2 and re-run; otherwise give this repository access to the package."
    return 1
  fi
  echo "::error title=lookup failed::Can't tell whether $ref is published; not publishing"
  return 1
}

# Only when executed: the tests source this file.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  [[ $# == 2 ]] || { echo "Usage: $(basename "$0") <owner>/<package> <version>" >&2; exit 2; }
  : "${GHCR_USER:?}" "${GHCR_TOKEN:?}"
  require_absent "$1" "$2"
fi
