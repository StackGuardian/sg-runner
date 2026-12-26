#!/usr/bin/env bats
#
# .github/scripts/require-absent.sh: a Kubernetes release publishes only when
# GHCR confirms the version is absent.

setup() {
  load "${BATS_TEST_DIRNAME}/../helpers/load.bash"
  source "$SG_REPO_ROOT/.github/scripts/require-absent.sh"
  export GHCR_USER=ci GHCR_TOKEN=secret-token
  unset FIRST_PUBLISH_VERSION
  TOKEN_ANSWER='{"token":"registry-token"}
200'
}

# Answers the token request with TOKEN_ANSWER, the manifest request with
# MANIFEST_ANSWER ("<body>\n<status>", as `curl -w` prints it) or CURL_EXIT.
curl() {
  cat >/dev/null
  if [[ "$*" == *"/token?"* ]]; then
    printf '%s' "$TOKEN_ANSWER"
  elif [[ -n "${CURL_EXIT:-}" ]]; then
    printf 'curl: (%s) timed out\n000' "$CURL_EXIT"
    return "$CURL_EXIT"
  else
    printf '%s' "$MANIFEST_ANSWER"
  fi
}

@test "require_absent refuses a published version" {
  MANIFEST_ANSWER='{"schemaVersion":2}
200'
  run require_absent owner/pkg 1.0.0
  assert_failure
  assert_output --partial "already published"
}

@test "require_absent accepts an unknown manifest" {
  MANIFEST_ANSWER='{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}
404'
  run require_absent owner/pkg 1.0.0
  assert_success
}

@test "require_absent refuses a 404 that isn't the registry's" {
  MANIFEST_ANSWER='<html>not found</html>
404'
  run require_absent owner/pkg 1.0.0
  assert_failure
  assert_output --partial "<html>not found</html>"
}

@test "require_absent takes a denied package as absent only for the named first version" {
  TOKEN_ANSWER='{"errors":[{"code":"DENIED","message":"requested access to the resource is denied"}]}
403'
  run require_absent owner/pkg 1.0.0
  assert_failure
  assert_output --partial "requested access to the resource is denied"
  assert_output --partial "K8S_FIRST_PUBLISH_VERSION"

  FIRST_PUBLISH_VERSION=0.9.0 run require_absent owner/pkg 1.0.0
  assert_failure

  FIRST_PUBLISH_VERSION=1.0.0 run require_absent owner/pkg 1.0.0
  assert_success
}

@test "require_absent refuses on a timeout, even for a first publish" {
  CURL_EXIT=28
  FIRST_PUBLISH_VERSION=1.0.0 run require_absent owner/pkg 1.0.0
  assert_failure
  assert_output --partial "no answer (curl exit 28)"
  assert_output --partial "timed out"
}

@test "require_absent refuses on a server error, on either request" {
  MANIFEST_ANSWER='upstream unavailable
503'
  FIRST_PUBLISH_VERSION=1.0.0 run require_absent owner/pkg 1.0.0
  assert_failure
  assert_output --partial "503"
  assert_output --partial "upstream unavailable"

  TOKEN_ANSWER='bad gateway
502'
  run require_absent owner/pkg 1.0.0
  assert_failure
  assert_output --partial "502"
}

@test "require_absent never prints a token" {
  TOKEN_ANSWER='{"access":"registry-token"}
200'
  run require_absent owner/pkg 1.0.0
  assert_failure
  refute_output --partial "registry-token"
  refute_output --partial "secret-token"
}
