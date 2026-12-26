#!/usr/bin/env bats
#
# Unit tests for api_call: status-code parsing, body extraction, and the
# proxy double-status edge case. api_call sets globals (response/status_code/
# message/data) so we call it DIRECTLY (not via `run`) to inspect them, and use
# `run` only to assert its return code. It never exits: failures return 1.

setup() {
  load "${BATS_TEST_DIRNAME}/../helpers/load.bash"
  export SG_NODE_TOKEN="test-token"
}

fixture() {
  cat "${BATS_TEST_DIRNAME}/../fixtures/api/$1"
}

@test "api_call 200 parses status_code, message and data" {
  export MOCK_CURL_OUTPUT="$(fixture 200_ok.http)"
  load_main

  api_call "POST" "https://api.example/register/"
  assert_equal "$status_code" "200"
  assert_equal "$message" "registration ok"
  assert_equal "$(echo "$data" | jq -r '.RegistrationMetadata[0]')" "meta-token"
}

@test "api_call 200 returns 0" {
  export MOCK_CURL_OUTPUT="$(fixture 200_ok.http)"
  load_main

  run api_call "POST" "https://api.example/register/"
  assert_success
}

@test "api_call 201 returns 0 with status_code 201" {
  export MOCK_CURL_OUTPUT="$(fixture 201_created.http)"
  load_main

  api_call "POST" "https://api.example/x/"
  assert_equal "$status_code" "201"
  run api_call "POST" "https://api.example/x/"
  assert_success
}

@test "api_call 100 returns 0 with status_code 100" {
  export MOCK_CURL_OUTPUT="$(fixture 100_continue.http)"
  load_main

  api_call "POST" "https://api.example/x/"
  assert_equal "$status_code" "100"
  run api_call "POST" "https://api.example/x/"
  assert_success
}

@test "api_call 400 returns 1 (non-exit) with status_code 400" {
  export MOCK_CURL_OUTPUT="$(fixture 400_bad_request.http)"
  load_main

  run api_call "POST" "https://api.example/x/"
  assert_failure 1

  # Direct call to read the globals; `|| true` keeps the non-zero return
  # (expected for 4xx) from aborting under bats' set -e. Not a subshell, so the
  # globals it sets remain visible.
  api_call "POST" "https://api.example/x/" || true
  assert_equal "$status_code" "400"
  assert_equal "$message" "bad request"
}

@test "api_call 403 returns 1 and reads .message when .msg absent" {
  export MOCK_CURL_OUTPUT="$(fixture 403_forbidden.http)"
  load_main

  run api_call "POST" "https://api.example/x/"
  assert_failure 1

  api_call "POST" "https://api.example/x/" || true
  assert_equal "$status_code" "403"
  assert_equal "$message" "forbidden token"
}

@test "api_call 500 returns 1 with status_code 500" {
  export MOCK_CURL_OUTPUT="$(fixture 500_server_error.http)"
  load_main

  run api_call "POST" "https://api.example/x/"
  assert_failure 1

  api_call "POST" "https://api.example/x/" || true
  assert_equal "$status_code" "500"
}

@test "api_call proxy double-200: last status code wins, returns 0" {
  export MOCK_CURL_OUTPUT="$(fixture proxy_then_200.http)"
  load_main

  api_call "POST" "https://api.example/x/"
  assert_equal "$status_code" "200"
  assert_equal "$message" "real ok"

  run api_call "POST" "https://api.example/x/"
  assert_success
}

@test "api_call proxy 200 then real 403: status_code is 403, returns 1" {
  export MOCK_CURL_OUTPUT="$(fixture proxy_then_403.http)"
  load_main

  api_call "POST" "https://api.example/x/" || true
  assert_equal "$status_code" "403"
  assert_equal "$message" "real forbidden"

  run api_call "POST" "https://api.example/x/"
  assert_failure 1
}

@test "api_call empty response returns 1 with message, without exiting" {
  export MOCK_CURL_OUTPUT=""
  load_main

  run api_call "POST" "https://api.example/x/"
  assert_failure 1

  # Called directly: the shell survives and the reason is left in $message.
  local rc=0
  api_call "POST" "https://api.example/x/" || rc=$?
  assert_equal "$rc" "1"
  assert_equal "$message" "Empty response received"
  assert_equal "$status_code" ""
}

@test "api_call fails on a truncated response without logging any of the body" {
  local full
  full="$(fixture register_with_secrets.http)"
  # Cut inside the JSON body, after the last secret.
  export MOCK_CURL_OUTPUT="${full%\"\}]*}"
  export MOCK_CURL_EXIT=18
  export LOG_DEBUG="true"
  load_main

  # Sanity: the cut kept the secrets and broke the JSON.
  [[ "$MOCK_CURL_OUTPUT" == *"ACTCODE-ZZZ-9f8e7d6c5b4a" ]]

  run api_call "POST" "https://api.example/x/"
  assert_failure 1
  assert_output --partial "POST https://api.example/x/: Request failed (curl exit 18)"
  local secret
  for secret in "act-id-0a1b2c3d4e5f6789" "ACTCODE-ZZZ-9f8e7d6c5b4a" "sig-SECRET-0123456789ab"; do
    refute_output --partial "$secret"
    if grep -qF "$secret" "$LOG_FILE"; then
      fail "secret leaked to LOG_FILE: $secret"
    fi
  done

  # Same with a payload (the other curl call).
  local rc=0
  api_call "POST" "https://api.example/x/" '{"k":"v"}' || rc=$?
  assert_equal "$rc" "1"
  assert_equal "$message" "Request failed (curl exit 18)"
  assert_equal "$status_code" ""
  assert_equal "$data" ""
}

@test "api_call with no status line returns 1 with Unknown status code" {
  export MOCK_CURL_OUTPUT="$(fixture 200_no_status.http)"
  load_main

  run api_call "POST" "https://api.example/x/"
  assert_failure 1

  local rc=0
  api_call "POST" "https://api.example/x/" || rc=$?
  assert_equal "$rc" "1"
  assert_equal "$message" "Unknown status code"
}

@test "api_call without payload does NOT pass -d to curl" {
  export MOCK_CURL_OUTPUT="$(fixture 200_ok.http)"
  load_main

  api_call "POST" "https://api.example/x/"
  assert_called curl "-X POST"
  refute_output_contains_d
}

# Helper: assert no curl invocation carried a -d payload flag.
refute_output_contains_d() {
  local calls
  calls="$(mock_calls curl)"
  if grep -qE -- '(^| )-d( |$)' <<<"$calls"; then
    fail "expected no -d flag in curl calls, got: ${calls}"
  fi
}

@test "api_call with payload passes -d and -X POST to curl" {
  export MOCK_CURL_OUTPUT="$(fixture 201_created.http)"
  load_main

  api_call "POST" "https://api.example/x/" '{"k":"v"}'
  assert_called curl "-X POST"
  assert_called curl "-d {\"k\":\"v\"}"
}
