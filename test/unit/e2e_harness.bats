#!/usr/bin/env bats
#
# Unit tests for the harness of test/e2e/runner-check.sh, with small fake
# commands. The real-host cases themselves can't run here.
#
# Harness functions are called directly, not through `run`: they keep their
# results in shell variables, which a `run` subshell would lose. Their output
# goes to $CONSOLE.

TOKEN="sgtok-e2e-1234567890abcdef"

setup() {
  load "${BATS_TEST_DIRNAME}/../helpers/load.bash"
  E2E_SCRIPT="${SG_REPO_ROOT}/test/e2e/runner-check.sh"
  CONSOLE="${SG_TEST_TMPDIR}/console"
  export E2E_OUT="${SG_TEST_TMPDIR}/results"
  export E2E_SKIP_HOST_CHECKS="true"
  export E2E_SKIP=""
  export SG_NODE_TOKEN="$TOKEN"
  # shellcheck source=/dev/null
  source "$E2E_SCRIPT"
  harness_init
}

write_log() {
  printf '%s\n' "$1" >"$LOG_FILE"
  chmod "${2:-600}" "$LOG_FILE"
}

#{{{ run_case

@test "sourcing the script runs nothing" {
  run bash -c 'source "$1"; declare -F run_case' _ "$E2E_SCRIPT"
  assert_success
  assert_output "run_case"
}

@test "run_case passes on the expected exit code and records everything" {
  run_case demo 3 10 bash -c 'echo to-out; echo to-err >&2; exit 3' _ --sg-node-token "$TOKEN" >"$CONSOLE"

  [[ "${CASE_STATUS[demo]}" == "PASS" ]]
  run cat "$CONSOLE"
  assert_output --regexp '^PASS  demo  exit 3 \(expected 3\)  [0-9]+s$'
  [[ "$(cat "$E2E_OUT/01-demo.out")" == "to-out" ]]
  [[ "$(cat "$E2E_OUT/01-demo.err")" == "to-err" ]]
  [[ "$(cat "$E2E_OUT/01-demo.rc")" == "3" ]]

  run cat "$E2E_OUT/01-demo.cmd"
  assert_output --partial "--sg-node-token <token>"
  refute_output --partial "$TOKEN"
}

@test "run_case fails on another exit code and does not stop the run" {
  run_case first 0 10 bash -c 'exit 7' >"$CONSOLE"
  run_case second 0 10 true >>"$CONSOLE"

  [[ "${CASE_STATUS[first]}" == "FAIL" && "${CASE_STATUS[second]}" == "PASS" ]]
  run cat "$CONSOLE"
  assert_line --partial "FAIL  first  exit 7 (expected 0)"
  [[ -e "$E2E_OUT/02-second.out" ]]
}

@test "run_case gives the command an empty stdin" {
  run_case stdin 0 10 cat <<<"from the terminal" >"$CONSOLE"
  [[ "${CASE_STATUS[stdin]}" == "PASS" && ! -s "$E2E_OUT/01-stdin.out" ]]
}

@test "harness_init refuses a results directory with files in it" {
  touch "$E2E_OUT/old"
  run harness_init
  assert_failure
  assert_output --partial "not empty"
}

#}}}: run_case

#{{{ Expectations

@test "expect and expect_not look at stdout and stderr" {
  run_case demo 0 10 bash -c 'echo to-out; echo "[6/6] to-err" >&2' >"$CONSOLE"
  expect demo "to-out"
  expect demo "[6/6] to-err"
  expect_not demo "absent"
  [[ "${CASE_STATUS[demo]}" == "PASS" ]]
}

@test "a missing string turns the case into FAIL and is printed" {
  run_case demo 0 10 echo hello >"$CONSOLE"
  expect demo "--goodbye" >>"$CONSOLE"
  [[ "${CASE_STATUS[demo]}" == "FAIL" ]]
  run cat "$CONSOLE"
  assert_line "FAIL  demo  output does not contain: --goodbye"
}

@test "an unwanted string turns the case into FAIL" {
  run_case demo 0 10 bash -c 'echo oops >&2' >"$CONSOLE"
  expect_not demo "oops" >>"$CONSOLE"
  [[ "${CASE_STATUS[demo]}" == "FAIL" ]]
}

@test "expect_json checks stdout only" {
  run_case good 0 10 bash -c 'echo "{\"healthy\": true}"; echo noise >&2' >"$CONSOLE"
  expect_json good '.healthy == true' >>"$CONSOLE"
  [[ "${CASE_STATUS[good]}" == "PASS" ]]
  expect_json good '.healthy == false' >>"$CONSOLE"
  [[ "${CASE_STATUS[good]}" == "FAIL" ]]

  run_case empty 0 10 true >>"$CONSOLE"
  expect_json empty '.healthy' >>"$CONSOLE"
  [[ "${CASE_STATUS[empty]}" == "FAIL" ]]
}

@test "expect_plain rejects escape codes and carriage returns" {
  run_case plain 0 10 echo "✓ done" >"$CONSOLE"
  run_case escape 0 10 printf '\033[1mbold' >>"$CONSOLE"
  run_case return 0 10 bash -c 'printf "a\rb" >&2' >>"$CONSOLE"
  expect_plain plain >>"$CONSOLE"
  expect_plain escape >>"$CONSOLE"
  expect_plain return >>"$CONSOLE"
  [[ "${CASE_STATUS[plain]}" == "PASS" ]]
  [[ "${CASE_STATUS[escape]}" == "FAIL" && "${CASE_STATUS[return]}" == "FAIL" ]]
}

#}}}: Expectations

#{{{ Skipping

@test "E2E_SKIP records SKIP, runs nothing and disables the expectations" {
  E2E_SKIP="other demo"
  run_case demo 0 10 touch "${SG_TEST_TMPDIR}/ran" >"$CONSOLE"
  expect demo "x" >>"$CONSOLE"
  expect_not demo "x" >>"$CONSOLE"
  expect_json demo "." >>"$CONSOLE"
  expect_plain demo >>"$CONSOLE"
  fail_case demo "x" >>"$CONSOLE"

  [[ "${CASE_STATUS[demo]}" == "SKIP" && ! -e "${SG_TEST_TMPDIR}/ran" ]]
  run cat "$CONSOLE"
  assert_output "SKIP  demo"
}

@test "a case is skipped together with the one it needs" {
  E2E_SKIP="register-tty"
  run_case register-tty 0 10 true >"$CONSOLE"
  run_case deregister-after-tty 0 10 true >>"$CONSOLE"
  [[ "${CASE_STATUS[deregister-after-tty]}" == "SKIP" ]]
}

#}}}: Skipping

#{{{ interrupt_when_logged

@test "interrupt_when_logged delivers Ctrl-C once the text is logged" {
  E2E_INTERRUPT_DELAY=0
  write_log "Verifying from an earlier run"
  # Dies by SIGINT after cleaning up, as main.sh does.
  cat >"${SG_TEST_TMPDIR}/fake" <<'FAKE'
trap 'echo "Interrupted" >&2; trap - INT; kill -INT $$' INT
sleep 1
echo "Verifying" >>"$LOG_FILE"
sleep 30
echo "not interrupted" >&2
FAKE
  local rc=0
  interrupt_when_logged 20 "Verifying" "$E2E_OUT/int" bash "${SG_TEST_TMPDIR}/fake" || rc=$?
  [[ "$rc" == "130" ]]
  [[ "$(cat "$E2E_OUT/int.err")" == "Interrupted" ]]
}

@test "interrupt_when_logged kills the command when the text never appears" {
  write_log "nothing"
  local rc=0
  interrupt_when_logged 1 "Verifying" "$E2E_OUT/int" sleep 30 >"$CONSOLE" || rc=$?
  [[ "$rc" == "124" ]]
  run cat "$CONSOLE"
  assert_output --partial "not logged within 1s"
}

#}}}: interrupt_when_logged

#{{{ leak_scan

@test "leak_scan passes on masked content and copies the log files" {
  write_log 'DEBUG {"SSMActivationCode":"****","SSMActivationId":"****"}'
  printf '%s\n' 'DEBUG SSM_ACTIVATION_CODE=ACTC****' 'SSM_ACTIVATION_CODE=****' \
    '--activation-code ACTC**** --region x' >"${LOG_FILE}.1"
  leak_scan >"$CONSOLE"
  [[ "${CASE_STATUS[leak-scan]}" == "PASS" && "$LEAK_FOUND" == false ]]
  [[ -e "$E2E_OUT/sg_runner.log" && -e "$E2E_OUT/sg_runner.log.1" ]]
}

@test "leak_scan finds the token and does not print it" {
  write_log "clean"
  echo "token is ${TOKEN}." >"$E2E_OUT/01-demo.err"
  leak_scan >"$CONSOLE" 2>&1
  [[ "${CASE_STATUS[leak-scan]}" == "FAIL" && "$LEAK_FOUND" == true ]]
  run cat "$CONSOLE"
  assert_line "FAIL  leak-scan  node token found in 01-demo.err"
  assert_output --partial "do not share"
  refute_output --partial "$TOKEN"
}

@test "leak_scan finds the runner group signature from ecs.config" {
  mkdir -p "$ECS_CONFIG_DIR"
  echo 'ECS_INSTANCE_ATTRIBUTES={"sg_runner_id": "r", "sg_runner_group_signature": "sig-SECRET=0123"}' \
    >"$ECS_CONFIG_DIR/ecs.config"
  capture_signature
  write_log "signature sig-SECRET=0123"
  leak_scan >"$CONSOLE"
  run cat "$CONSOLE"
  assert_line "FAIL  leak-scan  runner group signature found in sg_runner.log"
  refute_output --partial "sig-SECRET"
}

@test "leak_scan finds unmasked activation fields" {
  local content
  write_log "clean"
  for content in '{"SSMActivationCode":"abc"}' '{"SSMActivationId": "abc"}' \
    'SSM_ACTIVATION_CODE=abc' 'install.sh --activation-code abc'; do
    rm -rf "$E2E_OUT"
    harness_init
    printf '%s\n' "$content" >"$E2E_OUT/01-demo.out"
    leak_scan >"$CONSOLE"
    [[ "$LEAK_FOUND" == true ]] || { echo "missed: $content"; return 1; }
  done
}

@test "leak_scan marks clean results with SCAN_CLEAN" {
  write_log "clean"
  [[ ! -e "$E2E_OUT/SCAN_CLEAN" ]]
  leak_scan >"$CONSOLE"
  [[ -f "$E2E_OUT/SCAN_CLEAN" && ! -s "$E2E_OUT/SCAN_CLEAN" ]]
}

@test "leak_scan leaves no SCAN_CLEAN when it finds a secret" {
  write_log "clean"
  touch "$E2E_OUT/SCAN_CLEAN"
  echo "token is ${TOKEN}." >"$E2E_OUT/01-demo.err"
  leak_scan >"$CONSOLE"
  [[ "$LEAK_FOUND" == true && ! -e "$E2E_OUT/SCAN_CLEAN" ]]
}

@test "leak_scan fails when others can read the log file" {
  write_log "clean" 644
  leak_scan >"$CONSOLE"
  [[ "${CASE_STATUS[leak-scan]}" == "FAIL" && "$LEAK_FOUND" == false ]]
  run cat "$CONSOLE"
  assert_output --partial "has mode 644, expected 600"
}

#}}}: leak_scan

#{{{ summary, gate, --list

@test "summary returns 0 without failures and 1 with one" {
  E2E_SKIP="skipped"
  run_case good 0 10 true >"$CONSOLE"
  run_case skipped 0 10 true >"$CONSOLE"
  run summary
  assert_success
  assert_output --partial "1 passed, 0 failed, 1 skipped"

  run_case bad 0 10 false >"$CONSOLE"
  run summary
  assert_failure 1
  assert_line "  FAIL  bad"
}

@test "the script refuses to run without E2E_CONFIRM=disposable" {
  echo 'touch "$MARKER"' >"${SG_TEST_TMPDIR}/fake-main.sh"
  run env -u E2E_SKIP_HOST_CHECKS -u E2E_CONFIRM \
    MARKER="${SG_TEST_TMPDIR}/ran" E2E_MAIN="${SG_TEST_TMPDIR}/fake-main.sh" \
    E2E_OUT="${SG_TEST_TMPDIR}/gated" SG_ORG=org SG_RUNNER_GROUP=group \
    bash "$E2E_SCRIPT"
  assert_failure
  assert_output --partial "Refusing to run"
  assert_output --partial "E2E_CONFIRM=disposable is not set"
  [[ ! -e "${SG_TEST_TMPDIR}/ran" && ! -e "${SG_TEST_TMPDIR}/gated" ]]
  run mock_calls systemctl
  assert_output ""
}

@test "--list prints all 24 cases" {
  run bash "$E2E_SCRIPT" --list
  assert_success
  [[ "${#lines[@]}" -eq 24 ]]
  local name
  for name in help usage-error status-unregistered info-unregistered status-json-unregistered \
    register status status-json info info-json register-again deregister \
    register-debug deregister-after-debug register-quiet-syslog deregister-after-quiet \
    register-tty deregister-after-tty interrupt deregister-after-interrupt \
    wrong-token clean status-docker-down leak-scan; do
    assert_line --regexp "^  ${name} +[^ ]"
  done
}

#}}}: summary, gate, --list
