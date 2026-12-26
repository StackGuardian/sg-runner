#!/usr/bin/env bats
#
# Unit tests for the logging core: log/log_*, secret masking, step and die.
#
# bats never gives main.sh a terminal, so these run in the non-TTY ("plain")
# render mode: no spinner, no colors, and a "msg..." line when a step starts.
# The result mark is ✓/✗ under a UTF-8 locale and ok/FAIL otherwise, so the
# assertions accept both.

setup() {
  load "${BATS_TEST_DIRNAME}/../helpers/load.bash"
}

fixture() {
  cat "${BATS_TEST_DIRNAME}/../fixtures/api/$1"
}

# Known secret values; register_with_secrets.http carries the last three.
TOKEN="sgtok-1234567890abcdef-NODE"
ACTIVATION_ID="act-id-0a1b2c3d4e5f6789"
ACTIVATION_CODE="ACTCODE-ZZZ-9f8e7d6c5b4a"
SIGNATURE="sig-SECRET-0123456789ab"

#{{{ log / log_*

@test "log_info writes a timestamped INFO line to LOG_FILE and the message to the console" {
  load_main

  run log_info "hello world"
  assert_success
  assert_output "hello world"

  run grep -E "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}[+-][0-9]{4} ${RUN_ID} INFO  hello world$" "$LOG_FILE"
  assert_success
}

@test "log_debug is file-only and still returns 0 when debug is off" {
  export LOG_DEBUG="false"
  load_main

  run log_debug "quiet detail"
  assert_success
  assert_output ""

  run grep -F "DEBUG quiet detail" "$LOG_FILE"
  assert_success
}

@test "log_debug reaches the console with LOG_DEBUG=true" {
  export LOG_DEBUG="true"
  load_main

  run log_debug "loud detail"
  assert_success
  assert_output "DEBUG: loud detail"
}

@test "log_warn and log_error carry a level prefix and no ANSI codes off a terminal" {
  load_main

  run log_warn "careful"
  assert_output "WARN: careful"

  run log_error "broken"
  assert_output "ERROR: broken"
  refute_output --partial $'\033'
}

@test "a multi-line message is timestamped on every line in LOG_FILE" {
  load_main

  log_info $'first\nsecond'

  run grep -cE ' INFO  (first|second)$' "$LOG_FILE"
  assert_output "2"
}

@test "log_init forces LOG_FILE to mode 600 even when it already exists" {
  touch "$LOG_FILE"
  chmod 644 "$LOG_FILE"
  load_main

  log_init

  run ls -l "$LOG_FILE"
  assert_output --regexp '^-rw-------'
}

@test "log_init rotates LOG_FILE past LOG_ROTATE_BYTES" {
  export LOG_ROTATE_BYTES=10
  printf 'old log content\n' >"$LOG_FILE"
  load_main

  log_init

  run cat "${LOG_FILE}.1"
  assert_output "old log content"
  run wc -c <"$LOG_FILE"
  assert_output --regexp '^ *0$'
}

#}}}: log / log_*

#{{{ masking

@test "_mask replaces registered secrets, keeping a 4-char hint for long ones" {
  load_main
  log_secret_register "$TOKEN"

  local out
  _mask out "token=$TOKEN end"
  assert_equal "$out" "token=sgto**** end"
}

@test "log_secret_register ignores empty, null and short values" {
  load_main
  log_secret_register "" "null" "t"

  local out
  _mask out "test null"
  assert_equal "$out" "test null"
}

@test "redact_json masks sensitive-looking keys at any depth" {
  load_main

  run redact_json '{"a":{"SSMActivationCode":"x1","ok":"v"},"list":[{"apiKey":"x2","RunnerGroupSignature":"x3"}]}'
  assert_success
  assert_output '{"a":{"SSMActivationCode":"****","ok":"v"},"list":[{"apiKey":"****","RunnerGroupSignature":"****"}]}'
}

@test "redact_json prints non-JSON text on one line, cut to 300 characters" {
  load_main

  run redact_json $'<html>\nBad Gateway</html>'
  assert_output "<html> Bad Gateway</html>"

  local long
  printf -v long '%0400d' 0
  run redact_json "$long-end-<html>"
  assert_output "${long:0:300}"
}

@test "redact_json never prints JSON-looking text it cannot parse" {
  load_main

  run redact_json $' \n{"SSMActivationCode":"'"$ACTIVATION_CODE"
  assert_output "<unparseable JSON response, 48 bytes, not logged>"

  run redact_json '[{"apiKey":"'"$ACTIVATION_CODE"
  assert_output --partial "<unparseable JSON response"
  refute_output --partial "$ACTIVATION_CODE"
}

@test "secrets never reach the log file or the console, even with --debug" {
  export LOG_DEBUG="true"
  export MOCK_CURL_OUTPUT="$(fixture register_with_secrets.http)"
  load_main
  ORGANIZATION_ID="demo-org"
  RUNNER_GROUP_ID="rg-1"

  flow() {
    parse_arguments --sg-node-token "$TOKEN"
    fetch_organization_info
    step "Echoing secrets" bash -c 'echo "code=$1 id=$2 token=$3 sig=$4"' _ \
      "$SSM_ACTIVATION_CODE" "$SSM_ACTIVATION_ID" "$SG_NODE_TOKEN" "$SG_RUNNER_GROUP_SIGNATURE"
    log_info "token is $SG_NODE_TOKEN"
    die "failed with $SSM_ACTIVATION_CODE"
  }
  run flow
  assert_failure

  # Sanity: the flow really parsed the fixture and logged around the secrets.
  assert_output --partial "Echoing secrets"
  run grep -F "code=ACTC****" "$LOG_FILE"
  assert_success

  local secret
  for secret in "$TOKEN" "$ACTIVATION_ID" "$ACTIVATION_CODE" "$SIGNATURE"; do
    if grep -qF "$secret" <<<"$output"; then
      fail "secret leaked to console: $secret"
    fi
    if grep -qF "$secret" "$LOG_FILE"; then
      fail "secret leaked to LOG_FILE: $secret"
    fi
  done
}

@test "the run header masks the --sg-node-token value" {
  run bash "$SG_MAIN_SH" register --sg-node-token "$TOKEN" --organization o
  assert_failure

  run grep -F -- "--- sg-runner register --sg-node-token sgto**** --organization o ---" "$LOG_FILE"
  assert_success
  run grep -F "$TOKEN" "$LOG_FILE"
  assert_failure
}

@test "the run header and output never show a --sg-node-token=VALUE token" {
  run bash "$SG_MAIN_SH" register --sg-node-token="$TOKEN" --organization o
  assert_failure
  refute_output --partial "$TOKEN"

  run grep -F -- "--- sg-runner register --sg-node-token=sgto**** --organization o ---" "$LOG_FILE"
  assert_success
  run grep -F "$TOKEN" "$LOG_FILE"
  assert_failure
}

@test "_safe_args masks short tokens completely in both spellings" {
  load_main

  _safe_args register --sg-node-token abc123 --organization o
  assert_equal "$REPLY" "register --sg-node-token **** --organization o"
  _safe_args register --sg-node-token=abc123 --organization o
  assert_equal "$REPLY" "register --sg-node-token=**** --organization o"
}

@test "an invalid --flag=value argument is reported without its value" {
  load_main

  local value
  for value in "$TOKEN" "abc123"; do
    run parse_arguments --sg-node-token="$value"
    assert_failure 2
    assert_output --partial "Invalid argument: --sg-node-token"
    refute_output --partial "$value"
    run grep -F "$value" "$LOG_FILE"
    assert_failure
  done
}

#}}}: masking

#{{{ step

@test "step success prints a result line and keeps command output off the console" {
  load_main

  run step "Echoing" echo "hello-from-cmd"
  assert_success
  assert_line "Echoing..."
  assert_line --regexp '^(✓|ok) Echoing \([0-9]+s\)$'
  refute_output --partial "hello-from-cmd"

  run grep -E ' OUT   hello-from-cmd$' "$LOG_FILE"
  assert_success
}

@test "step failure returns the exit code and shows the tail of the command output" {
  load_main

  run step "Failing" bash -c 'echo "boom-detail"; exit 3'
  assert_failure 3
  assert_line --regexp '^(✗|FAIL) Failing \([0-9]+s\)$'
  assert_line "    boom-detail"

  run grep -F "STEP  Failing: failed with exit code 3" "$LOG_FILE"
  assert_success
}

@test "step runs the command in the current shell, so globals survive" {
  load_main
  set_global() { STEP_GLOBAL="set-inside-step"; }

  step "Setting a global" set_global

  assert_equal "$STEP_GLOBAL" "set-inside-step"
}

@test "step with LOG_DEBUG=true streams command output live" {
  export LOG_DEBUG="true"
  load_main

  run step "Streaming" echo "live-line"
  assert_success
  assert_line "==> Streaming"
  assert_line "live-line"
  assert_line --regexp '^(✓|ok) Streaming \([0-9]+s\)$'
}

@test "die inside a step closes it as failed before printing the error" {
  load_main

  run step "Dying" die "kaboom"
  assert_failure 1
  assert_line --index 1 --regexp '^(✗|FAIL) Dying \([0-9]+s\)$'
  assert_line --index 2 "ERROR: kaboom"
}

@test "the failure tail shows only lines of this run" {
  load_main

  run step "Failing" bash -c '
    echo "2026-01-01T00:00:00+0000 ffffffff OUT   foreign-line" >>"$LOG_FILE"
    echo "own-line"
    exit 1'
  assert_failure 1
  assert_line "    own-line"
  refute_output --partial "foreign-line"
}

@test "the failure tail survives a log rotation during the step" {
  load_main
  # Padding, so the step's offset is past the end of the new file.
  printf '%0500d\n' 0 >"$LOG_FILE"

  run step "Failing" bash -c 'mv "$LOG_FILE" "${LOG_FILE}.1"; echo "own-line"; exit 1'
  assert_failure 1
  assert_line "    own-line"
}

@test "step does not wait for a leftover child that holds its output open" {
  export LOG_SINK_WAIT_SECS=1
  load_main
  local pidfile="${SG_TEST_TMPDIR}/stray.pid" rc=0 start=$SECONDS elapsed

  # Not via `run`: the sink outlives the step and would keep run's pipe open.
  step "Leaky" bash -c 'sleep 30 & echo $! >"$1"; echo started' _ "$pidfile" || rc=$?
  elapsed=$((SECONDS - start))
  kill "$(<"$pidfile")"

  assert_equal "$rc" "0"
  ((elapsed <= 3)) || fail "step took ${elapsed}s"
  run grep -E ' OUT   started$' "$LOG_FILE"
  assert_success
}

#}}}: step

#{{{ die / error reporting

@test "die reports the error to the runner group exactly once when the API is down" {
  export MOCK_CURL_OUTPUT=""
  load_main
  ORGANIZATION_ID="demo-org"
  RUNNER_GROUP_ID="rg-1"
  SG_NODE_TOKEN="tok"

  run die "boom"
  assert_failure 1
  assert_output --partial "ERROR: boom"

  run mock_calls curl
  assert_equal "${#lines[@]}" "1"
  assert_output --partial "-X PATCH"
}

@test "die without registration context does not call the API" {
  load_main

  run die "boom"
  assert_failure 1
  refute_called curl
}

@test "a usage error points at --help" {
  run bash "$SG_MAIN_SH" bogus
  assert_failure
  assert_output --partial "Try main.sh --help"
  refute_output --partial "for details"
}

@test "a runtime error points at the log file, not --help" {
  run bash -c 'source "$SG_MAIN_SH"; trap _on_exit EXIT; die "runtime failure"'
  assert_failure 1
  assert_output --partial "ERROR: runtime failure"
  assert_output --partial "See ${LOG_FILE} for details"
  refute_output --partial "--help"
}

#}}}: die / error reporting

#{{{ wait_for_ecs_agent

@test "wait_for_ecs_agent times out when the installer succeeds but the agent stays unhealthy" {
  export MOCK_DOCKER_INSPECT_OUTPUT="starting"
  export ECS_AGENT_HEALTH_TIMEOUT=1
  export ECS_AGENT_POLL_INTERVAL=0.2
  load_main
  CONTAINER_ORCHESTRATOR="docker"

  true &
  local rc=0
  wait_for_ecs_agent "$!" || rc=$?

  assert_equal "$rc" "1"
  assert_equal "$ECS_REGISTRATION_ERROR" "ECS agent not healthy 1s after installation (last status: starting)"
}

@test "wait_for_ecs_agent fails when the installer exits non-zero" {
  export MOCK_DOCKER_INSPECT_OUTPUT="starting"
  export ECS_AGENT_POLL_INTERVAL=0.2
  load_main
  CONTAINER_ORCHESTRATOR="docker"

  bash -c 'exit 4' &
  local rc=0
  wait_for_ecs_agent "$!" || rc=$?

  assert_equal "$rc" "1"
  assert_equal "$ECS_REGISTRATION_ERROR" "ecs-anywhere-install.sh exited with code 4"
}

@test "wait_for_ecs_agent succeeds once the agent is healthy and the installer is done" {
  export MOCK_DOCKER_INSPECT_OUTPUT="healthy"
  export ECS_AGENT_POLL_INTERVAL=0.2
  load_main
  CONTAINER_ORCHESTRATOR="docker"

  sleep 1 &
  local pid=$! rc=0
  wait_for_ecs_agent "$pid" || rc=$?

  assert_equal "$rc" "0"
  assert_equal "$ECS_REGISTRATION_ERROR" ""
  run kill -0 "$pid"
  assert_failure
}

@test "wait_for_ecs_agent fails when the installer exits non-zero even if a container is healthy" {
  export MOCK_DOCKER_INSPECT_OUTPUT="healthy"
  export ECS_AGENT_POLL_INTERVAL=0.2
  load_main
  CONTAINER_ORCHESTRATOR="docker"

  bash -c 'exit 42' &
  local rc=0
  wait_for_ecs_agent "$!" || rc=$?

  assert_equal "$rc" "1"
  assert_equal "$ECS_REGISTRATION_ERROR" "ecs-anywhere-install.sh exited with code 42"
}

@test "wait_for_ecs_agent stops an installer that hangs after the agent became healthy" {
  export MOCK_DOCKER_INSPECT_OUTPUT="healthy"
  export ECS_AGENT_HEALTH_TIMEOUT=1
  export ECS_AGENT_POLL_INTERVAL=0.2
  load_main
  CONTAINER_ORCHESTRATOR="docker"

  sleep 30 &
  local pid=$! rc=0
  wait_for_ecs_agent "$pid" || rc=$?

  assert_equal "$rc" "1"
  assert_equal "$ECS_REGISTRATION_ERROR" "ecs-anywhere-install.sh still running 1s after the agent became healthy"
  # Reap it first: a zombie still answers kill -0.
  wait "$pid" || rc=$?
  assert_equal "$rc" "143"
}

#}}}: wait_for_ecs_agent

#{{{ run ID

@test "every log file line carries the run ID" {
  export RUN_ID="deadbeef"
  load_main

  log_info "one"
  step "A step" echo "out-line"

  run grep -vc " deadbeef " "$LOG_FILE"
  assert_output "0"
  run grep -F " deadbeef OUT   out-line" "$LOG_FILE"
  assert_success
}

@test "the reported error carries the run ID in its message" {
  export RUN_ID="deadbeef"
  export MOCK_CURL_OUTPUT="$(fixture 200_ok.http)"
  load_main
  ORGANIZATION_ID="demo-org"
  RUNNER_GROUP_ID="rg-1"
  SG_NODE_TOKEN="tok"

  run die "boom"
  assert_failure 1

  # The PATCH payload is multi-line JSON, so check the raw call log.
  run grep -F '"error": "boom (run deadbeef)"' "$MOCK_CALL_LOG"
  assert_success
}

@test "a runtime error hint names the run ID" {
  run env RUN_ID=deadbeef bash -c 'source "$SG_MAIN_SH"; trap _on_exit EXIT; die "runtime failure"'
  assert_output --partial "Run deadbeef. See ${LOG_FILE} for details"
}

#}}}: run ID

#{{{ exit codes

@test "usage errors exit 2" {
  run bash "$SG_MAIN_SH" bogus
  assert_failure 2
}

@test "a failed registration API call exits 3" {
  export MOCK_CURL_OUTPUT="$(fixture 403_forbidden.http)"
  load_main
  ORGANIZATION_ID="demo-org"
  RUNNER_GROUP_ID="rg-1"

  run fetch_organization_info
  assert_failure 3
  assert_output --partial "Could not fetch registration data (HTTP 403)"
}

@test "a failed install script download exits 4" {
  export MOCK_CURL_OUTPUT="$(fixture register_with_secrets.http)"
  load_main
  CONTAINER_ORCHESTRATOR="docker"
  ORGANIZATION_ID="demo-org"
  RUNNER_GROUP_ID="rg-1"

  # The curl mock never writes the -o file, so the download step fails.
  run register_instance
  assert_failure 4
  assert_output --partial "Unable to download ecs-anywhere-install.sh"
}

@test "not being root exits 6" {
  [[ "$(id -u)" == "0" ]] && skip "running as root"
  export SG_SKIP_ROOT_CHECK="false"
  load_main

  run is_root
  assert_failure 6
}

#}}}: exit codes

#{{{ log levels / --quiet / summary

@test "LOG_LEVEL=warn hides info and successful steps but keeps warnings, failures and the result" {
  export LOG_LEVEL="warn"
  load_main

  run bash -c 'source "$SG_MAIN_SH"
    log_info "hidden-info"
    log_warn "shown-warn"
    step "Quiet ok step" true
    step "Loud failing step" false
    log_result "All done"'
  refute_output --partial "hidden-info"
  refute_output --partial "Quiet ok step"
  assert_output --partial "WARN: shown-warn"
  assert_line --regexp '^(✗|FAIL) Loud failing step \([0-9]+s\)$'
  assert_line --regexp '^(✓|ok) All done \([0-9]+s\)$'

  # The file still has everything.
  run grep -F "INFO  hidden-info" "$LOG_FILE"
  assert_success
}

@test "--quiet, --debug and --syslog are picked up before anything is logged" {
  load_main

  prescan_arguments register --quiet --syslog
  assert_equal "$LOG_LEVEL" "warn"
  assert_equal "$LOG_SYSLOG" "true"

  prescan_arguments register --debug
  assert_equal "$LOG_DEBUG" "true"
}

@test "parse_arguments accepts --quiet and --syslog" {
  load_main

  parse_arguments --quiet --syslog
  assert_equal "$LOG_LEVEL" "warn"
  assert_equal "$LOG_SYSLOG" "true"
}

@test "log_result writes the summary with total time to console and file" {
  load_main

  run log_result "Registered runner r-1"
  assert_success
  assert_output --regexp '^(✓|ok) Registered runner r-1 \([0-9]+s\)$'
  run grep -E "INFO  Registered runner r-1 \([0-9]+s\)$" "$LOG_FILE"
  assert_success
}

#}}}: log levels / --quiet / summary

#{{{ progress

@test "step_status prints heartbeat lines off a terminal and logs each change once" {
  export LOG_HEARTBEAT_SECS=0
  load_main
  poll() {
    step_status agent starting warn
    step_status agent starting warn
    step_status agent healthy
  }

  run step "Waiting for agent" poll
  assert_success
  assert_line --regexp '^    (…|\.\.\.) agent: starting \([0-9]+s\)$'
  assert_line --regexp '^    (…|\.\.\.) agent: healthy \([0-9]+s\)$'

  run grep -c "DEBUG Waiting for agent: agent: starting" "$LOG_FILE"
  assert_output "1"
}

@test "step_status stays quiet until the heartbeat interval passes" {
  load_main
  poll() { step_status agent starting warn; }

  run step "Waiting for agent" poll
  assert_success
  refute_output --partial "agent: starting"
}

@test "step_status outside a step is a no-op" {
  load_main

  run step_status "" "nothing running"
  assert_success
  assert_output ""
}

#}}}: progress

#{{{ failure diagnostics

@test "collect_failure_diagnostics saves masked agent logs and service status as DIAG lines" {
  export MOCK_DOCKER_LOGS_OUTPUT="agent saw code ${ACTIVATION_CODE}"
  load_main
  CONTAINER_ORCHESTRATOR="docker"
  SSM_SERVICE_NAME="amazon-ssm-agent"
  log_secret_register "$ACTIVATION_CODE"

  run collect_failure_diagnostics
  assert_success

  run grep -F "DIAG  --- docker logs --tail 30 ecs-agent" "$LOG_FILE"
  assert_success
  run grep -F "DIAG  agent saw code ACTC****" "$LOG_FILE"
  assert_success
  run grep -F "$ACTIVATION_CODE" "$LOG_FILE"
  assert_failure
  assert_called systemctl "status amazon-ssm-agent"
}

#}}}: failure diagnostics

#{{{ details report / prune

@test "os_release reads PRETTY_NAME and falls back to unknown" {
  load_main
  printf 'NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n' >"${SG_TEST_TMPDIR}/os-release"

  run os_release "${SG_TEST_TMPDIR}/os-release"
  assert_output "Ubuntu 24.04.1 LTS"

  run os_release "${SG_TEST_TMPDIR}/missing"
  assert_output "unknown"
}

@test "public_ip falls back to unknown when the lookup fails" {
  export MOCK_CURL_EXIT=7
  load_main

  run public_ip
  assert_output "unknown"
  assert_called curl "--max-time 5"
}

@test "prune records only the reclaimed size when docker lists deleted items" {
  export MOCK_DOCKER_SYSTEM_OUTPUT=$'Deleted Containers:\nabc123\n\nTotal reclaimed space: 1.24GB'
  load_main
  CONTAINER_ORCHESTRATOR="docker"
  init_diagnostic_dir

  run prune
  assert_success
  assert_line --regexp '^(✓|ok) Reclaimed 1.24GB from containers/images, 0B from volumes \([0-9]+s\)$'
  assert_equal "$(jq -r '.system.docker.reclaimed_containers_images' "$SG_DIAGNOSTIC_FILE")" "1.24GB"
}

#}}}: details report / prune

#{{{ syslog

@test "--syslog sends masked lines to logger with a matching priority" {
  export LOG_SYSLOG="true"
  export RUN_ID="deadbeef"
  load_main
  log_secret_register "$TOKEN"

  log_warn "token ${TOKEN} looks odd"
  log_error "broken"

  run mock_calls logger
  assert_line "logger -t sg-runner -p user.warning -- deadbeef token sgto**** looks odd"
  assert_line "logger -t sg-runner -p user.err -- deadbeef broken"
  refute_output --partial "$TOKEN"
}

@test "syslog is off by default" {
  load_main

  log_info "hello"

  refute_called logger
}

#}}}: syslog

#{{{ interrupt

@test "Ctrl-C stops main.sh and the shell that called it" {
  # A terminal Ctrl-C signals the whole foreground process group. The caller
  # only stops if main.sh dies by SIGINT, so a loop must not reach run 2.
  #
  # A shell that starts with SIGINT ignored (a background job of a
  # non-interactive shell, for one) can never trap it, so there is nothing to
  # test there.
  [[ "$(trap -p INT)" == "trap -- '' SIGINT" ]] && skip "SIGINT is ignored in this environment"
  run bash -c '
    set -m
    bash -c "
      for i in 1 2; do
        echo run-\$i
        bash -c \"source \\\"\$SG_MAIN_SH\\\"; trap _on_interrupt INT; trap _on_exit EXIT; step \\\"Long step\\\" sleep 5\"
      done
      echo loop-finished
    " &
    pg=$!
    # Wait until the step has really started (a fixed sleep is too short on a
    # loaded machine), then give its command a moment to launch.
    for _ in $(seq 1 100); do
      grep -qs "STEP  Long step" "$LOG_FILE" && break
      sleep 0.1
    done
    sleep 0.3
    kill -INT -"$pg"
    wait "$pg"
    echo "caller-rc=$?"'
  assert_output --partial "run-1"
  assert_output --partial "WARN: Interrupted, shutting down.."
  assert_output --partial "caller-rc=130"
  refute_output --partial "run-2"
  refute_output --partial "loop-finished"
}

#}}}: interrupt

#{{{ step styling

@test "step_plan numbers the steps; without a plan there is no counter" {
  load_main

  run bash -c 'source "$SG_MAIN_SH"
    step_plan 2
    step "First" true
    step "Second" true
    step_plan 0
    step "Lonely" true'
  assert_line --regexp '^(✓|ok) \[1/2\] First \([0-9]+s\)$'
  assert_line --regexp '^(✓|ok) \[2/2\] Second \([0-9]+s\)$'
  assert_line --regexp '^(✓|ok) Lonely \([0-9]+s\)$'
  run grep -F "STEP  [2/2] Second: ok" "$LOG_FILE"
  assert_success
}

@test "a step beyond the plan grows the total" {
  load_main

  run bash -c 'source "$SG_MAIN_SH"; step_plan 2; step a true; step b true; step c true'
  assert_line --regexp '^(✓|ok) \[3/3\] c \([0-9]+s\)$'
}

@test "done steps are dimmed, failed steps are not" {
  load_main
  # Force the colors on after log_init cleared them (no TTY under bats).
  styled_step() {
    bash -c 'source "$SG_MAIN_SH"; log_init
      C_DIM=$'"'"'\033[2m'"'"' C_RESET=$'"'"'\033[0m'"'"'
      C_GREEN_BOLD=$'"'"'\033[1;32m'"'"' C_RED_BOLD=$'"'"'\033[1;31m'"'"'
      step "$1" "$2"' _ "$@"
  }

  run styled_step "Works" true
  assert_output --partial $'\033[2mWorks ('

  run styled_step "Breaks" false
  refute_output --partial $'\033[2mBreaks'
  assert_output --partial $'\033[1;31m'
}

@test "_spinner_line shows [label: word · time] with only the word colored" {
  load_main
  log_init
  C_CYAN="<c>" C_RESET="<r>" C_YELLOW_BOLD="<y>"
  _LOG_UTF8=true
  _STEP_LABEL="[6/6] Verifying registration"
  _SPINNER_COLS=200
  printf 'agent|starting|warn\n' >"${SG_TEST_TMPDIR}/status"

  _spinner_line "⠹" 45 "${SG_TEST_TMPDIR}/status"
  assert_equal "$REPLY" "<c>⠹<r> [6/6] Verifying registration [agent: <y>starting<r> · 45s]"

  _spinner_line "⠹" 1 "${SG_TEST_TMPDIR}/status"
  assert_equal "$REPLY" "<c>⠹<r> [6/6] Verifying registration [agent: <y>starting<r>]"

  _spinner_line "⠹" 12 ""
  assert_equal "$REPLY" "<c>⠹<r> [6/6] Verifying registration (12s)"
}

@test "_spinner_line falls back to plain text when it would not fit" {
  load_main
  log_init
  C_CYAN="<c>" C_RESET="<r>" C_YELLOW_BOLD="<y>"
  _STEP_LABEL="Verifying registration of this runner"
  _SPINNER_COLS=20
  printf 'agent|starting|warn\n' >"${SG_TEST_TMPDIR}/status"

  _spinner_line "|" 45 "${SG_TEST_TMPDIR}/status"
  assert_equal "$REPLY" "| Verifying registr"
}

#}}}: step styling
