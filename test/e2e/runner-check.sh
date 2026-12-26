#!/usr/bin/env bash
#
# runner-check.sh - run main.sh for real, end to end, on a DISPOSABLE Linux
# host: register, status, info, deregister, Ctrl-C, clean. Every command's
# output is recorded in a results directory, which is then scanned for leaked
# secrets.
#
# It registers and deregisters a runner several times, deletes the local runner
# setup (/etc/ecs, /var/lib/ecs, /var/lib/amazon/ssm) and stops docker briefly.
# Never run it on a host you want to keep.
#
# Usage (as root, from a terminal):
#   E2E_CONFIRM=disposable SG_ORG=<org> SG_RUNNER_GROUP=<group> \
#     test/e2e/runner-check.sh [--list] [-h|--help]
#
# Environment:
#   SG_NODE_TOKEN    runner node token; asked for when unset (never an argument)
#   SG_ORG           organization name
#   SG_RUNNER_GROUP  runner group to register in
#   E2E_CONFIRM      must be "disposable"
#   E2E_OUT          results directory (default ./e2e-results-<date>-<time>)
#   E2E_SKIP         space-separated case names to skip (see --list); a case
#                    that needs a skipped one is skipped with it
#   E2E_MAIN         main.sh to check (default: the one in this repo)
#   LOG_FILE, ECS_CONFIG_DIR, SG_BASE_API  as for main.sh

set -o pipefail

E2E_SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
E2E_MAIN="${E2E_MAIN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/main.sh}"
E2E_OUT="${E2E_OUT:-./e2e-results-$(date +%Y%m%d-%H%M%S)}"
E2E_SKIP="${E2E_SKIP:-}"
LOG_FILE="${LOG_FILE:-/var/log/sg_runner.log}"
ECS_CONFIG_DIR="${ECS_CONFIG_DIR:-/etc/ecs}"
SG_NODE_TOKEN="${SG_NODE_TOKEN:-}"

# Let the installer get going before Ctrl-C, so there is something to clean up.
E2E_INTERRUPT_DELAY="${E2E_INTERRUPT_DELAY:-3}"

#{{{ Cases

# name|description, in run order
CASES=(
  "help|--help prints the usage and the exit codes"
  "usage-error|register without the required flags"
  "status-unregistered|status before any registration"
  "info-unregistered|info before any registration"
  "status-json-unregistered|status --json before any registration"
  "register|Register this host"
  "status|status of the registered host"
  "status-json|status --json of the registered host"
  "info|info of the registered host"
  "info-json|info --json of the registered host"
  "register-again|Register a host that is already registered"
  "deregister|Deregister this host"
  "register-debug|Register with --debug"
  "deregister-after-debug|Deregister again"
  "register-quiet-syslog|Register with --quiet --syslog, then check the journal"
  "deregister-after-quiet|Deregister again"
  "register-tty|Register inside a pseudo-terminal (spinner)"
  "deregister-after-tty|Deregister again"
  "interrupt|Ctrl-C while the registration is being verified"
  "deregister-after-interrupt|Deregister the half-registered host"
  "wrong-token|Register with an invalid node token"
  "clean|Clean the local setup"
  "status-docker-down|status with docker stopped must not start it again"
  "leak-scan|Scan the results and the log file for secrets (always runs)"
)

# Cases that only make sense after another one: skipped when that one was.
# -g: stay global even when this file is sourced from inside a function.
declare -gA CASE_NEEDS=(
  [status]=register
  [status-json]=register
  [info]=register
  [info-json]=register
  [register-again]=register
  [deregister]=register
  [deregister-after-debug]=register-debug
  [deregister-after-quiet]=register-quiet-syslog
  [deregister-after-tty]=register-tty
  [deregister-after-interrupt]=interrupt
)

#}}}: Cases

#{{{ Harness

harness_init() { #{{{
  # Reset the counters and create the results directory.
  CASE_COUNT=0
  CASE_ORDER=()
  declare -gA CASE_STATUS=() CASE_FILE=()
  E2E_SIGNATURES=()
  LEAK_SCANNED=false
  LEAK_FOUND=false
  DOCKER_STOPPED=false

  # Old files would end up in the leak scan and in the archive.
  if [[ -d "$E2E_OUT" && -n "$(ls -A "$E2E_OUT")" ]]; then
    echo "Results directory is not empty: $E2E_OUT" >&2
    return 1
  fi
  mkdir -p "$E2E_OUT" && chmod 700 "$E2E_OUT"
}
#}}}: harness_init

next_file() { #{{{
  # Usage: next_file <name> [ext]; REPLY = file of the case about to start.
  printf -v REPLY '%s/%02d-%s%s' "$E2E_OUT" "$((CASE_COUNT + 1))" "$1" "${2:-}"
}
#}}}: next_file

case_begin() { #{{{
  # Take the next number for the case; its files are ${CASE_FILE[name]}.<ext>.
  next_file "$1"
  CASE_FILE[$1]="$REPLY"
  CASE_ORDER+=("$1")
  CASE_COUNT=$((CASE_COUNT + 1))
}
#}}}: case_begin

is_skipped() { #{{{
  # True when the user skips the case, or a case it needs was skipped.
  [[ " $E2E_SKIP " == *" $1 "* ]] && return 0
  local needs="${CASE_NEEDS[$1]:-}"
  [[ -n "$needs" && "${CASE_STATUS[$needs]:-}" == "SKIP" ]]
}
#}}}: is_skipped

skip_case() { #{{{
  # Usage: skip_case <name> [reason]
  case_begin "$1"
  CASE_STATUS[$1]="SKIP"
  printf 'SKIP  %s%s\n' "$1" "${2:+  ($2)}"
}
#}}}: skip_case

fail_case() { #{{{
  # Usage: fail_case <name> <reason>; turn a case that ran into a FAIL.
  [[ "${CASE_STATUS[$1]:-SKIP}" == "SKIP" ]] && return 0
  CASE_STATUS[$1]="FAIL"
  printf 'FAIL  %s  %s\n' "$1" "$2"
}
#}}}: fail_case

record_result() { #{{{
  # Usage: record_result <name> <rc> <expected_rc> <seconds>
  local status="PASS"
  (($2 == $3)) || status="FAIL"
  CASE_STATUS[$1]="$status"
  printf '%s\n' "$2" >"${CASE_FILE[$1]}.rc"
  printf '%s  %s  exit %s (expected %s)  %ss\n' "$status" "$1" "$2" "$3" "$4"
}
#}}}: record_result

write_cmd() { #{{{
  # Usage: write_cmd <file> <cmd> [args...]; the command line without the token.
  local file="$1" arg line=""
  shift
  for arg in "$@"; do
    # Replaced before quoting: %q may rewrite the characters of the token.
    [[ -n "$SG_NODE_TOKEN" ]] && arg="${arg//"$SG_NODE_TOKEN"/__E2E_TOKEN__}"
    printf -v arg '%q' "$arg"
    line+="${line:+ }${arg//__E2E_TOKEN__/<token>}"
  done
  printf '%s\n' "$line" >"$file"
}
#}}}: write_cmd

run_case() { #{{{
  # Usage: run_case <name> <expected_rc> <timeout_secs> <cmd> [args...]
  # Always returns 0: one failed case must not stop the run.
  local name="$1" expected="$2" secs="$3" file start rc=0 limit=()
  shift 3
  if is_skipped "$name"; then
    skip_case "$name"
    return 0
  fi

  case_begin "$name"
  file="${CASE_FILE[$name]}"
  write_cmd "${file}.cmd" "$@"
  # --foreground: Ctrl-C must still reach the command.
  command -v timeout >/dev/null 2>&1 && limit=(timeout --foreground "$secs")

  start=$SECONDS
  "${limit[@]}" "$@" </dev/null >"${file}.out" 2>"${file}.err" || rc=$?
  record_result "$name" "$rc" "$expected" "$((SECONDS - start))"
  ((rc == 124 && ${#limit[@]} > 0)) && echo "      timed out after ${secs}s"
  return 0
}
#}}}: run_case

case_ran() { [[ "${CASE_STATUS[$1]:-SKIP}" != "SKIP" ]]; }

expect() { #{{{
  # Usage: expect <name> <fixed string>; must be in the case's stdout or stderr.
  case_ran "$1" || return 0
  grep -qaF -- "$2" "${CASE_FILE[$1]}.out" "${CASE_FILE[$1]}.err" ||
    fail_case "$1" "output does not contain: $2"
}
#}}}: expect

expect_not() { #{{{
  case_ran "$1" || return 0
  if grep -qaF -- "$2" "${CASE_FILE[$1]}.out" "${CASE_FILE[$1]}.err"; then
    fail_case "$1" "output must not contain: $2"
  fi
}
#}}}: expect_not

expect_json() { #{{{
  # Usage: expect_json <name> <jq filter>; stdout only, that is the contract.
  case_ran "$1" || return 0
  jq -e "$2" "${CASE_FILE[$1]}.out" >/dev/null 2>&1 ||
    fail_case "$1" "JSON on stdout does not satisfy: $2"
}
#}}}: expect_json

expect_plain() { #{{{
  # Without a terminal, main.sh must not write any control codes.
  case_ran "$1" || return 0
  local files=("${CASE_FILE[$1]}.out" "${CASE_FILE[$1]}.err")
  grep -qaF -- $'\033' "${files[@]}" && fail_case "$1" "output contains escape codes"
  grep -qaF -- $'\r' "${files[@]}" && fail_case "$1" "output contains carriage returns"
  return 0
}
#}}}: expect_plain

expect_file() { #{{{
  # Usage: expect_file <name> <file> <fixed string> <what is missing>
  case_ran "$1" || return 0
  grep -qaF -- "$3" "$2" 2>/dev/null || fail_case "$1" "$(basename "$2") has no $4"
}
#}}}: expect_file

file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null; }

interrupt_when_logged() { #{{{
  # Usage: interrupt_when_logged <secs> <text> <file prefix> <cmd> [args...]
  # Start the command, wait up to <secs> for a new line with <text> in
  # LOG_FILE, then press "Ctrl-C". Returns the command's exit code, or 124 when
  # the text never showed up.
  local secs="$1" text="$2" file="$3" offset=0
  shift 3
  [[ -f "$LOG_FILE" ]] && offset=$(($(wc -c <"$LOG_FILE")))
  (
    # A plain background job of a script ignores SIGINT. Job control gives it
    # default signals and its own process group, as in an interactive shell.
    set -m
    "$@" </dev/null >"${file}.out" 2>"${file}.err" &
    pid=$!
    set +m
    # If this check is aborted, don't leave the group behind.
    trap 'kill -TERM -- "-$pid"' EXIT

    stop_group() {
      # Bounded: a command that ignores Ctrl-C must not hang the run.
      local polls=60
      while kill -0 "$pid" && ((polls-- > 0)); do sleep 1; done
      kill -0 "$pid" && kill -KILL -- "-$pid"
      wait "$pid"
    }

    seen=false
    for ((i = 0; i < secs; i++)); do
      # The log was rotated: the offset belongs to the old file.
      [[ -f "$LOG_FILE" ]] && ((offset > $(wc -c <"$LOG_FILE"))) && offset=0
      if tail -c +"$((offset + 1))" "$LOG_FILE" | grep -F -- "$text" >/dev/null; then
        seen=true
        break
      fi
      kill -0 "$pid" || break
      sleep 1
    done

    if [[ "$seen" == true ]]; then
      sleep "$E2E_INTERRUPT_DELAY"
      kill -INT -- "-$pid"
      stop_group
      rc=$?
    elif kill -0 "$pid"; then
      echo "      '$text' not logged within ${secs}s, command killed"
      kill -INT -- "-$pid"
      stop_group
      rc=124
    else
      echo "      command ended before '$text' was logged"
      wait "$pid"
      rc=$?
    fi
    trap - EXIT
    exit "$rc"
  ) 2>/dev/null
}
#}}}: interrupt_when_logged

capture_signature() { #{{{
  # Remember the runner group signature for the leak scan; never print it.
  local signature
  signature="$(sed -n 's/^ECS_INSTANCE_ATTRIBUTES=//p' "$ECS_CONFIG_DIR/ecs.config" 2>/dev/null |
    jq -r '.sg_runner_group_signature // empty' 2>/dev/null)"
  [[ -n "$signature" ]] && E2E_SIGNATURES+=("$signature")
  return 0
}
#}}}: capture_signature

has_unmasked() { #{{{
  # Usage: has_unmasked <file> <ERE of a field>; true when a value follows the
  # field that is not masked. main.sh masks as "****", or as "abcd****" when the
  # secret has 16 characters or more. No `grep -q` on the right: it would end
  # early and pipefail would report the broken pipe.
  grep -aoE -- "${2}[^\"[:space:],}]+" "$1" | grep -avE -- "${2}[^*]{0,4}[*]{4}\$" >/dev/null
}
#}}}: has_unmasked

report_leak() { #{{{
  # Usage: report_leak <file> <kind>; name the kind of secret, never the value.
  LEAK_FOUND=true
  fail_case leak-scan "$2 found in $(basename "$1")"
}
#}}}: report_leak

leak_scan() { #{{{
  local file signature mode start=$SECONDS
  case_begin leak-scan
  rm -f "$E2E_OUT/SCAN_CLEAN"
  CASE_STATUS[leak-scan]="PASS"

  if [[ -f "$LOG_FILE" ]]; then
    mode="$(file_mode "$LOG_FILE")"
    [[ "$mode" == "600" ]] || fail_case leak-scan "$LOG_FILE has mode ${mode:-unknown}, expected 600"
  else
    fail_case leak-scan "$LOG_FILE does not exist, nothing was logged"
  fi
  for file in "$LOG_FILE" "${LOG_FILE}.1"; do
    [[ -f "$file" ]] || continue
    cp "$file" "$E2E_OUT/" || fail_case leak-scan "could not copy $file"
  done

  while IFS= read -r -d '' file; do
    # Secrets go in through a pipe: arguments are visible in `ps`.
    [[ -n "$SG_NODE_TOKEN" ]] &&
      grep -qaF -f <(printf '%s\n' "$SG_NODE_TOKEN") -- "$file" &&
      report_leak "$file" "node token"
    for signature in "${E2E_SIGNATURES[@]}"; do
      if grep -qaF -f <(printf '%s\n' "$signature") -- "$file"; then
        report_leak "$file" "runner group signature"
        break
      fi
    done
    if has_unmasked "$file" '"SSMActivationCode": *"' ||
      has_unmasked "$file" 'SSM_ACTIVATION_CODE=' ||
      has_unmasked "$file" '--activation-code +"?'; then
      report_leak "$file" "SSM activation code"
    fi
    has_unmasked "$file" '"SSMActivationId": *"' && report_leak "$file" "SSM activation ID"
  done < <(find "$E2E_OUT" -type f -print0)

  LEAK_SCANNED=true
  [[ "${CASE_STATUS[leak-scan]}" == "PASS" ]] && echo "PASS  leak-scan  $((SECONDS - start))s"
  if [[ "$LEAK_FOUND" == true ]]; then
    printf '\nWARNING: a secret leaked. %s now contains it:\n' "$E2E_OUT"
    echo "do not share that folder, and rotate the runner node token."
  else
    # Marks the results as safe to copy off the host (see infra/connect.sh).
    : >"$E2E_OUT/SCAN_CLEAN" || fail_case leak-scan "could not write SCAN_CLEAN"
  fi
  return 0
}
#}}}: leak_scan

summary() { #{{{
  # Counts and failed cases; returns 1 when any case failed.
  local name pass=0 skip=0 failed=()
  for name in "${CASE_ORDER[@]}"; do
    case "${CASE_STATUS[$name]}" in
    PASS) pass=$((pass + 1)) ;;
    SKIP) skip=$((skip + 1)) ;;
    *) failed+=("$name") ;;
    esac
  done
  printf '\n%s passed, %s failed, %s skipped\n' "$pass" "${#failed[@]}" "$skip"
  ((${#failed[@]} == 0)) && return 0
  printf '  FAIL  %s\n' "${failed[@]}"
  return 1
}
#}}}: summary

#}}}: Harness

#{{{ Safety gate

safety_gate() { #{{{
  # Print everything that is wrong with this host; 1 when anything is.
  # E2E_SKIP_HOST_CHECKS is for the bats tests only, which source this file and
  # never run the real cases. Never set it on a host.
  [[ "${E2E_SKIP_HOST_CHECKS:-}" == "true" ]] && return 0
  local problems=() cmd config

  [[ "$(uname -s)" == "Linux" ]] || problems+=("This is not Linux.")
  ((EUID == 0)) || problems+=("Not running as root.")
  [[ -d /run/systemd/system ]] || problems+=("systemd is not running (/run/systemd/system is missing).")
  for cmd in docker jq; do
    command -v "$cmd" >/dev/null 2>&1 || problems+=("Command not installed: $cmd")
  done
  # `clean` deletes /etc/ecs whatever ECS_CONFIG_DIR says, so check both.
  for config in "$ECS_CONFIG_DIR/ecs.config" /etc/ecs/ecs.config; do
    if [[ -e "$config" ]]; then
      problems+=("This host is already a runner ($config exists). Use a fresh host.")
      break
    fi
  done
  [[ "${E2E_CONFIRM:-}" == "disposable" ]] ||
    problems+=("E2E_CONFIRM=disposable is not set. This script registers and deregisters a runner, deletes the local runner setup under /etc/ecs, /var/lib/ecs and /var/lib/amazon/ssm, and stops docker briefly. Set it only on a host you can throw away.")

  ((${#problems[@]} == 0)) && return 0
  echo "Refusing to run, nothing was changed:" >&2
  printf '  - %s\n' "${problems[@]}" >&2
  return 1
}
#}}}: safety_gate

read_inputs() { #{{{
  local var missing=()
  if [[ -z "$SG_NODE_TOKEN" && -t 0 ]]; then
    read -rs -p "Runner node token: " SG_NODE_TOKEN
    echo
  fi
  for var in SG_NODE_TOKEN SG_ORG SG_RUNNER_GROUP; do
    [[ -n "${!var:-}" ]] || missing+=("$var")
  done
  ((${#missing[@]} == 0)) && return 0
  echo "Not set: ${missing[*]} (see --help)" >&2
  return 1
}
#}}}: read_inputs

#}}}: Safety gate

#{{{ Real-host cases

run_main() { #{{{
  # Usage: run_main <name> <expected_rc> <timeout_secs> <main.sh args...>
  local name="$1" expected="$2" secs="$3"
  shift 3
  run_case "$name" "$expected" "$secs" bash "$E2E_MAIN" "$@"
}
#}}}: run_main

case_deregister() { #{{{
  run_main "$1" 0 300 deregister "${REG[@]}"
  expect "$1" "Deregistered runner"
}
#}}}: case_deregister

case_register_quiet_syslog() { #{{{
  local name="register-quiet-syslog" since journal
  since="$(date '+%Y-%m-%d %H:%M:%S')"
  run_main "$name" 0 900 register "${REG[@]}" --quiet --syslog
  capture_signature
  expect "$name" "Registered runner"
  expect_not "$name" "Fetching registration data"

  case_ran "$name" && command -v journalctl >/dev/null 2>&1 || return 0
  journal="${CASE_FILE[$name]%/*}/$(printf '%02d' "$CASE_COUNT")-journal.txt"
  journalctl --sync >/dev/null 2>&1
  journalctl -t sg-runner --since "$since" --no-pager >"$journal" 2>&1
  expect_file "$name" "$journal" "Registered runner" "'Registered runner' line"
}
#}}}: case_register_quiet_syslog

case_register_tty() { #{{{
  local name="register-tty" typescript command
  if ! is_skipped "$name" && ! script --version 2>/dev/null | grep -F util-linux >/dev/null; then
    skip_case "$name" "util-linux script not found"
    return 0
  fi
  next_file "$name" .typescript
  typescript="$REPLY"
  # script writes the command line into the typescript header, so the token is
  # passed as a variable that only the inner shell expands.
  printf -v command '%q ' bash "$E2E_MAIN" register --organization "$SG_ORG" --runner-group "$SG_RUNNER_GROUP"
  # shellcheck disable=SC2016 # expanded by the inner shell, see above
  command+='--sg-node-token "$E2E_TTY_TOKEN"'
  # printf %q may produce bash-only quoting, and TERM=dumb has no spinner.
  E2E_TTY_TOKEN="$SG_NODE_TOKEN" SHELL=/bin/bash TERM=xterm \
    run_case "$name" 0 900 script -qefc "$command" "$typescript"
  capture_signature
  # A terminal turns every \n into \r\n, so look for the spinner's own redraw.
  expect_file "$name" "$typescript" $'\r\033[K' "spinner redraw"
  expect_file "$name" "$typescript" "[6/6]" "'[6/6]' step line"
}
#}}}: case_register_tty

case_interrupt() { #{{{
  local name="interrupt" start=$SECONDS rc
  if is_skipped "$name"; then
    skip_case "$name"
    return 0
  fi
  case_begin "$name"
  write_cmd "${CASE_FILE[$name]}.cmd" bash "$E2E_MAIN" register "${REG[@]}"
  interrupt_when_logged 300 "Verifying registration of this runner" "${CASE_FILE[$name]}" \
    bash "$E2E_MAIN" register "${REG[@]}"
  rc=$?
  record_result "$name" "$rc" 130 "$((SECONDS - start))"
  capture_signature
  expect "$name" "Interrupted, shutting down"
  sleep 3
  if pgrep -f ecs-anywhere-install.sh >/dev/null; then
    fail_case "$name" "ecs-anywhere-install.sh is still running"
  fi
}
#}}}: case_interrupt

start_docker() { #{{{
  # Undo case_status_docker_down; also called on exit, in case it was aborted.
  [[ "$DOCKER_STOPPED" == true ]] || return 0
  systemctl start docker || return 1
  DOCKER_STOPPED=false
}
#}}}: start_docker

case_status_docker_down() { #{{{
  local name="status-docker-down" state
  if is_skipped "$name"; then
    skip_case "$name"
    return 0
  fi
  DOCKER_STOPPED=true
  # The socket too: any docker command would start the service through it.
  systemctl stop docker.socket docker.service >/dev/null 2>&1
  state="$(systemctl is-active docker)"
  run_main "$name" 1 120 status
  expect "$name" "docker"
  expect "$name" "inactive"
  [[ "$state" == "active" ]] && fail_case "$name" "docker could not be stopped"
  [[ "$(systemctl is-active docker)" == "active" ]] && fail_case "$name" "docker is running again"
  start_docker || fail_case "$name" "docker could not be started again"
}
#}}}: case_status_docker_down

run_all_cases() { #{{{
  REG=(--sg-node-token "$SG_NODE_TOKEN" --organization "$SG_ORG" --runner-group "$SG_RUNNER_GROUP")

  run_main help 0 120 --help
  expect help "Exit codes:"

  run_main usage-error 2 120 register --organization x
  expect usage-error "are required"
  expect usage-error "--help"

  run_main status-unregistered 1 120 status
  expect status-unregistered "ecs-agent"
  expect status-unregistered "not running"
  expect_plain status-unregistered

  run_main info-unregistered 0 120 info
  expect info-unregistered "not registered"

  run_main status-json-unregistered 1 120 status --json
  expect_json status-json-unregistered '.healthy == false'

  run_main register 0 900 register "${REG[@]}"
  capture_signature
  expect register "[6/6] Verifying registration of this runner"
  expect register "Registered runner"
  expect_plain register

  run_main status 0 120 status
  expect status "ecs-agent"
  expect status "healthy"

  run_main status-json 0 120 status --json
  expect_json status-json '.healthy == true and .containers["ecs-agent"].health == "healthy"'

  run_main info 0 120 info
  expect info "Runner group"
  expect info "$SG_RUNNER_GROUP"

  run_main info-json 0 120 info --json
  expect_json info-json '.registration.registered == true'

  run_main register-again 0 900 register "${REG[@]}"
  expect register-again "Runner already registered"

  case_deregister deregister

  run_main register-debug 0 900 register "${REG[@]}" --debug
  capture_signature
  expect register-debug "DEBUG:"
  expect register-debug "==> [1/6] Fetching registration data"
  case_deregister deregister-after-debug

  case_register_quiet_syslog
  case_deregister deregister-after-quiet

  case_register_tty
  case_deregister deregister-after-tty

  case_interrupt
  case_deregister deregister-after-interrupt

  run_main wrong-token 3 120 register --sg-node-token "e2e-invalid-token-0000000000000000" \
    --organization "$SG_ORG" --runner-group "$SG_RUNNER_GROUP"
  expect wrong-token "Could not fetch registration data"

  run_main clean 0 300 clean
  expect clean "Local setup cleaned"
  [[ -e "$ECS_CONFIG_DIR/ecs.config" ]] && fail_case clean "$ECS_CONFIG_DIR/ecs.config still exists"

  case_status_docker_down

  leak_scan
}
#}}}: run_all_cases

#}}}: Real-host cases

#{{{ Main

on_exit() { #{{{
  local rc=$?
  trap - EXIT
  start_docker || echo "docker could not be started again: systemctl start docker" >&2

  summary || ((rc != 0)) || rc=1
  echo "Results: $E2E_OUT"

  if [[ "$LEAK_SCANNED" != true ]]; then
    echo "The run did not finish and the results were not scanned for secrets: do not share them."
  elif [[ "$LEAK_FOUND" == true ]]; then
    echo "The results contain a secret: do not share them, and rotate the node token."
  elif ((rc == 0)); then
    if (umask 077 && tar -czf "${E2E_OUT}.tar.gz" -C "$(dirname "$E2E_OUT")" "$(basename "$E2E_OUT")"); then
      chmod 600 "${E2E_OUT}.tar.gz"
      echo "Send this file back: ${E2E_OUT}.tar.gz"
    else
      rc=1
    fi
  else
    echo "No secrets were found, so the results directory can be sent back to look into the failures."
  fi

  if [[ -e "$ECS_CONFIG_DIR/ecs.config" ]]; then
    printf '\nThis host is still registered. Clean up with one of:\n'
    printf '  bash %q deregister --sg-node-token <token> --organization %q --runner-group %q\n' \
      "$E2E_MAIN" "${SG_ORG:-}" "${SG_RUNNER_GROUP:-}"
    printf '  bash %q clean   (local only, the runner stays listed on the platform)\n' "$E2E_MAIN"
  fi

  cat <<'TEXT'

Two checks need a person at a terminal:
  1. Run one `register` by hand and look at the spinner and the step lines.
  2. During "Verifying registration", press Ctrl-C once: the prompt must return
     at once.
Deregister (or `clean`) afterwards.
TEXT
  exit "$rc"
}
#}}}: on_exit

usage() { #{{{
  # The header comment, up to the first line that is not a comment.
  sed -n '3,/^[^#]/p' "$E2E_SELF" | sed -n 's/^# \{0,1\}//p'
}
#}}}: usage

main_e2e() { #{{{
  local entry var
  case "${1:-}" in
  "") ;;
  --list)
    for entry in "${CASES[@]}"; do
      printf '  %-28s %s\n' "${entry%%|*}" "${entry#*|}"
    done
    return 0
    ;;
  -h | --help) usage; return 0 ;;
  # Not echoed: it could be a token somebody passed by mistake.
  *) echo "Unknown argument (see --help)" >&2; return 2 ;;
  esac

  safety_gate || return 1
  read_inputs || return 2

  # The cases check main.sh's own defaults and argument handling, so nothing it
  # reads from the environment may leak in, least of all the token.
  export -n SG_NODE_TOKEN
  unset ORGANIZATION_ID ORGANIZATION_NAME RUNNER_GROUP_ID RUNNER_ID RUN_ID \
    LOG_DEBUG LOG_LEVEL LOG_SYSLOG FORCE_PASS NO_CLEAN_ON_FAIL SG_SKIP_ROOT_CHECK

  for var in E2E_OUT E2E_MAIN LOG_FILE ECS_CONFIG_DIR; do
    [[ "${!var}" == /* ]] || printf -v "$var" '%s/%s' "$PWD" "${!var#./}"
  done
  harness_init || return 1
  # `clean` also deletes ./volumes, ./db-state and the like: run it where there
  # are none.
  cd "$E2E_OUT" || return 1

  trap on_exit EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  echo "Results go to $E2E_OUT; a full run takes a while."
  run_all_cases
}
#}}}: main_e2e

#}}}: Main

# Only run when executed directly; the bats tests source this file.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main_e2e "$@"
fi
