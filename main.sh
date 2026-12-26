#!/bin/bash
#
# Register external instance to Stackguardian platform.

set -o pipefail

#{{{ Environment variables

## main
CONTAINER_ORCHESTRATOR=
LOG_DEBUG=${LOG_DEBUG:=false}
CGROUPSV2_PREVIEW=${CGROUPSV2_PREVIEW:=false}
SG_BASE_API=${SG_BASE_API:="https://api.app.stackguardian.io/api/v1"}
# NO_PROXY bypasses proxy for AWS ECS/SSM addresses; user-supplied values are appended.
NO_PROXY="169.254.169.254,169.254.170.2,/var/run/docker.sock"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
LOG_FILE="${LOG_FILE:=/var/log/sg_runner.log}"
readonly LOG_FILE

# static
# readonly COMMANDS=("jq" "crontab")
readonly COMMANDS=("jq")
readonly CONTAINER_ORCHESTRATORS=("docker")
readonly SG_DOCKER_NETWORK="sg-net"

# Filesystem locations (overridable for testing; default to production paths)
ECS_CONFIG_DIR="${ECS_CONFIG_DIR:=/etc/ecs}"
ECS_LOG_DIR="${ECS_LOG_DIR:=/var/log/ecs}"
ECS_DATA_DIR="${ECS_DATA_DIR:=/var/lib/ecs/data}"
ECS_EXEC_DEPS_DIR="${ECS_EXEC_DEPS_DIR:=/var/lib/ecs/deps/execute-command}"
REGISTRATION_DIR="${REGISTRATION_DIR:=/var/log/registration}"
ECS_INSTALL_SCRIPT="${ECS_INSTALL_SCRIPT:=/tmp/ecs-anywhere-install.sh}"
# How long to wait for a healthy ECS agent once the installer has finished.
ECS_AGENT_HEALTH_TIMEOUT="${ECS_AGENT_HEALTH_TIMEOUT:=300}"
ECS_AGENT_POLL_INTERVAL="${ECS_AGENT_POLL_INTERVAL:=5}"
readonly ECS_CONFIG_DIR ECS_LOG_DIR ECS_DATA_DIR ECS_EXEC_DEPS_DIR REGISTRATION_DIR ECS_INSTALL_SCRIPT

# diagnostics
SG_DIAGNOSTIC_DIR="${SG_DIAGNOSTIC_DIR:=/var/lib/sg-runner}"
readonly SG_DIAGNOSTIC_DIR
readonly SG_DIAGNOSTIC_FILE="${SG_DIAGNOSTIC_DIR}/diagnostic.json"
readonly SG_DIAGNOSTIC_TMP_FILE="${SG_DIAGNOSTIC_DIR}/diagnostic.json.tmp"

# Environment variables can be overridden via command line:
# LOG_DEBUG=true ./main.sh register ...

## exit codes (see show_help)
readonly EXIT_FAILURE=1      # anything not covered below
readonly EXIT_USAGE=2        # invalid command, flag or argument
readonly EXIT_API=3          # StackGuardian API call failed
readonly EXIT_DOWNLOAD=4     # ECS Anywhere install script download failed
readonly EXIT_AGENT=5        # installer/agent failed or never became healthy
readonly EXIT_ENV=6          # host not suitable (root, systemd, commands, orchestrator)
readonly EXIT_INTERRUPTED=130

## colors (emptied by log_init when output isn't a terminal or NO_COLOR is set)
C_RED_BOLD=$'\033[1;31m'
C_RED=$'\033[0;31m'
C_GREEN_BOLD=$'\033[1;32m'
C_GREEN=$'\033[0;32m'
C_YELLOW_BOLD=$'\033[1;33m'
C_MAGENTA_BOLD=$'\033[1;35m'
C_CYAN=$'\033[36m'
C_DIM=$'\033[2m'
C_RESET=$'\033[0m'
C_BOLD=$'\033[1m'

init_diagnostic_dir() { #{{{
  if [[ ! -d "$SG_DIAGNOSTIC_DIR" ]]; then
    mkdir -p "$SG_DIAGNOSTIC_DIR"
    chmod 700 "$SG_DIAGNOSTIC_DIR"
  fi

  if [[ ! -e "$SG_DIAGNOSTIC_FILE" ]]; then
    touch "$SG_DIAGNOSTIC_FILE"
    chmod 600 "$SG_DIAGNOSTIC_FILE"
    echo "{}" >"$SG_DIAGNOSTIC_FILE"
  fi
}
#}}}: init_diagnostic_dir

#}}}: Environment variables

#{{{ Logging
#
# Every message goes through log(): it is appended (timestamped, tagged with
# the run ID, secrets masked) to LOG_FILE at every level, optionally sent to
# syslog, and printed to the console fd when LOG_LEVEL allows it.
#
# Long-running work goes through step(): the command runs in the foreground of
# the current shell (so globals, die and exit behave normally) with its output
# captured to LOG_FILE, while only the spinner runs in the background.

LOG_ROTATE_BYTES="${LOG_ROTATE_BYTES:=5242880}"
LOG_LEVEL="${LOG_LEVEL:=info}"           # console only: error|warn|info|debug
LOG_SYSLOG="${LOG_SYSLOG:=false}"        # also send log lines to syslog/journald
LOG_HEARTBEAT_SECS="${LOG_HEARTBEAT_SECS:=30}" # non-TTY progress line interval
LOG_SINK_WAIT_SECS="${LOG_SINK_WAIT_SECS:=5}"  # max wait for a finished step's output
[[ -n "${RUN_ID:-}" ]] || printf -v RUN_ID '%04x%04x' "$RANDOM" "$RANDOM"
LOG_CONSOLE_FD=2   # dup of the original stderr once log_init has run
LOG_TTY=false      # console is an interactive terminal
LOG_TO_FILE=true   # false for read-only commands run from cron (status/info)
_LOG_INITIALIZED=false
_LOG_UTF8=false
_LOG_SECRETS=()
_SPINNER_PID=
_STEP_MSG=
_STEP_LABEL=      # _STEP_MSG with the [n/N] counter, as displayed
_STEP_INDEX=0
_STEP_TOTAL=0
_SPINNER_COLS=80
_STEP_START=
_STEP_STATUS_FILE=
_STEP_LAST_STATUS=
_STEP_HEARTBEAT_AT=
_USAGE_ERROR=false
_REPORTING_ERROR=false

is_debug() { [[ "${LOG_DEBUG,,}" == "true" || "${LOG_LEVEL,,}" == "debug" ]]; }

_log_shows() { #{{{
  # Usage: _log_shows <LEVEL>; true when LEVEL should reach the console.
  local want have
  case "$1" in
  DEBUG) want=0 ;;
  INFO | STEP) want=1 ;;
  WARN) want=2 ;;
  *) want=3 ;;
  esac
  if is_debug; then
    have=0
  else
    case "${LOG_LEVEL,,}" in
    warn | warning) have=2 ;;
    error) have=3 ;;
    *) have=1 ;;
    esac
  fi
  ((want >= have))
}
#}}}: _log_shows

log_init() { #{{{
  [[ "$_LOG_INITIALIZED" == true ]] && return 0
  _LOG_INITIALIZED=true

  exec {LOG_CONSOLE_FD}>&2

  [[ -t "$LOG_CONSOLE_FD" && "${TERM:-dumb}" != "dumb" ]] && LOG_TTY=true
  [[ "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" =~ [Uu][Tt][Ff]-?8 ]] && _LOG_UTF8=true

  if [[ -n "${NO_COLOR:-}" || ! -t 1 || ! -t "$LOG_CONSOLE_FD" ]]; then
    C_RED_BOLD="" C_RED="" C_GREEN_BOLD="" C_GREEN="" C_YELLOW_BOLD=""
    C_MAGENTA_BOLD="" C_CYAN="" C_DIM="" C_RESET="" C_BOLD=""
  fi

  if [[ "${LOG_SYSLOG,,}" == "true" ]] && ! command -v logger >/dev/null 2>&1; then
    LOG_SYSLOG=false
  fi

  [[ "$LOG_TO_FILE" == true ]] || return 0
  {
    if [[ -f "$LOG_FILE" ]] && (($(wc -c <"$LOG_FILE") > LOG_ROTATE_BYTES)); then
      mv -f "$LOG_FILE" "${LOG_FILE}.1"
      chmod 600 "${LOG_FILE}.1"
    fi
    touch "$LOG_FILE"
    chmod 600 "$LOG_FILE"
  } 2>/dev/null
  return 0
}
#}}}: log_init

log_secret_register() { #{{{
  # Mask these values in everything written to the console or LOG_FILE.
  # Values under 8 chars are skipped: no real secret is that short, and
  # masking e.g. "t" would garble every message.
  local value
  for value in "$@"; do
    [[ "$value" == "null" ]] || ((${#value} < 8)) && continue
    _LOG_SECRETS+=("$value")
  done
  return 0
}
#}}}: log_secret_register

_mask() { #{{{
  # Usage: _mask <out_var> <text>
  local _m_text="$2" _m_secret _m_rep
  for _m_secret in "${_LOG_SECRETS[@]}"; do
    _m_rep="****"
    ((${#_m_secret} >= 16)) && _m_rep="${_m_secret:0:4}****"
    _m_text="${_m_text//"$_m_secret"/"$_m_rep"}"
  done
  printf -v "$1" '%s' "$_m_text"
}
#}}}: _mask

redact_json() { #{{{
  # Mask string values of sensitive-looking keys; a backstop for secrets that
  # were never registered. Text that looks like JSON but does not parse (e.g. a
  # truncated response) can't be masked by key, so it is never printed; other
  # text (an HTML error page) is cut to one short line.
  local json="$1" redacted start
  if redacted="$(jq -c '
    def walk(f): . as $in
      | if type == "object" then reduce keys_unsorted[] as $k ({}; . + {($k): ($in[$k] | walk(f))}) | f
        elif type == "array" then map(walk(f)) | f
        else f end;
    walk(if type == "object" then with_entries(
      if (.key | test("token|secret|password|activation|signature|apikey|authorization"; "i"))
        and (.value | type == "string")
      then .value = "****" else . end) else . end)
  ' <<<"$json" 2>/dev/null)"; then
    printf '%s\n' "$redacted"
    return 0
  fi

  start="${json#"${json%%[![:space:]]*}"}"
  if [[ "$start" == "{"* || "$start" == "["* ]]; then
    printf '<unparseable JSON response, %s bytes, not logged>\n' "$(($(printf '%s' "$json" | wc -c)))"
  else
    json="${json//$'\n'/ }"
    printf '%s\n' "${json:0:300}"
  fi
}
#}}}: redact_json

_log_file() { #{{{
  # Usage: _log_file <LEVEL> <text>; one timestamped line per text line.
  [[ "$LOG_TO_FILE" == true ]] || return 0
  local text ts line
  _mask text "$2"
  printf -v ts '%(%Y-%m-%dT%H:%M:%S%z)T' -1
  while IFS= read -r line; do
    printf '%s %s %-5s %s\n' "$ts" "$RUN_ID" "$1" "$line"
  done <<<"$text" 2>/dev/null >>"$LOG_FILE"
  return 0
}
#}}}: _log_file

_log_syslog() { #{{{
  # Usage: _log_syslog <LEVEL> <masked text>; opt-in via --syslog.
  [[ "${LOG_SYSLOG,,}" == "true" && "$LOG_TO_FILE" == true ]] || return 0
  local priority
  case "$1" in
  DEBUG) priority="debug" ;;
  WARN) priority="warning" ;;
  ERROR) priority="err" ;;
  *) priority="info" ;;
  esac
  logger -t sg-runner -p "user.${priority}" -- "${RUN_ID} $2" 2>/dev/null
  return 0
}
#}}}: _log_syslog

_log_sink() { #{{{
  # Usage: _log_sink [LEVEL]; reads command output on stdin, masks it, stores
  # it in LOG_FILE as LEVEL (default OUT) and, with --debug, streams it to the
  # console.
  local level="${1:-OUT}" line masked
  while IFS= read -r line || [[ -n "$line" ]]; do
    _mask masked "$line"
    _log_file "$level" "$masked"
    is_debug && printf '%s\n' "$masked" >&"$LOG_CONSOLE_FD"
  done
  return 0
}
#}}}: _log_sink

_console() { #{{{
  # Usage: _console <text>; print a line without tearing the spinner.
  local resume=false
  if [[ -n "$_SPINNER_PID" ]]; then
    _spinner_stop
    resume=true
  fi
  printf '%s\n' "$1" >&"$LOG_CONSOLE_FD"
  [[ "$resume" == true ]] && _spinner_start
  return 0
}
#}}}: _console

log() { #{{{
  # Usage: log <DEBUG|INFO|WARN|ERROR> <message...>; always returns 0.
  local level="$1" msg prefix
  shift
  [[ "$_LOG_INITIALIZED" == true ]] || log_init
  _mask msg "$*"
  _log_file "$level" "$msg"
  _log_syslog "$level" "$msg"

  _log_shows "$level" || return 0
  case "$level" in
  DEBUG) prefix="${C_MAGENTA_BOLD}DEBUG:${C_RESET} " ;;
  WARN) prefix="${C_YELLOW_BOLD}WARN:${C_RESET} " ;;
  ERROR) prefix="${C_RED_BOLD}ERROR:${C_RESET} " ;;
  *) prefix="" ;;
  esac
  _console "${prefix}${msg}"
}
#}}}: log

log_debug() { log DEBUG "$@"; }
log_info() { log INFO "$@"; }
log_warn() { log WARN "$@"; }
log_error() { log ERROR "$@"; }

log_result() { #{{{
  # Final summary line of a command; shown even with --quiet.
  local msg mark
  [[ "$_LOG_INITIALIZED" == true ]] || log_init
  _mask msg "$*"
  [[ "$_LOG_UTF8" == true ]] && mark="✓" || mark="ok"
  _log_file INFO "${msg} (${SECONDS}s)"
  _log_syslog INFO "${msg} (${SECONDS}s)"
  _console "${C_GREEN_BOLD}${mark}${C_RESET} ${C_BOLD}${msg}${C_RESET} (${SECONDS}s)"
}
#}}}: log_result

log_var() { #{{{
  local value="${!1:-}"
  [[ -n "$value" && "$value" != "null" ]] && log_debug "${1}=${value}"
  return 0
}
#}}}: log_var

log_secret() { #{{{
  # Register the variable's value as a secret, then log its masked form.
  local value="${!1:-}"
  log_secret_register "$value"
  [[ -n "$value" && "$value" != "null" ]] && log_debug "${1}=${value}"
  return 0
}
#}}}: log_secret

_state_color() { #{{{
  # Usage: _state_color <ok|warn|fail|"">; REPLY = bold color for the state.
  case "${1:-}" in
  ok) REPLY="$C_GREEN_BOLD" ;;
  warn) REPLY="$C_YELLOW_BOLD" ;;
  fail) REPLY="$C_RED_BOLD" ;;
  *) REPLY="$C_BOLD" ;;
  esac
}
#}}}: _state_color

_spinner_line() { #{{{
  # Usage: _spinner_line <frame> <elapsed_secs> [status_file]
  # REPLY = the line to draw: "<frame> [n/N] msg [label: word · 45s]", where
  # only the status word is colored, or "<frame> [n/N] msg (45s)" without a
  # status. Kept within the terminal width (a wrapped line can't be redrawn).
  local frame="$1" elapsed="$2" status_file="${3:-}"
  local label="" word="" state="" sep="-" prefix plain tail=""
  [[ "$_LOG_UTF8" == true ]] && sep="·"
  [[ -n "$status_file" ]] && { IFS='|' read -r label word state <"$status_file"; } 2>/dev/null
  prefix="${frame} ${_STEP_LABEL}"

  if [[ -z "$word" ]]; then
    ((elapsed >= 3)) && tail=" (${elapsed}s)"
    plain="${prefix}${tail}"
    REPLY="${C_CYAN}${frame}${C_RESET} ${_STEP_LABEL}${tail}"
  else
    ((elapsed >= 3)) && tail=" ${sep} ${elapsed}s"
    plain="${prefix} [${label:+${label}: }${word}${tail}]"
    _state_color "$state"
    REPLY="${C_CYAN}${frame}${C_RESET} ${_STEP_LABEL} [${label:+${label}: }${REPLY}${word}${C_RESET}${tail}]"
  fi

  if ((${#plain} > _SPINNER_COLS - 1)); then
    REPLY="${plain:0:_SPINNER_COLS-1}"
  fi
}
#}}}: _spinner_line

_spinner_start() { #{{{
  [[ "$LOG_TTY" == true && -n "$_STEP_MSG" ]] && ! is_debug && _log_shows STEP || return 0
  local start="$_STEP_START" status_file="$_STEP_STATUS_FILE" fd="$LOG_CONSOLE_FD" frames
  if [[ "$_LOG_UTF8" == true ]]; then
    frames=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
  else
    frames=('|' '/' '-' '\')
  fi
  _SPINNER_COLS="$(tput cols 2>/dev/null || echo 80)"
  (
    trap 'exit 0' TERM
    local i=0
    while :; do
      _spinner_line "${frames[i]}" "$((SECONDS - start))" "$status_file"
      printf '\r\033[K%s' "$REPLY" >&"$fd"
      i=$(((i + 1) % ${#frames[@]}))
      sleep 0.1
    done
  ) >/dev/null 2>&1 &
  _SPINNER_PID=$!
}
#}}}: _spinner_start

_spinner_stop() { #{{{
  [[ -n "$_SPINNER_PID" ]] || return 0
  kill "$_SPINNER_PID" 2>/dev/null
  wait "$_SPINNER_PID" 2>/dev/null
  _SPINNER_PID=
  printf '\r\033[K' >&"$LOG_CONSOLE_FD"
}
#}}}: _spinner_stop

step_status() { #{{{
  # Usage: step_status <label> <word> [ok|warn|fail]; live detail for the
  # running step, e.g. `step_status agent starting warn`. On a terminal it is
  # drawn next to the spinner as [label: word · 45s] with only the word
  # colored; elsewhere it is a periodic heartbeat line. Logged (debug) on
  # every change.
  local label="$1" word="$2" state="${3:-}" text dots
  [[ -n "$_STEP_MSG" ]] || return 0
  text="${label:+${label}: }${word}"
  [[ -n "$_STEP_STATUS_FILE" ]] &&
    printf '%s|%s|%s\n' "$label" "$word" "$state" 2>/dev/null >"$_STEP_STATUS_FILE"
  [[ "$text" != "$_STEP_LAST_STATUS" ]] && log_debug "${_STEP_MSG}: ${text}"
  _STEP_LAST_STATUS="$text"

  if [[ "$LOG_TTY" != true ]] && ! is_debug && _log_shows STEP &&
    ((SECONDS - _STEP_HEARTBEAT_AT >= LOG_HEARTBEAT_SECS)); then
    [[ "$_LOG_UTF8" == true ]] && dots="…" || dots="..."
    printf '    %s %s (%ss)\n' "$dots" "$text" "$((SECONDS - _STEP_START))" >&"$LOG_CONSOLE_FD"
    _STEP_HEARTBEAT_AT=$SECONDS
  fi
  return 0
}
#}}}: step_status

step_plan() { #{{{
  # Usage: step_plan <total>; number the next steps [1/total], [2/total], ...
  # A single-step command needs no plan (and gets no counter).
  _STEP_TOTAL="$1"
  _STEP_INDEX=0
}
#}}}: step_plan

_step_begin() { #{{{
  _STEP_MSG="$1"
  _STEP_INDEX=$((_STEP_INDEX + 1))
  ((_STEP_INDEX > _STEP_TOTAL && _STEP_TOTAL > 0)) && _STEP_TOTAL=$_STEP_INDEX
  if ((_STEP_TOTAL > 1)); then
    _STEP_LABEL="[${_STEP_INDEX}/${_STEP_TOTAL}] $1"
  else
    _STEP_LABEL="$1"
  fi
  _STEP_START=$SECONDS
  _STEP_HEARTBEAT_AT=$SECONDS
  _STEP_LAST_STATUS=""
  _log_file STEP "$_STEP_LABEL"
  _log_shows STEP || return 0
  if is_debug; then
    printf '%s==>%s %s\n' "$C_BOLD" "$C_RESET" "$_STEP_LABEL" >&"$LOG_CONSOLE_FD"
  elif [[ "$LOG_TTY" == true ]]; then
    _STEP_STATUS_FILE="$(mktemp 2>/dev/null)"
    _spinner_start
  else
    printf '%s...\n' "$_STEP_LABEL" >&"$LOG_CONSOLE_FD"
  fi
}
#}}}: _step_begin

_step_end() { #{{{
  # Usage: _step_end <rc>; prints the ✓/✗ result line and closes the step.
  # Under --quiet only failures are printed.
  local rc="$1" elapsed mark
  [[ -n "$_STEP_MSG" ]] || return 0
  _spinner_stop
  [[ -n "$_STEP_STATUS_FILE" ]] && command rm -f "$_STEP_STATUS_FILE"
  _STEP_STATUS_FILE=""
  elapsed=$((SECONDS - _STEP_START))
  if ((rc == 0)); then
    # Done steps recede: green mark, the rest dim.
    [[ "$_LOG_UTF8" == true ]] && mark="✓" || mark="ok"
    _log_shows STEP &&
      printf '%s%s%s %s%s (%ss)%s\n' "$C_GREEN_BOLD" "$mark" "$C_RESET" \
        "$C_DIM" "$_STEP_LABEL" "$elapsed" "$C_RESET" >&"$LOG_CONSOLE_FD"
    _log_file STEP "${_STEP_LABEL}: ok (${elapsed}s)"
    _log_syslog STEP "${_STEP_LABEL}: ok (${elapsed}s)"
  else
    [[ "$_LOG_UTF8" == true ]] && mark="✗" || mark="FAIL"
    printf '%s%s%s %s (%ss)\n' "$C_RED_BOLD" "$mark" "$C_RESET" "$_STEP_LABEL" "$elapsed" >&"$LOG_CONSOLE_FD"
    _log_file STEP "${_STEP_LABEL}: failed with exit code ${rc} (${elapsed}s)"
    _log_syslog STEP "${_STEP_LABEL}: failed with exit code ${rc} (${elapsed}s)"
  fi
  _STEP_MSG=
}
#}}}: _step_end

_step_output_tail() { #{{{
  # Usage: _step_output_tail <byte_offset>; last command lines of this step.
  # Concurrent runs share LOG_FILE, so only lines with this run's ID count.
  [[ "$LOG_TO_FILE" == true && -r "$LOG_FILE" ]] || return 0
  local offset="$1"
  # Another run rotated the file: the offset belongs to the old one.
  ((offset > $(wc -c <"$LOG_FILE"))) && offset=0
  tail -c +"$((offset + 1))" "$LOG_FILE" |
    awk -v run_id="$RUN_ID" '$2 == run_id && $3 == "OUT" { sub(/^[^ ]+ [^ ]+ OUT +/, ""); print "    " $0 }' |
    tail -n 10 >&"$LOG_CONSOLE_FD"
}
#}}}: _step_output_tail

step() { #{{{
  # Usage: step <message> <command> [args...]; returns the command's exit code.
  local msg="$1" rc offset sink_fd sink_pid sink_polls
  shift
  log_init

  # Nested step: the outer one already owns the console line and the output.
  if [[ -n "$_STEP_MSG" ]]; then
    "$@"
    return
  fi

  offset=0
  [[ -f "$LOG_FILE" ]] && offset=$(($(wc -c <"$LOG_FILE" 2>/dev/null || echo 0)))

  _step_begin "$msg"
  exec {sink_fd}> >(_log_sink)
  sink_pid=$!
  "$@" >&"$sink_fd" 2>&1
  rc=$?
  exec {sink_fd}>&-
  _spinner_stop
  # A child the command left behind may still hold the pipe open, and the sink
  # only ends at EOF: give it a bounded time instead of waiting for that child.
  sink_polls=$((LOG_SINK_WAIT_SECS * 10))
  while kill -0 "$sink_pid" 2>/dev/null && ((sink_polls-- > 0)); do
    sleep 0.1
  done
  kill -0 "$sink_pid" 2>/dev/null || wait "$sink_pid" 2>/dev/null

  _step_end "$rc"
  ((rc != 0)) && ! is_debug && _step_output_tail "$offset"
  return "$rc"
}
#}}}: step

report_error() { #{{{
  # Send the error to the runner group, at most once per run. The run ID is
  # appended so the platform-side error can be matched to LOG_FILE lines.
  [[ "$_REPORTING_ERROR" == true ]] && return 0
  [[ -n "${ORGANIZATION_ID:-}" && -n "${RUNNER_GROUP_ID:-}" && -n "${SG_NODE_TOKEN:-}" ]] || return 0
  _REPORTING_ERROR=true
  update_runner_group "$1 (run ${RUN_ID})"
}
#}}}: report_error

die_code() { #{{{
  # Usage: die_code <exit_code> <message...>
  local code="$1" msg
  shift
  _mask msg "$*"
  _step_end "$code"
  log_error "$msg"
  report_error "$msg"
  exit "$code"
}
#}}}: die_code

die() { die_code "$EXIT_FAILURE" "$@"; }

die_usage() { #{{{
  _USAGE_ERROR=true
  die_code "$EXIT_USAGE" "$@"
}
#}}}: die_usage

_on_exit() { #{{{
  local rc=$?
  _step_end "$rc"
  _spinner_stop
  ((rc == 0 || rc == EXIT_INTERRUPTED)) && return
  if [[ "$_USAGE_ERROR" == true ]]; then
    printf "\n(Try %s%s --help%s for more information.)\n" "$C_BOLD" "$(basename "${0}")" "$C_RESET" >&"$LOG_CONSOLE_FD"
  elif [[ "$LOG_TO_FILE" == true ]] && is_debug; then
    printf "\n(Run %s. See %s for details.)\n" "$RUN_ID" "$LOG_FILE" >&"$LOG_CONSOLE_FD"
  elif [[ "$LOG_TO_FILE" == true ]]; then
    printf "\n(Run %s. See %s for details. Use --debug for verbose output.)\n" "$RUN_ID" "$LOG_FILE" >&"$LOG_CONSOLE_FD"
  fi
}
#}}}: _on_exit

_on_interrupt() { #{{{
  _spinner_stop
  # Move past the "^C" the terminal echoed, then close the open step.
  [[ "$LOG_TTY" == true ]] && printf '\n' >&"$LOG_CONSOLE_FD"
  _step_end "$EXIT_INTERRUPTED"
  log_warn "Interrupted, shutting down.."
  local pids
  mapfile -t pids < <(jobs -p)
  ((${#pids[@]} > 0)) && kill "${pids[@]}" 2>/dev/null
  # Die by SIGINT instead of exiting: a calling shell (make, a wrapper script,
  # a loop) only stops on Ctrl-C if its child was killed by the signal.
  trap - INT
  kill -INT "$$"
  exit "$EXIT_INTERRUPTED"
}
#}}}: _on_interrupt

#}}}: Logging

#{{{ Printing

show_help() { #{{{
  cat <<EOF

sg-runner is a script for registration of Private Runner Nodes on Stackguardian.

  More information available at: https://docs.stackguardian.io/docs/organisation_settings/private-runner-groups/

Examples:
  # Register new runner
  ./$(basename "$0") register --sg-node-token "some-token" --organization "demo-org" --runner-group "private-runner-group"

  # De-Register new runner
  ./$(basename "$0") deregister --sg-node-token "some-token" --organization "demo-org" --runner-group "private-runner-group"

Available commands:
  register [options]            Register new Private Runner
  deregister [options]          Deregister existing Private Runner
  status [--json]               Show health of services, the agent and resources (exit 1 on problems)
  info [--json]                 Show information about instance/registration
  prune                         Prune container system older than 10 days
  clean [options]               Clean local setup (no API calls)
  cgroupsv2 [enable|disable]    Manage cgroups versions (deprecated)

Options:
  --sg-node-token '': (required)
    The runner node token acquired from Stackguardian platform.

  --organization '': (required)
    The organization name on Stackguardian platform.

  --runner-group '': (required)
    The runner group where new runner will be registered.

  --http-proxy [hostname or IP address]:[port]
    The hostname (or IP address) and port of an HTTP and HTTPS proxy

  --no-proxy
    Comma separated hostname (or IP address)

  --no-clean-on-fail
    Do not clean up local setup in case of errors during registration.

  --debug
    Print more verbose output during command execution.

  --quiet
    Only print warnings, errors and the final result. The log file
    (${LOG_FILE}) always keeps everything.

  --syslog
    Also send log lines to syslog/journald (tag: sg-runner).

  --json
    status/info only: print the report as JSON on stdout.

  --force, -f
    Execute some commands with force. Skip some sections in case of errors.

Usage:
  ./$(basename "$0") <command> [options]

Exit codes:
  0    success
  1    other failure
  2    invalid command, flag or argument
  3    StackGuardian API call failed
  4    ECS Anywhere install script download failed
  5    ECS agent installation/registration failed or timed out
  6    host not suitable (root, systemd, required commands, container orchestrator)
  130  interrupted
EOF
}
#}}}: show_help

#{{{ Reports
#
# status/info/registration reports share one renderer: section titles, then
# rows of `<mark> <key> <value>` with the key column aligned. Marks follow the
# step lines (✓ ! ✗, or ok/WARN/FAIL without UTF-8) and colors follow
# log_init. Reports go to stdout; --quiet keeps only warn/fail rows and the
# summary; --json prints the same data as JSON instead.

REPORT_KEY_WIDTH=18
REPORT_JSON=false
REPORT_PROBLEMS=0
REPORT_WARNINGS=0
_REPORT_SECTIONS=0
# -g: stay global even when main.sh is sourced from inside a function.
declare -gA FACTS=()

_report_mark() { #{{{
  # Usage: _report_mark <ok|warn|fail|""> -> REPLY (colored, fixed width)
  local state="$1" text color=""
  [[ "$_LOG_INITIALIZED" == true ]] || log_init
  if [[ "$_LOG_UTF8" == true ]]; then
    case "$state" in
    ok) text="✓" ;;
    warn) text="!" ;;
    fail) text="✗" ;;
    *) text=" " ;;
    esac
  else
    case "$state" in
    ok) text="ok  " ;;
    warn) text="WARN" ;;
    fail) text="FAIL" ;;
    *) text="    " ;;
    esac
  fi
  case "$state" in
  ok) color="$C_GREEN_BOLD" ;;
  warn) color="$C_YELLOW_BOLD" ;;
  fail) color="$C_RED_BOLD" ;;
  esac
  if [[ -n "$color" ]]; then
    REPLY="${color}${text}${C_RESET}"
  else
    REPLY="$text"
  fi
}
#}}}: _report_mark

_plural() { #{{{
  # Usage: _plural <n> <word>; "1 problem", "2 problems"
  if (($1 == 1)); then
    printf '%s %s' "$1" "$2"
  else
    printf '%s %ss' "$1" "$2"
  fi
}
#}}}: _plural

report_section() { #{{{
  [[ "$_LOG_INITIALIZED" == true ]] || log_init
  _log_shows INFO || return 0
  ((_REPORT_SECTIONS++ > 0)) && echo
  printf '%s%s%s%s\n' "$C_BOLD" "$C_DIM" "${1^^}" "$C_RESET"
}
#}}}: report_section

report_kv() { #{{{
  # Usage: report_kv <key> <primary> [ok|warn|fail] [secondary]
  # Key plain; primary value bold (in the state's color); secondary dim.
  local key="$1" primary="$2" state="${3:-}" secondary="${4:-}" mark
  [[ "$state" == "warn" || "$state" == "fail" ]] || _log_shows INFO || return 0
  _report_mark "$state"
  mark="$REPLY"
  _state_color "$state"
  primary="${REPLY}${primary}${C_RESET}"
  [[ -n "$secondary" ]] && primary+=" ${C_DIM}${secondary}${C_RESET}"
  printf '%s %-*s %s\n' "$mark" "$REPORT_KEY_WIDTH" "$key" "$primary"
}
#}}}: report_kv

report_check() { #{{{
  # Usage: report_check <ok|warn|fail> <name> <primary> [secondary]; counted
  # for the summary.
  case "$1" in
  warn) REPORT_WARNINGS=$((REPORT_WARNINGS + 1)) ;;
  fail) REPORT_PROBLEMS=$((REPORT_PROBLEMS + 1)) ;;
  esac
  report_kv "$2" "$3" "$1" "${4:-}"
}
#}}}: report_check

report_summary() { #{{{
  # Always shown, even with --quiet. Problems read red, warnings yellow.
  local text state
  if ((REPORT_PROBLEMS > 0)); then
    state="fail"
    text="${C_RED_BOLD}$(_plural "$REPORT_PROBLEMS" problem)${C_RESET}"
    ((REPORT_WARNINGS > 0)) &&
      text+=", ${C_YELLOW_BOLD}$(_plural "$REPORT_WARNINGS" warning)${C_RESET}"
  elif ((REPORT_WARNINGS > 0)); then
    state="warn"
    text="${C_YELLOW_BOLD}$(_plural "$REPORT_WARNINGS" warning)${C_RESET}"
  else
    state="ok"
    text="${C_GREEN_BOLD}All checks passed${C_RESET}"
  fi
  _log_shows INFO && echo
  _report_mark "$state"
  printf '%s %s\n' "$REPLY" "$text"
}
#}}}: report_summary

pct_state() { #{{{
  # Usage: pct_state <percent>; ok (<85), warn (>=85), fail (>=95), "" if unknown.
  [[ "$1" =~ ^[0-9]+$ ]] || return 0
  if (($1 >= 95)); then
    echo "fail"
  elif (($1 >= 85)); then
    echo "warn"
  else
    echo "ok"
  fi
}
#}}}: pct_state

#}}}: Reports

#{{{ Host facts

private_ip() { #{{{
  ip route | grep default | cut -d" " -f9
}
#}}}: private_ip

os_release() { #{{{
  # Usage: os_release [file]; PRETTY_NAME from os-release, or "unknown".
  local file="${1:-/etc/os-release}" name
  # shellcheck disable=SC1090
  name="$( (. "$file" && printf '%s' "${PRETTY_NAME:-}") 2>/dev/null)"
  printf '%s\n' "${name:-unknown}"
}
#}}}: os_release

public_ip() { #{{{
  local addr
  addr="$(curl --max-time 5 -fsS ifconfig.me 2>/dev/null)"
  printf '%s\n' "${addr:-unknown}"
}
#}}}: public_ip

host_uptime() { #{{{
  # Usage: host_uptime [file]; "3d 4h 12m" from /proc/uptime, else `uptime -p`.
  local file="${1:-/proc/uptime}" secs d h m up
  if read -r secs _ 2>/dev/null <"$file" && [[ "${secs%.*}" =~ ^[0-9]+$ ]]; then
    secs="${secs%.*}"
    d=$((secs / 86400))
    h=$((secs % 86400 / 3600))
    m=$((secs % 3600 / 60))
    if ((d > 0)); then
      printf '%dd %dh %dm\n' "$d" "$h" "$m"
    elif ((h > 0)); then
      printf '%dh %dm\n' "$h" "$m"
    else
      printf '%dm\n' "$m"
    fi
    return 0
  fi
  up="$(uptime -p 2>/dev/null)"
  if [[ "$up" == "up "* ]]; then
    printf '%s\n' "${up#up }"
  else
    echo "unknown"
  fi
}
#}}}: host_uptime

host_load() { #{{{
  # Usage: host_load [file]; "0.10 0.20 0.30" from /proc/loadavg, else uptime.
  local file="${1:-/proc/loadavg}" one five fifteen load
  if read -r one five fifteen _ 2>/dev/null <"$file"; then
    printf '%s %s %s\n' "$one" "$five" "$fifteen"
    return 0
  fi
  load="$(uptime 2>/dev/null | awk -F 'load averages?: ' 'NF > 1 {gsub(",", "", $2); print $2}')"
  printf '%s\n' "${load:-unknown}"
}
#}}}: host_load

collect_resource_facts() { #{{{
  # Fills FACTS[cores cpu_pct mem_* disk_*]; unknown values are left empty.
  local mem disk
  FACTS[cores]="$(nproc 2>/dev/null)"
  FACTS[cpu_pct]="$(top -bn1 2>/dev/null | grep "Cpu(s)" | awk '{printf "%.0f", $2 + $4}')"

  mem="$(free -b 2>/dev/null | awk '/^Mem:/ {
    printf "%.1fG %.1fG %.0f", $2 / 1073741824, $3 / 1073741824, ($2 > 0 ? $3 * 100 / $2 : 0)
  }')"
  read -r 'FACTS[mem_total]' 'FACTS[mem_used]' 'FACTS[mem_pct]' <<<"$mem"

  disk="$(df -P -h /var 2>/dev/null | awk 'NR == 2 {gsub("%", "", $5); print $2, $3, $5}')"
  read -r 'FACTS[disk_total]' 'FACTS[disk_used]' 'FACTS[disk_pct]' <<<"$disk"
  return 0
}
#}}}: collect_resource_facts

collect_host_facts() { #{{{
  FACTS[hostname]="${HOSTNAME:-$(hostname 2>/dev/null)}"
  FACTS[private_ip]="$(private_ip)"
  FACTS[public_ip]="$(public_ip)"
  FACTS[http_proxy]="${HTTP_PROXY:-}"
  FACTS[os]="$(os_release)"
  FACTS[uptime]="$(host_uptime)"
  FACTS[load]="$(host_load)"
  collect_resource_facts
}
#}}}: collect_host_facts

_usage_parts() { #{{{
  # Usage: _usage_parts <prefix>; from FACTS[<prefix>_*] sets
  # REPLY_PRIMARY="16%" and REPLY_SECONDARY="(1.2G / 7.7G)".
  local used="${FACTS[${1}_used]:-}" total="${FACTS[${1}_total]:-}" pct="${FACTS[${1}_pct]:-}"
  if [[ -z "$total" || -z "$pct" ]]; then
    REPLY_PRIMARY="unknown"
    REPLY_SECONDARY=""
  else
    REPLY_PRIMARY="${pct}%"
    REPLY_SECONDARY="(${used} / ${total})"
  fi
}
#}}}: _usage_parts

_usage_json() { #{{{
  # Usage: _usage_json <prefix>; {used,total,used_pct,state} from FACTS.
  local pct="${FACTS[${1}_pct]:-}"
  jq -n \
    --arg used "${FACTS[${1}_used]:-}" \
    --arg total "${FACTS[${1}_total]:-}" \
    --arg pct "$pct" \
    --arg state "$(pct_state "$pct")" \
    'def nn: if . == "" then null else . end;
    {used: ($used | nn), total: ($total | nn),
     used_pct: ($pct | tonumber? // null), state: ($state | nn)}'
}
#}}}: _usage_json

read_instance_attributes() { #{{{
  # Prints the ECS_INSTANCE_ATTRIBUTES JSON from ecs.config; 1 if missing.
  [[ -e "$ECS_CONFIG_DIR/ecs.config" ]] || return 1
  grep ECS_INSTANCE_ATTRIBUTES "$ECS_CONFIG_DIR/ecs.config" | cut -d "=" -f2-
}
#}}}: read_instance_attributes

load_registration() { #{{{
  # Fill unset registration globals from ecs.config; 1 if not registered.
  local attrs
  attrs="$(read_instance_attributes)" || return 1
  [[ -n "$attrs" ]] || return 1
  [[ -n "${ORGANIZATION_NAME:-}" ]] || ORGANIZATION_NAME="$(jq -r '.sg_organization // empty' <<<"$attrs" 2>/dev/null)"
  [[ -n "${RUNNER_GROUP_ID:-}" ]] || RUNNER_GROUP_ID="$(jq -r '.sg_runner_group_id // empty' <<<"$attrs" 2>/dev/null)"
  [[ -n "${RUNNER_ID:-}" ]] || RUNNER_ID="$(jq -r '.sg_runner_id // empty' <<<"$attrs" 2>/dev/null)"
  return 0
}
#}}}: load_registration

#}}}: Host facts

#{{{ Registration details

print_details() { #{{{
  local registered=true org mem_state disk_state load
  load_registration || registered=false
  [[ -n "${ORGANIZATION_ID:-}${RUNNER_GROUP_ID:-}" ]] && registered=true
  collect_host_facts
  org="${ORGANIZATION_NAME:-${ORGANIZATION_ID:-}}"

  if [[ "$REPORT_JSON" == true ]]; then
    jq -n \
      --argjson registered "$registered" \
      --arg organization "$org" \
      --arg runner_group "${RUNNER_GROUP_ID:-}" \
      --arg runner_id "${RUNNER_ID:-}" \
      --arg hostname "${FACTS[hostname]}" \
      --arg private_ip "${FACTS[private_ip]}" \
      --arg public_ip "${FACTS[public_ip]}" \
      --arg http_proxy "${FACTS[http_proxy]}" \
      --arg os "${FACTS[os]}" \
      --arg uptime "${FACTS[uptime]}" \
      --arg load "${FACTS[load]}" \
      --arg cores "${FACTS[cores]}" \
      --arg cpu "${FACTS[cpu_pct]}" \
      --argjson memory "$(_usage_json mem)" \
      --argjson disk "$(_usage_json disk)" \
      'def nn: if . == "" then null else . end;
      {registration: {registered: $registered, organization: ($organization | nn),
                      runner_group: ($runner_group | nn), runner_id: ($runner_id | nn)},
       host: {hostname: $hostname, private_ip: ($private_ip | nn), public_ip: $public_ip,
              http_proxy: ($http_proxy | nn)},
       system: {os: $os, uptime: $uptime, load: $load, cores: ($cores | tonumber? // null)},
       resources: {cpu_used_pct: ($cpu | tonumber? // null), memory: $memory, disk_var: $disk}}'
    return 0
  fi

  _REPORT_SECTIONS=0
  report_section "Registration"
  if [[ "$registered" == true ]]; then
    report_kv "Organization" "${org:-unknown}"
    report_kv "Runner group" "${RUNNER_GROUP_ID:-unknown}"
    report_kv "Runner ID" "${RUNNER_ID:-unknown}"
  else
    report_kv "Status" "not registered" warn
  fi

  report_section "Host"
  report_kv "Hostname" "${FACTS[hostname]:-unknown}"
  report_kv "Private IP" "${FACTS[private_ip]:-unknown}"
  report_kv "Public IP" "${FACTS[public_ip]}"
  report_kv "HTTP proxy" "${FACTS[http_proxy]:-none}"

  report_section "System"
  report_kv "OS" "${FACTS[os]}"
  report_kv "Uptime" "${FACTS[uptime]}"
  load=""
  [[ -n "${FACTS[cores]}" ]] && load="(${FACTS[cores]} cores)"
  report_kv "Load average" "${FACTS[load]}" "" "$load"

  report_section "Resources"
  if [[ -n "${FACTS[cpu_pct]}" ]]; then
    report_kv "CPU" "${FACTS[cpu_pct]}%"
  else
    report_kv "CPU" "unknown"
  fi
  # Only flag resources that need attention; a healthy row stays unmarked.
  mem_state="$(pct_state "${FACTS[mem_pct]:-}")"
  disk_state="$(pct_state "${FACTS[disk_pct]:-}")"
  _usage_parts mem
  report_kv "Memory" "$REPLY_PRIMARY" "${mem_state/ok/}" "$REPLY_SECONDARY"
  _usage_parts disk
  report_kv "Disk /var" "$REPLY_PRIMARY" "${disk_state/ok/}" "$REPLY_SECONDARY"
}
#}}}: print_details

save_registration_details() { #{{{
  local details
  mkdir -p "$REGISTRATION_DIR"
  details="$(print_details)"
  # --quiet keeps the console to warnings, errors and the final result.
  if _log_shows INFO; then
    echo
    printf '%s\n' "$details"
    echo
  fi
  printf '%s\n' "$details" | sed 's/\x1B\[[0-9;]*[JKmsu]//g' \
    >>"$REGISTRATION_DIR/registration_details_$(date +'%Y-%m-%dT%H-%M-%S%z').txt"
}
#}}}: save_registration_details

#}}}: Registration details

#}}}: Printing

#{{{ HTTP / API

api_call() { #{{{
  # Usage: api_call <method> <url> [payload]
  # Side effects: sets globals `response`, `status_code`, `message`, `data`.
  # Returns 1 on any failure (including no response); never exits.
  local method="$1" call_url="$2" payload="${3:-}"
  local curl_config curl_rc full_response

  curl_config=$(mktemp)
  chmod 600 "$curl_config"
  cat >"$curl_config" <<EOF
header = "Authorization: apikey ${SG_NODE_TOKEN}"
header = "Content-Type: application/json"
EOF

  if [[ -n "$payload" ]]; then
    response=$(curl --max-time 10 -i -s \
      -X "$method" \
      -K "$curl_config" \
      -d "$payload" \
      "${call_url}")
    curl_rc=$?
  else
    response=$(curl --max-time 10 -i -s \
      -X "$method" \
      -K "$curl_config" \
      "${call_url}")
    curl_rc=$?
  fi
  rm -f "$curl_config"

  status_code=""
  # A failed transfer may still have delivered part of a body with credentials
  # in it: don't parse it and don't log any of it.
  if ((curl_rc != 0)); then
    message="Request failed (curl exit ${curl_rc})"
    data=""
    log_debug "${method} ${call_url}: ${message}"
    return 1
  fi
  if [[ -z "$response" ]]; then
    message="Empty response received"
    data=""
    log_debug "${method} ${call_url}: ${message}"
    return 1
  fi
  full_response="$response"

  # Last status code wins (a proxy may add its own 200 before the real one)
  status_code=$(echo "$response" | awk '/^HTTP\/[12]/ {code=$2} END {print code}')

  response="$(echo "$response" | awk '/^Response/ {print $2}')"
  [[ -z "$response" ]] &&
    response="$(echo "$full_response" | sed -n '/^{.*/,$p' | tr '\n' ' ')"

  message="$(echo "$response" | jq -r '.msg // .message //  "Unknown error"')"
  data="$(echo "$response" | jq -r '.data //  "Unknown error"')"

  log_debug "${method} ${call_url}: HTTP ${status_code:-unknown}"
  log_debug "Response body: $(redact_json "$response")"

  if [[ -z "$status_code" ]]; then
    message="Unknown status code"
    return 1
  elif [[ "$status_code" != "200" && "$status_code" != "201" && "$status_code" != "100" ]]; then
    return 1
  else
    return 0
  fi
}
#}}}: api_call

update_runner_group() { #{{{
  local err_msg ip_addr payload url
  url="${SG_BASE_API}/orgs/${ORGANIZATION_ID}/runnergroups/${RUNNER_GROUP_ID}/"

  err_msg=$(printf '%s' "$1" | tr -cd "[:print:]")
  log_debug "Reporting error to runner group: ${err_msg}"

  ip_addr=$(private_ip)

  payload=$(jq -n \
    --arg ip "$ip_addr" \
    --arg runner_id "${RUNNER_ID:-}" \
    --arg error "${err_msg}" \
    --arg timestamp "$(date -u -Iseconds)" \
    --arg command "${0} $*" \
    '{RunnerRegistrationErrors: {($ip): {RunnerId: $runner_id, error: $error, timestamp: $timestamp, command: $command}}}')

  if api_call "PATCH" "$url" "$payload"; then
    log_debug "Updated runner group with error message"
  else
    log_debug "Failed to update runner group with error message: ${message}"
  fi
}
#}}}: update_runner_group

patch_json() { #{{{
  local file="$1"
  local patch="$2"
  local org_json
  log_debug "Editing $file"
  [[ -f "${file}" && -s "${file}" ]] && org_json=$(cat "$file") || org_json='{}'
  jq -s '.[0] * .[1]' <(echo "$org_json") <(echo "$patch") >"$file"
}
#}}}: patch_json

#}}}: HTTP / API

#{{{ Services

check_systemctl_status() { #{{{
  # Usage: check_systemctl_status <service> [log level of the restart notice]
  if ! systemctl is-active "$1" >&/dev/null; then
    log "${2:-DEBUG}" "Service ${1} was not active, restarting it.."
    if ! systemctl reload-or-restart "$1" 2>/dev/null; then
      return 2
    fi
    return 0
  else
    return 0
  fi
}
#}}}: check_systemctl_status

check_systemctl_ecs_status() { #{{{
  systemctl status ecs --no-pager >&/dev/null
  if [[ "$?" =~ 4|0 ]]; then
    return 0
  else
    check_systemctl_status "ecs"
  fi
}
#}}}: check_systemctl_ecs_status

check_container_orchestrator() { #{{{
  if type "$1" >&/dev/null; then
    # A warning, so a restart is never silent.
    check_systemctl_status "$1" WARN
    return $?
  else
    return 1
  fi
}
#}}}: check_container_orchestrator

detect_ssm_service() { #{{{
  # Sets SSM_SERVICE_NAME and SSM_BIN_NAME globals.
  if systemctl is-enabled snap.amazon-ssm-agent.amazon-ssm-agent.service &>/dev/null; then
    SSM_SERVICE_NAME="snap.amazon-ssm-agent.amazon-ssm-agent.service"
    SSM_BIN_NAME="/snap/amazon-ssm-agent/current/amazon-ssm-agent"
  else
    SSM_SERVICE_NAME="amazon-ssm-agent"
    SSM_BIN_NAME="amazon-ssm-agent"
  fi
}
#}}}: detect_ssm_service

cgroupsv2() { #{{{
  local cgroup_toggle
  [[ "$1" == "enable" ]] &&
    cgroup_toggle=1 || cgroup_toggle=0

  if ((cgroup_toggle == 0)); then
    log_info "Switching to cgroupsv1"
  else
    log_info "Switching to cgroupsv2"
  fi

  log_info "Reboot required!"
  while :; do
    read -r -p "Continue.. [Y/n]: " choice
    if [[ "${choice:="Y"}" =~ y|Y ]]; then
      break
    elif [[ "$choice" =~ n|N ]]; then
      exit 0
    else
      log_info "Unsupported option: $choice"
    fi
  done

  if type grubby >&/dev/null; then
    grubby --update-kernel=ALL --args="systemd.unified_cgroup_hierarchy=$cgroup_toggle"
  else
    grub_cmdline="$(grep "GRUB_CMDLINE_LINUX=.*" /etc/default/grub | grep -o '".*"' | tr -d '"')"
    log_debug "GRUB_CMDLINE_LINUX: $grub_cmdline"
    if [[ -n "$grub_cmdline" ]]; then
      pattern="(systemd.unified_cgroup_hierarchy)=(.*)"
      if [[ $grub_cmdline =~ $pattern ]]; then
        pattern=${pattern//(/\\(}
        grub_cmdline="$(echo "$grub_cmdline" |
          sed "s/${pattern//)/\\)}/\1=$cgroup_toggle/")"
        log_debug "GRUB_CMDLINE_LINUX switched: $grub_cmdline"
      else
        grub_cmdline="$grub_cmdline systemd.unified_cgroup_hierarchy=$cgroup_toggle"
        log_debug "GRUB_CMDLINE_LINUX appended: $grub_cmdline"
      fi
    else
      grub_cmdline="systemd.unified_cgroup_hierarchy=$cgroup_toggle"
      log_debug "GRUB_CMDLINE_LINUX new: $grub_cmdline"
    fi
    sed -i "s/^GRUB_CMDLINE_LINUX=.*/GRUB_CMDLINE_LINUX=\"$grub_cmdline\"/" /etc/default/grub
  fi

  reboot
  exit 0
}
#}}}: cgroupsv2

setup_cron() { #{{{
  local temp_file
  temp_file=$(mktemp)
  crontab -l >"$temp_file" 2>/dev/null || echo "" >"$temp_file"

  if grep -qE "main\.sh (status|prune)" "$temp_file"; then
    clean_cron
    crontab -l >"$temp_file" 2>/dev/null || echo "" >"$temp_file"
  fi
  {
    echo "* * * * * /bin/bash $SCRIPT_DIR/main.sh status"
    echo "0 */4 * * * /bin/bash $SCRIPT_DIR/main.sh prune"
  } >>"$temp_file"
  /usr/bin/crontab "$temp_file"
}
#}}}: setup_cron

clean_cron() { #{{{
  local temp_file
  temp_file=$(mktemp)
  crontab -l >"$temp_file" 2>/dev/null

  if [[ -s "$temp_file" ]]; then
    # Match by command tail so old crontab entries with $PWD paths are also cleaned up.
    sed -i '\|main\.sh status$|d' "$temp_file"
    sed -i '\|main\.sh prune$|d' "$temp_file"
    /usr/bin/crontab "$temp_file"
  fi
}
#}}}: clean_cron

#}}}: Services

#{{{ Other

force_exec() { #{{{
  [[ "$FORCE_PASS" == true ]] && return 0
  return 1
}
#}}}: force_exec

no_clean_on_fail() { #{{{
  [[ "$NO_CLEAN_ON_FAIL" == true ]] && return 0
  return 1
}
#}}}: no_clean_on_fail

clean_local_setup() { #{{{
  log_debug "Stopping services.."
  systemctl stop ecs 2>/dev/null
  log_debug "Stopping $CONTAINER_ORCHESTRATOR containers.."
  $CONTAINER_ORCHESTRATOR stop ecs-agent >&/dev/null
  log_debug "Removing $CONTAINER_ORCHESTRATOR containers.."
  $CONTAINER_ORCHESTRATOR rm ecs-agent >&/dev/null
  log_debug "Removing $CONTAINER_ORCHESTRATOR network: ${SG_DOCKER_NETWORK}.."
  $CONTAINER_ORCHESTRATOR network rm "${SG_DOCKER_NETWORK}" >&/dev/null
  log_debug "Removing local configuration.."

  files_and_dir_to_remove=(
    "/var/log/ecs"
    "/etc/ecs"
    "/var/lib/ecs"
    "volumes/"
    "./aws-credentials"
    "./db-state"
    "/var/log/registration"
    "./ssm-binaries"
    "/var/lib/amazon/ssm"
    "/root/.aws/credentials"
    "/etc/systemd/system/ecs.service.d/http-proxy.conf"
    "/etc/systemd/system/amazon-ssm-agent.service.d/http-proxy.conf"
    "/etc/systemd/system/snap.amazon-ssm-agent.amazon-ssm-agent.service.d/http-proxy.conf"
  )

  for item in "${files_and_dir_to_remove[@]}"; do
    if [[ -e "${item}" ]]; then
      if rm -rf "$item"; then
        log_debug "$item removed successfully."
      else
        log_warn "Failed to remove $item."
      fi
    fi
  done

  # revert config to as it was earlier
  [[ -e "${HOME}/original_docker_config.json" ]] && cp "${HOME}/original_docker_config.json" "${HOME}/.docker/config.json"
  [[ -e "${HOME}/original_docker_daemon.json" ]] && cp "${HOME}/original_docker_daemon.json" "/etc/docker/daemon.json"

  # clean_cron

  # Wait for AWS SSM Managed Instance to deregister on AWS side
  sleep 10s

  return 0
}
#}}}: clean_local_setup

check_variable_value() { #{{{
  local variable_name=$1
  [[ -z "${!variable_name}" ]] &&
    die "Variable can't be empty: $variable_name"
  return 0
}
#}}}: check_variable_value

#}}}: Other

#{{{ Local configuration

iptables_ensure() { #{{{
  # Idempotent iptables rule insert/append.
  # Usage: iptables_ensure -A|-I [-t TABLE] CHAIN args...
  local op="$1"
  shift
  local table_args=()
  if [[ "$1" == "-t" ]]; then
    table_args=(-t "$2")
    shift 2
  fi
  if ! iptables "${table_args[@]}" -C "$@" 2>/dev/null; then
    iptables "${table_args[@]}" "$op" "$@"
  fi
}
#}}}: iptables_ensure

configure_local_data() { #{{{
  mkdir -p "$ECS_LOG_DIR" "$ECS_CONFIG_DIR" "$ECS_DATA_DIR" "$REGISTRATION_DIR"
  rm -rf "$ECS_CONFIG_DIR/ecs.config" >/dev/null

  # See https://github.com/aws/amazon-ecs-agent/blob/master/README.md for the full set of agent env vars.

  if [[ $RUNNER_GROUP_DOC_VERSION == "V4" ]]; then
    ECS_INSTANCE_ATTRIBUTES="{\"sg_organization\": \"${ORGANIZATION_NAME}\",\"sg_runner_id\": \"${RUNNER_ID}\", \"sg_runner_group_id\": \"${RUNNER_GROUP_ID}\", \"sg_runner_group_signature\": \"${SG_RUNNER_GROUP_SIGNATURE}\"}"
  else
    ECS_INSTANCE_ATTRIBUTES="{\"sg_organization\": \"${ORGANIZATION_NAME}\",\"sg_runner_id\": \"${RUNNER_ID}\", \"sg_runner_group_id\": \"${RUNNER_GROUP_ID}\"}"
  fi

  cat >"$ECS_CONFIG_DIR/ecs.config" <<EOF
ECS_CLUSTER=${ECS_CLUSTER}
AWS_DEFAULT_REGION=${LOCAL_AWS_DEFAULT_REGION}
ECS_INSTANCE_ATTRIBUTES=${ECS_INSTANCE_ATTRIBUTES}
ECS_LOGLEVEL=info
ECS_DISABLE_PRIVILEGED=false
ECS_ENABLE_UNTRACKED_IMAGE_CLEANUP=true
ECS_ENGINE_TASK_CLEANUP_WAIT_DURATION=24h
ECS_IMAGE_CLEANUP_INTERVAL=24h
ECS_IMAGE_MINIMUM_CLEANUP_AGE=1h
NON_ECS_IMAGE_MINIMUM_CLEANUP_AGE=1h
ECS_TASK_METADATA_RPS_LIMIT=300,400
AWS_EC2_METADATA_DISABLED=true
ECS_LOGFILE=/log/ecs-agent.log
ECS_DATADIR=/data/
ECS_ENABLE_TASK_IAM_ROLE=true
ECS_ENABLE_TASK_IAM_ROLE_NETWORK_HOST=true
ECS_EXTERNAL=true
EOF

  if [[ -n "${HTTP_PROXY}" ]]; then
    cat >>"$ECS_CONFIG_DIR/ecs.config" <<EOF
HTTP_PROXY=${HTTP_PROXY}
HTTPS_PROXY=${HTTP_PROXY}
NO_PROXY=${NO_PROXY}
EOF
  fi
}
#}}}: configure_local_data

configure_local_network() { #{{{
  $CONTAINER_ORCHESTRATOR network create --driver bridge "${SG_DOCKER_NETWORK}" >&/dev/null
  bridge_id="br-$($CONTAINER_ORCHESTRATOR network ls -q --filter "name=${SG_DOCKER_NETWORK}")"
  iptables_ensure -I DOCKER-USER -i "${bridge_id}" -d 169.254.169.254,10.0.0.0/24 -j DROP

  log_debug "$CONTAINER_ORCHESTRATOR network ${SG_DOCKER_NETWORK} created."

  # Enable IAM roles for tasks
  sysctl -w net.ipv4.conf.all.route_localnet=1 >/dev/null
  sysctl -w net.ipv4.ip_forward=1 >/dev/null

  iptables_ensure -A -t nat PREROUTING -p tcp -d 169.254.170.2 --dport 80 -j DNAT --to-destination 127.0.0.1:51679
  iptables_ensure -A -t nat OUTPUT -d 169.254.170.2 -p tcp -m tcp --dport 80 -j REDIRECT --to-ports 51679
}
#}}}: configure_local_network

export_proxy_env() { #{{{
  if [[ -n "${HTTP_PROXY}" ]]; then
    export HTTP_PROXY=${HTTP_PROXY}
    export HTTPS_PROXY=${HTTP_PROXY}
    export http_proxy="http://${HTTP_PROXY}"
    export https_proxy="http://${HTTP_PROXY}"
  fi
}
#}}}: export_proxy_env

configure_http_proxy() { #{{{
  [[ -z "${HTTP_PROXY}" ]] && return 0

  log_info "Setting up Proxy configuration for the registration process."
  log_info "Docker should be setup to use the same proxy. For more info see: https://docs.docker.com/engine/cli/proxy/"
  log_debug "Setting up HTTP PROXY to ${HTTP_PROXY} for the ECS agent."

  detect_ssm_service
  mkdir -p "/etc/systemd/system/${SSM_SERVICE_NAME}.d"
  cat <<EOF >"/etc/systemd/system/${SSM_SERVICE_NAME}.d/http-proxy.conf"
[Service]
Environment="http_proxy=http://${HTTP_PROXY}"
Environment="https_proxy=http://${HTTP_PROXY}"
Environment="no_proxy=${NO_PROXY}"
EOF
  log_debug "Generated http configuration for service ${SSM_SERVICE_NAME}"

  # Docker client config — used for fetching images / interacting with the internet
  mkdir -p "${HOME}/.docker"
  local http_proxy_docker_config
  http_proxy_docker_config="{ \"proxies\": { \"default\": { \"httpProxy\": \"http://${HTTP_PROXY}\", \"httpsProxy\": \"http://${HTTP_PROXY}\", \"noProxy\": \"${NO_PROXY}\" } } }"
  [[ -e "$HOME/.docker/config.json" ]] && cp "$HOME/.docker/config.json" "$HOME/original_docker_config.json"
  patch_json "$HOME/.docker/config.json" "$http_proxy_docker_config"

  # Docker daemon config — used for authenticating to the registry
  local http_proxy_docker_daemon_config
  http_proxy_docker_daemon_config="{ \"proxies\": { \"http-proxy\": \"http://${HTTP_PROXY}\", \"https-proxy\": \"http://${HTTP_PROXY}\", \"no-proxy\": \"${NO_PROXY}\" } }"
  [[ -e "/etc/docker/daemon.json" ]] && cp "/etc/docker/daemon.json" "$HOME/original_docker_daemon.json"
  patch_json "/etc/docker/daemon.json" "$http_proxy_docker_daemon_config"

  systemctl daemon-reload
  systemctl restart docker

  export_proxy_env
}
#}}}: configure_http_proxy

# StackGuardian never launches ECS tasks with enableExecuteCommand, so ECS Exec
# is unused on runners. AWS's ecs-anywhere-install.sh stages the SSM session
# binaries under ECS_EXEC_DEPS_DIR regardless: its exec-setup call is
# unconditional and the script exposes no flag to skip it. That leaves unused
# binaries on disk which trip vulnerability scanners, e.g. CVE-2026-71556 in the
# go-git version vendored by amazon-ssm-agent 3.3.4624.0.
#
# The ECS agent treats these dependencies as optional: when the directory is
# absent it starts normally and simply stops advertising the
# ecs.capability.execute-command attribute (see appendExecCapabilities in
# amazon-ecs-agent), which we never rely on.

disable_ecs_exec_setup() { #{{{
  # Best effort: neuter the installer's `exec-setup` call so the SSM binaries
  # are never downloaded. remove_ecs_exec_deps is the backstop if this misses.
  local script="$1"

  if ! grep -qx 'exec-setup' "$script"; then
    log_debug "No exec-setup call found in $(basename "$script") - skipping patch."
    return 0
  fi

  # Write-and-move rather than `sed -i`: the in-place flag is not portable.
  if sed 's/^exec-setup$/: # exec-setup disabled: ECS Exec is unused/' \
    "$script" >"${script}.patched" && mv "${script}.patched" "$script"; then
    log_debug "Disabled ECS Exec dependency staging in $(basename "$script")"
  else
    rm -f "${script}.patched"
    log_debug "Could not patch $(basename "$script") - relying on cleanup."
  fi
}
#}}}: disable_ecs_exec_setup

is_ecs_exec_deps_path() { #{{{
  # Guard for the root-run `rm -rf` in remove_ecs_exec_deps. ECS_EXEC_DEPS_DIR
  # is overridable for testing, which makes it the one place in this script
  # where an env var supplies a whole deletion path rather than a fixed literal.
  # Accept only an absolute path that actually names a deps directory, so a
  # stray "/" or "/etc" in the environment can never reach rm.
  #
  # Kept as a pure predicate so the dangerous inputs are unit-testable without
  # any test ever pointing rm at them. A trailing slash is rejected too: the
  # refusal is logged and harmless, unlike the alternative.
  case "${1:-}" in
  /*/execute-command) return 0 ;;
  *) return 1 ;;
  esac
}
#}}}: is_ecs_exec_deps_path

remove_ecs_exec_deps() { #{{{
  # Authoritative cleanup: drop whatever exec-setup managed to stage.
  if ! is_ecs_exec_deps_path "$ECS_EXEC_DEPS_DIR"; then
    log_debug "Refusing to remove unexpected ECS_EXEC_DEPS_DIR: $ECS_EXEC_DEPS_DIR"
    return 0
  fi

  [[ -d "$ECS_EXEC_DEPS_DIR" ]] || return 0

  if rm -rf "$ECS_EXEC_DEPS_DIR"; then
    log_debug "Removed unused ECS Exec dependencies: $ECS_EXEC_DEPS_DIR"
  else
    log_debug "Failed to remove ECS Exec dependencies: $ECS_EXEC_DEPS_DIR"
  fi

  # Hardening only: a failure here must not fail an otherwise good registration.
  return 0
}
#}}}: remove_ecs_exec_deps

#}}}: Local configuration

#{{{ Registration / deregistration

fetch_organization_info() { #{{{
  local url metadata

  url="${SG_BASE_API}/orgs/${ORGANIZATION_ID}/runnergroups/${RUNNER_GROUP_ID}/register/"
  log_debug "Calling URL: ${url}"

  step "Fetching registration data" api_call "POST" "$url" ||
    die_code "$EXIT_API" "Could not fetch registration data (HTTP ${status_code:-n/a}): ${message}"

  metadata="$(echo "${response}" | jq -r '.data.RegistrationMetadata[0]')"
  if [[ "$metadata" == "null" || -z "$metadata" ]]; then
    die_code "$EXIT_API" "API data missing registration metadata."
  fi

  ECS_CLUSTER="$(echo "${metadata}" | jq -r '.ECSCluster')"
  LOCAL_AWS_DEFAULT_REGION="$(echo "${metadata}" | jq -r '.AWSDefaultRegion')"
  SSM_ACTIVATION_ID="$(echo "${metadata}" | jq -r '.SSMActivationId')"
  SSM_ACTIVATION_CODE="$(echo "${metadata}" | jq -r '.SSMActivationCode')"
  log_secret_register "$SSM_ACTIVATION_ID" "$SSM_ACTIVATION_CODE"

  for var in ECS_CLUSTER LOCAL_AWS_DEFAULT_REGION SSM_ACTIVATION_ID SSM_ACTIVATION_CODE; do
    check_variable_value "$var"
  done

  log_var "ECS_CLUSTER"
  log_var "LOCAL_AWS_DEFAULT_REGION"
  log_secret "SSM_ACTIVATION_ID"
  log_secret "SSM_ACTIVATION_CODE"

  ORGANIZATION_NAME="$(echo "${response}" | jq -r '.data.OrgName')"
  ORGANIZATION_ID="$(echo "${response}" | jq -r '.data.OrgId')"
  RUNNER_ID="$(echo "${response}" | jq -r '.data.RunnerId')"
  RUNNER_GROUP_ID="$(echo "${response}" | jq -r '.data.RunnerGroupId')"
  RUNNER_GROUP_ID="${RUNNER_GROUP_ID##*/}"
  RUNNER_GROUP_DOC_VERSION="$(echo "${response}" | jq -r '.data.RunnerGroup.DocVersion // empty')"
  SG_RUNNER_GROUP_SIGNATURE="$(echo "${response}" | jq -r '.data.RunnerGroup.RunnerGroupSignature // empty')"
  log_secret_register "$SG_RUNNER_GROUP_SIGNATURE"

  for var in ORGANIZATION_NAME ORGANIZATION_ID RUNNER_ID RUNNER_GROUP_ID; do
    check_variable_value "$var"
  done

  log_var "ORGANIZATION_NAME"
  log_var "ORGANIZATION_ID"
  log_var "RUNNER_ID"
  log_var "RUNNER_GROUP_ID"
  log_var "HTTP_PROXY"
}
#}}}: fetch_organization_info

download_ecs_install_script() { #{{{
  local dest="$1"

  curl --max-time 30 -fSsL \
    --proto "https" \
    -o "$dest" \
    "https://amazon-ecs-agent.s3.amazonaws.com/ecs-anywhere-install-latest.sh" ||
    return 1

  # Sanity check: must be a bash script
  if [[ "$(head -1 "$dest" 2>/dev/null)" != '#!/bin/bash'* ]]; then
    rm -f "$dest"
    echo "Downloaded script appears invalid: missing bash shebang"
    return 1
  fi
}
#}}}: download_ecs_install_script

restart_ssm_agent() { #{{{
  # Restart SSM agent so creds are refreshed before installation starts
  systemctl restart "$SSM_SERVICE_NAME"
  systemctl status "$SSM_SERVICE_NAME" --no-pager
}
#}}}: restart_ssm_agent

wait_for_ecs_agent() { #{{{
  # Poll until the installer has finished successfully and the ecs-agent
  # container is healthy. A healthy container alone is not enough: it may be
  # left over from an earlier attempt. Fails when the agent logs a registration
  # error, the installer exits unsuccessfully, the agent is still unhealthy
  # ECS_AGENT_HEALTH_TIMEOUT seconds after the installer finished, or the
  # installer is still running that long after the agent became healthy; the
  # reason is left in ECS_REGISTRATION_ERROR.
  local installer_pid="$1" installer_done=false installer_rc installer_done_at
  local health healthy_at="" log_path full_err_msg reason detail

  ECS_REGISTRATION_ERROR=""
  while :; do
    health="$($CONTAINER_ORCHESTRATOR inspect ecs-agent --type container --format '{{.State.Health.Status}}' 2>/dev/null)"
    if [[ "$health" == "healthy" ]]; then
      healthy_at="${healthy_at:-$SECONDS}"
    else
      healthy_at=""
      case "$health" in
      "") ;;
      starting) step_status agent "$health" warn ;;
      unhealthy) step_status agent "$health" fail ;;
      *) step_status agent "$health" ;;
      esac
      if [[ -z "$health" && "$installer_done" == false ]]; then
        step_status "" "waiting for installer" warn
      elif [[ -z "$health" ]]; then
        step_status "" "waiting for agent container" warn
      fi

      # Checked before the installer's exit code: when both are there, the
      # agent's own error says more.
      log_path="$($CONTAINER_ORCHESTRATOR inspect ecs-agent --type container --format '{{.LogPath}}' 2>/dev/null)"
      if [[ -n "$log_path" && -e "$log_path" ]]; then
        full_err_msg=$(grep -ioa -m1 -P '(?<=\[error\] logger=structured ).*?(?=status code)' "$log_path" 2>/dev/null)
        if [[ -n "$full_err_msg" ]]; then
          log_debug "Full ECS agent error: $full_err_msg"
          reason=$(echo "$full_err_msg" | grep -io -P '(?<=msg=\\\").*?(?=\\\")')
          detail=$(echo "$full_err_msg" | grep -io -P '(?<=error=\\\").*?(?=\\)')
          kill "$installer_pid" >&/dev/null
          ECS_REGISTRATION_ERROR="${reason:-ECS agent registration failed}: ${detail}"
          return 1
        fi
      fi
    fi

    if [[ "$installer_done" == false ]] && ! kill -0 "$installer_pid" 2>/dev/null; then
      installer_done=true
      wait "$installer_pid"
      installer_rc=$?
      if ((installer_rc != 0)); then
        ECS_REGISTRATION_ERROR="ecs-anywhere-install.sh exited with code ${installer_rc}"
        return 1
      fi
      installer_done_at=$SECONDS
      [[ "$health" == "healthy" ]] ||
        log_debug "ecs-anywhere-install.sh finished, waiting up to ${ECS_AGENT_HEALTH_TIMEOUT}s for the agent to become healthy.."
    fi

    if [[ "$health" == "healthy" ]]; then
      [[ "$installer_done" == true ]] && return 0
      if ((SECONDS - healthy_at >= ECS_AGENT_HEALTH_TIMEOUT)); then
        kill "$installer_pid" >&/dev/null
        ECS_REGISTRATION_ERROR="ecs-anywhere-install.sh still running ${ECS_AGENT_HEALTH_TIMEOUT}s after the agent became healthy"
        return 1
      fi
      step_status "" "finishing installation"
    elif [[ "$installer_done" == true ]] && ((SECONDS - installer_done_at >= ECS_AGENT_HEALTH_TIMEOUT)); then
      ECS_REGISTRATION_ERROR="ECS agent not healthy ${ECS_AGENT_HEALTH_TIMEOUT}s after installation (last status: ${health:-unknown})"
      return 1
    fi

    sleep "$ECS_AGENT_POLL_INTERVAL"
  done
}
#}}}: wait_for_ecs_agent

_diag_cmd() { #{{{
  # Best effort, capped at 10s where `timeout` exists.
  if command -v timeout >/dev/null 2>&1; then
    timeout 10 "$@"
  else
    "$@"
  fi
  return 0
}
#}}}: _diag_cmd

collect_failure_diagnostics() { #{{{
  # Snapshot the agent side into LOG_FILE (masked) after a failed
  # registration, so a single file holds the whole story.
  log_info "Saving agent diagnostics to ${LOG_FILE}"
  {
    echo "--- ${CONTAINER_ORCHESTRATOR} logs --tail 30 ecs-agent"
    _diag_cmd "$CONTAINER_ORCHESTRATOR" logs --tail 30 ecs-agent
    echo "--- systemctl status ecs"
    _diag_cmd systemctl status ecs --no-pager -n 10
    echo "--- systemctl status ${SSM_SERVICE_NAME}"
    _diag_cmd systemctl status "$SSM_SERVICE_NAME" --no-pager -n 10
    if command -v journalctl >/dev/null 2>&1; then
      echo "--- journalctl -u ${SSM_SERVICE_NAME} -n 30"
      _diag_cmd journalctl -u "$SSM_SERVICE_NAME" -n 30 --no-pager
    fi
  } 2>&1 | _log_sink DIAG
  return 0
}
#}}}: collect_failure_diagnostics

install_ecs_agent() { #{{{
  # Run ecs-anywhere-install.sh in the background and wait for the agent.
  /bin/bash "$1" \
    --region "${LOCAL_AWS_DEFAULT_REGION}" \
    --cluster "${ECS_CLUSTER}" \
    --activation-id "${SSM_ACTIVATION_ID}" \
    --activation-code "${SSM_ACTIVATION_CODE}" \
    --docker-install-source none \
    > >(_log_sink) 2>&1 &

  wait_for_ecs_agent "$!"
}
#}}}: install_ecs_agent

register_instance() { #{{{
  local container_id container_health

  container_id=$($CONTAINER_ORCHESTRATOR ps -q -f "name=ecs-agent")
  container_health=$($CONTAINER_ORCHESTRATOR inspect ecs-agent --type container --format '{{.State.Health.Status}}' 2>/dev/null)

  if [[ -n "${container_id}" && "$container_health" == "healthy" ]]; then
    log_debug "Instance ecs-agent health: ${container_health}"
    log_info "Instance agent already registered and running."
    NO_CLEAN_ON_FAIL=true
    step "Configuring local network" configure_local_network
    save_registration_details
    log_result "Runner already registered"
    exit 0
  fi

  step_plan 6
  fetch_organization_info
  step "Configuring local data" configure_local_data ||
    die "Could not configure local data"
  step "Configuring local network" configure_local_network ||
    die "Could not configure local network"

  local ecs_install_script="$ECS_INSTALL_SCRIPT"
  step "Downloading support files" download_ecs_install_script "$ecs_install_script" ||
    die_code "$EXIT_DOWNLOAD" "Unable to download ecs-anywhere-install.sh script"
  disable_ecs_exec_setup "$ecs_install_script"

  check_systemctl_ecs_status

  detect_ssm_service
  step "Restarting SSM agent" restart_ssm_agent ||
    log_warn "SSM agent restart reported an error, continuing.."

  if ! step "Verifying registration of this runner" install_ecs_agent "$ecs_install_script"; then
    collect_failure_diagnostics
    die_code "$EXIT_AGENT" "${ECS_REGISTRATION_ERROR:-Registration could not be verified}"
  fi

  remove_ecs_exec_deps

  # setup_cron
  save_registration_details
  log_result "Registered runner ${RUNNER_ID} in runner group ${RUNNER_GROUP_ID}"
}
#}}}: register_instance

deregister_instance() { #{{{
  local url failure

  if [[ -e "$ECS_CONFIG_DIR/ecs.config" ]]; then
    local instance_attrs runner_group_id_cfg org_name_cfg
    instance_attrs="$(read_instance_attributes)"
    runner_group_id_cfg="$(echo "$instance_attrs" | jq -r '.sg_runner_group_id')"
    org_name_cfg="$(echo "$instance_attrs" | jq -r '.sg_organization')"

    if [[ "$runner_group_id_cfg" != "$RUNNER_GROUP_ID" ]]; then
      die "Different configured and provided --runner-group. Configured: $runner_group_id_cfg, Provided: $RUNNER_GROUP_ID"
    fi
    if [[ -n "$org_name_cfg" && "$org_name_cfg" != "null" && "$org_name_cfg" != "$ORGANIZATION_ID" ]]; then
      die "Different configured and provided --organization. Configured: $org_name_cfg, Provided: $ORGANIZATION_ID"
    fi
    RUNNER_ID="$(echo "$instance_attrs" | jq -r '.sg_runner_id')"
    validate_runner_id "$RUNNER_ID"
  else
    if ! force_exec; then
      die "Instance probably deregistered. Rerun with -f/--force to force local cleanup."
    fi
  fi

  url="${SG_BASE_API}/orgs/${ORGANIZATION_ID}/runnergroups/${RUNNER_GROUP_ID}/deregister/"

  log_debug "Calling URL: ${url}"
  payload="{ \"RunnerId\": \"${RUNNER_ID}\" }"
  log_debug "Payload: ${payload}"

  step_plan 2
  if step "Deregistering instance" api_call "POST" "$url" "$payload"; then
    step "Cleaning up local setup" clean_local_setup
    log_result "Deregistered runner ${RUNNER_ID}"
    return
  fi

  failure="Could not deregister instance (HTTP ${status_code:-n/a}): ${message}"
  if force_exec; then
    log_warn "${failure}. Forcing local cleanup.."
    step "Cleaning up local setup" clean_local_setup
  else
    log_info "Deregister with -f/--force to force local cleanup. Needed if you are registering this machine again."
  fi
  die_code "$EXIT_API" "$failure"
}
#}}}: deregister_instance

#}}}: Registration / deregistration

#{{{ Diagnostics

update_diagnostic() { #{{{
  local key="$1" value="$2"
  jq --arg v "$value" ".$key = \$v" "$SG_DIAGNOSTIC_FILE" >"$SG_DIAGNOSTIC_TMP_FILE"
  mv "$SG_DIAGNOSTIC_TMP_FILE" "$SG_DIAGNOSTIC_FILE"
}
#}}}: update_diagnostic

_container_parts() { #{{{
  # Usage: _container_parts <docker ps status>; sets REPLY_PRIMARY (health
  # word), REPLY_SECONDARY ("(Up 3 hours)") and REPLY_STATE (ok|warn|fail).
  local status="$1" rest
  rest="${status%% (*}"
  REPLY_SECONDARY="(${rest})"
  case "$status" in
  "")
    REPLY_PRIMARY="not running" REPLY_SECONDARY="" REPLY_STATE="fail"
    ;;
  *"(unhealthy)"*) REPLY_PRIMARY="unhealthy" REPLY_STATE="fail" ;;
  *"(health: starting)"*) REPLY_PRIMARY="starting" REPLY_STATE="warn" ;;
  *"(healthy)"*) REPLY_PRIMARY="healthy" REPLY_STATE="ok" ;;
  Up*) REPLY_PRIMARY="running" REPLY_STATE="ok" ;;
  *)
    REPLY_PRIMARY="${status%% *}" REPLY_STATE="fail"
    REPLY_SECONDARY="(${status})"
    ;;
  esac
}
#}}}: _container_parts

doctor() { #{{{
  # Health report for `status`; returns EXIT_FAILURE when a check fails.
  local svc name unit key state orchestrator_state agent_status agent_state summary
  local agent_health agent_detail
  local mem_state disk_state services_json='{}'
  local services=() names=() states=()

  detect_ssm_service
  collect_resource_facts
  REPORT_PROBLEMS=0
  REPORT_WARNINGS=0
  _REPORT_SECTIONS=0

  update_diagnostic "system.last_check" "$(date)"

  # Display name, systemd unit, diagnostic.json key.
  services=(
    "ecs|ecs|ecs"
    "${CONTAINER_ORCHESTRATOR}|${CONTAINER_ORCHESTRATOR}|${CONTAINER_ORCHESTRATOR}"
    "amazon-ssm-agent|${SSM_SERVICE_NAME}|ssm"
  )
  for svc in "${services[@]}"; do
    IFS='|' read -r name unit key <<<"$svc"
    state="$(systemctl is-active "$unit" 2>/dev/null)"
    state="${state:-unknown}"
    update_diagnostic "health.service.${key}" "$state"
    names+=("$name")
    states+=("$state")
    [[ "$unit" == "$CONTAINER_ORCHESTRATOR" ]] && orchestrator_state="$state"
  done

  if [[ "$orchestrator_state" == "active" ]]; then
    agent_status="$($CONTAINER_ORCHESTRATOR ps --filter "name=ecs-agent" --format '{{.Status}}' 2>/dev/null)"
    _container_parts "$agent_status"
    agent_health="$REPLY_PRIMARY" agent_detail="$REPLY_SECONDARY" agent_state="$REPLY_STATE"
    agent_status="${agent_status:-not running}"
  else
    agent_health="unknown"
    agent_detail="(${CONTAINER_ORCHESTRATOR} ${orchestrator_state})"
    agent_status="unknown ${agent_detail}"
    agent_state="fail"
  fi
  update_diagnostic "health.container.ecs" "$agent_status"

  mem_state="$(pct_state "${FACTS[mem_pct]:-}")"
  disk_state="$(pct_state "${FACTS[disk_pct]:-}")"

  # Count first, so JSON and text agree.
  local i
  for i in "${!names[@]}"; do
    [[ "${states[i]}" == "active" ]] || REPORT_PROBLEMS=$((REPORT_PROBLEMS + 1))
  done
  for state in "$agent_state" "$mem_state" "$disk_state"; do
    case "$state" in
    warn) REPORT_WARNINGS=$((REPORT_WARNINGS + 1)) ;;
    fail) REPORT_PROBLEMS=$((REPORT_PROBLEMS + 1)) ;;
    esac
  done

  if ((REPORT_PROBLEMS > 0)); then
    summary="fail"
  elif ((REPORT_WARNINGS > 0)); then
    summary="warn"
  else
    summary="ok"
  fi
  update_diagnostic "health.summary" "$summary"

  if [[ "$REPORT_JSON" == true ]]; then
    for i in "${!names[@]}"; do
      services_json="$(jq -c --arg n "${names[i]}" --arg s "${states[i]}" \
        '. + {($n): {state: $s, ok: ($s == "active")}}' <<<"$services_json")"
    done
    jq -n \
      --arg checked_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      --arg run_id "$RUN_ID" \
      --argjson problems "$REPORT_PROBLEMS" \
      --argjson warnings "$REPORT_WARNINGS" \
      --argjson services "$services_json" \
      --arg agent_status "$agent_status" \
      --arg agent_health "$agent_health" \
      --arg agent_state "$agent_state" \
      --argjson memory "$(_usage_json mem)" \
      --argjson disk "$(_usage_json disk)" \
      '{checked_at: $checked_at, run_id: $run_id, healthy: ($problems == 0),
        problems: $problems, warnings: $warnings, services: $services,
        containers: {"ecs-agent": {status: $agent_status, health: $agent_health, state: $agent_state}},
        resources: {memory: $memory, disk_var: $disk}}'
  else
    # report_check would count again; render with report_kv instead.
    report_section "Services"
    for i in "${!names[@]}"; do
      if [[ "${states[i]}" == "active" ]]; then
        report_kv "${names[i]}" "${states[i]}" ok
      else
        report_kv "${names[i]}" "${states[i]}" fail
      fi
    done

    report_section "Containers"
    report_kv "ecs-agent" "$agent_health" "$agent_state" "$agent_detail"

    report_section "Resources"
    _usage_parts mem
    report_kv "Memory" "$REPLY_PRIMARY" "$mem_state" "$REPLY_SECONDARY"
    _usage_parts disk
    report_kv "Disk /var" "$REPLY_PRIMARY" "$disk_state" "$REPLY_SECONDARY"

    report_summary
  fi

  ((REPORT_PROBLEMS == 0)) || return "$EXIT_FAILURE"
}
#}}}: doctor

_prune_system() { #{{{
  # Called by prune(); sets its reclaimed_* locals (dynamic scoping).
  local prune_filter="$1"

  # Only the "Total reclaimed space: X" line; docker lists deleted items first.
  reclaimed_containers_images=$($CONTAINER_ORCHESTRATOR system prune -f \
    --filter "$prune_filter" |
    awk -F': ' '/^Total reclaimed space/ {print $2}')

  # Volumes only. `system prune --volumes` also sweeps every non-running
  # container regardless of age, deleting freshly created ECS task containers
  # before the agent can start them.
  reclaimed_volumes=$($CONTAINER_ORCHESTRATOR volume prune -f |
    awk -F': ' '/^Total reclaimed space/ {print $2}')
}
#}}}: _prune_system

prune() { #{{{
  local prune_filter="until=4h"
  local curr_time reclaimed_containers_images reclaimed_volumes
  curr_time=$(date)

  step "Cleaning up system" _prune_system "$prune_filter" ||
    log_warn "Cleanup reported an error"

  update_diagnostic "system.docker.last_prune" "$curr_time"
  update_diagnostic "system.docker.reclaimed_containers_images" "$reclaimed_containers_images"
  update_diagnostic "system.docker.prune_filter" "$prune_filter"
  update_diagnostic "system.docker.reclaimed_volumes" "$reclaimed_volumes"

  log_debug "Reclaimed at: $curr_time"
  log_result "Reclaimed ${reclaimed_containers_images:-0B} from containers/images, ${reclaimed_volumes:-0B} from volumes"
}
#}}}: prune

#}}}: Diagnostics

#{{{ Argument/init checks

check_arg_value() { #{{{
  if [[ "${2:0:2}" == "--" ]]; then
    die_usage "Argument ${1} has invalid value: $2"
  elif [[ -z "${2}" ]]; then
    die_usage "Argument ${1} can't be empty"
  fi
  return 0
}
#}}}: check_arg_value

validate_proxy_format() { #{{{
  local proxy="$1"
  # Allow hostname:port or IP:port format only (prevents command injection)
  if [[ ! "$proxy" =~ ^[a-zA-Z0-9._-]+:[0-9]+$ ]]; then
    die_usage "Invalid proxy format: $proxy (expected: hostname:port)"
  fi
}
#}}}: validate_proxy_format

validate_runner_id() { #{{{
  local runner_id="$1"
  # Only allow alphanumeric, hyphens, underscores (prevents injection)
  if [[ ! "$runner_id" =~ ^[a-zA-Z0-9_-]+$ ]]; then
    die "Invalid RUNNER_ID format: $runner_id"
  fi
}
#}}}: validate_runner_id

is_root() { #{{{
  # SG_SKIP_ROOT_CHECK bypasses the root requirement (for testing only).
  [[ "${SG_SKIP_ROOT_CHECK:-}" == "true" ]] && return 0
  if (($(id -u) != 0)); then
    die_code "$EXIT_ENV" "This script must be run as root"
  fi
  return 0
}
#}}}: is_root

init_args_are_valid() { #{{{
  if [[ ! "$1" =~ ^register$|^deregister$|^status$|^info$|^prune$|^cgroupsv2$|^clean$ ]]; then
    die_usage "Provided option ${1%%=*} is invalid"
  elif [[ "$1" == "cgroupsv2" && ! "$2" =~ ^enable$|^disable$ ]]; then
    die_usage "Arguments: enable, disable are required."
  elif [[ "$1" =~ register|deregister &&
    (! "$*" =~ --sg-node-token ||
    ! "$*" =~ --organization ||
    ! "$*" =~ --runner-group) ]]; then
    die_usage "Arguments: --sg-node-token, --organization, --runner-group are required"
  fi
  return 0
}
#}}}: init_args_are_valid

check_sg_args() { #{{{
  if [[ -z "${SG_NODE_TOKEN}" ||
    -z "${ORGANIZATION_ID}" ||
    -z "${RUNNER_GROUP_ID}" ]]; then
    die_usage "Arguments: --sg-node-token, --organization, --runner-group are required"
  fi
  return 0
}
#}}}: check_sg_args

parse_arguments() { #{{{
  while :; do
    case "${1}" in
    --sg-node-token)
      check_arg_value "${1}" "${2}"
      SG_NODE_TOKEN="${2}"
      log_secret_register "$SG_NODE_TOKEN"
      shift 2
      ;;
    --organization)
      check_arg_value "${1}" "${2}"
      ORGANIZATION_ID="${2}"
      shift 2
      ;;
    --runner-group)
      check_arg_value "${1}" "${2}"
      RUNNER_GROUP_ID="${2}"
      shift 2
      ;;
    --http-proxy)
      check_arg_value "${1}" "${2}"
      validate_proxy_format "${2}"
      HTTP_PROXY="${2}"
      shift 2
      ;;
    --no-proxy)
      check_arg_value "${1}" "${2}"
      NO_PROXY="${NO_PROXY},${2}"
      shift 2
      ;;
    -f | --force)
      FORCE_PASS=true
      shift
      ;;
    --no-clean-on-fail)
      NO_CLEAN_ON_FAIL=true
      shift
      ;;
    --debug)
      LOG_DEBUG=true
      shift
      ;;
    --quiet)
      LOG_LEVEL=warn
      shift
      ;;
    --syslog)
      LOG_SYSLOG=true
      shift
      ;;
    *)
      [[ -z "${1}" ]] && break
      # Flag name only: the value of --flag=value may be a secret.
      die_usage "Invalid argument: ${1%%=*}"
      ;;
    esac
  done
}
#}}}: parse_arguments

#}}}: Argument/init checks

#{{{ Preflight + main

PREFLIGHT_LOG_LEVEL=INFO
PREFLIGHT_REPORT_ONLY=false # true for status/info: only report, change nothing

select_container_orchestrator() { #{{{
  # Sets CONTAINER_ORCHESTRATOR to the first usable one, restarting its
  # service if needed. The read-only reports (status/info) never restart
  # anything: they take the first installed one and show its real state.
  local level="$PREFLIGHT_LOG_LEVEL" orchestrator
  if [[ "$PREFLIGHT_REPORT_ONLY" == true ]]; then
    for orchestrator in "${CONTAINER_ORCHESTRATORS[@]}"; do
      if type "$orchestrator" >&/dev/null; then
        CONTAINER_ORCHESTRATOR="$orchestrator"
        break
      fi
    done
    CONTAINER_ORCHESTRATOR="${CONTAINER_ORCHESTRATOR:-${CONTAINER_ORCHESTRATORS[0]}}"
    return 0
  fi

  for orchestrator in "${CONTAINER_ORCHESTRATORS[@]}"; do
    if check_container_orchestrator "$orchestrator"; then
      log "$level" "Default container orchestrator: $orchestrator"
      if [[ "$orchestrator" == "podman" ]]; then
        log_info "Container orchestrator not supported. Aborting.."
        exit 0
      fi
      CONTAINER_ORCHESTRATOR="$orchestrator"
      break
    else
      log "$level" "Container orchestrator $orchestrator not found. Trying next.."
    fi
  done

  if [[ -z "$CONTAINER_ORCHESTRATOR" ]]; then
    die_code "$EXIT_ENV" "One of following container orchestrators required: ${CONTAINER_ORCHESTRATORS[*]}"
  fi
}
#}}}: select_container_orchestrator

preflight() { #{{{
  local level="$PREFLIGHT_LOG_LEVEL"
  if [[ ! -d /run/systemd/system ]]; then
    die_code "$EXIT_ENV" "Private runner is only available for systemd-based systems"
  fi

  log "$level" "Running on $(os_release)"

  if [[ -e /sys/fs/cgroup/cgroup.controllers ]]; then
    if [[ "$(grep "^GRUB_CMDLINE_LINUX=\".*systemd.unified_cgroup_hierarchy=0\"" /etc/default/grub)" == "" ]]; then
      log "$level" "Private runner is running on cgroupsv2"
    fi
  fi

  local missing=()
  for cmd in "${COMMANDS[@]}"; do
    type "$cmd" >&/dev/null || missing+=("$cmd")
  done
  ((${#missing[@]} > 0)) && die_code "$EXIT_ENV" "Commands not installed: ${missing[*]}"

  select_container_orchestrator

  # Probe IMDSv2 (AWS); silently no-ops elsewhere.
  local imdsv2_token attached_iam_role
  imdsv2_token=$(curl --max-time 5 -fSsLkX PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 120" 2>/dev/null)
  if [[ -n "$imdsv2_token" ]]; then
    attached_iam_role=$(curl --max-time 10 -fSsLk --proto "https" -H "X-aws-ec2-metadata-token: $imdsv2_token" "http://169.254.169.254/latest/meta-data/iam/security-credentials/" 2>/dev/null)
  else
    attached_iam_role=$(curl --max-time 10 -fSsLk "http://169.254.169.254/latest/meta-data/iam/security-credentials/" 2>/dev/null)
  fi
  if [[ -n "$attached_iam_role" ]]; then
    log "$level" "Found an IAM role attached to the instance: $attached_iam_role"
  fi
}
#}}}: preflight

prescan_arguments() { #{{{
  # Pick up the logging flags and the node token before anything is logged,
  # so early output follows them and the token is masked from the start.
  local arg prev=""
  for arg in "$@"; do
    case "$arg" in
    --debug) LOG_DEBUG=true ;;
    --quiet) LOG_LEVEL=warn ;;
    --syslog) LOG_SYSLOG=true ;;
    --json) REPORT_JSON=true ;;
    # Not a valid spelling, but the token must not leak while rejecting it.
    --sg-node-token=*) log_secret_register "${arg#*=}" ;;
    esac
    [[ "$prev" == "--sg-node-token" ]] && log_secret_register "$arg"
    prev="$arg"
  done
  return 0
}
#}}}: prescan_arguments

_safe_args() { #{{{
  # Usage: _safe_args <args...>; REPLY = the arguments with the node token
  # masked in both spellings, whatever its length (_mask skips short values).
  local arg prefix value prev="" safe=()
  for arg in "$@"; do
    if [[ "$prev" == "--sg-node-token" ]]; then
      prefix="" value="$arg"
    elif [[ "$arg" == "--sg-node-token="* ]]; then
      prefix="--sg-node-token=" value="${arg#*=}"
    else
      safe+=("$arg")
      prev="$arg"
      continue
    fi
    ((${#value} >= 16)) && value="${value:0:4}****" || value="****"
    safe+=("${prefix}${value}")
    prev=""
  done
  REPLY="${safe[*]}"
}
#}}}: _safe_args

main() { #{{{
  [[ "${*}" =~ --help || $# -lt 1 ]] && show_help && exit 0

  prescan_arguments "$@"
  # status runs from cron every minute and info is read-only: keep them out of
  # the log file unless debugging.
  [[ "$1" =~ ^(status|info)$ ]] && ! is_debug && LOG_TO_FILE=false
  # Read-only reports stand alone: preflight chatter goes to debug, and with
  # --json stdout carries nothing but the JSON.
  [[ "$1" =~ ^(status|info)$ ]] && PREFLIGHT_LOG_LEVEL=DEBUG PREFLIGHT_REPORT_ONLY=true
  [[ "$REPORT_JSON" == true ]] && ! is_debug && LOG_LEVEL=warn
  log_init
  if [[ "$1" =~ ^(register|deregister|clean|prune)$ ]]; then
    _safe_args "$@"
    _log_file INFO "--- sg-runner ${REPLY} ---"
  fi

  is_root && init_args_are_valid "$@"

  init_diagnostic_dir

  preflight

  case "${1}" in
  register)
    shift
    parse_arguments "$@"
    check_sg_args
    configure_http_proxy
    register_instance
    ;;
  deregister)
    shift
    parse_arguments "$@"
    check_sg_args
    # Proxy env vars are needed for the deregister API call, but the docker /
    # SSM proxy config is wiped seconds later by clean_local_setup, so we skip it.
    export_proxy_env
    deregister_instance
    ;;
  prune)
    prune
    exit 0
    ;;
  status)
    doctor
    exit $?
    ;;
  info)
    print_details
    exit 0
    ;;
  cgroupsv2)
    if [[ "$CGROUPSV2_PREVIEW" == true ]]; then
      parse_arguments "${@:3}"
      cgroupsv2 "$2"
    else
      log_info "cgroupsv2 toggle is gated behind CGROUPSV2_PREVIEW=true"
      exit 0
    fi
    ;;
  clean)
    shift
    parse_arguments "$@"
    step "Cleaning up local setup" clean_local_setup
    log_result "Local setup cleaned"
    ;;
  esac
}
#}}}: main

#}}}: Preflight + main

# Only wire traps and run main when executed directly. When sourced (e.g. by a
# test harness), expose the functions without side effects.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  trap _on_interrupt INT
  trap _on_exit EXIT

  main "$@"
fi
