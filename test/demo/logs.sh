#!/usr/bin/env bash
#
# logs.sh - walk through main.sh's console/log output for every scenario in
# every render mode, so the look and feel can be checked by eye.
#
# It sources the real main.sh and calls the real main(); only the host-facing
# commands are replaced by shell-function stubs (curl, docker, systemctl,
# iptables, sysctl, preflight, ...) that sleep and print like the real thing.
# Everything is written under a throwaway directory; nothing touches the host.
#
# Usage:
#   test/demo/logs.sh [--mode tty|plain|debug|all] [--scenario <name>|all]
#                     [--quiet] [--pause] [--show-log] [--check] [--list]
#
#   tty    run straight in this terminal (spinner, colors)
#   plain  piped through `cat`, as under cloud-init/cron/SSM (no spinner/colors)
#   debug  in this terminal with --debug (live command output, debug lines)
#
#   --quiet  pass --quiet to every scenario
#   --check  CI mode: output is captured (so tty renders as plain), each
#            scenario's exit code is compared with the expected one, output
#            and log files are scanned for leaked secrets, and the run fails
#            on any mismatch. Defaults to --mode plain.
#
# Env equivalents (used by `make test-logs`): MODE, SCENARIO, QUIET=1,
# PAUSE=1, SHOW_LOG=1, CHECK=1. Requires bash 5.

set -o pipefail

DEMO_SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
DEMO_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEMO_TOKEN="sgtok-demo-1234567890abcdef"

#{{{ Scenarios

# name|expected exit code|description
SCENARIOS=(
  "register-ok|0|Register a new runner: happy path"
  "register-already|0|Register when the agent is already registered and healthy"
  "register-api-error|3|Register: StackGuardian API rejects the node token (403)"
  "register-download-fail|4|Register: ECS install script download fails"
  "register-agent-error|5|Register: ECS agent logs a registration error"
  "register-installer-fail|5|Register: ecs-anywhere-install.sh exits non-zero"
  "register-agent-unhealthy|5|Register: installer succeeds but the agent never turns healthy"
  "register-interrupt|130|Register: Ctrl-C while verifying the registration"
  "deregister-ok|0|Deregister: happy path with local cleanup"
  "deregister-api-error|3|Deregister: API fails (500), no --force"
  "deregister-force|3|Deregister: API fails (500) with --force cleanup"
  "deregister-not-registered|1|Deregister on a machine without ecs.config"
  "clean|0|Clean local setup (no API calls)"
  "prune|0|Prune old containers, images and volumes"
  "status|0|Health status report: all healthy"
  "status-problem|1|Health status report: SSM agent down"
  "status-disk-warning|0|Health status report: /var at 90%"
  "status-json|0|Health status report as JSON"
  "info|0|Instance/registration report (read from ecs.config)"
  "info-json|0|Instance/registration report as JSON"
  "usage-error|2|Usage error: missing required flags"
)

# Every secret the scenarios handle; none may appear in output or log files.
DEMO_SECRETS=(
  "$DEMO_TOKEN"
  "act-id-0a1b2c3d4e5f6789"
  "ACTCODE-ZZZ-9f8e7d6c5b4a"
  "sig-SECRET-0123456789ab"
)

scenario_args() { #{{{
  local reg=(--sg-node-token "$DEMO_TOKEN" --organization demo-org --runner-group demo-rg)
  case "$1" in
  register-*) echo register "${reg[@]}" ;;
  deregister-force) echo deregister "${reg[@]}" --force ;;
  deregister-*) echo deregister "${reg[@]}" ;;
  clean) echo clean ;;
  prune) echo prune ;;
  status | status-problem | status-disk-warning) echo status ;;
  status-json) echo status --json ;;
  info) echo info ;;
  info-json) echo info --json ;;
  usage-error) echo register --organization demo-org ;;
  esac
}
#}}}: scenario_args

#}}}: Scenarios

#{{{ Stubs (only defined inside a --run child)

demo_grep_p() { #{{{
  # Enough of `grep -P` for main.sh: -o, -i, -a, -m N, one pattern, files/stdin.
  local only=0 icase=0 max=0 pattern="" files=()
  while (($#)); do
    case "$1" in
    -m) max="$2"; shift ;;
    -m*) max="${1#-m}" ;;
    -*)
      [[ "$1" == *o* ]] && only=1
      [[ "$1" == *i* ]] && icase=1
      ;;
    *)
      if [[ -z "$pattern" ]]; then pattern="$1"; else files+=("$1"); fi
      ;;
    esac
    shift
  done
  PAT="$pattern" ONLY="$only" ICASE="$icase" MAX="$max" perl -ne '
    BEGIN { $re = $ENV{ICASE} ? qr/$ENV{PAT}/i : qr/$ENV{PAT}/; $hits = 0 }
    $line_hit = 0;
    if ($ENV{ONLY}) { while (/$re/g) { print "$&\n"; $line_hit = 1 } }
    elsif (/$re/) { print; $line_hit = 1 }
    if ($line_hit) { $hits++; last if $ENV{MAX} && $hits >= $ENV{MAX} }
    END { exit($hits ? 0 : 1) }
  ' "${files[@]}"
}
#}}}: demo_grep_p

install_stubs() { #{{{
  # Cap long sleeps (polling loops, the 10s SSM wait) so the demo stays brisk;
  # sub-second sleeps (the spinner tick) pass through untouched.
  sleep() {
    case "$1" in
    0.*) command sleep "$1" ;;
    *) command sleep "${DEMO_SLEEP_CAP:-1.5}" ;;
    esac
  }

  # main.sh uses `grep -P` (OS release, ECS agent log). macOS grep lacks it,
  # so route those calls through a small perl emulation.
  if [[ -n "${DEMO_EMULATE_GREP_P:-}" ]]; then
    grep() {
      local arg
      for arg in "$@"; do
        if [[ "$arg" =~ ^-[a-zA-Z]*P ]]; then
          demo_grep_p "$@"
          return
        fi
      done
      command grep "$@"
    }
  fi

  os_release() { echo "Ubuntu 24.04.1 LTS (demo)"; }
  host_uptime() { echo "3d 4h 12m"; }

  # `timeout` would exec the real binary and bypass these function stubs.
  timeout() {
    shift
    "$@"
  }

  # macOS mktemp ignores TMPDIR when it gets no template, so pass one.
  mktemp() { command mktemp "${@:-${DEMO_DIR}/tmp/tmp.XXXXXXXXXX}"; }

  # Only ever delete inside the demo dir: main.sh's cleanup names real system
  # paths. Both sides are resolved first (the macOS temp dir is a symlink).
  rm() {
    local arg root="" parent
    [[ -n "$DEMO_DIR" ]] && root="$(CDPATH='' cd -- "$DEMO_DIR" 2>/dev/null && pwd -P)"
    for arg in "$@"; do
      [[ "$arg" == -* ]] && continue
      parent=""
      [[ -n "$arg" ]] && parent="$(CDPATH='' cd -- "$(dirname -- "$arg")" 2>/dev/null && pwd -P)"
      if [[ -z "$root" || -z "$parent" || "${parent}/" != "${root}/"* ]]; then
        echo "(demo) not removing $arg" >&2
        return 0
      fi
    done
    command rm "$@"
  }

  preflight() {
    # The real preflight requires systemd; replay what it prints on a runner.
    local level="${PREFLIGHT_LOG_LEVEL:-INFO}"
    log "$level" "Running on $(os_release)"
    log "$level" "Private runner is running on cgroupsv2"
    log "$level" "Default container orchestrator: docker"
    CONTAINER_ORCHESTRATOR="docker"
  }

  systemctl() {
    case "$1" in
    is-active)
      if [[ "$DEMO_SCENARIO" == "status-problem" && "$2" == *ssm* ]]; then
        echo "inactive"
        return 3
      fi
      echo "active"
      ;;
    is-enabled) return 1 ;;
    restart)
      command sleep 1
      ;;
    status)
      echo "● $2.service"
      echo "     Loaded: loaded (/etc/systemd/system/$2.service; enabled)"
      echo "     Active: active (running) since $(date)"
      ;;
    esac
    return 0
  }

  iptables() { [[ " $* " == *" -C "* ]] && return 1 || return 0; }
  sysctl() { return 0; }
  ip() { echo "default via 10.0.0.254 dev eth0 proto dhcp src 10.0.0.42 metric 100"; }

  docker() {
    case "$1 $2" in
    "ps -q")
      [[ "$DEMO_SCENARIO" == "register-already" ]] && echo "3f2a9c1b7d0e"
      ;;
    "ps --filter")
      echo "Up 3 hours (healthy)"
      ;;
    "inspect ecs-agent")
      if [[ "$*" == *LogPath* ]]; then
        echo "${DEMO_DIR}/ecs-agent-json.log"
      elif [[ "$DEMO_SCENARIO" == "register-already" || -e "${DEMO_DIR}/agent-healthy" ]]; then
        echo "healthy"
      else
        echo "starting"
      fi
      ;;
    "logs --tail")
      echo "level=info msg=\"Loading configuration\""
      echo "level=info msg=\"Registering instance with ECS\" activation=${SSM_ACTIVATION_CODE:-none}"
      [[ -e "${DEMO_DIR}/ecs-agent-json.log" ]] && command cat "${DEMO_DIR}/ecs-agent-json.log"
      ;;
    "network create") echo "8c1e2f3a4b5c" ;;
    "network ls") echo "8c1e2f3a4b5c" ;;
    "system prune")
      command sleep 2
      echo "Deleted Containers:"
      echo "Total reclaimed space: 1.24GB"
      ;;
    "volume prune")
      command sleep 1
      echo "Total reclaimed space: 312MB"
      ;;
    esac
    return 0
  }

  curl() {
    local args=" $* " out="" prev arg
    for arg in "$@"; do
      [[ "$prev" == "-o" ]] && out="$arg"
      prev="$arg"
    done

    case "$args" in
    *169.254.169.254*) return 22 ;;
    *ifconfig.me*) echo "203.0.113.10" ;;
    *" -X PATCH "*) printf 'HTTP/1.1 200 OK\n\n{"msg":"updated"}\n' ;;
    *ecs-anywhere-install*)
      command sleep 1.5
      if [[ "$DEMO_SCENARIO" == "register-download-fail" ]]; then
        echo "curl: (22) The requested URL returned error: 403" >&2
        return 22
      fi
      write_fake_installer "$out"
      ;;
    */register/*)
      command sleep 1
      if [[ "$DEMO_SCENARIO" == "register-api-error" ]]; then
        printf 'HTTP/1.1 403 Forbidden\nContent-Type: application/json\n\n{"msg":"Invalid node token for runner group demo-rg"}\n'
      else
        command cat "${DEMO_REPO}/test/fixtures/api/register_with_secrets.http"
      fi
      ;;
    */deregister/*)
      command sleep 1
      if [[ "$DEMO_SCENARIO" == deregister-api-error || "$DEMO_SCENARIO" == deregister-force ]]; then
        printf 'HTTP/1.1 500 Internal Server Error\nContent-Type: application/json\n\n{"msg":"Internal server error"}\n'
      else
        printf 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"msg":"Runner deregistered"}\n'
      fi
      ;;
    esac
    return 0
  }
}
#}}}: install_stubs

write_fake_installer() { #{{{
  # A stand-in for ecs-anywhere-install.sh: chatty, slow, and steered by the
  # scenario. It keeps a bare `exec-setup` line so disable_ecs_exec_setup has
  # something to patch.
  command cat >"$1" <<EOF
#!/bin/bash
exec-setup() { echo "Downloading SSM binaries for exec feature"; }
echo "Running ECS Anywhere install (region \$2)"
sleep 1
echo "# Trying to install SSM agent"
echo "SSM agent already installed, activating with code \$8"
sleep 1
exec-setup
echo "# Installing ECS agent"
sleep 1
case "${DEMO_SCENARIO}" in
register-agent-error)
  printf '%s\n' '{"log":"level=error [error] logger=structured msg=\\"Unable to register as a container instance with ECS\\" error=\\"AccessDeniedException: User is not authorized to perform ecs:RegisterContainerInstance\\" status code: 400"}' >"${DEMO_DIR}/ecs-agent-json.log"
  sleep 6
  exit 1
  ;;
register-installer-fail)
  echo "Error: SSM activation failed: InvalidActivation" >&2
  exit 1
  ;;
register-agent-unhealthy)
  echo "# Waiting for ECS agent to start"
  echo "ECS agent container started"
  exit 0
  ;;
esac
echo "# Waiting for ECS agent to start"
sleep 1.5
echo "ECS agent started successfully"
touch "${DEMO_DIR}/agent-healthy"
EOF
}
#}}}: write_fake_installer

#}}}: Stubs

#{{{ Running

run_scenario() { #{{{
  # Child process: isolated dirs, stubs, then the real main().
  local mode="$1" scenario="$2"
  local args
  read -r -a args <<<"$(scenario_args "$scenario")"
  [[ "$mode" == "debug" ]] && args+=(--debug)
  [[ -n "${DEMO_QUIET:-}" ]] && args+=(--quiet)

  export DEMO_SCENARIO="$scenario"
  export DEMO_DIR="${DEMO_ROOT}/${mode}/${scenario}"
  # Temp files stay inside the demo dir too; the rm stub refuses anything else.
  export TMPDIR="${DEMO_DIR}/tmp"
  mkdir -p "$TMPDIR"
  cd "$DEMO_DIR" || exit 1

  # With a proxy set, register would configure it on the host.
  unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy

  export HOME="$DEMO_DIR"
  export LOG_FILE="${DEMO_DIR}/sg_runner.log"
  export SG_DIAGNOSTIC_DIR="${DEMO_DIR}/sg-runner"
  export ECS_CONFIG_DIR="${DEMO_DIR}/etc-ecs"
  export ECS_LOG_DIR="${DEMO_DIR}/var-log-ecs"
  export ECS_DATA_DIR="${DEMO_DIR}/var-lib-ecs-data"
  export ECS_EXEC_DEPS_DIR="${DEMO_DIR}/var-lib-ecs-deps/execute-command"
  export ECS_INSTALL_SCRIPT="${DEMO_DIR}/ecs-anywhere-install.sh"
  export REGISTRATION_DIR="${DEMO_DIR}/registration"
  export SG_BASE_API="https://api.demo.invalid/api/v1"
  export SG_SKIP_ROOT_CHECK="true"
  # Show plain-mode progress heartbeats within the short demo steps.
  export LOG_HEARTBEAT_SECS="${LOG_HEARTBEAT_SECS:-3}"
  # Keep the unhealthy-agent scenario short; real default is 300s.
  [[ "$scenario" == "register-agent-unhealthy" ]] && export ECS_AGENT_HEALTH_TIMEOUT=4
  export MOCK_CALL_LOG="${DEMO_DIR}/mock_calls.log"
  # The vendored mocks cover the read-only tools print_details uses (free, top..).
  export PATH="${DEMO_REPO}/test/mocks/bin:${PATH}"

  [[ "$scenario" == "status-disk-warning" ]] &&
    export MOCK_DF_OUTPUT=$'Filesystem      Size  Used Avail Use% Mounted on\n/dev/root       194G  174G   20G  90% /var'

  if [[ "$scenario" == deregister-* && "$scenario" != "deregister-not-registered" || "$scenario" == info* ]]; then
    mkdir -p "$ECS_CONFIG_DIR"
    echo 'ECS_INSTANCE_ATTRIBUTES={"sg_organization": "demo-org","sg_runner_id": "runner-demo-1", "sg_runner_group_id": "demo-rg"}' \
      >"$ECS_CONFIG_DIR/ecs.config"
  fi

  # shellcheck source=/dev/null
  source "${DEMO_REPO}/main.sh"
  install_stubs

  if [[ "$scenario" == "register-interrupt" ]]; then
    (
      command sleep 7
      kill -INT $$
    ) &
  fi

  trap _on_interrupt INT
  trap _on_exit EXIT
  main "${args[@]}"
}
#}}}: run_scenario

banner() { #{{{
  local mode="$1" scenario="$2" desc="$3" args
  args="$(scenario_args "$scenario")"
  [[ "$mode" == "debug" ]] && args+=" --debug"
  [[ -n "${DEMO_QUIET:-}" ]] && args+=" --quiet"
  printf '\n\033[1;36m━━━ [%s] %s\033[0m\n' "$mode" "$desc"
  printf '\033[2m$ ./main.sh %s\033[0m\n\n' "${args//$DEMO_TOKEN/<token>}"
}
#}}}: banner

usage() { #{{{
  sed -n '3,/^# SHOW_LOG/p' "$DEMO_SELF" | sed 's/^# \{0,1\}//'
}
#}}}: usage

main_demo() { #{{{
  local mode="${MODE:-}" scenario="${SCENARIO:-all}" pause="${PAUSE:-}" show_log="${SHOW_LOG:-}"
  local check="${CHECK:-}"
  [[ -n "${QUIET:-}" ]] && export DEMO_QUIET=1
  while (($#)); do
    case "$1" in
    --mode) mode="$2"; shift 2 ;;
    --scenario) scenario="$2"; shift 2 ;;
    --quiet) export DEMO_QUIET=1; shift ;;
    --pause) pause=1; shift ;;
    --show-log) show_log=1; shift ;;
    --check) check=1; shift ;;
    --list)
      local s rest
      for s in "${SCENARIOS[@]}"; do
        rest="${s#*|}"
        printf '  %-26s exit %-3s  %s\n' "${s%%|*}" "${rest%%|*}" "${rest#*|}"
      done
      return 0
      ;;
    -h | --help) usage; return 0 ;;
    *) echo "Unknown option: $1" >&2; usage; return 2 ;;
    esac
  done

  if ((BASH_VERSINFO[0] < 5)); then
    echo "bash 5+ required (found $BASH_VERSION). Put Homebrew bash first on PATH." >&2
    return 1
  fi

  # One Ctrl-C stops the whole replay, not just the running scenario.
  trap 'printf "\n\nInterrupted.\n" >&2; exit 130' INT

  [[ -n "$mode" ]] || { [[ -n "$check" ]] && mode="plain" || mode="all"; }

  local modes=()
  case "$mode" in
  all) modes=(tty plain debug) ;;
  tty | plain | debug) modes=("$mode") ;;
  *) echo "Unknown mode: $mode (tty|plain|debug|all)" >&2; return 2 ;;
  esac

  local selected=() s
  for s in "${SCENARIOS[@]}"; do
    [[ "$scenario" == "all" || "${s%%|*}" == "$scenario" ]] && selected+=("$s")
  done
  if ((${#selected[@]} == 0)); then
    echo "Unknown scenario: $scenario (see --list)" >&2
    return 2
  fi

  if ! echo x | command grep -qP x 2>/dev/null; then
    export DEMO_EMULATE_GREP_P=1
  fi

  export DEMO_ROOT
  DEMO_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/sg-runner-logs.XXXXXX")"
  [[ -t 1 ]] || echo "Note: stdout is not a terminal, so 'tty' mode renders like 'plain'." >&2

  local m entry name desc expected rest rc out_file leaks secret failures=0
  local results=()
  for m in "${modes[@]}"; do
    for entry in "${selected[@]}"; do
      name="${entry%%|*}"
      rest="${entry#*|}"
      expected="${rest%%|*}"
      desc="${rest#*|}"
      banner "$m" "$name" "$desc"
      out_file="${DEMO_ROOT}/${m}-${name}.out"
      # The pipe readers ignore Ctrl-C so the scenario's own interrupt output
      # still gets through before the replay stops.
      if [[ -n "$check" ]]; then
        bash "$DEMO_SELF" --run "$m" "$name" 2>&1 | (trap '' INT; tee "$out_file")
      elif [[ "$m" == "plain" ]]; then
        bash "$DEMO_SELF" --run "$m" "$name" 2>&1 | (trap '' INT; command cat)
      else
        bash "$DEMO_SELF" --run "$m" "$name"
      fi
      rc=$?
      printf '\033[2m[exit %s]\033[0m\n' "$rc"

      if [[ -n "$check" ]]; then
        # Console output, the log file and the saved registration details.
        # (etc-ecs/ecs.config legitimately holds the signature for the agent.)
        leaks=""
        for secret in "${DEMO_SECRETS[@]}"; do
          if command grep -rqF -- "$secret" "$out_file" "${DEMO_ROOT}/${m}/${name}"/sg_runner.log* \
            "${DEMO_ROOT}/${m}/${name}/registration" 2>/dev/null; then
            leaks+="${secret:0:6}… "
          fi
        done
        local bad_json=""
        if [[ "$name" == *-json ]] && ! jq -e . "$out_file" >/dev/null 2>&1; then
          bad_json="  invalid JSON on stdout"
        fi
        if [[ "$rc" == "$expected" && -z "$leaks" && -z "$bad_json" ]]; then
          results+=("PASS  ${m}/${name}  exit ${rc}")
        else
          results+=("FAIL  ${m}/${name}  exit ${rc} (expected ${expected})${leaks:+  leaked: ${leaks}}${bad_json}")
          failures=$((failures + 1))
        fi
      fi
      if [[ -n "$show_log" ]]; then
        printf '\033[2m--- %s ---\n' "${DEMO_ROOT}/${m}/${name}/sg_runner.log"
        command cat "${DEMO_ROOT}/${m}/${name}/sg_runner.log" 2>/dev/null
        printf '\033[0m'
      fi
      if [[ -n "$pause" ]]; then
        read -r -p $'\n(Enter for next scenario) ' _ </dev/tty
      fi
    done
  done

  printf '\nLog files: %s/<mode>/<scenario>/sg_runner.log\n' "$DEMO_ROOT"

  if [[ -n "$check" ]]; then
    printf '\n━━━ Check summary\n'
    printf '  %s\n' "${results[@]}"
    if ((failures > 0)); then
      printf '\n%s scenario(s) failed.\n' "$failures"
      return 1
    fi
    printf '\nAll %s scenario(s) passed.\n' "${#results[@]}"
  fi
}
#}}}: main_demo

#}}}: Running

# Only run when executed directly; tests source this file for the stubs.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  if [[ "${1:-}" == "--run" ]]; then
    run_scenario "$2" "$3"
  else
    main_demo "$@"
  fi
fi
