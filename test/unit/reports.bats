#!/usr/bin/env bats
#
# Unit tests for the report views: the shared renderer (report_*), host facts,
# print_details (register/info) and doctor (status), in text and --json form.
#
# bats has no TTY, so output is uncolored. Marks are ✓/!/✗ under a UTF-8
# locale and ok/WARN/FAIL otherwise; the assertions accept both.

setup() {
  load "${BATS_TEST_DIRNAME}/../helpers/load.bash"
}

OK='(✓|ok  )'
WARN='(!|WARN)'
FAIL='(✗|FAIL)'

write_ecs_config() {
  mkdir -p "$ECS_CONFIG_DIR"
  echo 'ECS_INSTANCE_ATTRIBUTES={"sg_organization": "demo-org","sg_runner_id": "runner-9", "sg_runner_group_id": "rg-9"}' \
    >"$ECS_CONFIG_DIR/ecs.config"
}

#{{{ renderer

@test "report_kv aligns keys and marks only stated rows" {
  load_main

  run bash -c 'source "$SG_MAIN_SH"
    report_kv "Hostname" "box-1"
    report_kv "Disk /var" "174G / 194G (90%)" warn'
  assert_success
  assert_line --index 0 --regexp '^ +Hostname {11}box-1$'
  assert_line --index 1 --regexp "^${WARN} Disk /var {10}174G / 194G \(90%\)$"
  refute_output --partial $'\033'
}

@test "report_kv prints the dim secondary value after the primary" {
  load_main

  run bash -c 'source "$SG_MAIN_SH"; report_kv "Memory" "16%" "" "(1.2G / 7.7G)"'
  assert_line --regexp '^ +Memory {13}16% \(1.2G / 7.7G\)$'
}

@test "report styles: dim bold uppercase titles, bold values, dim secondary" {
  load_main
  log_init
  C_BOLD=$'\033[1m' C_DIM=$'\033[2m' C_RESET=$'\033[0m' C_GREEN_BOLD=$'\033[1;32m'

  run report_section "Services"
  assert_output $'\033[1m\033[2mSERVICES\033[0m'

  run report_kv "ecs-agent" "healthy" ok "(Up 3 hours)"
  assert_output --partial $'ecs-agent          \033[1;32mhealthy\033[0m \033[2m(Up 3 hours)\033[0m'

  run report_kv "OS" "Ubuntu"
  assert_output --partial $'\033[1mUbuntu\033[0m'
}

@test "report_section puts a blank line between sections only" {
  load_main

  run bash -c 'source "$SG_MAIN_SH"
    report_section "One"; report_kv "a" "1"
    report_section "Two"; report_kv "b" "2"'
  assert_equal "${lines[0]}" "ONE"
  assert_equal "${lines[2]}" "TWO"
  assert_equal "$(grep -c '^$' <<<"$output")" "1"
}

@test "report_summary counts problems and warnings from report_check" {
  load_main

  run bash -c 'source "$SG_MAIN_SH"
    report_check ok "a" "fine"
    report_check warn "b" "meh"
    report_check fail "c" "down"
    report_check fail "d" "down"
    report_summary'
  assert_line --regexp "^${FAIL} 2 problems, 1 warning$"
}

@test "report_summary says all checks passed when nothing is wrong" {
  load_main

  run bash -c 'source "$SG_MAIN_SH"; report_check ok "a" "fine"; report_summary'
  assert_line --regexp "^${OK}All checks passed$|^✓ All checks passed$"
}

@test "with --quiet only warn/fail rows and the summary are printed" {
  export LOG_LEVEL="warn"
  load_main

  run bash -c 'source "$SG_MAIN_SH"
    report_section "Services"
    report_check ok "ecs" "active"
    report_check fail "docker" "inactive"
    report_kv "Hostname" "box-1"
    report_summary'
  refute_output --partial "Services"
  refute_output --partial "ecs"
  refute_output --partial "Hostname"
  assert_line --regexp "^${FAIL} docker +inactive$"
  assert_line --regexp "^${FAIL} 1 problem$"
}

@test "pct_state thresholds: warn at 85, fail at 95" {
  load_main

  assert_equal "$(pct_state 84)" "ok"
  assert_equal "$(pct_state 85)" "warn"
  assert_equal "$(pct_state 94)" "warn"
  assert_equal "$(pct_state 95)" "fail"
  assert_equal "$(pct_state "")" ""
  assert_equal "$(pct_state "n/a")" ""
}

#}}}: renderer

#{{{ host facts

@test "host_uptime formats /proc/uptime as days, hours, minutes" {
  load_main

  run host_uptime "${BATS_TEST_DIRNAME}/../fixtures/proc/uptime"
  assert_output "3d 5h 12m"
}

@test "host_uptime falls back to unknown without /proc/uptime or uptime -p" {
  load_main

  # The uptime mock ignores -p and prints a classic line, which is rejected.
  run host_uptime "${SG_TEST_TMPDIR}/missing"
  assert_output "unknown"
}

@test "host_load reads /proc/loadavg and falls back to uptime" {
  load_main

  run host_load "${BATS_TEST_DIRNAME}/../fixtures/proc/loadavg"
  assert_output "0.42 0.37 0.30"

  run host_load "${SG_TEST_TMPDIR}/missing"
  assert_output "0.10 0.20 0.30"
}

@test "collect_resource_facts parses free -b and df -P" {
  load_main

  collect_resource_facts
  assert_equal "${FACTS[mem_total]}" "7.7G"
  assert_equal "${FACTS[mem_used]}" "1.2G"
  assert_equal "${FACTS[mem_pct]}" "16"
  assert_equal "${FACTS[disk_total]}" "194G"
  assert_equal "${FACTS[disk_used]}" "20G"
  assert_equal "${FACTS[disk_pct]}" "11"
  assert_equal "${FACTS[cpu_pct]}" "4"
  assert_called df "-P -h /var"
}

@test "load_registration fills org, runner group and runner ID from ecs.config" {
  write_ecs_config
  load_main

  load_registration
  assert_equal "$ORGANIZATION_NAME" "demo-org"
  assert_equal "$RUNNER_GROUP_ID" "rg-9"
  assert_equal "$RUNNER_ID" "runner-9"
}

@test "load_registration does not override values already set" {
  write_ecs_config
  load_main
  RUNNER_GROUP_ID="from-api"

  load_registration
  assert_equal "$RUNNER_GROUP_ID" "from-api"
}

#}}}: host facts

#{{{ print_details (register / info)

@test "info shows registration read from ecs.config" {
  write_ecs_config
  export MOCK_CURL_OUTPUT="203.0.113.10"
  load_main

  run print_details
  assert_success
  assert_line --regexp '^ +Organization +demo-org$'
  assert_line --regexp '^ +Runner group +rg-9$'
  assert_line --regexp '^ +Runner ID +runner-9$'
  assert_line --regexp '^ +Public IP +203.0.113.10$'
  assert_line --regexp '^ +Memory +16% \(1.2G / 7.7G\)$'
}

@test "info without ecs.config warns that the runner is not registered" {
  load_main

  run print_details
  assert_success
  assert_line --regexp "^${WARN} Status +not registered$"
}

@test "print_details flags a nearly full /var" {
  export MOCK_DF_OUTPUT=$'Filesystem Size Used Avail Use% Mounted on\n/dev/root 194G 186G 8G 96% /var'
  load_main

  run print_details
  assert_line --regexp "^${FAIL} Disk /var +96% \(186G / 194G\)$"
}

@test "info --json prints only valid JSON on stdout" {
  write_ecs_config
  export MOCK_CURL_OUTPUT="203.0.113.10"
  load_main
  REPORT_JSON=true

  run --separate-stderr print_details
  assert_success
  run jq -e -r '[.registration.registered, .registration.organization, .registration.runner_id,
    .host.public_ip, .resources.memory.used_pct, .resources.disk_var.state, .system.cores] | @tsv' <<<"$output"
  assert_success
  assert_output $'true\tdemo-org\trunner-9\t203.0.113.10\t16\tok\t4'
}

#}}}: print_details (register / info)

#{{{ doctor (status)

setup_doctor() {
  load_main
  CONTAINER_ORCHESTRATOR="docker"
  init_diagnostic_dir
}

@test "status: everything healthy exits 0 and records the summary" {
  export MOCK_DOCKER_PS_OUTPUT="Up 3 hours (healthy)"
  setup_doctor

  run doctor
  assert_success
  assert_line --regexp "^${OK}ecs +active$|^✓ ecs +active$"
  assert_line --regexp "^(✓|ok  ) amazon-ssm-agent +active$"
  assert_line --regexp "^(✓|ok  ) ecs-agent +healthy \(Up 3 hours\)$"
  assert_line --regexp "^(✓|ok  ) All checks passed$"
  assert_equal "$(jq -r '.health.summary' "$SG_DIAGNOSTIC_FILE")" "ok"
  assert_equal "$(jq -r '.health.service.ssm' "$SG_DIAGNOSTIC_FILE")" "active"
}

@test "status: inactive services fail the check and exit 1" {
  export MOCK_SYSTEMCTL_IS_ACTIVE="inactive"
  setup_doctor

  run doctor
  assert_failure 1
  assert_line --regexp "^${FAIL} ecs +inactive$"
  assert_line --regexp "^${FAIL} ecs-agent +unknown \(docker inactive\)$"
  assert_line --regexp "^${FAIL} 4 problems$"
  assert_equal "$(jq -r '.health.summary' "$SG_DIAGNOSTIC_FILE")" "fail"
}

@test "status: a missing agent container is a problem" {
  export MOCK_DOCKER_PS_OUTPUT=""
  setup_doctor

  run doctor
  assert_failure 1
  assert_line --regexp "^${FAIL} ecs-agent +not running$"
}

@test "status: a starting agent and a 90% disk are warnings, not failures" {
  export MOCK_DOCKER_PS_OUTPUT="Up 5 seconds (health: starting)"
  export MOCK_DF_OUTPUT=$'Filesystem Size Used Avail Use% Mounted on\n/dev/root 194G 174G 20G 90% /var'
  setup_doctor

  run doctor
  assert_success
  assert_line --regexp "^${WARN} ecs-agent +starting \(Up 5 seconds\)$"
  assert_line --regexp "^${WARN} Disk /var +90% \(174G / 194G\)$"
  assert_line --regexp "^${WARN} 2 warnings$"
}

@test "status --json reports problems and prints only JSON" {
  export MOCK_SYSTEMCTL_IS_ACTIVE="inactive"
  setup_doctor
  REPORT_JSON=true

  run --separate-stderr doctor
  assert_failure 1
  run jq -e -r '[.healthy, .problems, .services.ecs.state, .services["amazon-ssm-agent"].ok,
    .containers["ecs-agent"].health, .containers["ecs-agent"].state] | @tsv' <<<"$output"
  assert_success
  assert_output $'false\t4\tinactive\tfalse\tunknown\tfail'
}

#}}}: doctor (status)

#{{{ CLI

@test "status --json passes command validation" {
  load_main

  run init_args_are_valid status --json
  assert_success
}

@test "--json is rejected for register" {
  load_main

  run parse_arguments --json
  assert_failure 2
  assert_output --partial "Invalid argument: --json"
}

#}}}: CLI

@test "info --json keeps the object when fields are empty (not registered, no proxy, unknown resources)" {
  export MOCK_FREE_EXIT=1
  load_main
  REPORT_JSON=true
  free() { return 1; }

  run --separate-stderr print_details
  assert_success
  run jq -e -r '[.registration.registered, (.registration.organization | tostring),
    (.host.http_proxy | tostring), (.resources.memory.total | tostring)] | @tsv' <<<"$output"
  assert_success
  assert_output $'false\tnull\tnull\tnull'
}

#{{{ container health

container_case() {
  _container_parts "$1"
  printf '%s|%s|%s' "$REPLY_PRIMARY" "$REPLY_SECONDARY" "$REPLY_STATE"
}

@test "_container_parts puts the health word first" {
  load_main

  assert_equal "$(container_case "Up 3 hours (healthy)")" "healthy|(Up 3 hours)|ok"
  assert_equal "$(container_case "Up 5 seconds (health: starting)")" "starting|(Up 5 seconds)|warn"
  assert_equal "$(container_case "Up 2 days (unhealthy)")" "unhealthy|(Up 2 days)|fail"
  assert_equal "$(container_case "Up 7 minutes")" "running|(Up 7 minutes)|ok"
  assert_equal "$(container_case "")" "not running||fail"
  assert_equal "$(container_case "Exited (1) 3 minutes ago")" "Exited|(Exited (1) 3 minutes ago)|fail"
}

#}}}: container health

#{{{ unusable container orchestrator

@test "status and info never restart the container orchestrator" {
  export MOCK_SYSTEMCTL_IS_ACTIVE_EXIT=3
  load_main
  PREFLIGHT_REPORT_ONLY=true

  run select_container_orchestrator
  assert_success
  assert_output ""
  refute_called systemctl

  # Directly, to see the global.
  select_container_orchestrator
  assert_equal "$CONTAINER_ORCHESTRATOR" "docker"
}

@test "other commands restart an inactive container orchestrator, with a warning" {
  export MOCK_SYSTEMCTL_IS_ACTIVE_EXIT=3
  load_main
  PREFLIGHT_REPORT_ONLY=false

  run select_container_orchestrator
  assert_success
  assert_output --partial "WARN: Service docker was not active, restarting it.."
  assert_called systemctl "reload-or-restart docker"
}

@test "select_container_orchestrator exits 6 for every other command" {
  export MOCK_SYSTEMCTL_EXIT=1
  load_main
  PREFLIGHT_REPORT_ONLY=false

  run select_container_orchestrator
  assert_failure 6
  assert_output --partial "One of following container orchestrators required: docker"
}

@test "status still reports, as JSON too, when docker is down" {
  export MOCK_SYSTEMCTL_EXIT=1
  export MOCK_SYSTEMCTL_IS_ACTIVE="inactive"
  load_main
  PREFLIGHT_REPORT_ONLY=true
  init_diagnostic_dir
  select_container_orchestrator
  REPORT_JSON=true

  run --separate-stderr doctor
  assert_failure 1
  assert_equal "$(jq -r '.services.docker.state' <<<"$output")" "inactive"
}

@test "restarting the container orchestrator is a warning; other services stay at debug" {
  export MOCK_SYSTEMCTL_IS_ACTIVE_EXIT=3
  load_main

  run check_container_orchestrator docker
  assert_success
  assert_output "WARN: Service docker was not active, restarting it.."

  # ecs is stopped by deregister, so restarting it on the next register is normal.
  run check_systemctl_status ecs
  assert_success
  assert_output ""
  assert_called systemctl "reload-or-restart docker"
}

#}}}: unusable container orchestrator
