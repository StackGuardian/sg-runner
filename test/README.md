# `main.sh` test suite

A [bats-core](https://github.com/bats-core/bats-core) suite for `main.sh`, the
StackGuardian private-runner registration CLI. bats-core and its helper
libraries are vendored under `test/lib/` — nothing is downloaded at runtime.

## Layout

```
test/
  lib/                 vendored bats-core, bats-support, bats-assert (do not edit)
  helpers/
    load.bash          single entry point every test sources
    mocks.bash         assertions over the mock call log
  mocks/bin/           stub executables shadowing every external command
  unit/                pure-function tests (one function, no I/O)
  smoke/               CLI-contract tests (main.sh run as a subprocess)
  e2e/                 real-host check, run by hand on a disposable host
  fixtures/            canned input files
```

## The seam contract

`main.sh` is built to be sourced safely:

- **Side-effect-free sourcing.** `main.sh` only runs `main "$@"` under
  `[[ "${BASH_SOURCE[0]}" == "${0}" ]]`. `source main.sh` therefore defines all
  functions and runs nothing — tests call functions directly.
- **Path overrides via env.** Every path it writes to is overridable:
  `LOG_FILE`, `SG_DIAGNOSTIC_DIR` (`SG_DIAGNOSTIC_FILE` /
  `SG_DIAGNOSTIC_TMP_FILE` derive from it), `ECS_CONFIG_DIR`, `ECS_LOG_DIR`,
  `ECS_DATA_DIR`, `ECS_EXEC_DEPS_DIR`, `ECS_INSTALL_SCRIPT`, `REGISTRATION_DIR`. `load.bash` points
  all of these at a per-test temp dir, so a test never touches real system
  paths. This matters most for `ECS_EXEC_DEPS_DIR`: `remove_ecs_exec_deps`
  runs `rm -rf` on it.
- **Root bypass.** `SG_SKIP_ROOT_CHECK=true` makes `is_root()` succeed without
  root. `load.bash` sets it.
- **API + debug.** `SG_BASE_API` overrides the API base; `LOG_DEBUG=true`
  shows debug lines on the console. `LOG_FILE` always gets every level as
  `<ISO timestamp> <LEVEL> <message>` (levels `DEBUG`, `INFO`, `WARN`,
  `ERROR`, plus `STEP` for step start/result and `OUT` for captured command
  output), with registered secrets masked. bats has no TTY, so tests see the
  plain render mode: no spinner and no colors.
- **External commands are stubbed.** `load.bash` prepends `test/mocks/bin` to
  `PATH`, so every `systemctl`, `docker`, `curl`, ... resolves to a stub that
  records its call instead of touching the host.

## Running

bats-core and its helper libs are **git submodules** under `test/lib/`. After a
fresh clone:

```sh
git submodule update --init --recursive
```

The `Makefile` at the repo root wraps the canonical commands:

```sh
make test              # every tier (unit + smoke)
make test-unit         # one tier
make test-smoke
make lint              # shellcheck: correctness + modern-idiom gate
```

### Eyeballing the console output

`make test-logs` is not a test: it replays every logging scenario (register
happy path and its failure modes, Ctrl-C, deregister with and without
`--force`, clean, prune, status, usage errors) in each render mode, so you can
see and feel the output. `test/demo/logs.sh` sources the real `main.sh` and
calls the real `main`; only host-facing commands (curl, docker, systemctl,
iptables, preflight, the ECS installer) are stubbed with realistic delays and
output, all inside a throwaway temp dir.

```sh
make test-logs                                  # every scenario, tty + plain + debug
make test-logs MODE=tty                         # spinner + colors in this terminal
make test-logs MODE=plain                       # piped, as under cloud-init/cron/SSM
make test-logs MODE=debug                       # --debug: live command output
make test-logs SCENARIO=register-agent-error    # one scenario (all modes)
make test-logs PAUSE=1 SHOW_LOG=1               # stop after each; print its log file
make test-logs-list                             # scenario names
```

Or invoke the vendored runner directly from the repo root:

```sh
BATS=./test/lib/bats-core/bin/bats

# one file
$BATS test/unit/harness.bats

# a whole tier
$BATS --recursive test/unit
$BATS --recursive test/smoke

# everything — scope to the tier dirs, NOT `--recursive test/`
$BATS --recursive test/unit test/smoke
```

Scope to the tier dirs. `--recursive test/` descends into the vendored
libraries' own bats suites under `test/lib/` and errors out.

Requires GNU bash 5+ first on `PATH` (Homebrew `/opt/homebrew/bin/bash` on
macOS). The vendored `bats` runs under `/usr/bin/env bash`.

### End-to-end check on a real host

Everything above runs against stubs. `make test-e2e`
(`test/e2e/runner-check.sh`) runs the real `main.sh` against the real platform,
systemd, docker and ECS agent, records the output of every command, and scans
the results and the log file for leaked secrets. Run it by hand, once, before a
release that touches registration or logging. CI only tests its harness
(`test/unit/e2e_harness.bats`).

**Use a disposable host.** The script:

- registers and deregisters a runner five times in the runner group you name
  (one registration is interrupted on purpose);
- deletes the local runner setup: `/etc/ecs`, `/var/lib/ecs`,
  `/var/lib/amazon/ssm` and the other paths `main.sh clean` removes;
- stops docker for a moment, so other containers on the host go down;
- leaves docker, the SSM agent and the ECS packages installed.

Prerequisites: a fresh Linux host with systemd (written for Ubuntu 24.04 on
EC2), docker running, `jq`, internet access, root, and a node token for a runner
group nothing else depends on. The script refuses to start on a host that is
already a runner.

```sh
export SG_ORG=my-org SG_RUNNER_GROUP=my-test-group E2E_CONFIRM=disposable
sudo --preserve-env=SG_ORG,SG_RUNNER_GROUP,E2E_CONFIRM bash test/e2e/runner-check.sh
```

`make test-e2e` does the same where `make` is installed. The script asks for the
node token, so it stays out of the shell history; set `SG_NODE_TOKEN` to run
without the question. Run it in the foreground (inside `tmux` if the connection
may drop), not with `nohup` or `&`: the Ctrl-C case needs working signals.

`--list` prints the cases, `--help` every setting. `E2E_SKIP="register-tty
interrupt"` skips cases, and the deregistration that belongs to each. The leak
scan always runs.

**What to send back:** when every case passes, the script writes
`e2e-results-<date>-<time>.tar.gz` and prints its path; send that file. When a
case fails, send the results directory it names, unless the script says that a
secret leaked or that the scan did not run. After a leak, keep the results to
yourself and rotate the node token.

**Two checks need your eyes.** Do them in a terminal on the same host:

1. Run one `register` by hand and look at the spinner and the step lines.
2. Run `register` again after a `deregister`, press Ctrl-C once during
   "Verifying registration", and confirm that the prompt returns at once.

Finish with `deregister`, then throw the host away.

#### Throwaway host with OpenTofu

`test/e2e/infra/` creates a host for this check in your own AWS account. You
need:

- OpenTofu and the AWS CLI v2;
- AWS credentials, selected with `AWS_PROFILE`;
- a default VPC in the region (`eu-north-1` unless you set `region`), or the ID
  of a public subnet in `subnet_id`;
- your branch pushed: the host clones the branch you are on from GitHub.

```sh
export AWS_PROFILE=my-profile
make e2e-up                                           # create the host
SG_ORG=my-org SG_RUNNER_GROUP=my-test-group make e2e-run
make e2e-fetch                                        # copy to test/e2e/results/
make e2e-down                                         # delete everything
```

To test against another platform than production, also set `SG_BASE_API`
(for example `SG_BASE_API=https://<api host>/api/v1`); `make e2e-run` passes
it on to the host.


`make e2e-up` creates one instance and one security group, which allows SSH
from your current public IP only. If your IP changes, run it again. The host
keeps the commit it cloned at first boot; to test a newer one, run
`make e2e-up E2E_TOFU_ARGS=-replace=aws_instance.host`. `E2E_TOFU_ARGS` also
takes the settings from `variables.tf`, for example `-var=ttl_hours=8`.

`make e2e-run` waits for the host setup and then asks for the node token. The
token is typed at that prompt and never stored: it is not in OpenTofu, its state
or the host setup. `make e2e-fetch` copies the newest archive or, when there is
none, the newest results directory. It refuses a directory without the
`SCAN_CLEAN` file, which the script writes only after a leak scan that found
nothing.

The host terminates itself `ttl_hours` (default 4) after its first boot. The
security group and the local state stay behind, so run `make e2e-down` anyway.
A reboot cancels the timer.

`make e2e-ssh` opens a shell, for example for the two checks above. It uses EC2
Instance Connect with a new key for every connection, so there is no SSH key to
create or keep. The host has no IAM role, because a runner should not have one,
and Session Manager is not used: registration re-points the SSM agent of the
host, so a session would drop in the middle of the check.

## Linting & conventions

`make lint` (also a CI job) runs `shellcheck` two ways over `main.sh`, the mock
stubs, the bash helpers, and the demo and end-to-end scripts:

1. **Correctness** — the default warning-and-up checks.
2. **Modern-idiom gate** — enforces current Bash conventions regardless of
   severity: `[[ ]]` over `[ ]` (SC2292) and `$(...)` over backticks (SC2006).

Rules live in `.shellcheckrc` at the repo root (`enable=require-double-brackets`,
`enable=deprecate-which`, and `disable=SC2034` for the intentionally-exported
globals), so editors and CI apply the same conventions. `.bats` files are not
shellchecked — their `@test` syntax isn't valid standalone Bash.

## Writing a test

Every test file starts the same way:

```bash
setup() {
  load "${BATS_TEST_DIRNAME}/../helpers/load.bash"
}

@test "what it does" {
  # 1. tweak any MOCK_* / SG_* env vars for this case (optional)
  export MOCK_SYSTEMCTL_IS_ACTIVE="inactive"

  # 2. source main.sh AFTER the env tweaks
  load_main

  # 3. call the function. Use `run` for functions that may call die/exit.
  run some_function arg1 arg2

  # 4. assert on $status / $output and on recorded mock calls
  assert_success
  assert_called systemctl "is-active"
}
```

Order matters: set env, then `load_main`, then exercise. Use `run` whenever the
function under test may call `die` (which exits) so the non-zero exit is
captured instead of aborting the test.

## Mocks

Each file in `test/mocks/bin/` shadows one external command. Every stub appends
one line per invocation to `$MOCK_CALL_LOG` as `"<name> <args...>"`, emits
canned stdout controlled by an env var, and exits with a controllable code.

Set the override env vars **before** calling the function under test. Use
`reset_mocks` between phases of one test when you need a clean log (e.g. two
`curl` calls with different responses).

| Command     | stdout override (default)                                                              | exit override (default)     |
| ----------- | -------------------------------------------------------------------------------------- | --------------------------- |
| `systemctl` | `MOCK_SYSTEMCTL_IS_ACTIVE` (`active`), `MOCK_SYSTEMCTL_IS_ENABLED` (`enabled`)          | `MOCK_SYSTEMCTL_EXIT` (`0`); `MOCK_SYSTEMCTL_IS_ACTIVE_EXIT` (same as `MOCK_SYSTEMCTL_EXIT`) is the exit for `is-active` only |
| `docker`    | `MOCK_DOCKER_PS_OUTPUT` (empty), `MOCK_DOCKER_INSPECT_OUTPUT` (`healthy`), `MOCK_DOCKER_SYSTEM_OUTPUT` / `MOCK_DOCKER_VOLUME_OUTPUT` (`Total reclaimed space: 0B`), `MOCK_DOCKER_LOGS_OUTPUT` (empty) | `MOCK_DOCKER_EXIT` (`0`) |
| `curl`      | `MOCK_CURL_OUTPUT` (empty)                                                              | `MOCK_CURL_EXIT` (`0`)      |
| `crontab`   | `MOCK_CRONTAB_LIST` (empty; used by `crontab -l`)                                       | `MOCK_CRONTAB_EXIT` (`0`)   |
| `iptables`  | (no stdout); `MOCK_IPTABLES_CHECK_EXIT` (`1`) is the exit for `-C` rule checks          | `MOCK_IPTABLES_EXIT` (`0`)  |
| `ip`        | `MOCK_IP_ROUTE_OUTPUT` (default route, field 9 = `10.0.0.1`)                            | `MOCK_IP_EXIT` (`0`)        |
| `free`      | `MOCK_FREE_OUTPUT` (a minimal `free -h` table)                                          | `MOCK_FREE_EXIT` (`0`)      |
| `nproc`     | `MOCK_NPROC_OUTPUT` (`4`)                                                               | `MOCK_NPROC_EXIT` (`0`)     |
| `uptime`    | `MOCK_UPTIME_OUTPUT` (a typical `uptime` line with load average)                        | `MOCK_UPTIME_EXIT` (`0`)    |
| `top`       | `MOCK_TOP_OUTPUT` (a `%Cpu(s)` summary line)                                            | `MOCK_TOP_EXIT` (`0`)       |
| `df`        | `MOCK_DF_OUTPUT` (a `df` table ending in a `total` line)                                | `MOCK_DF_EXIT` (`0`)        |
| `sysctl`    | (no stdout)                                                                            | `MOCK_SYSCTL_EXIT` (`0`)    |
| `reboot`    | (no stdout; never reboots)                                                              | `MOCK_REBOOT_EXIT` (`0`)    |
| `grubby`    | (no stdout)                                                                            | `MOCK_GRUBBY_EXIT` (`0`)    |
| `logger`    | (no stdout; never writes to the journal)                                               | `MOCK_LOGGER_EXIT` (`0`)    |

### Assertion helpers (`mocks.bash`, loaded for you by `load.bash`)

- `assert_called <cmd> [substring]` — fail unless `<cmd>` ran at least once
  (and, if given, an invocation contained `<substring>`).
- `refute_called <cmd>` — fail if `<cmd>` ran at all.
- `mock_calls <cmd>` — echo every recorded invocation of `<cmd>`.
- `reset_mocks` — truncate `$MOCK_CALL_LOG`.

bats-support / bats-assert are also loaded, so `assert_success`,
`assert_failure`, `assert_output`, `assert_line`, etc. are available.

## Tiers

- **unit/** — one pure function, no orchestration. Source `main.sh`, call the
  function, assert on return/output. `harness.bats` lives here as the canary.
- **smoke/** — run `main.sh` as a subprocess and assert its CLI contract (help,
  command validation, required-argument enforcement) — the surface that exits
  before `preflight()`, so it needs no systemd, docker, or root.

## Caveats / known limitations

- `crontab` is invoked two ways in `main.sh`: bare `crontab` (stubbed via
  `PATH`) and absolute `/usr/bin/crontab` (the install step). The absolute path
  bypasses the stub. Tests that need to observe the install call should assert
  on the generated crontab temp file rather than on `assert_called crontab`,
  or skip that step.
- Core text tools (`grep`, `sed`, `awk`, `cat`, `tail`, `cut`, `tr`, `df`'s
  pipeline consumers) are **not** stubbed — they run for real against the
  per-test temp dir. Only host-affecting / network commands are mocked. `tail`
  and `grep` were intentionally left un-stubbed: `main.sh` uses them as plain
  text filters over files we already control, so real binaries give correct,
  simpler behavior than a stub would.
