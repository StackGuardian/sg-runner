#!/usr/bin/env bats
#
# Unit tests for the rm stub of test/demo/logs.sh. The replay runs the real
# clean_local_setup, which deletes system paths, so this guard is all that
# keeps `make test-logs` run as root from wiping a real runner.
#
# Each case runs in its own bash: install_stubs overrides sleep, grep, etc.

setup() {
  load "${BATS_TEST_DIRNAME}/../helpers/load.bash"
  export DEMO="${SG_TEST_TMPDIR}/demo" OUTSIDE="${SG_TEST_TMPDIR}/outside"
  mkdir -p "$DEMO/sub" "$OUTSIDE"
  touch "$DEMO/file" "$DEMO/sub/file" "$OUTSIDE/file"
}

# Usage: with_stubs <demo_dir> <script>; run script with the stubs installed.
with_stubs() {
  bash -c 'source "${SG_TEST_DIR}/demo/logs.sh"
    DEMO_DIR="$1"
    unset TMPDIR
    install_stubs
    eval "$2"' _ "$@"
}

@test "demo rm leaves files outside the demo dir in place" {
  run with_stubs "$DEMO" 'rm -rf "$OUTSIDE/file"'
  assert_success
  assert_output "(demo) not removing ${OUTSIDE}/file"
  [[ -e "$OUTSIDE/file" ]]
}

@test "demo rm removes files inside the demo dir" {
  run with_stubs "$DEMO" 'rm -f "$DEMO/file" "$DEMO/sub/file"'
  assert_success
  assert_output ""
  [[ ! -e "$DEMO/file" && ! -e "$DEMO/sub/file" ]]
}

@test "demo rm resolves relative paths against the current directory" {
  run with_stubs "$DEMO" 'cd "$DEMO"; rm -rf sub/; rm -rf ../outside/file; cd "$OUTSIDE"; rm -rf ./file'
  assert_success
  assert_line "(demo) not removing ../outside/file"
  assert_line "(demo) not removing ./file"
  [[ ! -e "$DEMO/sub" && -e "$OUTSIDE/file" ]]
}

@test "demo rm refuses paths that only look like they are in the demo dir" {
  mkdir "${DEMO}-other"
  touch "${DEMO}-other/file"
  ln -s "$OUTSIDE" "$DEMO/link"

  run with_stubs "$DEMO" 'rm -rf "${DEMO}-other/file"; rm -rf "$DEMO/link/file"; rm -rf "$DEMO/../outside/file"; rm -rf "$DEMO"'
  assert_success
  [[ -e "${DEMO}-other/file" && -e "$OUTSIDE/file" && -e "$DEMO/file" ]]
}

@test "demo rm removes nothing for an empty demo dir, empty argument or unknown parent" {
  run with_stubs "" 'cd "$DEMO"; rm -f "$DEMO/file"; rm -f file'
  assert_success
  [[ -e "$DEMO/file" ]]

  run with_stubs "$DEMO" 'rm -rf "" "$DEMO/file"; rm -rf "$DEMO/missing/file"'
  assert_success
  assert_line "(demo) not removing ${DEMO}/missing/file"
  [[ -e "$DEMO/file" ]]
}

@test "demo mktemp creates files the rm stub may delete" {
  mkdir "$DEMO/tmp"

  run with_stubs "$DEMO" 'f="$(mktemp)"; echo "$f"; rm -f "$f"; [[ ! -e "$f" ]]'
  assert_success
  assert_output --partial "${DEMO}/tmp/"
}
