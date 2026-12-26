#!/usr/bin/env bash
#
# connect.sh - reach the throwaway host created by the OpenTofu config in this
# directory, through EC2 Instance Connect. It makes a new SSH key for every
# call and never touches your own SSH keys, agent or config.
#
# Usage: connect.sh ssh [command...] | run | fetch
#   ssh    open a shell on the host, or run one command there
#   run    run test/e2e/runner-check.sh on the host; needs SG_ORG and
#          SG_RUNNER_GROUP, asks for the node token on the terminal. Set
#          SG_BASE_API to test against another platform than production.
#   fetch  copy the newest results to test/e2e/results/
#
# AWS credentials come from the environment (for example AWS_PROFILE).

set -euo pipefail

INFRA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULTS_DIR="$(dirname "$INFRA_DIR")/results"

die() {
  echo "$*" >&2
  exit 1
}

usage() {
  # The header comment, up to the first line that is not a comment.
  sed -n '3,/^[^#]/p' "${BASH_SOURCE[0]}" | sed -n 's/^# \{0,1\}//p'
}

read_output() { #{{{
  # Usage: read_output <name>; print an output of the OpenTofu state.
  local value
  value="$(tofu -chdir="$INFRA_DIR" output -raw "$1" 2>/dev/null)" || value=""
  # Without a state, tofu prints a warning to stdout and exits 0.
  [[ "$value" =~ ^[A-Za-z0-9.-]+$ ]] ||
    die "Host not created: no '$1' in the OpenTofu state. Run 'make e2e-up' first."
  printf '%s' "$value"
}
#}}}: read_output

push_key() { #{{{
  # The host accepts the key for 60 seconds, enough to open a connection.
  aws ec2-instance-connect send-ssh-public-key --region "$REGION" \
    --instance-id "$INSTANCE_ID" --instance-os-user ubuntu \
    --ssh-public-key "file://$TMP_DIR/key.pub" >/dev/null ||
    die "Could not send the SSH key. Check the AWS credentials. If the host has terminated itself, run 'make e2e-up' again."
}
#}}}: push_key

connect() { #{{{
  # Create the key and wait until the host accepts it: right after `make e2e-up`
  # SSH is not up yet. The key stays valid for the connection that follows.
  local cmd try
  for cmd in tofu aws ssh ssh-keygen; do
    command -v "$cmd" >/dev/null 2>&1 || die "Command not installed: $cmd"
  done
  INSTANCE_ID="$(read_output instance_id)"
  PUBLIC_IP="$(read_output public_ip)"
  REGION="$(read_output region)"

  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  chmod 700 "$TMP_DIR"
  ssh-keygen -t ed25519 -N '' -q -f "$TMP_DIR/key"
  SSH=(ssh -F /dev/null -i "$TMP_DIR/key" -o IdentitiesOnly=yes -o IdentityAgent=none
    -o UserKnownHostsFile="$TMP_DIR/known_hosts" -o StrictHostKeyChecking=accept-new
    -o ServerAliveInterval=30 -o ConnectTimeout=10)

  for try in {1..12}; do
    push_key
    "${SSH[@]}" -n -o BatchMode=yes "ubuntu@$PUBLIC_IP" true 2>"$TMP_DIR/err" && return 0
    ((try == 1)) && echo "Waiting for SSH on the host..." >&2
    sleep 5
  done
  cat "$TMP_DIR/err" >&2
  die "Could not connect to the host. If your public IP has changed, run 'make e2e-up' again."
}
#}}}: connect

cmd_ssh() {
  connect
  "${SSH[@]}" "ubuntu@$PUBLIC_IP" "$@"
}

cmd_run() { #{{{
  local var missing=() values api remote preserve="SG_ORG,SG_RUNNER_GROUP,E2E_CONFIRM"
  for var in SG_ORG SG_RUNNER_GROUP; do
    [[ -n "${!var:-}" ]] || missing+=("$var")
  done
  ((${#missing[@]} == 0)) || die "Not set: ${missing[*]}"
  connect

  printf -v values 'SG_ORG=%q SG_RUNNER_GROUP=%q' "$SG_ORG" "$SG_RUNNER_GROUP"
  # main.sh reads SG_BASE_API; without it the host would talk to production.
  if [[ -n "${SG_BASE_API:-}" ]]; then
    printf -v api ' SG_BASE_API=%q' "$SG_BASE_API"
    values+="$api"
    preserve+=",SG_BASE_API"
  fi
  remote="$(
    cat <<'REMOTE'
echo "Waiting for the host setup to finish..."
cloud-init status --wait >/dev/null
if [[ ! -e /opt/sg-runner-e2e-ready ]]; then
  echo "The host setup failed. End of /var/log/sg-runner-e2e-setup.log:" >&2
  sudo tail -n 40 /var/log/sg-runner-e2e-setup.log >&2
  exit 1
fi
cd /opt/sg-runner || exit 1
REMOTE
  )"
  remote+=$'\n'"export E2E_CONFIRM=disposable $values"
  remote+=$'\n'"sudo --preserve-env=${preserve} bash test/e2e/runner-check.sh"
  # -t: runner-check.sh asks for the token, and Ctrl-C must reach it.
  "${SSH[@]}" -t "ubuntu@$PUBLIC_IP" "$remote"
}
#}}}: cmd_run

cmd_fetch() { #{{{
  # The results belong to root, so a script run with sudo picks the newest ones
  # and sends them as a tar stream. The names end in a timestamp: the last one
  # in glob order is the newest.
  local name
  connect
  "${SSH[@]}" "ubuntu@$PUBLIC_IP" sudo bash -s >"$TMP_DIR/results.tar" <<'REMOTE' || die "Nothing was fetched."
shopt -s nullglob
cd /opt/sg-runner || exit 1
archive="" dir=""
for archive in e2e-results-*.tar.gz; do :; done
for dir in e2e-results-*/; do :; done
dir="${dir%/}"

if [[ -n "$archive" ]]; then
  [[ "$dir" > "${archive%.tar.gz}" ]] &&
    echo "Note: $dir is newer but has no archive (its run failed or is not finished)." >&2
  exec tar -cf - "$archive"
elif [[ -z "$dir" ]]; then
  echo "There are no results on the host yet." >&2
elif [[ -f "$dir/SCAN_CLEAN" ]]; then
  exec tar -cf - "$dir"
else
  echo "Refusing to fetch $dir: it was not scanned for secrets, or it contains one." >&2
fi
exit 1
REMOTE

  umask 077
  mkdir -p "$RESULTS_DIR"
  tar -xf "$TMP_DIR/results.tar" -C "$RESULTS_DIR"
  name="$(tar -tf "$TMP_DIR/results.tar" | sed -n 1p)"
  echo "Fetched: $RESULTS_DIR/${name%/}"
}
#}}}: cmd_fetch

case "${1:-}" in
ssh)
  shift
  cmd_ssh "$@"
  ;;
run) cmd_run ;;
fetch) cmd_fetch ;;
-h | --help) usage ;;
*)
  usage >&2
  exit 2
  ;;
esac
